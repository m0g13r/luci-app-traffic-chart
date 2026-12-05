package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDomainReleaseAssetIDPreservesJSONFilterValueSemantics(t *testing.T) {
	tests := []struct {
		name    string
		release string
		asset   string
		want    string
	}{
		{
			name:    "numeric GitHub ID",
			release: `{"assets":[{"id":10,"name":"dlc.dat_plain.yml"}]}`,
			asset:   "dlc.dat_plain.yml",
			want:    "10",
		},
		{
			name:    "string ID keeps leading zeroes",
			release: `{"assets":[{"id":"00010","name":"dlc.dat_plain.yml"}]}`,
			asset:   "dlc.dat_plain.yml",
			want:    "00010",
		},
		{
			name:    "duplicate matches remain newline separated",
			release: `{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":20,"name":"dlc.dat_plain.yml"}]}`,
			asset:   "dlc.dat_plain.yml",
			want:    "10\n20",
		},
		{
			name:    "unmatched name",
			release: `{"assets":[{"id":10,"name":"other.yml"}]}`,
			asset:   "dlc.dat_plain.yml",
			want:    "",
		},
		{
			name:    "missing ID",
			release: `{"assets":[{"name":"dlc.dat_plain.yml"}]}`,
			asset:   "dlc.dat_plain.yml",
			want:    "",
		},
		{
			name:    "null ID",
			release: `{"assets":[{"id":null,"name":"dlc.dat_plain.yml"}]}`,
			asset:   "dlc.dat_plain.yml",
			want:    "",
		},
		{
			name:    "invalid JSON fails closed as empty ID",
			release: `{"assets":[`,
			asset:   "dlc.dat_plain.yml",
			want:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := domainReleaseAssetID([]byte(tc.release), tc.asset)
			if got != tc.want {
				t.Fatalf("domainReleaseAssetID = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDomainSHA256SumTextMatchesSha256SumLowercase(t *testing.T) {
	data := []byte("traffic-chart domain-list checksum test\n")
	digest := sha256.Sum256(data)
	want := hex.EncodeToString(digest[:])
	if got := domainSHA256SumText(data); got != want {
		t.Fatalf("domainSHA256SumText = %q, want lowercase sha256 %q", got, want)
	}
}

func TestDomainUpdateUsesGoNativeMetadataAndChecksumWithoutApplets(t *testing.T) {
	t.Setenv("FETCH_TRIES", "1")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		t.Fatal(err)
	}
	yml := []byte(`lists:
  - name: browser
    length: 1
    rules:
      - "domain:example.com"
  - name: category-ads-all
    length: 1
    rules:
      - "domain:ads.example"
`)
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	trace := filepath.Join(dir, "curl.trace")
	curlScript := `#!/bin/sh
out=""; url=""
while [ "$#" -gt 0 ]; do
  case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac
done
printf '%s\n' "$url" >> "$TRACE"
case "$url" in
  */releases/latest) printf '%s' ` + shellQuote(`{"assets":[{"id":"00010","name":"dlc.dat_plain.yml"},{"id":"00011","name":"dlc.dat_plain.yml.sha256sum"}]}`) + ` > "$out" ;;
  */releases/assets/00010) printf '%s' ` + shellQuote(string(yml)) + ` > "$out" ;;
  */releases/assets/00011) printf '%s' ` + shellQuote(string(checksum)) + ` > "$out" ;;
  *) echo "unexpected URL: $url" >&2; exit 22 ;;
esac
`
	writeExecutableTestFile(t, filepath.Join(bin, "curl"), curlScript)
	writeExecutableTestFile(t, filepath.Join(bin, "timeout"), "#!/bin/sh\nshift\nexec \"$@\"\n")
	writeExecutableTestFile(t, filepath.Join(bin, "sleep"), "#!/bin/sh\nexit 0\n")
	writeExecutableTestFile(t, filepath.Join(bin, "logger"), "#!/bin/sh\nexit 0\n")
	busybox := requireBusyBox(t)
	for _, applet := range []string{"chmod", "mv", "rm", "cp"} {
		if err := os.Symlink(busybox, filepath.Join(bin, applet)); err != nil {
			t.Fatalf("link BusyBox %s applet: %v", applet, err)
		}
	}
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", trace)
	for _, command := range []string{"jsonfilter", "sha256sum", "awk"} {
		if path, err := exec.LookPath(command); err == nil {
			t.Fatalf("test PATH unexpectedly exposes %s at %s", command, path)
		}
	}

	options := defaultDomainUpdateOptions()
	options.dbDir = filepath.Join(dir, "db")
	options.lockPath = filepath.Join(dir, "run", "lock")
	if err := os.MkdirAll(filepath.Dir(options.lockPath), 0755); err != nil {
		t.Fatal(err)
	}
	options.apiBase = "https://example.invalid"
	options.minRules = 1
	if err := updateDomainDatabaseWithOptions(context.Background(), false, 7, options); err != nil {
		t.Fatalf("native metadata/hash update without jsonfilter, sha256sum or awk: %v", err)
	}
	traceData, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	wantURLs := "https://example.invalid/releases/latest\n" +
		"https://example.invalid/releases/assets/00010\n" +
		"https://example.invalid/releases/assets/00011\n"
	if string(traceData) != wantURLs {
		t.Fatalf("downloader URLs did not preserve string IDs:\n got %q\nwant %q", traceData, wantURLs)
	}
	state := readDomainState(filepath.Join(options.dbDir, "state"))
	if state.Status != "OK" || state.Format != domainDBFormat {
		t.Fatalf("unexpected update state: %#v", state)
	}
	if _, err := os.Stat(filepath.Join(options.dbDir, "domains")); err != nil {
		t.Fatalf("native updater did not publish domain database: %v", err)
	}
}

func TestDomainUpdateRejectsDuplicateAssetIDsBeforeAssetDownload(t *testing.T) {
	t.Setenv("FETCH_TRIES", "1")
	serverRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverRequests++
		if r.URL.Path != "/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintln(w, `{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":20,"name":"dlc.dat_plain.yml"}]}`)
	}))
	defer server.Close()

	dir := t.TempDir()
	options := defaultDomainUpdateOptions()
	options.dbDir = filepath.Join(dir, "db")
	options.lockPath = filepath.Join(dir, "run", "lock")
	if err := os.MkdirAll(filepath.Dir(options.lockPath), 0755); err != nil {
		t.Fatal(err)
	}
	options.apiBase = server.URL
	options.minRules = 1
	if err := updateDomainDatabaseWithOptions(context.Background(), false, 7, options); err == nil {
		t.Fatal("multiple matching asset IDs were accepted")
	}
	if serverRequests != 1 {
		t.Fatalf("download requests=%d, want metadata only before asset validation", serverRequests)
	}
	state := readDomainState(filepath.Join(options.dbDir, "state"))
	if state.Status != "FAILED" || state.Message != "GitHub release does not contain a valid dlc.dat_plain.yml asset ID" {
		t.Fatalf("unexpected duplicate-asset failure state: %#v", state)
	}
}

func writeExecutableTestFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
}
