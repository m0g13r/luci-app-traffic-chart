package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// This is a real differential check against the parser embedded in the shipped
// trafficchart-domains-update shell reference. The older golden test only
// compared Go output with checked-in files; this test re-executes p1.awk,
// agg.awk and re.awk from the original script for every fixture.
func TestCompileDomainListMatchesShippedAWKReference(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the OpenWrt reference pipeline uses POSIX tools")
	}
	for _, tool := range []string{"sh", "grep", "sort", "tr"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("reference pipeline tool %q is unavailable", tool)
		}
	}
	awkBin, err := referenceAWKBinary(t)
	if err != nil {
		t.Fatal(err)
	}

	root := filepath.Clean(filepath.Join("..", "..", ".."))
	referencePath := filepath.Join(root, "traffic-chart_original", "trafficchart-domains-update")
	reference, err := os.ReadFile(referencePath)
	if err != nil {
		t.Fatalf("read shipped AWK reference %s: %v", referencePath, err)
	}
	blocks := []struct {
		file, marker, end string
	}{
		{"p1.awk", `cat > "$TMPDIR/p1.awk" <<'TC_P1_END'`, "TC_P1_END"},
		{"agg.awk", `cat > "$TMPDIR/agg.awk" <<'TC_AGG_END'`, "TC_AGG_END"},
		{"re.awk", `cat > "$TMPDIR/re.awk" <<'TC_RE_END'`, "TC_RE_END"},
	}
	work := t.TempDir()
	for _, block := range blocks {
		data, err := extractReferenceAWK(string(reference), block.marker, block.end)
		if err != nil {
			t.Fatalf("extract %s from reference: %v", block.file, err)
		}
		if err := os.WriteFile(filepath.Join(work, block.file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	fixtures, err := filepath.Glob(filepath.Join("testdata", "domains_parity_*.yml"))
	if err != nil || len(fixtures) == 0 {
		t.Fatalf("domain parity fixtures missing: %v", err)
	}
	sort.Strings(fixtures)
	for _, fixture := range fixtures {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			in, err := os.Open(fixture)
			if err != nil {
				t.Fatal(err)
			}
			gotRows, _, compileErr := compileDomainList(in)
			closeErr := in.Close()
			if compileErr != nil {
				t.Fatal(compileErr)
			}
			if closeErr != nil {
				t.Fatal(closeErr)
			}

			awkRows := filepath.Join(work, strings.TrimSuffix(filepath.Base(fixture), ".yml")+".awk.tsv")
			script := `set -eu
YML="$1"; P1="$2"; AGG="$3"; RE="$4"; OUT="$5"; AWK="$6"
TAB=$(printf '\t')
tr 'A-Z' 'a-z' < "$YML" | "$AWK" -f "$P1" > "$OUT.stage1"
grep -E "^[=~]?[a-z0-9]([a-z0-9._-]*[a-z0-9])?$TAB" "$OUT.stage1" | LC_ALL=C sort -u > "$OUT.stage2"
{
  "$AWK" -F "$TAB" -f "$AGG" "$OUT.stage2"
  grep -E "^[[:space:]]*-[[:space:]]+name:|^[[:space:]]*-[[:space:]]+[\"']?regexp:" "$YML" | "$AWK" -f "$RE"
} | LC_ALL=C sort -t "$TAB" -k1,1 > "$OUT"
`
			cmd := exec.Command("sh", "-c", script, "sh", fixture,
				filepath.Join(work, "p1.awk"), filepath.Join(work, "agg.awk"),
				filepath.Join(work, "re.awk"), awkRows, awkBin)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("execute original AWK pipeline: %v\n%s", err, output)
			}
			want, err := os.ReadFile(awkRows)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(gotRows, "\n") + "\n"
			if got != string(want) {
				gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
				for i := 0; i < len(gotLines) && i < len(wantLines); i++ {
					if gotLines[i] != wantLines[i] {
						t.Fatalf("Go/AWK mismatch at row %d:\n Go:  %q\n AWK: %q", i+1, gotLines[i], wantLines[i])
					}
				}
				t.Fatalf("Go/AWK row count differs: Go=%d AWK=%d", len(gotLines)-1, len(wantLines)-1)
			}
		})
	}
}

func extractReferenceAWK(source, marker, terminator string) ([]byte, error) {
	start := strings.Index(source, marker)
	if start < 0 {
		return nil, os.ErrNotExist
	}
	start = strings.IndexByte(source[start:], '\n') + start + 1
	if start <= 0 {
		return nil, os.ErrInvalid
	}
	end := strings.Index(source[start:], "\n"+terminator)
	if end < 0 {
		return nil, os.ErrNotExist
	}
	return []byte(source[start : start+end+1]), nil
}

// Prefer BusyBox awk because the shell reference runs on OpenWrt. Host awk
// implementations can accept different regexp/array corner cases and are not
// a sufficient replacement for the target runtime in a parity test.
func referenceAWKBinary(t *testing.T) (string, error) {
	t.Helper()
	if busybox, err := exec.LookPath("busybox"); err == nil {
		probe := exec.Command(busybox, "awk", "BEGIN { print \"busybox-awk\" }")
		if output, probeErr := probe.CombinedOutput(); probeErr == nil && strings.TrimSpace(string(output)) == "busybox-awk" {
			wrapper := filepath.Join(t.TempDir(), "awk")
			script := "#!/bin/sh\nexec " + shellQuote(busybox) + " awk \"$@\"\n"
			if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
				return "", err
			}
			t.Log("domain AWK differential uses BusyBox awk")
			return wrapper, nil
		}
	}
	awk, err := exec.LookPath("awk")
	if err != nil {
		return "", err
	}
	t.Log("BusyBox awk unavailable; domain differential falls back to host awk")
	return awk, nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
