//go:build linux

package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestDomainUpdaterFullRunMatchesShippedShell compares the successful update
// transaction, not just its parser, against the complete unmodified shell
// updater. The original keeps fixed /tmp and /var/run paths; separate chroots
// let both implementations exercise those paths without touching the host.
func TestDomainUpdaterFullRunMatchesShippedShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixed-path updater comparison requires chroot/root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)

	var yaml strings.Builder
	yaml.WriteString("lists:\n  - name: browser\n    length: 1\n    rules:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&yaml, "      - \"domain:host%03d.example\"\n", i)
	}
	yaml.WriteString("  - name: category-ads-all\n    length: 1\n    rules:\n      - \"domain:ads.example\"\n")
	yml := []byte(yaml.String())
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	release := []byte(`{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)

	// Go updater binaries created by this chroot harness use a local HTTP
	// fixture server; prepareDomainUpdaterE2ERoot installs the matching release,
	// YAML and checksum bytes before the Go process is started.
	h := newRPCMutationHarness(t, chroot, busybox)

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	projectRoot := filepath.Dir(moduleRoot)
	originalUpdater := filepath.Join(projectRoot, "traffic-chart_original", "trafficchart-domains-update")

	shellRoot := h.newRoot(t, false, false)
	goRoot := h.newRoot(t, true, false)
	prepareDomainUpdaterE2ERoot(t, shellRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
	prepareDomainUpdaterE2ERoot(t, goRoot, originalUpdater, h.goBinary, true, release, yml, checksum)

	run := func(root string, extraEnv []string, argv ...string) rpcMutationResult {
		cmd := exec.Command(chroot, append([]string{root}, argv...)...)
		cmd.Env = append([]string{"PATH=/bin", "TZ=UTC", "TC_NICED=1"}, extraEnv...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("run chroot updater: %v", err)
			}
		}
		return rpcMutationResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code}
	}

	want := run(shellRoot, nil, "/bin/sh", "/usr/libexec/trafficchart-domains-update")
	if want.code != 0 {
		t.Fatalf("shipped shell updater failed: code=%d stdout=%q stderr=%q", want.code, want.stdout, want.stderr)
	}
	got := run(goRoot, nil, "/usr/libexec/trafficchartd", "domains-update")
	if got.code != 0 {
		t.Fatalf("Go updater failed: code=%d stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
	}
	if !bytes.Equal(normalizeDomainUpdaterTimestampOutput(want.stdout), normalizeDomainUpdaterTimestampOutput(got.stdout)) {
		t.Fatalf("successful updater stdout differs:\nshell: %q\nGo:    %q", want.stdout, got.stdout)
	}
	if !bytes.Equal(want.stderr, got.stderr) {
		t.Fatalf("successful updater stderr differs:\nshell: %q\nGo:    %q", want.stderr, got.stderr)
	}

	for _, name := range []string{"domains", "groups"} {
		shellData, err := os.ReadFile(filepath.Join(shellRoot, "tmp/trafficchart-db", name))
		if err != nil {
			t.Fatalf("read shell %s: %v", name, err)
		}
		goData, err := os.ReadFile(filepath.Join(goRoot, "tmp/trafficchart-db", name))
		if err != nil {
			t.Fatalf("read Go %s: %v", name, err)
		}
		if !bytes.Equal(shellData, goData) {
			t.Fatalf("published %s differs (shell=%d bytes, Go=%d bytes)", name, len(shellData), len(goData))
		}
	}

	shellState := readDomainStateKV(t, filepath.Join(shellRoot, "tmp/trafficchart-db/state"))
	goState := readDomainStateKV(t, filepath.Join(goRoot, "tmp/trafficchart-db/state"))
	for _, key := range []string{"status", "message", "previous_rules", "rules", "changed", "format"} {
		if shellState[key] != goState[key] {
			t.Fatalf("state field %s differs: shell=%q Go=%q", key, shellState[key], goState[key])
		}
	}
	if shellState["status"] != "OK" || shellState["changed"] != "yes" || shellState["format"] != "5" {
		t.Fatalf("unexpected shell success state: %#v", shellState)
	}
	for name, state := range map[string]map[string]string{"shell": shellState, "Go": goState} {
		attempt, err := strconv.ParseInt(state["last_attempt"], 10, 64)
		if err != nil {
			t.Fatalf("%s last_attempt %q: %v", name, state["last_attempt"], err)
		}
		success, err := strconv.ParseInt(state["last_success"], 10, 64)
		if err != nil {
			t.Fatalf("%s last_success %q: %v", name, state["last_success"], err)
		}
		if success <= attempt {
			t.Fatalf("%s last_success=%d did not follow start-time last_attempt=%d", name, success, attempt)
		}
		if wantText := time.Unix(attempt, 0).UTC().Format("2006-01-02 15:04:05"); state["last_attempt_text"] != wantText {
			t.Fatalf("%s last_attempt_text=%q, want %q", name, state["last_attempt_text"], wantText)
		}
		if wantText := time.Unix(success, 0).UTC().Format("2006-01-02 15:04:05"); state["last_success_text"] != wantText {
			t.Fatalf("%s last_success_text=%q, want %q", name, state["last_success_text"], wantText)
		}
	}

	// Exercise the lock-open preflight failure as a second full-script
	// differential: the shell's fail() writes FAILED state even though the
	// lock itself cannot be opened, and Go must do the same without creating
	// /var/run on its own.
	shellLockFailRoot := h.newRoot(t, false, false)
	goLockFailRoot := h.newRoot(t, true, false)
	prepareDomainUpdaterE2ERoot(t, shellLockFailRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
	prepareDomainUpdaterE2ERoot(t, goLockFailRoot, originalUpdater, h.goBinary, true, release, yml, checksum)
	for _, root := range []string{shellLockFailRoot, goLockFailRoot} {
		if err := os.RemoveAll(filepath.Join(root, "var/run")); err != nil {
			t.Fatal(err)
		}
	}
	shellFailure := run(shellLockFailRoot, nil, "/bin/sh", "/usr/libexec/trafficchart-domains-update")
	goFailure := run(goLockFailRoot, nil, "/usr/libexec/trafficchartd", "domains-update")
	if shellFailure.code != goFailure.code || shellFailure.code != 1 {
		t.Fatalf("lock-open failure exit differs: shell=%d Go=%d", shellFailure.code, goFailure.code)
	}
	shellFailedState := readDomainStateKV(t, filepath.Join(shellLockFailRoot, "tmp/trafficchart-db/state"))
	goFailedState := readDomainStateKV(t, filepath.Join(goLockFailRoot, "tmp/trafficchart-db/state"))
	for _, key := range []string{"status", "message", "last_success", "previous_rules", "rules", "changed", "format"} {
		if shellFailedState[key] != goFailedState[key] {
			t.Fatalf("lock-open failed state field %s differs: shell=%q Go=%q", key, shellFailedState[key], goFailedState[key])
		}
	}
	if shellFailedState["status"] != "FAILED" || shellFailedState["message"] != "cannot open domain update lock" {
		t.Fatalf("unexpected shell lock-open failure state: %#v", shellFailedState)
	}
	if _, err := os.Stat(filepath.Join(goLockFailRoot, "var/run")); !os.IsNotExist(err) {
		t.Fatalf("Go updater manufactured missing /var/run: %v", err)
	}

	for _, root := range []string{shellRoot, goRoot} {
		for path, mode := range map[string]os.FileMode{
			"tmp/trafficchart-db":                      0o755,
			"tmp/trafficchart-db/domains":              0o644,
			"tmp/trafficchart-db/groups":               0o644,
			"tmp/trafficchart-db/state":                0o644,
			"var/run/trafficchart-domains.update.lock": 0o644,
		} {
			info, err := os.Stat(filepath.Join(root, path))
			if err != nil {
				t.Fatalf("stat %s: %v", path, err)
			}
			if gotMode := info.Mode().Perm(); gotMode != mode {
				t.Fatalf("%s mode=%04o, want %04o", path, gotMode, mode)
			}
		}
		leftovers, err := filepath.Glob(filepath.Join(root, "tmp/trafficchart-domains.*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(leftovers) != 0 {
			t.Fatalf("temporary updater directories were not cleaned: %v", leftovers)
		}
	}
}

func prepareDomainUpdaterE2ERoot(t *testing.T, root, originalUpdater, goBinary string, useGo bool, release, yml, checksum []byte) {
	t.Helper()
	if useGo {
		if fixture, ok := domainUpdaterTestFixtures.Load(goBinary); ok {
			fixture.(*domainUpdaterTestFixture).set(release, yml, checksum)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "usr/libexec"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"release.json":                release,
		"dlc.dat_plain.yml":           yml,
		"dlc.dat_plain.yml.sha256sum": checksum,
	} {
		if err := os.WriteFile(filepath.Join(root, "tmp", name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Use the original updater's hard-coded API URL but serve static fixture
	// files from the fake curl command. The Go implementation reaches the
	// equivalent fixture set through the local HTTP server.
	curl := `#!/bin/sh
set -eu
out=""; url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -H|--connect-timeout|--max-time) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  */releases/latest) src=/tmp/release.json ;;
  */releases/assets/10) src=/tmp/dlc.dat_plain.yml; sleep 2 ;;
  */releases/assets/11) src=/tmp/dlc.dat_plain.yml.sha256sum ;;
  *) echo "unexpected curl URL: $url" >&2; exit 22 ;;
esac
cp "$src" "$out"
`
	jsonfilter := `#!/bin/sh
expr=""
while [ "$#" -gt 0 ]; do
  case "$1" in -e) expr="$2"; shift 2 ;; *) shift ;; esac
done
case "$expr" in
  *dlc.dat_plain.yml.sha256sum*) printf '11\n' ;;
  *dlc.dat_plain.yml*) printf '10\n' ;;
  *) exit 1 ;;
esac
`
	flock := "#!/bin/sh\n[ \"${1:-}\" = -n ] && [ \"${2:-}\" = 9 ] || exit 2\nexit 0\n"
	for name, data := range map[string][]byte{"curl": []byte(curl), "flock": []byte(flock)} {
		path := filepath.Join(root, "bin", name)
		// bin/<applet> is a symlink to the shared BusyBox: unlink it first, or WriteFile
		// writes through the link (and its hard-linked inode) into the BusyBox binary.
		_ = os.Remove(path)
		if err := os.WriteFile(path, data, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if !useGo {
		// The unchanged reference shell helper uses jsonfilter. The Go updater
		// parses the release metadata itself and intentionally has no such shim.
		path := filepath.Join(root, "bin", "jsonfilter")
		_ = os.Remove(path)
		if err := os.WriteFile(path, []byte(jsonfilter), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		// SHA-256 and JSON extraction are standard-library operations in Go.
		// Remove BusyBox applet links to exercise the dependency-free path.
		for _, name := range []string{"sha256sum", "awk", "jsonfilter"} {
			if err := os.Remove(filepath.Join(root, "bin", name)); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove Go-only unused applet %s: %v", name, err)
			}
		}
	}
	// Force the original's downloader fallback to use the fake curl. The Go
	// process does not need these shell command shims, but shares the same root.
	for _, name := range []string{"wget", "uclient-fetch"} {
		_ = os.Remove(filepath.Join(root, "bin", name))
	}
	if useGo {
		if err := copyTestFile(goBinary, filepath.Join(root, "usr/libexec/trafficchartd"), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := copyTestFile(originalUpdater, filepath.Join(root, "usr/libexec/trafficchart-domains-update"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func readDomainStateKV(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[key] = value
		}
	}
	return values
}

func TestDomainUpdaterInvalidFetchTriesAbortMatchesShippedShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixed-path updater comparison requires chroot/root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	yml := []byte(`lists:
  - name: browser
    length: 1
      - "domain:example.com"
  - name: category-ads-all
    length: 1
      - "domain:ads.example"
`)
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	release := []byte(`{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	originalUpdater := filepath.Join(filepath.Dir(moduleRoot), "traffic-chart_original", "trafficchart-domains-update")

	shellRoot := h.newRoot(t, false, false)
	goRoot := h.newRoot(t, true, false)
	prepareDomainUpdaterE2ERoot(t, shellRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
	prepareDomainUpdaterE2ERoot(t, goRoot, originalUpdater, h.goBinary, true, release, yml, checksum)

	run := func(root string, shell bool) rpcMutationResult {
		var command []string
		if shell {
			command = []string{"/bin/sh", "/usr/libexec/trafficchart-domains-update"}
		} else {
			command = []string{"/usr/libexec/trafficchartd", "domains-update"}
		}
		cmd := exec.Command(chroot, append([]string{root}, command...)...)
		cmd.Env = []string{"PATH=/bin", "TZ=UTC", "TC_NICED=1", "FETCH_TRIES=0"}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("run chroot updater: %v", err)
			}
		}
		return rpcMutationResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code}
	}

	want := run(shellRoot, true)
	got := run(goRoot, false)
	if want.code != 1 || got.code != want.code {
		t.Fatalf("invalid FETCH_TRIES exit differs: shell=%d Go=%d; shell stderr=%q Go stderr=%q", want.code, got.code, want.stderr, got.stderr)
	}
	if !bytes.Equal(want.stderr, got.stderr) {
		t.Fatalf("invalid FETCH_TRIES stderr differs:\nshell: %q\nGo:    %q", want.stderr, got.stderr)
	}
	if !bytes.Contains(want.stdout, []byte("downloading")) || !bytes.Contains(got.stdout, []byte("downloading")) {
		t.Fatalf("expected both updaters to reach downloader preflight: shell stdout=%q Go stdout=%q", want.stdout, got.stdout)
	}
	shellState := readDomainStateKV(t, filepath.Join(shellRoot, "tmp/trafficchart-db/state"))
	goState := readDomainStateKV(t, filepath.Join(goRoot, "tmp/trafficchart-db/state"))
	for _, key := range []string{"status", "message", "previous_rules", "rules", "changed", "format"} {
		if shellState[key] != goState[key] {
			t.Fatalf("invalid FETCH_TRIES state field %s differs: shell=%q Go=%q", key, shellState[key], goState[key])
		}
	}
	for name, root := range map[string]string{"shell": shellRoot, "Go": goRoot} {
		state := readDomainStateKV(t, filepath.Join(root, "tmp/trafficchart-db/state"))
		if state["status"] != "FAILED" || !strings.Contains(state["message"], "run the downloader by hand") {
			t.Fatalf("%s updater did not preserve the original failed retry-count state: %#v", name, state)
		}
		leftovers, err := filepath.Glob(filepath.Join(root, "tmp/trafficchart-domains.*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(leftovers) != 0 {
			t.Fatalf("%s updater did not clean temporary workspace after shell abort: %v", name, leftovers)
		}
	}
}

// TestDomainUpdaterSHA256SumSemanticsMatchShippedShell covers the command
// dependency and textual comparison used by the original checksum pipeline.
// crypto/sha256 alone is not equivalent: BusyBox sha256sum emits lowercase
// text and the shell requires the applet to exist.
func TestDomainUpdaterSHA256SumSemanticsMatchShippedShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixed-path updater comparison requires chroot/root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	var yaml strings.Builder
	yaml.WriteString("lists:\n  - name: browser\n    length: 1\n    rules:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&yaml, "      - \"domain:host%03d.example\"\n", i)
	}
	yaml.WriteString("  - name: category-ads-all\n    length: 1\n    rules:\n      - \"domain:ads.example\"\n")
	yml := []byte(yaml.String())
	digest := sha256.Sum256(yml)
	lowerChecksum := hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n"
	release := []byte(`{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	projectRoot := filepath.Dir(moduleRoot)
	originalUpdater := filepath.Join(projectRoot, "traffic-chart_original", "trafficchart-domains-update")

	run := func(root string, shell, restrictiveUmask bool) rpcMutationResult {
		var argv []string
		if restrictiveUmask {
			var command []string
			if shell {
				command = []string{"/bin/sh", "/usr/libexec/trafficchart-domains-update"}
			} else {
				command = []string{"/usr/libexec/trafficchartd", "domains-update"}
			}
			argv = append([]string{"/bin/sh", "-c", `umask 077; exec "$@"`, "sh"}, command...)
		} else if shell {
			argv = []string{"/bin/sh", "/usr/libexec/trafficchart-domains-update"}
		} else {
			argv = []string{"/usr/libexec/trafficchartd", "domains-update"}
		}
		cmd := exec.Command(chroot, append([]string{root}, argv...)...)
		cmd.Env = []string{"PATH=/bin", "TZ=UTC", "TC_NICED=1"}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		runErr := cmd.Run()
		code := 0
		if runErr != nil {
			if exitErr, ok := runErr.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("run chroot updater: %v", runErr)
			}
		}
		return rpcMutationResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code}
	}

	t.Run("uppercase checksum is rejected textually", func(t *testing.T) {
		checksum := []byte(strings.ToUpper(lowerChecksum))
		shellRoot := h.newRoot(t, false, false)
		goRoot := h.newRoot(t, true, false)
		prepareDomainUpdaterE2ERoot(t, shellRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
		prepareDomainUpdaterE2ERoot(t, goRoot, originalUpdater, h.goBinary, true, release, yml, checksum)
		want := run(shellRoot, true, false)
		got := run(goRoot, false, false)
		if want.code != 1 || got.code != want.code {
			t.Fatalf("uppercase checksum exit differs: shell=%d Go=%d", want.code, got.code)
		}
		if !bytes.Equal(want.stderr, got.stderr) {
			t.Fatalf("uppercase checksum stderr differs: shell=%q Go=%q", want.stderr, got.stderr)
		}
		wantState := readDomainStateKV(t, filepath.Join(shellRoot, "tmp/trafficchart-db/state"))
		gotState := readDomainStateKV(t, filepath.Join(goRoot, "tmp/trafficchart-db/state"))
		for _, key := range []string{"status", "message", "last_success", "previous_rules", "rules", "changed", "format"} {
			if wantState[key] != gotState[key] {
				t.Fatalf("uppercase checksum state %s differs: shell=%q Go=%q", key, wantState[key], gotState[key])
			}
		}
		if wantState["status"] != "FAILED" || wantState["message"] != "v2fly checksum verification failed" {
			t.Fatalf("unexpected shell checksum failure state: %#v", wantState)
		}
	})

	t.Run("publish modes ignore inherited restrictive umask", func(t *testing.T) {
		checksum := []byte(lowerChecksum)
		shellRoot := h.newRoot(t, false, false)
		goRoot := h.newRoot(t, true, false)
		prepareDomainUpdaterE2ERoot(t, shellRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
		prepareDomainUpdaterE2ERoot(t, goRoot, originalUpdater, h.goBinary, true, release, yml, checksum)
		want := run(shellRoot, true, true)
		got := run(goRoot, false, true)
		if want.code != 0 || got.code != want.code {
			t.Fatalf("restrictive-umask update failed: shell=%d Go=%d stdout shell=%q Go=%q stderr shell=%q Go=%q", want.code, got.code, want.stdout, got.stdout, want.stderr, got.stderr)
		}
		for _, name := range []string{"domains", "groups"} {
			shellPath := filepath.Join(shellRoot, "tmp/trafficchart-db", name)
			goPath := filepath.Join(goRoot, "tmp/trafficchart-db", name)
			shellInfo, err := os.Stat(shellPath)
			if err != nil {
				t.Fatalf("stat shell %s: %v", name, err)
			}
			goInfo, err := os.Stat(goPath)
			if err != nil {
				t.Fatalf("stat Go %s: %v", name, err)
			}
			if shellInfo.Mode().Perm() != 0o644 || goInfo.Mode().Perm() != shellInfo.Mode().Perm() {
				t.Fatalf("published %s mode differs under umask 077: shell=%04o Go=%04o", name, shellInfo.Mode().Perm(), goInfo.Mode().Perm())
			}
			shellData, err := os.ReadFile(shellPath)
			if err != nil {
				t.Fatal(err)
			}
			goData, err := os.ReadFile(goPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(shellData, goData) {
				t.Fatalf("published %s bytes differ under restrictive umask", name)
			}
		}
	})
}

func TestDomainUpdaterBackupFailuresMatchShippedShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixed-path updater comparison requires chroot/root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	var yaml strings.Builder
	yaml.WriteString("lists:\n  - name: browser\n    length: 1\n    rules:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&yaml, "      - \"domain:backup%03d.example\"\n", i)
	}
	yaml.WriteString("  - name: category-ads-all\n    length: 1\n    rules:\n      - \"domain:ads.example\"\n")
	yml := []byte(yaml.String())
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	release := []byte(`{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	originalUpdater := filepath.Join(filepath.Dir(moduleRoot), "traffic-chart_original", "trafficchart-domains-update")

	type backupFailureCase struct {
		name       string
		badPath    string
		otherPath  string
		otherBytes []byte
	}
	cases := []backupFailureCase{
		{name: "domain rules backup", badPath: "domains", otherPath: "groups", otherBytes: []byte("old groups\n")},
		{name: "category groups backup", badPath: "groups", otherPath: "domains", otherBytes: []byte("old domains\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			prepareDomainUpdaterE2ERoot(t, shellRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
			prepareDomainUpdaterE2ERoot(t, goRoot, originalUpdater, h.goBinary, true, release, yml, checksum)
			for _, root := range []string{shellRoot, goRoot} {
				db := filepath.Join(root, "tmp/trafficchart-db")
				if err := os.MkdirAll(db, 0o755); err != nil {
					t.Fatal(err)
				}
				if tc.badPath == "domains" {
					if err := os.Mkdir(filepath.Join(db, tc.badPath), 0o755); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.WriteFile(filepath.Join(db, tc.otherPath), tc.otherBytes, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(filepath.Join(db, tc.badPath), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}

			run := func(root string, argv ...string) rpcMutationResult {
				cmd := exec.Command(chroot, append([]string{root}, argv...)...)
				cmd.Env = []string{"PATH=/bin", "TZ=UTC", "TC_NICED=1"}
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err := cmd.Run()
				code := 0
				if err != nil {
					if exitErr, ok := err.(*exec.ExitError); ok {
						code = exitErr.ExitCode()
					} else {
						t.Fatalf("run chroot updater: %v", err)
					}
				}
				return rpcMutationResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code}
			}
			want := run(shellRoot, "/bin/sh", "/usr/libexec/trafficchart-domains-update")
			got := run(goRoot, "/usr/libexec/trafficchartd", "domains-update")
			if want.code != 1 || got.code != want.code {
				t.Fatalf("backup failure exit mismatch: shell=%d Go=%d (shell stderr=%q Go stderr=%q)", want.code, got.code, want.stderr, got.stderr)
			}
			wantState := readDomainStateKV(t, filepath.Join(shellRoot, "tmp/trafficchart-db/state"))
			gotState := readDomainStateKV(t, filepath.Join(goRoot, "tmp/trafficchart-db/state"))
			for _, key := range []string{"status", "message", "last_success", "previous_rules", "rules", "changed", "format"} {
				if wantState[key] != gotState[key] {
					t.Fatalf("backup failure state %s mismatch: shell=%q Go=%q", key, wantState[key], gotState[key])
				}
			}
			if wantState["status"] != "FAILED" {
				t.Fatalf("unexpected shell backup failure state: %#v", wantState)
			}
			if !bytes.Equal(want.stderr, got.stderr) {
				t.Fatalf("backup failure stderr mismatch:\nshell: %q\nGo:    %q", want.stderr, got.stderr)
			}
			if !bytes.Equal(normalizeDomainUpdaterTimestampOutput(want.stdout), normalizeDomainUpdaterTimestampOutput(got.stdout)) {
				t.Fatalf("backup failure stdout mismatch:\nshell: %q\nGo:    %q", want.stdout, got.stdout)
			}
		})
	}
}

// TestDomainUpdaterPublishRenameFailuresMatchShippedShell compares the full
// transaction failure paths against the unmodified updater. The mv shim fails
// only for the selected staging file, so state-file publication and rollback
// commands continue to use the real BusyBox applet.
func TestDomainUpdaterPublishRenameFailuresMatchShippedShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixed-path updater comparison requires chroot/root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	var yaml strings.Builder
	yaml.WriteString("lists:\n  - name: browser\n    length: 1\n    rules:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&yaml, "      - \"domain:rename%03d.example\"\n", i)
	}
	yaml.WriteString("  - name: category-ads-all\n    length: 1\n    rules:\n      - \"domain:ads.example\"\n")
	yml := []byte(yaml.String())
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	release := []byte(`{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	originalUpdater := filepath.Join(filepath.Dir(moduleRoot), "traffic-chart_original", "trafficchart-domains-update")

	tests := []struct {
		name        string
		failedStage string
		wantMessage string
	}{
		{
			name:        "first domains rename fails and both backups are restored",
			failedStage: "domains.new",
			wantMessage: "domain rule publish failed; previous database retained",
		},
		{
			name:        "second groups rename fails after domains publish and pair is restored",
			failedStage: "groups.new",
			wantMessage: "category-group publish failed; previous database restored",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			prepareDomainUpdaterE2ERoot(t, shellRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
			prepareDomainUpdaterE2ERoot(t, goRoot, originalUpdater, h.goBinary, true, release, yml, checksum)

			// The fixture's downloader sleeps to make detached process tests
			// deterministic. This transaction test does not need that delay.
			curl := `#!/bin/sh
set -eu
out=""; url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -H|--connect-timeout|--max-time) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  */releases/latest) src=/tmp/release.json ;;
  */releases/assets/10) src=/tmp/dlc.dat_plain.yml ;;
  */releases/assets/11) src=/tmp/dlc.dat_plain.yml.sha256sum ;;
  *) printf 'unexpected curl URL: %s\n' "$url" >&2; exit 22 ;;
esac
cp "$src" "$out"
`
			mvShim := fmt.Sprintf(`#!/bin/sh
if [ "${1:-}" = -f ]; then
  case "${2:-}" in
    */%s) printf 'mv: injected failure for %s\n' >&2; exit 1 ;;
  esac
fi
exec /bin/busybox mv "$@"
`, tc.failedStage, tc.failedStage)
			for _, root := range []string{shellRoot, goRoot} {
				// These names may already be BusyBox applet symlinks. Remove them
				// before writing scripts so os.WriteFile cannot overwrite /bin/busybox.
				_ = os.Remove(filepath.Join(root, "bin/curl"))
				_ = os.Remove(filepath.Join(root, "bin/mv"))
				_ = os.Remove(filepath.Join(root, "bin/curl")) // unlink the applet symlink; see above
				if err := os.WriteFile(filepath.Join(root, "bin/curl"), []byte(curl), 0o755); err != nil {
					t.Fatal(err)
				}
				_ = os.Remove(filepath.Join(root, "bin/mv")) // unlink the applet symlink; see above
				if err := os.WriteFile(filepath.Join(root, "bin/mv"), []byte(mvShim), 0o755); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"curl", "mv"} {
					if err := os.Chmod(filepath.Join(root, "bin", name), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				db := filepath.Join(root, "tmp/trafficchart-db")
				if err := os.MkdirAll(db, 0o755); err != nil {
					t.Fatal(err)
				}
				for name, fixture := range map[string]struct {
					data []byte
					mode os.FileMode
					sec  int64
				}{
					"domains": {data: []byte("old domain rules\n"), mode: 0o600, sec: 1_600_000_123},
					"groups":  {data: []byte("old category groups\n"), mode: 0o640, sec: 1_600_000_456},
				} {
					path := filepath.Join(db, name)
					if err := os.WriteFile(path, fixture.data, fixture.mode); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(path, fixture.mode); err != nil {
						t.Fatal(err)
					}
					stamp := time.Unix(fixture.sec, 0)
					if err := os.Chtimes(path, stamp, stamp); err != nil {
						t.Fatal(err)
					}
				}
			}

			run := func(root string, argv ...string) rpcMutationResult {
				cmd := exec.Command(chroot, append([]string{root}, argv...)...)
				cmd.Env = []string{"PATH=/bin", "TZ=UTC", "TC_NICED=1"}
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err := cmd.Run()
				code := 0
				if err != nil {
					if exitErr, ok := err.(*exec.ExitError); ok {
						code = exitErr.ExitCode()
					} else {
						t.Fatalf("run chroot updater: %v", err)
					}
				}
				return rpcMutationResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code}
			}
			want := run(shellRoot, "/bin/sh", "/usr/libexec/trafficchart-domains-update")
			got := run(goRoot, "/usr/libexec/trafficchartd", "domains-update")
			if want.code != 1 || got.code != want.code {
				t.Fatalf("publish failure exit differs: shell=%d Go=%d; stderr shell=%q Go=%q", want.code, got.code, want.stderr, got.stderr)
			}
			if !bytes.Equal(want.stderr, got.stderr) {
				t.Fatalf("publish failure stderr differs:\nshell: %q\nGo:    %q", want.stderr, got.stderr)
			}
			if !bytes.Equal(normalizeDomainUpdaterTimestampOutput(want.stdout), normalizeDomainUpdaterTimestampOutput(got.stdout)) {
				t.Fatalf("publish failure stdout differs:\nshell: %q\nGo:    %q", want.stdout, got.stdout)
			}

			wantState := readDomainStateKV(t, filepath.Join(shellRoot, "tmp/trafficchart-db/state"))
			gotState := readDomainStateKV(t, filepath.Join(goRoot, "tmp/trafficchart-db/state"))
			for _, key := range []string{"status", "message", "last_success", "previous_rules", "rules", "changed", "format"} {
				if wantState[key] != gotState[key] {
					t.Fatalf("publish failure state %s differs: shell=%q Go=%q", key, wantState[key], gotState[key])
				}
			}
			if wantState["status"] != "FAILED" || wantState["message"] != tc.wantMessage {
				t.Fatalf("unexpected shell failure state: %#v", wantState)
			}

			for _, name := range []string{"domains", "groups"} {
				var shellInfo, goInfo os.FileInfo
				for root, target := range map[string]*os.FileInfo{shellRoot: &shellInfo, goRoot: &goInfo} {
					path := filepath.Join(root, "tmp/trafficchart-db", name)
					info, err := os.Stat(path)
					if err != nil {
						t.Fatalf("stat %s in %s: %v", name, root, err)
					}
					*target = info
				}
				shellData, err := os.ReadFile(filepath.Join(shellRoot, "tmp/trafficchart-db", name))
				if err != nil {
					t.Fatal(err)
				}
				goData, err := os.ReadFile(filepath.Join(goRoot, "tmp/trafficchart-db", name))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(shellData, goData) {
					t.Fatalf("rollback %s bytes differ: shell=%q Go=%q", name, shellData, goData)
				}
				if shellInfo.Mode().Perm() != goInfo.Mode().Perm() || shellInfo.ModTime().Unix() != goInfo.ModTime().Unix() {
					t.Fatalf("rollback %s metadata differs: shell mode=%04o mtime=%d Go mode=%04o mtime=%d", name, shellInfo.Mode().Perm(), shellInfo.ModTime().Unix(), goInfo.Mode().Perm(), goInfo.ModTime().Unix())
				}
				if shellInfo.Mode().Perm() != map[string]os.FileMode{"domains": 0o600, "groups": 0o640}[name] {
					t.Fatalf("shell rollback %s mode=%04o, fixture mode not restored", name, shellInfo.Mode().Perm())
				}
			}
			for _, root := range []string{shellRoot, goRoot} {
				leftovers, err := filepath.Glob(filepath.Join(root, "tmp/trafficchart-domains.*"))
				if err != nil {
					t.Fatal(err)
				}
				if len(leftovers) != 0 {
					t.Fatalf("temporary updater directory leaked after rollback in %s: %v", root, leftovers)
				}
			}
		})
	}
}

// TestDomainUpdaterInterruptedBetweenPublishesMatchesShell compares both
// graceful termination and an uncatchable process crash after domains.new has
// replaced the live domain database but before groups.new is published. The
// second invocation verifies the original's actual startup behavior: it does
// not recover from the abandoned workspace; it simply runs a fresh update.
func TestDomainUpdaterInterruptedBetweenPublishesMatchesShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixed-path updater comparison requires chroot/root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	var yaml strings.Builder
	yaml.WriteString("lists:\n  - name: browser\n    length: 1\n    rules:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&yaml, "      - \"domain:interrupt%03d.example\"\n", i)
	}
	yaml.WriteString("  - name: category-ads-all\n    length: 1\n    rules:\n      - \"domain:ads.example\"\n")
	yml := []byte(yaml.String())
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	release := []byte(`{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	originalUpdater := filepath.Join(filepath.Dir(moduleRoot), "traffic-chart_original", "trafficchart-domains-update")

	tests := []struct {
		name       string
		signal     syscall.Signal
		wantStatus string
		wantExit   int
		workspace  int
	}{
		{name: "SIGTERM runs shell cleanup trap", signal: syscall.SIGTERM, wantStatus: "FAILED", wantExit: 143, workspace: 0},
		{name: "SIGKILL leaves partial publish and workspace", signal: syscall.SIGKILL, wantStatus: "RUNNING", wantExit: 137, workspace: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			prepareDomainUpdaterE2ERoot(t, shellRoot, originalUpdater, h.goBinary, false, release, yml, checksum)
			prepareDomainUpdaterE2ERoot(t, goRoot, originalUpdater, h.goBinary, true, release, yml, checksum)

			for _, root := range []string{shellRoot, goRoot} {
				db := filepath.Join(root, "tmp/trafficchart-db")
				if err := os.MkdirAll(db, 0o755); err != nil {
					t.Fatal(err)
				}
				// Capture syslog invocations. Ordinary fail() logs, while the
				// shell EXIT cleanup path on SIGTERM deliberately does not.
				_ = os.Remove(filepath.Join(root, "bin/logger"))
				loggerShim := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> /tmp/logger-calls\n"
				_ = os.Remove(filepath.Join(root, "bin/logger")) // unlink the applet symlink; see above
				if err := os.WriteFile(filepath.Join(root, "bin/logger"), []byte(loggerShim), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(root, "bin/logger"), 0o755); err != nil {
					t.Fatal(err)
				}
				for name, data := range map[string][]byte{
					"domains": []byte("old domain rules\n"),
					"groups":  []byte("old category groups\n"),
				} {
					if err := os.WriteFile(filepath.Join(db, name), data, 0o640); err != nil {
						t.Fatal(err)
					}
				}
				// Pause after the script has chmodded groups.new. At that point
				// the first rename has completed and the second has not started.
				_ = os.Remove(filepath.Join(root, "bin/chmod"))
				// Use a case pattern so the work-directory glob is interpreted
				// by ash, not by a string comparison.
				shim := `#!/bin/sh
case "${2:-}" in
  /tmp/trafficchart-domains.*/groups.new)
    /bin/busybox chmod "$@"
    : > /tmp/paused-after-first-publish
    while [ ! -e /tmp/release-after-first-publish ]; do /bin/busybox sleep 1; done
    ;;
esac
exec /bin/busybox chmod "$@"
`
				_ = os.Remove(filepath.Join(root, "bin/chmod")) // unlink the applet symlink; see above
				if err := os.WriteFile(filepath.Join(root, "bin/chmod"), []byte(shim), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(root, "bin/chmod"), 0o755); err != nil {
					t.Fatal(err)
				}
			}

			runPaused := func(root string, shell bool) (*exec.Cmd, *bytes.Buffer, *bytes.Buffer) {
				var argv []string
				if shell {
					argv = []string{"/bin/sh", "/usr/libexec/trafficchart-domains-update"}
				} else {
					argv = []string{"/usr/libexec/trafficchartd", "domains-update"}
				}
				cmd := exec.Command(chroot, append([]string{root}, argv...)...)
				cmd.Env = []string{"PATH=/bin", "TZ=UTC", "TC_NICED=1"}
				cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				return cmd, &stdout, &stderr
			}
			shellCmd, shellOut, shellErr := runPaused(shellRoot, true)
			goCmd, goOut, goErr := runPaused(goRoot, false)
			shellWaited, goWaited := false, false
			t.Cleanup(func() {
				if !shellWaited {
					_ = syscall.Kill(-shellCmd.Process.Pid, syscall.SIGKILL)
					_ = shellCmd.Wait()
				}
				if !goWaited {
					_ = syscall.Kill(-goCmd.Process.Pid, syscall.SIGKILL)
					_ = goCmd.Wait()
				}
			})
			for _, root := range []string{shellRoot, goRoot} {
				h.waitForMarker(t, filepath.Join(root, "tmp/paused-after-first-publish"), "")
				domainData, readErr := os.ReadFile(filepath.Join(root, "tmp/trafficchart-db/domains"))
				if readErr != nil {
					t.Fatal(readErr)
				}
				groupData, readErr := os.ReadFile(filepath.Join(root, "tmp/trafficchart-db/groups"))
				if readErr != nil {
					t.Fatal(readErr)
				}
				if !bytes.Contains(domainData, []byte("interrupt000.example")) || string(groupData) != "old category groups\n" {
					t.Fatalf("pause point is not between publishes in %s: domains prefix=%q groups=%q", root, domainData[:min(len(domainData), 80)], groupData)
				}
			}

			if tc.signal == syscall.SIGTERM {
				// Signal only the updater. The foreground chmod subprocess is
				// allowed to finish, matching ash's deferred trap handling while
				// it waits for an external command.
				if err := shellCmd.Process.Signal(tc.signal); err != nil {
					t.Fatalf("signal shell updater: %v", err)
				}
				if err := goCmd.Process.Signal(tc.signal); err != nil {
					t.Fatalf("signal Go updater: %v", err)
				}
				for _, root := range []string{shellRoot, goRoot} {
					if err := os.WriteFile(filepath.Join(root, "tmp/release-after-first-publish"), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				if err := syscall.Kill(-shellCmd.Process.Pid, tc.signal); err != nil {
					t.Fatalf("signal shell process group: %v", err)
				}
				if err := syscall.Kill(-goCmd.Process.Pid, tc.signal); err != nil {
					t.Fatalf("signal Go process group: %v", err)
				}
			}
			waitCode := func(cmd *exec.Cmd) int {
				err := cmd.Wait()
				if err == nil {
					return 0
				}
				if exitErr, ok := err.(*exec.ExitError); ok {
					if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
						return 128 + int(status.Signal())
					}
					return exitErr.ExitCode()
				}
				t.Fatalf("wait updater process: %v", err)
				return -1
			}
			shellCode := waitCode(shellCmd)
			shellWaited = true
			goCode := waitCode(goCmd)
			goWaited = true
			if shellCode != tc.wantExit || goCode != shellCode {
				t.Fatalf("interrupt exit mismatch: shell=%d Go=%d want=%d", shellCode, goCode, tc.wantExit)
			}
			if !bytes.Equal(normalizeDomainUpdaterTimestampOutput(shellOut.Bytes()), normalizeDomainUpdaterTimestampOutput(goOut.Bytes())) {
				t.Fatalf("interrupted stdout mismatch:\nshell: %q\nGo:    %q", shellOut.Bytes(), goOut.Bytes())
			}
			if !bytes.Equal(shellErr.Bytes(), goErr.Bytes()) {
				t.Fatalf("interrupted stderr mismatch:\nshell: %q\nGo:    %q", shellErr.Bytes(), goErr.Bytes())
			}
			for _, root := range []string{shellRoot, goRoot} {
				if _, statErr := os.Stat(filepath.Join(root, "tmp/logger-calls")); !os.IsNotExist(statErr) {
					t.Fatalf("interrupted updater unexpectedly logged to syslog in %s: %v", root, statErr)
				}
			}

			for _, root := range []string{shellRoot, goRoot} {
				state := readDomainStateKV(t, filepath.Join(root, "tmp/trafficchart-db/state"))
				if state["status"] != tc.wantStatus {
					t.Fatalf("interrupted state in %s: got %#v want status %s", root, state, tc.wantStatus)
				}
				if tc.signal == syscall.SIGTERM && state["message"] != "update aborted (rc=143, e.g. service restart or error)" {
					t.Fatalf("SIGTERM state message in %s = %q", root, state["message"])
				}
				var liveDomains, liveGroups []byte
				liveDomains, err = os.ReadFile(filepath.Join(root, "tmp/trafficchart-db/domains"))
				if err != nil {
					t.Fatal(err)
				}
				liveGroups, err = os.ReadFile(filepath.Join(root, "tmp/trafficchart-db/groups"))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(liveDomains, []byte("interrupt000.example")) || string(liveGroups) != "old category groups\n" {
					t.Fatalf("interrupted publish state in %s: domains=%q groups=%q", root, liveDomains[:min(len(liveDomains), 80)], liveGroups)
				}
				workspaces, globErr := filepath.Glob(filepath.Join(root, "tmp/trafficchart-domains.*"))
				if globErr != nil {
					t.Fatal(globErr)
				}
				if len(workspaces) != tc.workspace {
					t.Fatalf("workspace count after %v in %s = %d, want %d: %v", tc.signal, root, len(workspaces), tc.workspace, workspaces)
				}
				if tc.signal == syscall.SIGKILL {
					for _, name := range []string{"previous-domains", "previous-groups", "groups.new"} {
						if _, statErr := os.Stat(filepath.Join(workspaces[0], name)); statErr != nil {
							t.Fatalf("crash workspace in %s missing %s: %v", root, name, statErr)
						}
					}
				}
			}
			shellState := readDomainStateKV(t, filepath.Join(shellRoot, "tmp/trafficchart-db/state"))
			goState := readDomainStateKV(t, filepath.Join(goRoot, "tmp/trafficchart-db/state"))
			for _, key := range []string{"status", "message", "previous_rules", "rules", "changed", "format", "source"} {
				if shellState[key] != goState[key] {
					t.Fatalf("interrupted state %s mismatch: shell=%q Go=%q", key, shellState[key], goState[key])
				}
			}

			if tc.signal == syscall.SIGKILL {
				shellWorkspaces, _ := filepath.Glob(filepath.Join(shellRoot, "tmp/trafficchart-domains.*"))
				goWorkspaces, _ := filepath.Glob(filepath.Join(goRoot, "tmp/trafficchart-domains.*"))
				for _, name := range []string{"previous-domains", "previous-groups", "groups.new"} {
					shellArtifact, readErr := os.ReadFile(filepath.Join(shellWorkspaces[0], name))
					if readErr != nil {
						t.Fatal(readErr)
					}
					goArtifact, readErr := os.ReadFile(filepath.Join(goWorkspaces[0], name))
					if readErr != nil {
						t.Fatal(readErr)
					}
					if !bytes.Equal(shellArtifact, goArtifact) {
						t.Fatalf("crash artifact %s differs: shell=%q Go=%q", name, shellArtifact[:min(len(shellArtifact), 80)], goArtifact[:min(len(goArtifact), 80)])
					}
				}
			}

			if tc.signal == syscall.SIGKILL {
				// The original has no startup journal/recovery scan. A fresh run
				// publishes a new pair but leaves the abandoned crash workspace.
				for _, root := range []string{shellRoot, goRoot} {
					if err := os.Remove(filepath.Join(root, "bin/chmod")); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink("busybox", filepath.Join(root, "bin/chmod")); err != nil {
						t.Fatal(err)
					}
				}
				runAgain := func(root string, shell bool) rpcMutationResult {
					var argv []string
					if shell {
						argv = []string{"/bin/sh", "/usr/libexec/trafficchart-domains-update"}
					} else {
						argv = []string{"/usr/libexec/trafficchartd", "domains-update"}
					}
					cmd := exec.Command(chroot, append([]string{root}, argv...)...)
					cmd.Env = []string{"PATH=/bin", "TZ=UTC", "TC_NICED=1"}
					var stdout, stderr bytes.Buffer
					cmd.Stdout, cmd.Stderr = &stdout, &stderr
					if err := cmd.Run(); err != nil {
						t.Fatalf("restart updater in %s: %v (stdout=%q stderr=%q)", root, err, stdout.Bytes(), stderr.Bytes())
					}
					return rpcMutationResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: 0}
				}
				want := runAgain(shellRoot, true)
				got := runAgain(goRoot, false)
				if !bytes.Equal(normalizeDomainUpdaterTimestampOutput(want.stdout), normalizeDomainUpdaterTimestampOutput(got.stdout)) || !bytes.Equal(want.stderr, got.stderr) {
					t.Fatalf("restart after SIGKILL differs:\nshell stdout=%q stderr=%q\nGo stdout=%q stderr=%q", want.stdout, want.stderr, got.stdout, got.stderr)
				}
				shellLog, readErr := os.ReadFile(filepath.Join(shellRoot, "tmp/logger-calls"))
				if readErr != nil {
					t.Fatal(readErr)
				}
				goLog, readErr := os.ReadFile(filepath.Join(goRoot, "tmp/logger-calls"))
				if readErr != nil {
					t.Fatal(readErr)
				}
				if !bytes.Equal(shellLog, goLog) || len(bytes.Split(bytes.TrimSpace(shellLog), []byte{'\n'})) != 1 {
					t.Fatalf("restart logger calls differ: shell=%q Go=%q", shellLog, goLog)
				}
				for _, name := range []string{"domains", "groups"} {
					shellData, readErr := os.ReadFile(filepath.Join(shellRoot, "tmp/trafficchart-db", name))
					if readErr != nil {
						t.Fatal(readErr)
					}
					goData, readErr := os.ReadFile(filepath.Join(goRoot, "tmp/trafficchart-db", name))
					if readErr != nil {
						t.Fatal(readErr)
					}
					if !bytes.Equal(shellData, goData) {
						t.Fatalf("restart published %s differs between shell and Go", name)
					}
				}
				for _, root := range []string{shellRoot, goRoot} {
					state := readDomainStateKV(t, filepath.Join(root, "tmp/trafficchart-db/state"))
					if state["status"] != "OK" {
						t.Fatalf("restart state in %s = %#v, want OK", root, state)
					}
					workspaces, globErr := filepath.Glob(filepath.Join(root, "tmp/trafficchart-domains.*"))
					if globErr != nil || len(workspaces) != 1 {
						t.Fatalf("restart unexpectedly changed orphan workspace count in %s: %v err=%v", root, workspaces, globErr)
					}
				}
			}
		})
	}
}

// TestDomainUpdaterTerminationAfterSuccessStateMatchesShell covers the other
// side of STATE_RUNNING: once write_state OK has completed, the shell trap
// still exits 143 and removes TMPDIR, but it must leave the successful state
// untouched. The logger shim provides a deterministic pause after that write.
func TestDomainUpdaterTerminationAfterSuccessStateMatchesShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixed-path updater comparison requires chroot/root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	var yaml strings.Builder
	yaml.WriteString("lists:\n  - name: browser\n    length: 1\n    rules:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&yaml, "      - \"domain:success-signal%03d.example\"\n", i)
	}
	yaml.WriteString("  - name: category-ads-all\n    length: 1\n    rules:\n      - \"domain:ads.example\"\n")
	yml := []byte(yaml.String())
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	release := []byte(`{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	originalUpdater := filepath.Join(filepath.Dir(moduleRoot), "traffic-chart_original", "trafficchart-domains-update")

	shellRoot := h.newRoot(t, false, false)
	goRoot := h.newRoot(t, true, false)
	for _, root := range []string{shellRoot, goRoot} {
		prepareDomainUpdaterE2ERoot(t, root, originalUpdater, h.goBinary, root == goRoot, release, yml, checksum)
		_ = os.Remove(filepath.Join(root, "bin/logger"))
		loggerShim := `#!/bin/sh
printf '%s\n' "$*" >> /tmp/logger-calls
: > /tmp/paused-in-logger
while [ ! -e /tmp/release-logger ]; do /bin/busybox sleep 1; done
`
		_ = os.Remove(filepath.Join(root, "bin/logger")) // unlink the applet symlink; see above
		if err := os.WriteFile(filepath.Join(root, "bin/logger"), []byte(loggerShim), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(root, "bin/logger"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	start := func(root string, shell bool) (*exec.Cmd, *bytes.Buffer, *bytes.Buffer) {
		var argv []string
		if shell {
			argv = []string{"/bin/sh", "/usr/libexec/trafficchart-domains-update"}
		} else {
			argv = []string{"/usr/libexec/trafficchartd", "domains-update"}
		}
		cmd := exec.Command(chroot, append([]string{root}, argv...)...)
		cmd.Env = []string{"PATH=/bin", "TZ=UTC", "TC_NICED=1"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd, &stdout, &stderr
	}
	shellCmd, shellOut, shellErr := start(shellRoot, true)
	goCmd, goOut, goErr := start(goRoot, false)
	shellWaited, goWaited := false, false
	t.Cleanup(func() {
		if !shellWaited {
			_ = syscall.Kill(-shellCmd.Process.Pid, syscall.SIGKILL)
			_ = shellCmd.Wait()
		}
		if !goWaited {
			_ = syscall.Kill(-goCmd.Process.Pid, syscall.SIGKILL)
			_ = goCmd.Wait()
		}
	})
	for _, root := range []string{shellRoot, goRoot} {
		h.waitForMarker(t, filepath.Join(root, "tmp/paused-in-logger"), "")
		state := readDomainStateKV(t, filepath.Join(root, "tmp/trafficchart-db/state"))
		if state["status"] != "OK" {
			t.Fatalf("logger pause should occur after successful state write in %s: %#v", root, state)
		}
		for _, name := range []string{"domains", "groups"} {
			data, readErr := os.ReadFile(filepath.Join(root, "tmp/trafficchart-db", name))
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(data) == 0 || bytes.Contains(data, []byte("old domain rules")) || bytes.Contains(data, []byte("old category groups")) {
				t.Fatalf("success pause has incomplete %s in %s: %q", name, root, data[:min(len(data), 80)])
			}
		}
	}
	if err := shellCmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := goCmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{shellRoot, goRoot} {
		if err := os.WriteFile(filepath.Join(root, "tmp/release-logger"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(cmd *exec.Cmd) int {
		err := cmd.Wait()
		if err == nil {
			return 0
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return 128 + int(status.Signal())
			}
			return exitErr.ExitCode()
		}
		t.Fatalf("wait updater: %v", err)
		return -1
	}
	shellCode := wait(shellCmd)
	shellWaited = true
	goCode := wait(goCmd)
	goWaited = true
	if shellCode != 143 || goCode != shellCode {
		t.Fatalf("post-success SIGTERM exit mismatch: shell=%d Go=%d want 143", shellCode, goCode)
	}
	if !bytes.Equal(normalizeDomainUpdaterTimestampOutput(shellOut.Bytes()), normalizeDomainUpdaterTimestampOutput(goOut.Bytes())) || !bytes.Equal(shellErr.Bytes(), goErr.Bytes()) {
		t.Fatalf("post-success SIGTERM output differs:\nshell stdout=%q stderr=%q\nGo stdout=%q stderr=%q", shellOut.Bytes(), shellErr.Bytes(), goOut.Bytes(), goErr.Bytes())
	}
	for _, root := range []string{shellRoot, goRoot} {
		state := readDomainStateKV(t, filepath.Join(root, "tmp/trafficchart-db/state"))
		if state["status"] != "OK" || state["message"] != "update successful" {
			t.Fatalf("post-success signal overwrote successful state in %s: %#v", root, state)
		}
		workspaces, globErr := filepath.Glob(filepath.Join(root, "tmp/trafficchart-domains.*"))
		if globErr != nil || len(workspaces) != 0 {
			t.Fatalf("post-success signal leaked workspace in %s: %v err=%v", root, workspaces, globErr)
		}
	}
	shellLog, err := os.ReadFile(filepath.Join(shellRoot, "tmp/logger-calls"))
	if err != nil {
		t.Fatal(err)
	}
	goLog, err := os.ReadFile(filepath.Join(goRoot, "tmp/logger-calls"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shellLog, goLog) || len(bytes.Split(bytes.TrimSpace(shellLog), []byte{'\n'})) != 1 {
		t.Fatalf("post-success logger calls differ: shell=%q Go=%q", shellLog, goLog)
	}
}

func normalizeDomainUpdaterTimestampOutput(output []byte) []byte {
	lines := bytes.Split(output, []byte{'\n'})
	for i, line := range lines {
		if len(line) < 3 || line[0] != '[' {
			continue
		}
		end := bytes.IndexByte(line, ']')
		if end < 0 {
			continue
		}
		value := string(line[1:end])
		if _, err := time.Parse("2006-01-02 15:04:05", value); err == nil {
			lines[i] = append([]byte("[ABSOLUTE-TIME]"), line[end+1:]...)
		} else if _, err := time.Parse("15:04:05", value); err == nil {
			lines[i] = append([]byte("[CLOCK-TIME]"), line[end+1:]...)
		}
	}
	return bytes.Join(lines, []byte{'\n'})
}
