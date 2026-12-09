//go:build linux

package traffic

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// TestRPCDomainStatusEndToEndMatchesUnmodifiedShellInChroot runs the shipped
// luci.trafficchart source and the actual Go rpcd entrypoint against the same
// fixed /tmp and /var/run paths. A private chroot is used because the original
// shell block intentionally has no TC_DOMAIN_STATE or TC_DOMAIN_LOCK override.
func TestRPCDomainStatusEndToEndMatchesUnmodifiedShellInChroot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chroot-based fixed-path comparison requires root")
	}
	chrootBin, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	bb := requireBusyBox(t)

	root := filepath.Join(t.TempDir(), "rootfs")
	for _, dir := range []string{
		"bin", "dev", "usr/libexec", "tmp/trafficchart-db", "var/run",
	} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyTestFile(bb, filepath.Join(root, "bin/busybox"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Shell redirections in the original handler use /dev/null.
	if err := os.WriteFile(filepath.Join(root, "dev/null"), nil, 0o666); err != nil {
		t.Fatal(err)
	}
	// Some distributions ship a dynamically linked BusyBox. Copy its runtime
	// loader and shared libraries into the private root; static BusyBox needs
	// no additional files.
	if ldd, lddErr := exec.Command("ldd", bb).CombinedOutput(); lddErr == nil {
		for _, field := range strings.Fields(string(ldd)) {
			dep := strings.Trim(field, "()")
			if !filepath.IsAbs(dep) {
				continue
			}
			if _, statErr := os.Stat(dep); statErr != nil {
				continue
			}
			dst := filepath.Join(root, strings.TrimPrefix(dep, string(filepath.Separator)))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := copyTestFile(dep, dst, 0o755); err != nil {
				t.Fatalf("copy BusyBox dependency %q: %v", dep, err)
			}
		}
	}
	applets, err := exec.Command(bb, "--list").Output()
	if err != nil {
		t.Fatalf("list BusyBox applets: %v", err)
	}
	for _, applet := range strings.Fields(string(applets)) {
		link := filepath.Join(root, "bin", applet)
		if _, err := os.Lstat(link); err == nil {
			continue
		}
		if err := os.Symlink("busybox", link); err != nil {
			t.Fatalf("link BusyBox applet %q: %v", applet, err)
		}
	}

	// BusyBox in this test image has no flock applet. This tiny static helper
	// performs precisely the `flock -n 9` operation used by the original block.
	flockSource := filepath.Join(t.TempDir(), "flock.go")
	flockProgram := `package main
import ("os"; "syscall")
func main() { if syscall.Flock(9, syscall.LOCK_EX|syscall.LOCK_NB) != nil { os.Exit(1) } }
`
	if err := os.WriteFile(flockSource, []byte(flockProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	flockPath := filepath.Join(root, "bin/flock")
	flockCmd := exec.Command("go", "build", "-o", flockPath, flockSource)
	flockCmd.Env = append(os.Environ(), "GO111MODULE=off", "CGO_ENABLED=0")
	if out, err := flockCmd.CombinedOutput(); err != nil {
		t.Fatalf("build flock test helper: %v\n%s", err, out)
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	projectRoot := filepath.Dir(moduleRoot)
	original := filepath.Join(projectRoot, "traffic-chart_original", "luci.trafficchart")
	originalInRoot := filepath.Join(root, "usr/libexec/luci.trafficchart.sh")
	if err := copyTestFile(original, originalInRoot, 0o755); err != nil {
		t.Fatalf("copy shipped luci.trafficchart: %v", err)
	}
	goBinary := filepath.Join(root, "usr/libexec/trafficchartd")
	buildGo := exec.Command("go", "build", "-o", goBinary, "./cmd/trafficchartd")
	buildGo.Dir = moduleRoot
	buildGo.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildGo.CombinedOutput(); err != nil {
		t.Fatalf("build Go rpcd entrypoint: %v\n%s", err, out)
	}
	if err := os.Symlink("trafficchartd", filepath.Join(root, "usr/libexec/luci.trafficchart")); err != nil {
		t.Fatal(err)
	}

	chrootEnv := []string{
		"PATH=/bin", "TZ=UTC",
		// These are deliberately bogus. The original does not consume them, so
		// the Go implementation must not let them redirect the fixed state/lock.
		"TC_DOMAIN_STATE=/tmp/should-not-be-used/state",
		"TC_DOMAIN_LOCK=/tmp/should-not-be-used/lock",
	}
	runInRoot := func(args ...string) ([]byte, error) {
		cmd := exec.Command(chrootBin, append([]string{root}, args...)...)
		cmd.Env = chrootEnv
		return cmd.CombinedOutput()
	}
	compare := func(t *testing.T, name string) {
		t.Helper()
		want, err := runInRoot("/bin/sh", "/usr/libexec/luci.trafficchart.sh", "call", "get_domain_status")
		if err != nil {
			t.Fatalf("%s: original shell failed: %v\n%s", name, err, want)
		}
		got, err := runInRoot("/usr/libexec/luci.trafficchart", "call", "get_domain_status")
		if err != nil {
			t.Fatalf("%s: Go rpcd failed: %v\n%s", name, err, got)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: get_domain_status differs\n shell: %q\n    Go: %q", name, want, got)
		}
	}

	statePath := filepath.Join(root, "tmp/trafficchart-db/state")
	lockPath := filepath.Join(root, "var/run/trafficchart-domains.update.lock")
	if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	compare(t, "missing fixed state file")
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatal(err)
	}
	compare(t, "readable directory used as state path")
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}

	dateBytes, err := runInRoot("/bin/date", "-u", "-d", "@1700000000", "+%Y-%m-%d %H:%M:%S")
	if err != nil {
		t.Fatalf("BusyBox date fixture: %v\n%s", err, dateBytes)
	}
	dateText := strings.TrimSuffix(string(dateBytes), "\n")
	if dateText == "" {
		t.Fatal("BusyBox date returned an empty timestamp")
	}

	fixtures := []struct {
		name  string
		state string
	}{
		{
			name:  "updater success with BusyBox date text",
			state: fmt.Sprintf("status=SUCCESS\nmessage=Updated domain database\nrules=12345\nprevious_rules=12000\nchanged=yes\nlast_attempt=1700000000\nlast_attempt_text=%s\nlast_success=1699990000\nlast_success_text=%s\nformat=5\n", dateText, dateText),
		},
		{
			name:  "numeric sanitization and shell quote/backslash escaping",
			state: "status=FAILED\r\n" + `message=download \"asset\" from C:\\cache` + "\r\nrules=12x\nprevious_rules=0007\nchanged=maybe\r\nlast_attempt=+12\nlast_attempt_text=not-a-date\r\nlast_success=999999999999999999999999999999\nlast_success_text=before\n",
		},
		{
			name:  "duplicate keys preserve sed command-substitution output",
			state: "status=RUNNING\nstatus=FAILED\nmessage=first\nmessage=second\nrules=12\nrules=13\nchanged=yes\nlast_attempt=1\nlast_attempt_text=first\nlast_attempt_text=second\nlast_success=2\nlast_success_text=done\n",
		},
		{
			name:  "missing fields and unterminated final line",
			state: "status=SUCCESS\nmessage=partial state\nlast_attempt_text=unfinished timestamp",
		},
		{
			name:  "CR on RUNNING status is removed after stale comparison",
			state: "status=RUNNING\r\nmessage=Updating\r\nrules=4\nprevious_rules=3\nchanged=no\nlast_attempt=1700000000\nlast_attempt_text=" + dateText + "\nlast_success=1699990000\nlast_success_text=" + dateText + "\n",
		},
		{
			name:  "empty readable state file",
			state: "",
		},
	}
	for _, fixture := range fixtures {
		fixture := fixture
		t.Run(fixture.name, func(t *testing.T) {
			if err := os.WriteFile(statePath, []byte(fixture.state), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(lockPath)
			compare(t, fixture.name)
		})
	}

	running := "status=RUNNING\nmessage=Updating\nrules=4\nprevious_rules=3\nchanged=no\nlast_attempt=1700000000\nlast_attempt_text=" + dateText + "\nlast_success=1699990000\nlast_success_text=" + dateText + "\n"
	if err := os.WriteFile(statePath, []byte(running), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(lockPath)
	compare(t, "RUNNING without updater lock becomes FAILED")

	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		t.Fatalf("hold updater lock: %v", err)
	}
	compare(t, "RUNNING with held updater lock stays RUNNING")
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	_ = lock.Close()
}

func copyTestFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, mode)
}

// linkTestFile reuses immutable test executables across chroot fixtures without
// copying multi-megabyte Go binaries for every scenario. The link is only used
// when the source already has the exact requested permissions; otherwise the
// ordinary copy path preserves copyTestFile semantics. Cross-device links and
// filesystems without hard-link support fall back to a real copy.
func linkTestFile(src, dst string, mode os.FileMode) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	// os.Link links a symlink itself rather than its target. The legacy copy
	// helper follows dependency symlinks, so keep that behavior for symlink
	// sources and hard-link only regular immutable files.
	if info.Mode().IsRegular() && info.Mode().Perm() == mode {
		if err := os.Link(src, dst); err == nil {
			return nil
		}
	}
	return copyTestFile(src, dst, mode)
}

func TestLinkTestFileUsesHardlinkOnlyForRegularFiles(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	linked := filepath.Join(dir, "linked")
	if err := os.WriteFile(regular, []byte("binary fixture"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := linkTestFile(regular, linked, 0o755); err != nil {
		t.Fatal(err)
	}
	regularInfo, err := os.Stat(regular)
	if err != nil {
		t.Fatal(err)
	}
	linkedInfo, err := os.Stat(linked)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(regularInfo, linkedInfo) {
		t.Fatal("regular immutable fixture was copied instead of hard-linked")
	}

	target := filepath.Join(dir, "target")
	symlink := filepath.Join(dir, "symlink")
	copied := filepath.Join(dir, "copied")
	if err := os.WriteFile(target, []byte("library target"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatal(err)
	}
	if err := linkTestFile(symlink, copied, 0o644); err != nil {
		t.Fatal(err)
	}
	copiedInfo, err := os.Lstat(copied)
	if err != nil {
		t.Fatal(err)
	}
	if !copiedInfo.Mode().IsRegular() {
		t.Fatalf("symlink source was not copied through to a regular file: mode=%v", copiedInfo.Mode())
	}
	got, err := os.ReadFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "library target" {
		t.Fatalf("symlink target copy = %q, want target contents", got)
	}
}
