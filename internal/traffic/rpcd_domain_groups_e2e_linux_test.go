//go:build linux

package traffic

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type rpcGroupsE2EResult struct {
	stdout []byte
	stderr []byte
	code   int
}

// TestRPCDomainGroupsEndToEndMatchesUnmodifiedShell compares the exact
// get_domain_groups RPC against the unmodified luci.trafficchart entrypoint.
// A private chroot preserves the original hard-coded /tmp path and allows a
// deliberately incorrect TC_DOMAIN_GROUPS override to prove that neither
// implementation consumes it.
func TestRPCDomainGroupsEndToEndMatchesUnmodifiedShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chroot-based fixed-path comparison requires root")
	}
	chrootBin, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)

	root := filepath.Join(t.TempDir(), "rootfs")
	for _, dir := range []string{"bin", "dev", "usr/libexec", "tmp/trafficchart-db"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyTestFile(busybox, filepath.Join(root, "bin/busybox"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dev/null"), nil, 0o666); err != nil {
		t.Fatal(err)
	}
	// Copy shared libraries for dynamically linked BusyBox builds. Static
	// BusyBox has no ldd dependencies and needs no additional files.
	if ldd, lddErr := exec.Command("ldd", busybox).CombinedOutput(); lddErr == nil {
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
	applets, err := exec.Command(busybox, "--list").Output()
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

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	projectRoot := filepath.Dir(moduleRoot)
	original := filepath.Join(projectRoot, "traffic-chart_original", "luci.trafficchart")
	if err := copyTestFile(original, filepath.Join(root, "usr/libexec/luci.trafficchart.sh"), 0o755); err != nil {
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
		"PATH=/bin",
		"TZ=UTC",
		// The shipped shell block hard-codes this path and has no override.
		// Put a different valid group at the override path to catch Go drift.
		"TC_DOMAIN_GROUPS=/tmp/trafficchart-db/override/groups",
	}
	run := func(user string, argv ...string) rpcGroupsE2EResult {
		args := []string{root}
		if user != "" {
			args = append([]string{"--userspec=" + user}, args...)
		}
		args = append(args, argv...)
		cmd := exec.Command(chrootBin, args...)
		cmd.Env = chrootEnv
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				code = -1
			}
		}
		return rpcGroupsE2EResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code}
	}
	compare := func(t *testing.T, name, user string) (rpcGroupsE2EResult, rpcGroupsE2EResult) {
		t.Helper()
		want := run(user, "/bin/sh", "/usr/libexec/luci.trafficchart.sh", "call", "get_domain_groups")
		got := run(user, "/usr/libexec/luci.trafficchart", "call", "get_domain_groups")
		if want.code != got.code || !bytes.Equal(want.stdout, got.stdout) || !bytes.Equal(want.stderr, got.stderr) {
			t.Fatalf("%s: get_domain_groups differs\n shell: code=%d stdout=%q stderr=%q\n    Go: code=%d stdout=%q stderr=%q",
				name, want.code, want.stdout, want.stderr, got.code, got.stdout, got.stderr)
		}
		return want, got
	}

	groupsPath := filepath.Join(root, "tmp/trafficchart-db/groups")
	overridePath := filepath.Join(root, "tmp/trafficchart-db/override/groups")
	if err := os.MkdirAll(filepath.Dir(overridePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overridePath, []byte("category-wrong-override\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("missing hard-coded file and ignored override", func(t *testing.T) {
		_ = os.Remove(groupsPath)
		_, got := compare(t, "missing groups", "")
		if string(got.stdout) != "{\"groups\":[],\"available\":false}\n" || got.code != 0 {
			t.Fatalf("unexpected missing-file response: %+v", got)
		}
	})

	t.Run("valid records sorting deduplication and exact output order", func(t *testing.T) {
		content := "category-zeta\n" +
			"category-alpha\n" +
			"category-zeta\n" +
			"category--\n" +
			"category-\n" +
			" category-leading\n" +
			"category-trailing \n" +
			"\tcategory-tab-leading\n" +
			"category-cr\r\n" +
			"category-nbsp\u00a0suffix\n" +
			"category-nel\u0085suffix\n" +
			"not-a-category\n" +
			"category-last-without-newline"
		if err := os.WriteFile(groupsPath, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		_, got := compare(t, "valid records", "")
		want := "{\"groups\":[\"category--\",\"category-alpha\",\"category-last-without-newline\",\"category-zeta\"],\"available\":true}\n"
		if string(got.stdout) != want {
			t.Fatalf("unexpected exact groups output: %q, want %q", got.stdout, want)
		}
	})

	t.Run("empty readable file is available", func(t *testing.T) {
		if err := os.WriteFile(groupsPath, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		_, got := compare(t, "empty file", "")
		if string(got.stdout) != "{\"groups\":[],\"available\":true}\n" {
			t.Fatalf("unexpected empty-file response: %q", got.stdout)
		}
	})

	t.Run("directory read error still yields available empty list", func(t *testing.T) {
		if err := os.Remove(groupsPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.Mkdir(groupsPath, 0o755); err != nil {
			t.Fatal(err)
		}
		_, got := compare(t, "directory at groups path", "")
		if string(got.stdout) != "{\"groups\":[],\"available\":true}\n" || got.code != 0 {
			t.Fatalf("unexpected directory response: %+v", got)
		}
		if !bytes.Contains(got.stderr, []byte("Is a directory")) {
			t.Fatalf("expected original BusyBox awk read diagnostic, got %q", got.stderr)
		}
	})

	t.Run("readable symlink follows target", func(t *testing.T) {
		if err := os.Remove(groupsPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "groups-target")
		if err := os.WriteFile(target, []byte("category-via-link\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// The target must be inside the chroot, since absolute host paths are
		// interpreted relative to the test process and are not visible there.
		rootTarget := filepath.Join(root, "tmp/trafficchart-db/groups-target")
		if err := copyTestFile(target, rootTarget, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("groups-target", groupsPath); err != nil {
			t.Fatal(err)
		}
		_, got := compare(t, "symlink to readable groups file", "")
		if string(got.stdout) != "{\"groups\":[\"category-via-link\"],\"available\":true}\n" {
			t.Fatalf("unexpected symlink response: %q", got.stdout)
		}
	})

	t.Run("unreadable file is unavailable to non-root caller", func(t *testing.T) {
		if err := os.Remove(groupsPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.WriteFile(groupsPath, []byte("category-hidden\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(groupsPath, 0o000); err != nil {
			t.Fatal(err)
		}
		_, got := compare(t, "unreadable file", "65534:65534")
		if string(got.stdout) != "{\"groups\":[],\"available\":false}\n" || got.code != 0 {
			t.Fatalf("unexpected unreadable-file response: %+v", got)
		}
	})

	t.Run("broken symlink is unavailable", func(t *testing.T) {
		if err := os.Remove(groupsPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.Symlink("missing-target", groupsPath); err != nil {
			t.Fatal(err)
		}
		_, got := compare(t, "broken symlink", "")
		if string(got.stdout) != "{\"groups\":[],\"available\":false}\n" {
			t.Fatalf("unexpected broken-symlink response: %q", got.stdout)
		}
	})
}
