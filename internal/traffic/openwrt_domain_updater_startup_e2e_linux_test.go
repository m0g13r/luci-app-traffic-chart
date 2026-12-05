//go:build linux

package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenWrtDomainUpdaterStartupMatchesOriginalLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chroot-based OpenWrt init-script test requires root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	t.Run("DNS disabled starts no updater process", func(t *testing.T) {
		root := h.newRoot(t, false, false)
		prepareOpenWrtInitRoot(t, root, "1 0 0 0 1 7\n")
		output := runOpenWrtStartService(t, h, root)
		if strings.Contains(output, "OPEN[domain-update]") || strings.Contains(output, "OPEN[domain-bootstrap]") {
			t.Fatalf("DNS-disabled startup created a domain updater:\n%s", output)
		}
		if _, err := os.Lstat(filepath.Join(root, "var/run/trafficchart")); !os.IsNotExist(err) {
			t.Fatalf("DNS-disabled startup unexpectedly prepared updater runtime directory: %v", err)
		}
	})

	t.Run("automatic updates use one supervised watch process", func(t *testing.T) {
		root := h.newRoot(t, false, false)
		prepareOpenWrtInitRoot(t, root, "1 0 1 0 1 14\n")
		output := runOpenWrtStartService(t, h, root)
		assertContains(t, output, "OPEN[domain-update]\n")
		assertContains(t, output, `PARAM[command][/bin/sh][-c][exec "$1" --watch "$2" >> "$3" 2>&1][sh][/usr/libexec/trafficchart-domains-update][14][/var/run/trafficchart/domains-update.log]`)
		assertContains(t, output, "PARAM[nice][10]\n")
		assertContains(t, output, "PARAM[respawn][3600][5][0]\n")
		if strings.Contains(output, "OPEN[domain-bootstrap]") {
			t.Fatalf("automatic update startup also started bootstrap:\n%s", output)
		}
		assertUpdaterRuntimeMode(t, root)
	})

	t.Run("manual-only mode skips bootstrap when cache is complete", func(t *testing.T) {
		root := h.newRoot(t, false, false)
		prepareOpenWrtInitRoot(t, root, "1 0 1 0 0 7\n")
		dbDir := filepath.Join(root, "tmp/trafficchart-db")
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"domains", "groups"} {
			if err := os.WriteFile(filepath.Join(dbDir, name), []byte("cached\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		output := runOpenWrtStartService(t, h, root)
		if strings.Contains(output, "OPEN[domain-update]") || strings.Contains(output, "OPEN[domain-bootstrap]") {
			t.Fatalf("manual-only startup with complete cache started a worker:\n%s", output)
		}
		assertUpdaterRuntimeMode(t, root)
	})

	t.Run("manual-only mode bootstraps a missing cache once", func(t *testing.T) {
		root := h.newRoot(t, false, false)
		prepareOpenWrtInitRoot(t, root, "1 0 1 0 0 7\n")
		output := runOpenWrtStartService(t, h, root)
		assertContains(t, output, "OPEN[domain-bootstrap]\n")
		assertContains(t, output, `PARAM[command][/bin/sh][-c][exec "$1" >> "$2" 2>&1][sh][/usr/libexec/trafficchart-domains-update][/var/run/trafficchart/domains-update.log]`)
		assertContains(t, output, "PARAM[nice][10]\n")
		bootstrapStart := strings.Index(output, "OPEN[domain-bootstrap]")
		bootstrapEndRel := strings.Index(output[bootstrapStart:], "CLOSE\n")
		if bootstrapStart < 0 || bootstrapEndRel < 0 {
			t.Fatalf("could not isolate bootstrap procd block:\n%s", output)
		}
		bootstrapBlock := output[bootstrapStart : bootstrapStart+bootstrapEndRel]
		if strings.Contains(bootstrapBlock, "PARAM[respawn]") {
			t.Fatalf("one-shot bootstrap must not be supervised with respawn:\n%s", bootstrapBlock)
		}
		assertUpdaterRuntimeMode(t, root)
	})
}

func prepareOpenWrtInitRoot(t *testing.T, root, servicePlan string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\n[ \"$1\" = service-startup ] || exit 90\ncat /tmp/service-plan\n"
	if err := os.WriteFile(filepath.Join(root, "usr/bin/trafficchartd"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "usr/bin/trafficchartd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tmp/service-plan"), []byte(servicePlan), 0o600); err != nil {
		t.Fatal(err)
	}
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", ".."))
	if err := copyTestFile(filepath.Join(projectRoot, "openwrt", "trafficchart"), filepath.Join(root, "etc/init.d/trafficchart"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func runOpenWrtStartService(t *testing.T, h *rpcMutationHarness, root string) string {
	t.Helper()
	procdShim := `procd_open_instance() { printf 'OPEN[%s]\n' "$1"; }
procd_set_param() { printf 'PARAM'; for arg do printf '[%s]' "$arg"; done; printf '\n'; }
procd_close_instance() { printf 'CLOSE\n'; }
logger() { printf 'LOGGER'; for arg do printf '[%s]' "$arg"; done; printf '\n' >&2; }
. /etc/init.d/trafficchart
start_service
`
	result := h.run(t, root, "/bin/sh", "-c", procdShim)
	if result.code != 0 {
		t.Fatalf("OpenWrt start_service failed: exit=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
	return string(result.stdout) + string(result.stderr)
}

func assertUpdaterRuntimeMode(t *testing.T, root string) {
	t.Helper()
	info, err := os.Stat(filepath.Join(root, "var/run/trafficchart"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("updater runtime directory mode = %04o, want 0700", got)
	}
}

func assertContains(t *testing.T, value, want string) {
	t.Helper()
	if !strings.Contains(value, want) {
		t.Fatalf("output does not contain %q:\n%s", want, value)
	}
}

func TestOpenWrtInitStartsNativeCaptureWithoutNetify(t *testing.T) {
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	busybox := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, busybox)

	t.Run("native app detection is co-hosted in the backend process", func(t *testing.T) {
		root := h.newRoot(t, false, false)
		prepareOpenWrtInitRoot(t, root, "1 1 0 0 0 0\n")
		output := runOpenWrtStartService(t, h, root)
		assertContains(t, output, "OPEN[backend]\n")
		if strings.Contains(output, "OPEN[capture]") || strings.Contains(output, "OPEN[apps]") || strings.Contains(output, "netifyd") {
			t.Fatalf("capture must run inside the backend, without a separate procd process or Netify:\n%s", output)
		}
	})

	t.Run("DNS and native DPI are components of one backend process", func(t *testing.T) {
		root := h.newRoot(t, false, false)
		prepareOpenWrtInitRoot(t, root, "1 1 1 0 0 0\n")
		output := runOpenWrtStartService(t, h, root)
		assertContains(t, output, "OPEN[backend]\n")
		if strings.Contains(output, "OPEN[capture]") || strings.Contains(output, "OPEN[apps]") || strings.Contains(output, "netifyd") {
			t.Fatalf("DNS and DPI must be co-hosted in one backend process:\n%s", output)
		}
	})

	t.Run("all name detection disabled still starts no separate capture process", func(t *testing.T) {
		root := h.newRoot(t, false, false)
		prepareOpenWrtInitRoot(t, root, "1 0 0 0 0 0\n")
		output := runOpenWrtStartService(t, h, root)
		assertContains(t, output, "OPEN[backend]\n")
		if strings.Contains(output, "OPEN[capture]") || strings.Contains(output, "OPEN[apps]") {
			t.Fatalf("a separate capture process must not be started:\n%s", output)
		}
	})
}
