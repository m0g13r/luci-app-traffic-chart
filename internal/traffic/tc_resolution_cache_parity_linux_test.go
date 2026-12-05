//go:build linux

package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestTCResolveCacheTTLMatchesShippedBusyBoxShell executes the actual
// tc_resolve_cached() function from trafficchart-common. A qdisc/redirect
// change on still-existing devices must remain invisible until the ordinary
// shaped-device TTL expires; the Go resolver is checked separately by
// TestTCResolutionCacheKeepsQdiscAndRedirectChangesUntilTTL.

func TestTCResolveCacheZeroTTLMatchesShippedBusyBoxShell(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox is required for the tc_resolve_cached differential test")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", ".."))
	common := filepath.Join(projectRoot, "traffic-chart_original", "trafficchart-common")
	if _, err := os.Stat(common); err != nil {
		t.Skipf("original trafficchart-common unavailable: %v", err)
	}

	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "ifb4eth0"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev), 0700); err != nil {
			t.Fatal(err)
		}
	}
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\noption backend 'generic'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(uciFile, old, old); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "run.sh")
	body := `#!/bin/sh
. "$TC_COMMON" || exit 90
calls=0
tc_resolve() {
  calls=$((calls + 1))
  BACKEND=generic
  RX_DEVS=ifb4eth0
  TX_DEVS=eth0
  RX_RAW=""
  IFACE_LIST=eth0
  FOUND_UPLOAD=10000
  FOUND_DOWNLOAD=20000
  TC_DIAG=fixture
  TC_FALLBACK=0
  PPE_HW=0
  NWAN=1
  WAN_INFO=eth0
}
tc_resolve_cached
tc_resolve_cached
printf 'calls=%s\n' "$calls"
`
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(busybox, "sh", script)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"TC_SYSNET="+sysnet,
		"SYSNET="+sysnet,
		"TC_CACHE="+filepath.Join(root, "tcdevs"),
		"TC_CFG_FILES="+uciFile,
		"TC_CACHE_TTL=0",
		"OUT_DIR="+root,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shipped tc_resolve_cached with zero TTL failed: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "calls=2" {
		t.Fatalf("shipped tc_resolve_cached ignored TC_CACHE_TTL=0: got %q, want calls=2", got)
	}
}

func TestTCResolveCacheWhitespaceTTLMatchesShippedBusyBoxShell(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox is required for the tc_resolve_cached differential test")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", ".."))
	common := filepath.Join(projectRoot, "traffic-chart_original", "trafficchart-common")
	if _, err := os.Stat(common); err != nil {
		t.Skipf("original trafficchart-common unavailable: %v", err)
	}

	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "ifb4eth0"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev), 0700); err != nil {
			t.Fatal(err)
		}
	}
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\noption backend 'generic'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(uciFile, old, old); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "run.sh")
	body := `#!/bin/sh
. "$TC_COMMON" || exit 90
calls=0
tc_resolve() {
  calls=$((calls + 1))
  BACKEND=generic
  RX_DEVS=ifb4eth0
  TX_DEVS=eth0
  RX_RAW=""
  IFACE_LIST=eth0
  FOUND_UPLOAD=10000
  FOUND_DOWNLOAD=20000
  TC_DIAG=fixture
  TC_FALLBACK=0
  PPE_HW=0
  NWAN=1
  WAN_INFO=eth0
}
tc_resolve_cached
tc_resolve_cached
printf 'calls=%s\n' "$calls"
`
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(busybox, "sh", script)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"TC_SYSNET="+sysnet,
		"SYSNET="+sysnet,
		"TC_CACHE="+filepath.Join(root, "tcdevs"),
		"TC_CFG_FILES="+uciFile,
		"TC_CACHE_TTL= 5 ",
		"OUT_DIR="+root,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shipped tc_resolve_cached with whitespace TTL failed: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "calls=1" {
		t.Fatalf("shipped tc_resolve_cached did not accept shell numeric whitespace: got %q, want calls=1", got)
	}
}

func TestTCResolveCacheTTLMatchesShippedBusyBoxShell(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox is required for the tc_resolve_cached differential test")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", ".."))
	common := filepath.Join(projectRoot, "traffic-chart_original", "trafficchart-common")
	if _, err := os.Stat(common); err != nil {
		t.Skipf("original trafficchart-common unavailable: %v", err)
	}

	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "ifb4eth0", "ifb4eth1"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev), 0700); err != nil {
			t.Fatal(err)
		}
	}
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\noption backend 'generic'\noption wan_dev 'eth0'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(uciFile, old, old); err != nil {
		t.Fatal(err)
	}
	qdiscFile := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdiscFile, []byte("qdisc cake 8001: root dev eth0 bandwidth 10Mbit\nqdisc cake 8002: root dev ifb4eth0 bandwidth 20Mbit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(root, "tcdevs")
	script := filepath.Join(root, "run.sh")
	body := `#!/bin/sh
. "$TC_COMMON" || exit 90
calls=0
tc_resolve() {
  calls=$((calls + 1))
  case "$(cat "$QDISC_FIXTURE")" in
    *ifb4eth1*) RX_DEVS=ifb4eth1 ;;
    *) RX_DEVS=ifb4eth0 ;;
  esac
  BACKEND=generic
  TX_DEVS=eth0
  RX_RAW=""
  IFACE_LIST=eth0
  FOUND_UPLOAD=10000
  FOUND_DOWNLOAD=20000
  TC_DIAG=fixture
  TC_FALLBACK=0
  PPE_HW=0
  NWAN=1
  WAN_INFO=eth0
}
tc_resolve_cached
printf '%s\n' "$RX_DEVS"
printf '%s\n' 'qdisc cake 8001: root dev eth0 bandwidth 10Mbit
qdisc cake 8003: root dev ifb4eth1 bandwidth 40Mbit' > "$QDISC_FIXTURE"
tc_resolve_cached
printf '%s\n' "$RX_DEVS"
printf '%s\n' "$calls"
# A config file newer than the cache is the explicit early-refresh condition.
sleep 1
touch "$TC_CFG_FILES"
tc_resolve_cached
printf '%s\n' "$RX_DEVS"
printf '%s\n' "$calls"
`
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(busybox, "sh", script)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"TC_SYSNET="+sysnet,
		"SYSNET="+sysnet,
		"TC_CACHE="+cacheFile,
		"TC_CFG_FILES="+uciFile,
		"TC_CACHE_TTL=60",
		"OUT_DIR="+root,
		"QDISC_FIXTURE="+qdiscFile,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shipped tc_resolve_cached failed: %v\n%s", err, out)
	}
	lines := strings.Fields(string(out))
	if len(lines) < 5 {
		t.Fatalf("unexpected shell output %q", out)
	}
	if got := strings.Join(lines[len(lines)-5:], " "); got != "ifb4eth0 ifb4eth0 1 ifb4eth1 2" {
		t.Fatalf("shipped AWK cache TTL/config rules differ: got %q, want %q", got, "ifb4eth0 ifb4eth0 1 ifb4eth1 2")
	}
}
