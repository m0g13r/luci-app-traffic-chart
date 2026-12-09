//go:build linux

package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPPECPUPortShaperClearsRawFallbackAndKeepsCacheLikeBusyBoxAWK(t *testing.T) {
	// Execute the exact PPE override branch from trafficchart-common first.
	// The shell enters this branch after initially selecting a raw default-WAN
	// fallback; it must explicitly clear the fallback bit when cpu_port_rate
	// supplies the active download shaper.
	commonPath := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))
	common, err := os.ReadFile(commonPath)
	if err != nil {
		t.Fatal(err)
	}
	source := string(common)
	assignment := `dn="$cpu_dn"; PPE_HW=1; TC_FALLBACK=0`
	assignmentAt := strings.Index(source, assignment)
	if assignmentAt < 0 {
		t.Fatal("shipped tc_resolve() PPE CPU-port fallback reset not found")
	}
	branchStart := strings.LastIndex(source[:assignmentAt], `if [ "$cpu_dn" -gt 0 ] && [ "$dl" = "-" ]; then`)
	if branchStart < 0 {
		t.Fatal("shipped tc_resolve() PPE CPU-port override branch not found")
	}
	branchTail := source[branchStart:]
	branchEnd := strings.Index(branchTail, "\n            fi")
	if branchEnd < 0 {
		t.Fatal("shipped PPE CPU-port override branch has no closing fi")
	}
	branch := branchTail[:branchEnd+len("\n            fi")]
	awkFallback := runBusyBoxScript(t, `TC_FALLBACK=1; cpu_dn=100000; dl="-"
`+branch+`
printf '%s\n' "$TC_FALLBACK"`, nil)
	if strings.TrimSpace(awkFallback) != "0" {
		t.Fatalf("shipped BusyBox shell PPE override left TC_FALLBACK=%q, want 0", strings.TrimSpace(awkFallback))
	}

	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "eth1"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev, "statistics"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The port is a DSA/switch port. Keep address/filter information absent so
	// findPPEWAN() does not discover it via skb priority; the exact fallback
	// route is still able to resolve its live devlink cpu_port_rate, matching
	// the tc_resolve() branch where PPE overrides TC_FALLBACK after WAN choice.
	if err := os.WriteFile(filepath.Join(sysnet, "eth0", "phys_switch_id"), []byte("0000:01:00.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	writeFile := func(name, content string) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	route4 := writeFile("routes4", "default via 192.0.2.1 dev eth0 metric 10\n")
	t.Setenv("ROUTE4_FILE", route4)
	t.Setenv("ROUTE6_FILE", writeFile("routes6", ""))
	t.Setenv("TC_QDISC_FILE", writeFile("qdisc", ""))
	t.Setenv("TC_CLASS_FILE", writeFile("classes", ""))
	t.Setenv("TC_FILTER_FILE", writeFile("filters", ""))
	t.Setenv("UBUS_SOCKET", filepath.Join(root, "no-ubus.sock"))
	uci := writeFile("trafficchart", "config trafficchart 'global'\noption backend 'generic'\n")

	params := []devlinkDeviceParams{{
		ID:     "pci/0000:01:00.0",
		Values: map[string]string{"cpu_port_rate": "100000"},
	}}
	ports := []devlinkPort{{DeviceID: "pci/0000:01:00.0", Netdev: "eth0"}}
	collector := &TCCollector{
		SysNet:      sysnet,
		NetworkFile: filepath.Join(root, "network"),
		UCIFile:     uci,
		devlinkParamsReader: func() ([]devlinkDeviceParams, error) {
			return params, nil
		},
		devlinkPortsReader: func() ([]devlinkPort, error) {
			return ports, nil
		},
	}

	t0 := time.Unix(1_800_400_000, 0)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].Iface != "eth0" {
		t.Fatalf("initial PPE WAN resolution=%#v, want eth0", first.WANs)
	}
	if !first.PPEHW || first.WANs[0].DownloadKbit != 100000 || !first.WANs[0].RXRaw {
		t.Fatalf("PPE CPU-port shaper was not applied to raw WAN RX: %#v", first)
	}
	if first.Fallback {
		t.Fatal("active PPE CPU-port shaper remained marked as TC_FALLBACK; shipped AWK clears TC_FALLBACK=0")
	}

	// The default route changes while the raw-RX cache is still inside its
	// 10-second TTL. Since the shell cleared TC_FALLBACK for the active PPE
	// CPU-port shaper, it must keep eth0 until TTL expiry rather than rerun
	// tc_detect_wan_dev() as it would for a genuinely unshaped raw fallback.
	if err := os.WriteFile(route4, []byte("default via 192.0.2.2 dev eth1 metric 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := collector.resolve(t0.Add(4 * time.Second))
	if len(second.WANs) != 1 || second.WANs[0].Iface != "eth0" || !second.CacheAt.Equal(first.CacheAt) {
		t.Fatalf("PPE cache followed a route change before the AWK TTL: first=%#v second=%#v", first, second)
	}

	third := collector.resolve(t0.Add(11 * time.Second))
	if len(third.WANs) != 1 || third.WANs[0].Iface != "eth1" || !third.CacheAt.After(first.CacheAt) {
		t.Fatalf("PPE raw-RX cache did not refresh after its 10-second TTL: %#v", third)
	}
}
