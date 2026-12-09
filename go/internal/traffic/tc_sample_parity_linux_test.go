//go:build linux

package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This integration test runs the shipped shell implementation with BusyBox ash,
// BusyBox awk, and deterministic tc/ip/uci/devlink stubs. The target shell is
// required to cover its signed 64-bit arithmetic semantics.
func TestTCSampleMatchesShippedTrafficchartTC(t *testing.T) {
	busybox := requireBusyBoxHonoringPathStubs(t)
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", ".."))
	originalDir := filepath.Join(projectRoot, "traffic-chart_original")
	shellScript := filepath.Join(originalDir, "trafficchart-tc")
	commonScript := filepath.Join(originalDir, "trafficchart-common")
	if _, err := os.Stat(shellScript); err != nil {
		t.Skipf("original shell source unavailable: %v", err)
	}

	fixtures := []struct {
		name        string
		backend     string
		wans        string
		devices     []string
		qdisc       string
		filters     string
		sysCounters map[string]map[string]uint64
		// Go intentionally exposes each health metric independently (Go452):
		// the original shell's first line suppresses the entire health tuple if
		// any one of drops/ECN/backlog is unavailable. Use these expected values
		// for fixtures that exercise that deliberate improvement; all other
		// fields and the second-line JSON remain compared to the shell output.
		healthOverride []string
	}{
		{
			name:    "generic single WAN cake redirect",
			backend: "generic", wans: "eth0", devices: []string{"eth0", "ifb4eth0"},
			qdisc: `qdisc cake 8001: root dev eth0 bandwidth 10Mbit diffserv4
 Sent 200000 bytes 2000 pkt (dropped 4, overlimits 5 requeues 0)
 backlog 8b 1p requeues 0
 memory used: 1024b of 64Mb
 target 5ms 5ms
 sp_flows 3 5
 bk_flows 1 2
 max_len 1400 1500
 marks 1 2 3
qdisc ingress ffff: dev eth0 ingress
qdisc cake 8002: root dev ifb4eth0 bandwidth 50Mbit diffserv4
 Sent 100000 bytes 1000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 16b 2p requeues 0
 memory used: 2048b of 32Mb
 target 5ms 5ms
 sp_flows 1 2
 bk_flows 2 3
 max_len 1300 1400
 marks 4 5 6
`,
			filters: "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n",
		},
		{
			name:    "generic mq with multiple fq_codel queues",
			backend: "generic", wans: "eth0", devices: []string{"eth0", "ifb4eth0"},
			qdisc: `qdisc mq 0: root dev eth0
 Sent 900000 bytes 9000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1 dev eth0 limit 10240p flows 1024 target 5ms interval 100ms
 Sent 400000 bytes 4000 pkt (dropped 2, overlimits 5 requeues 0)
 backlog 12b 2p requeues 0
 maxpacket 1500 drop_overlimit 8 new_flow_count 9 ecn_mark 10
 new_flows_len 6 old_flows_len 7
qdisc fq_codel 20: parent :2 dev eth0 limit 10240p flows 1024 target 5ms interval 100ms
 Sent 500000 bytes 5000 pkt (dropped 3, overlimits 6 requeues 0)
 backlog 20b 3p requeues 0
 maxpacket 1600 drop_overlimit 11 new_flow_count 12 ecn_mark 13
 new_flows_len 8 old_flows_len 9
qdisc cake 8002: root dev ifb4eth0 bandwidth 50Mbit diffserv4
 Sent 100000 bytes 1000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 16b 2p requeues 0
 marks 4 5 6
`,
			filters: "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n",
		},
		{
			name:    "generic two WANs with distinct ingress IFBs",
			backend: "generic", wans: "eth0 eth1", devices: []string{"eth0", "eth1", "ifb4eth0", "ifb4eth1"},
			qdisc: `qdisc fq_codel 10: root dev eth0 limit 10000p flows 1024 target 5ms
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 3b 1p requeues 0
 maxpacket 1500 drop_overlimit 4 new_flow_count 5 ecn_mark 6
 new_flows_len 7 old_flows_len 8
qdisc fq_codel 11: root dev ifb4eth0 limit 10000p flows 1024 target 5ms
 Sent 300 bytes 3 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 4b 1p requeues 0
 maxpacket 1500 drop_overlimit 5 new_flow_count 6 ecn_mark 7
 new_flows_len 8 old_flows_len 9
qdisc cake 20: root dev eth1 bandwidth 5Mbit diffserv4
 Sent 2000 bytes 20 pkt (dropped 3, overlimits 4 requeues 0)
 backlog 5b 1p requeues 0
 marks 1 2 3
 memory used: 2048b of 64Mb
 target 5ms 10ms
 sp_flows 2 3
 bk_flows 1 2
 max_len 1400 1500
qdisc cake 21: root dev ifb4eth1 bandwidth 10Mbit diffserv4
 Sent 400 bytes 4 pkt (dropped 4, overlimits 5 requeues 0)
 backlog 6b 1p requeues 0
 marks 2 3 4
 memory used: 1024b of 32Mb
 target 10ms 15ms
 sp_flows 4 5
 bk_flows 2 3
 max_len 1300 1600
`,
			filters:     "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\nfilter protocol all pref 10 dev eth1 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth1)\n",
			sysCounters: map[string]map[string]uint64{"eth0": {"rx_bytes": 5000, "rx_packets": 50}},
		},
		{
			name:    "generic cake_mq with cake children",
			backend: "generic", wans: "eth0", devices: []string{"eth0", "ifb4eth0"},
			qdisc: `qdisc cake_mq 0: root dev eth0
 Sent 900000 bytes 9000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc cake 10: parent :1 dev eth0 bandwidth 5Mbit diffserv4
 Sent 400000 bytes 4000 pkt (dropped 2, overlimits 5 requeues 0)
 backlog 12b 2p requeues 0
 memory used: 1024b of 64Mb
 target 5ms 10ms
 sp_flows 3 5
 bk_flows 1 2
 max_len 1400 1500
 marks 1 2
qdisc cake 20: parent :2 dev eth0 bandwidth 5Mbit diffserv4
 Sent 500000 bytes 5000 pkt (dropped 3, overlimits 6 requeues 0)
 backlog 20b 3p requeues 0
 memory used: 2048b of 64Mb
 target 10ms 15ms
 sp_flows 7 9
 bk_flows 2 3
 max_len 1300 1600
 marks 3 4
qdisc cake 30: root dev ifb4eth0 bandwidth 50Mbit diffserv4
 Sent 100000 bytes 1000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 16b 2p requeues 0
 marks 4 5 6
`,
			filters: "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n",
		},
		{
			name:    "Sent JSON AWK double rounding is separate from raw TC counters",
			backend: "generic", wans: "eth0", devices: []string{"eth0"},
			healthOverride: []string{"-", "-", "1", "-", "-", "1"},
			qdisc: `qdisc cake 10: root dev eth0 bandwidth 10Mbit diffserv4
 Sent 9007199254740993 bytes 9007199254740995 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
 memory used: 1024b of 64Mb
 target 5ms 10ms
 sp_flows 1 2
 bk_flows 3 4
 max_len 1400 1500
`,
		},
		{
			name:    "generic mq oversized qdisc sums remain in classes JSON while ash wraps",
			backend: "generic", wans: "eth0", devices: []string{"eth0"},
			qdisc: `qdisc mq 0: root dev eth0
 Sent 100 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1 dev eth0 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 9000000000000000000, overlimits 9000000000000000000 requeues 0)
 backlog 9000000000000000000b 9000000000000000000p requeues 0
 maxpacket 18446744073709551615 drop_overlimit 9000000000000000000 new_flow_count 9000000000000000000 ecn_mark 9000000000000000000
 new_flows_len 9000000000000000000 old_flows_len 9000000000000000000
qdisc fq_codel 20: parent :2 dev eth0 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 9000000000000000000, overlimits 9000000000000000000 requeues 0)
 backlog 9000000000000000000b 9000000000000000000p requeues 0
 maxpacket 18446744073709551615 drop_overlimit 9000000000000000000 new_flow_count 9000000000000000000 ecn_mark 9000000000000000000
 new_flows_len 9000000000000000000 old_flows_len 9000000000000000000
`,
		},
		{
			name:    "invalid qdisc byte token forces sysfs packet fallback",
			backend: "generic", wans: "eth0", devices: []string{"eth0", "ifb4eth0"},
			healthOverride: []string{"2", "-", "1", "-", "2", "1"},
			qdisc: `qdisc cake 8001: root dev eth0 bandwidth 10Mbit diffserv4
 Sent 500000 bytes 5000 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
qdisc ingress ffff: dev eth0 ingress
qdisc cake 8002: root dev ifb4eth0 bandwidth 20Mbit diffserv4
 Sent invalid bytes 123 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 2b 2p requeues 0
`,
			filters:     "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n",
			sysCounters: map[string]map[string]uint64{"ifb4eth0": {"tx_bytes": 456789, "tx_packets": 4567}},
		},
		{
			name:    "two raw WAN sums wrap signed BusyBox shell arithmetic",
			backend: "generic", wans: "eth0 eth1", devices: []string{"eth0", "eth1"},
			qdisc: `qdisc noqueue 0: root dev eth0
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
qdisc noqueue 0: root dev eth1
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
`,
			sysCounters: map[string]map[string]uint64{
				"eth0": {"rx_bytes": uint64(^uint64(0) >> 1), "rx_packets": uint64(^uint64(0) >> 1), "tx_bytes": uint64(^uint64(0) >> 1), "tx_packets": uint64(^uint64(0) >> 1)},
				"eth1": {"rx_bytes": uint64(^uint64(0) >> 1), "rx_packets": uint64(^uint64(0) >> 1), "tx_bytes": uint64(^uint64(0) >> 1), "tx_packets": uint64(^uint64(0) >> 1)},
			},
		},
		{
			name:    "multi-WAN health sums wrap signed BusyBox shell arithmetic independently",
			backend: "generic", wans: "eth0 eth1", devices: []string{"eth0", "eth1"},
			qdisc: `qdisc cake 10: root dev eth0 bandwidth 10Mbit diffserv4
 Sent 1000 bytes 10 pkt (dropped 6000000000000000000, overlimits 1 requeues 0)
 backlog 100b 1p requeues 0
 marks 100
qdisc cake 20: root dev eth1 bandwidth 10Mbit diffserv4
 Sent 2000 bytes 20 pkt (dropped 6000000000000000000, overlimits 2 requeues 0)
 backlog 100b 1p requeues 0
 marks 100
`,
			sysCounters: map[string]map[string]uint64{
				"eth0": {"rx_bytes": 100, "rx_packets": 1},
				"eth1": {"rx_bytes": 200, "rx_packets": 2},
			},
		},
		{
			name:    "noqueue without redirect uses raw RX and sysfs byte fallback",
			backend: "generic", wans: "eth0", devices: []string{"eth0"},
			qdisc:       "qdisc noqueue 0: root dev eth0\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\n",
			sysCounters: map[string]map[string]uint64{"eth0": {"rx_bytes": 12345, "rx_packets": 123, "tx_bytes": 67890, "tx_packets": 456}},
		},
		{
			name:    "noqueue redirect uses IFB sysfs fallback",
			backend: "generic", wans: "eth0", devices: []string{"eth0", "ifb4eth0"},
			qdisc:       "qdisc noqueue 0: root dev eth0\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\nqdisc noqueue 0: root dev ifb4eth0\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\n",
			filters:     "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n",
			sysCounters: map[string]map[string]uint64{"eth0": {"tx_bytes": 67890, "tx_packets": 456}, "ifb4eth0": {"tx_bytes": 12345, "tx_packets": 123}},
		},
		{
			name:    "multi-WAN first raw RX then shaped RX",
			backend: "generic", wans: "eth0 eth1", devices: []string{"eth0", "eth1", "ifb4eth1"},
			healthOverride: []string{"4", "-", "4", "-", "6", "8"},
			qdisc: `qdisc cake 10: root dev eth0 bandwidth 10Mbit diffserv4
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 3b 1p requeues 0
qdisc cake 20: root dev eth1 bandwidth 5Mbit diffserv4
 Sent 2000 bytes 20 pkt (dropped 3, overlimits 4 requeues 0)
 backlog 5b 1p requeues 0
qdisc ingress ffff: dev eth1 ingress
qdisc cake 30: root dev ifb4eth1 bandwidth 50Mbit diffserv4
 Sent 3000 bytes 30 pkt (dropped 4, overlimits 5 requeues 0)
 backlog 6b 2p requeues 0
`,
			filters:     "filter protocol all pref 10 dev eth1 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth1)\n",
			sysCounters: map[string]map[string]uint64{"eth0": {"rx_bytes": 5000, "rx_packets": 50}},
		},
		{
			name:    "NSS shared ingress multi-WAN",
			backend: "nss", wans: "eth0 eth1", devices: []string{"eth0", "eth1", "nssifb"},
			healthOverride: []string{"7", "11", "4", "-", "24", "17"},
			qdisc: `qdisc nsstbl 1: root dev eth0 rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
qdisc nsstbl 1: root dev eth1 rate 80Mbit
 Sent 2000 bytes 20 pkt (dropped 3, overlimits 4 requeues 0)
 backlog 9b 1p requeues 0
qdisc nsstbl 1: root dev nssifb rate 100Mbit
 Sent 3000 bytes 30 pkt (dropped 4, overlimits 5 requeues 0)
 backlog 8b 1p requeues 0
qdisc nssfq_codel 2: parent 1:1 dev nssifb limit 10000p flows 1024 target 5ms
 Sent 3000 bytes 30 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11
 new_flows_len 3 old_flows_len 4
`,
		},
		{
			name:    "NSS qf oversized xstats retain JSON presence and ash wrap",
			backend: "nss", wans: "eth0", devices: []string{"eth0", "nssifb"},
			healthOverride: []string{"7", "0", "1", "-", "24", "8"},
			qdisc: `qdisc nsstbl 1: root dev eth0 rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
qdisc nsstbl 1: root dev nssifb rate 100Mbit
 Sent 900 bytes 9 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 8b 1p requeues 0
qdisc nssfq_codel 2: parent 1:1 dev nssifb limit 10000p flows 1024 target 5ms
 Sent 800 bytes 8 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 18446744073709551615 drop_overlimit 18446744073709551615 new_flow_count 18446744073709551615 ecn_mark 18446744073709551615
 new_flows_len 18446744073709551615 old_flows_len 18446744073709551615
`,
		},
	}

	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			root := t.TempDir()
			sysnet := filepath.Join(root, "sys/class/net")
			for _, device := range fixture.devices {
				if err := os.MkdirAll(filepath.Join(sysnet, device, "statistics"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for device, counters := range fixture.sysCounters {
				for name, value := range counters {
					path := filepath.Join(sysnet, device, "statistics", name)
					if err := os.WriteFile(path, []byte(strconv.FormatUint(value, 10)+"\n"), 0600); err != nil {
						t.Fatalf("write sysfs counter %s: %v", path, err)
					}
				}
			}
			qdiscFile := filepath.Join(root, "qdisc.txt")
			filterFile := filepath.Join(root, "filters.txt")
			uciFile := filepath.Join(root, "trafficchart")
			if err := os.WriteFile(qdiscFile, []byte(fixture.qdisc), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filterFile, []byte(fixture.filters), 0600); err != nil {
				t.Fatal(err)
			}
			uciText := fmt.Sprintf("config trafficchart 'global'\n\toption backend '%s'\n\toption wan_dev '%s'\n", fixture.backend, fixture.wans)
			if err := os.WriteFile(uciFile, []byte(uciText), 0600); err != nil {
				t.Fatal(err)
			}

			bin := filepath.Join(root, "bin")
			if err := os.MkdirAll(bin, 0700); err != nil {
				t.Fatal(err)
			}
			writeExecutable := func(name, content string) string {
				t.Helper()
				path := filepath.Join(bin, name)
				if err := os.WriteFile(path, []byte(content), 0700); err != nil {
					t.Fatal(err)
				}
				return path
			}
			writeExecutable("awk", "#!/bin/sh\nexec \""+busybox+"\" awk \"$@\"\n")
			writeExecutable("uci", `#!/bin/sh
case "$2:$3" in
  show:trafficchart.global)
    printf "trafficchart.global.backend='%s'\ntrafficchart.global.wan_dev='%s'\n" "$BACKEND_FIXTURE" "$WANS_FIXTURE"
    ;;
  get:trafficchart.global.backend) printf '%s\n' "$BACKEND_FIXTURE" ;;
  get:trafficchart.global.wan_dev) printf '%s\n' "$WANS_FIXTURE" ;;
esac
`)
			writeExecutable("devlink", "#!/bin/sh\nexit 0\n")
			writeExecutable("ip", "#!/bin/sh\nexit 0\n")
			writeExecutable("tc", `#!/bin/sh
cmd="$1"
if [ "$cmd" = "-s" ]; then shift; stats=1; else stats=0; fi
case "$1" in
  qdisc)
    shift
    [ "$1" = "show" ] || exit 0
    shift
    dev=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "dev" ] && [ "$#" -gt 1 ]; then dev="$2"; shift 2; else shift; fi
    done
    if [ -z "$dev" ]; then cat "$QDISC_FIXTURE"; else
      "$BUSYBOX" awk -v wanted="$dev" '
        /^qdisc / { include = 0; for (i = 1; i < NF; i++) if ($i == "dev" && $(i+1) == wanted) include = 1 }
        include { print }
      ' "$QDISC_FIXTURE"
    fi
    ;;
  class) exit 0 ;;
  filter)
    shift
    [ "$1" = "show" ] || exit 0
    shift
    dev=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "dev" ] && [ "$#" -gt 1 ]; then dev="$2"; shift 2; else shift; fi
    done
    if [ -z "$dev" ]; then cat "$FILTER_FIXTURE"; else
      "$BUSYBOX" awk -v wanted="$dev" '
        /^filter / { include = 0; for (i = 1; i < NF; i++) if ($i == "dev" && $(i+1) == wanted) include = 1 }
        include { print }
      ' "$FILTER_FIXTURE"
    fi
    ;;
esac
`)

			t.Setenv("TC_QDISC_FILE", qdiscFile)
			t.Setenv("TC_FILTER_FILE", filterFile)
			t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes.txt"))
			if err := os.WriteFile(filepath.Join(root, "classes.txt"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			env := append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"BUSYBOX="+busybox,
				"BACKEND_FIXTURE="+fixture.backend,
				"WANS_FIXTURE="+fixture.wans,
				"QDISC_FIXTURE="+qdiscFile,
				"FILTER_FIXTURE="+filterFile,
				"TC_QDISC_FILE="+qdiscFile,
				"TC_FILTER_FILE="+filterFile,
				"TC_CLASS_FILE="+filepath.Join(root, "classes.txt"),
				"TC_SYSNET="+sysnet,
				"SYSNET="+sysnet,
				"TC_COMMON="+commonScript,
				"TC_CFG_FILES="+uciFile,
				"TC_CACHE="+filepath.Join(root, "cache"),
				"OUT_DIR="+root,
				"TC_CACHE_TTL=0",
			)
			cmd := exec.Command(busybox, "ash", shellScript)
			cmd.Env = env
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("original trafficchart-tc failed: %v\nstderr: %s\nstdout: %s", err, stderr.String(), stdout.String())
			}
			lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
			if len(lines) != 2 {
				t.Fatalf("original script returned %d lines, want 2: %q", len(lines), stdout.String())
			}

			collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
			got := collector.Sample(time.Unix(1_700_000_000, 0))
			if fixture.name == "multi-WAN first raw RX then shaped RX" {
				if got.Fragment.Shaper.RX["sent"] != uint64(3000) {
					t.Fatalf("primary RX shaper should come from first shaped RX_DEV: %#v", got.Fragment.Shaper.RX)
				}
			}
			if fixture.name == "Sent JSON AWK double rounding is separate from raw TC counters" {
				if got.Fragment.Iface.TXBytes == nil || *got.Fragment.Iface.TXBytes != 9007199254740993 {
					t.Fatalf("raw iface counter must retain the original decimal token: %#v", got.Fragment.Iface.TXBytes)
				}
				if got.Fragment.Shaper.TX["sent"] != uint64(9007199254740992) || got.Fragment.Shaper.TX["pkts"] != uint64(9007199254740996) {
					t.Fatalf("Sent/pkts JSON must use AWK double rounding: %#v", got.Fragment.Shaper.TX)
				}
			}
			if fixture.name == "generic mq oversized qdisc sums remain in classes JSON while ash wraps" {
				shaper := got.Fragment.Shaper.TX
				for _, key := range []string{"dropped", "overlimits", "backlog_b", "backlog_p", "ecn", "drop_overlimit", "new_flow_count", "flows_new", "flows_old"} {
					if shaper[key] != uint64(18_000_000_000_000_000_000) {
						t.Errorf("%s JSON = %#v, want rounded AWK sum", key, shaper[key])
					}
				}
				if shaper["maxpacket"] != json.Number("18446744073709551616") {
					t.Errorf("maxpacket JSON = %#v, want 2^64 as decimal json.Number", shaper["maxpacket"])
				}
				if got.TXDropped != nil || got.TXECN != nil || got.TXBacklog != nil {
					t.Errorf("negative signed-ash wraps must be unavailable in the outer counters: drop=%v ecn=%v backlog=%v", got.TXDropped, got.TXECN, got.TXBacklog)
				}
			}
			gotFirst := []string{
				formatUintPointer(got.RXBytes), formatUintPointer(got.TXBytes),
				formatUintPointer(got.RXDropped), formatUintPointer(got.RXECN),
				formatUintPointer(got.TXDropped), formatUintPointer(got.TXECN),
				formatUintPointer(got.RXBacklog), formatUintPointer(got.TXBacklog),
				formatUintPointer(got.RXPackets), formatUintPointer(got.TXPackets),
			}
			// trafficchart-agg accepts only non-negative decimal fields from the
			// shell line. BusyBox ash may print a negative wrapped int64 sum; the
			// AWK consumer rejects that field, so compare the parsed observations.
			wantFirst := make([]string, 0, 10)
			for _, field := range strings.Fields(lines[0]) {
				if field == "-" {
					wantFirst = append(wantFirst, "-")
					continue
				}
				if _, err := strconv.ParseUint(field, 10, 64); err != nil {
					wantFirst = append(wantFirst, "-")
				} else {
					wantFirst = append(wantFirst, field)
				}
			}
			if fixture.healthOverride != nil {
				if len(fixture.healthOverride) != 6 {
					t.Fatalf("fixture health override has %d values, want 6", len(fixture.healthOverride))
				}
				copy(wantFirst[2:8], fixture.healthOverride)
			}
			if want := strings.Join(gotFirst, " "); want != strings.Join(wantFirst, " ") {
				t.Fatalf("first-line parsed-value mismatch\n shell: %s\n parsed: %s\n    go: %s", lines[0], strings.Join(wantFirst, " "), want)
			}

			var wantFragment TCFragment
			fragmentDecoder := json.NewDecoder(strings.NewReader("{" + lines[1] + "}"))
			fragmentDecoder.UseNumber()
			if err := fragmentDecoder.Decode(&wantFragment); err != nil {
				t.Fatalf("decode shell JSON fragment: %v\n%s", err, lines[1])
			}
			if fixture.name == "NSS shared ingress multi-WAN" {
				// The legacy shell adds the same shared nssifb rate once per
				// logical WAN and repeats that aggregate in each WAN row. The Go
				// collector intentionally counts the shared queue once and does
				// not claim a whole-device rate is attributable to either WAN.
				wantFragment.SQM.DownloadKbit = 100000
				for i := range wantFragment.WAN {
					wantFragment.WAN[i].DownloadKbit = 0
				}
			}
			gotJSON, err := json.Marshal(got.Fragment)
			if err != nil {
				t.Fatal(err)
			}
			wantJSON, err := json.Marshal(wantFragment)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotJSON, wantJSON) {
				t.Fatalf("fragment mismatch\n shell: %s\n    go: %s", wantJSON, gotJSON)
			}

			if fixture.name == "two raw WAN sums wrap signed BusyBox shell arithmetic" {
				if lines[0] != "-2 -2 - - - - - - -2 -2" {
					t.Fatalf("BusyBox ash signed-sum fixture changed: %q", lines[0])
				}
				if got.RXBytes != nil || got.TXBytes != nil || got.RXPackets != nil || got.TXPackets != nil {
					t.Fatalf("negative wrapped counters must be unavailable to tc_update: %#v", got)
				}
				if got.Fragment.Iface.RXBytes == nil || *got.Fragment.Iface.RXBytes != -2 || got.Fragment.Iface.TXBytes == nil || *got.Fragment.Iface.TXBytes != -2 {
					t.Fatalf("fragment must retain signed wrapped values: %#v", got.Fragment.Iface)
				}
			}
			if fixture.name == "multi-WAN health sums wrap signed BusyBox shell arithmetic independently" {
				fields := strings.Fields(lines[0])
				if len(fields) != 10 || fields[4] != "-6446744073709551616" || fields[5] != "200" || fields[7] != "200" {
					t.Fatalf("unexpected BusyBox ash health sums: %q", lines[0])
				}
				if got.TXDropped != nil || got.TXECN == nil || *got.TXECN != 200 || got.TXBacklog == nil || *got.TXBacklog != 200 {
					t.Fatalf("health metrics must wrap independently: drop=%v ecn=%v backlog=%v", got.TXDropped, got.TXECN, got.TXBacklog)
				}
			}
			if fixture.name == "NSS qf oversized xstats retain JSON presence and ash wrap" {
				if got.RXECN == nil || *got.RXECN != 0 {
					t.Fatalf("2^64 ECN must wrap to zero in the next ash layer: %#v", got.RXECN)
				}
				if got.Fragment.Shaper.RX["ecn"] != json.Number("18446744073709551616") {
					t.Fatalf("NSS qf ECN JSON must preserve AWK's rounded double: %#v", got.Fragment.Shaper.RX["ecn"])
				}
				for key, want := range map[string]json.Number{
					"drop_overlimit": json.Number("18446744073709551616"),
					"new_flow_count": json.Number("18446744073709551616"),
					"flows_new":      json.Number("18446744073709551616"),
					"flows_old":      json.Number("18446744073709551616"),
					"maxpacket":      json.Number("18446744073709551616"),
				} {
					if got.Fragment.Shaper.RX[key] != want {
						t.Errorf("NSS qf %s JSON = %#v, want %s", key, got.Fragment.Shaper.RX[key], want)
					}
				}
			}
		})
	}
}

func formatUintPointer(value *uint64) string {
	if value == nil {
		return "-"
	}
	return strconv.FormatUint(*value, 10)
}
