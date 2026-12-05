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
)

type tcDevStatsFixture struct {
	name    string
	backend string
	cfgKbit uint64
	raw     string
}

// TestTCDevStatsMatchesShippedAWK differentially checks the Go text parser and
// shaper aggregation against the exact tc_dev_stats() function in the shipped
// trafficchart-common, executed with BusyBox sh/awk and a fixture-backed tc.
func TestTCDevStatsMatchesShippedAWK(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox is required for the tc_dev_stats differential test")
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
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	awkWrapper := filepath.Join(bin, "awk")
	if err := os.WriteFile(awkWrapper, []byte("#!/bin/sh\nexec \""+busybox+"\" awk \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	sysnet := filepath.Join(root, "sys/class/net")
	if err := os.MkdirAll(filepath.Join(sysnet, "eth0"), 0700); err != nil {
		t.Fatal(err)
	}
	qdiscFile := filepath.Join(root, "qdisc.txt")
	runner := filepath.Join(root, "run.sh")
	runnerText := `#!/bin/sh
. "$TC_COMMON"
tc() {
  if [ "$1" = "-s" ] && [ "$2" = "qdisc" ] && [ "$3" = "show" ]; then
    cat "$QDISC_FIXTURE"
    return 0
  fi
  return 1
}
tc_dev_stats eth0 "$BACKEND_FIXTURE" "$CFG_FIXTURE"
`
	if err := os.WriteFile(runner, []byte(runnerText), 0700); err != nil {
		t.Fatal(err)
	}

	fixtures := []tcDevStatsFixture{
		{
			name: "generic fq_codel", backend: "generic", cfgKbit: 0,
			raw: `qdisc fq_codel 8001: root refcnt 2 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb
 Sent 123456 bytes 1234 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 9b 2p requeues 0
 maxpacket 1500 drop_overlimit 11 new_flow_count 12 ecn_mark 13
 new_flows_len 14 old_flows_len 15
`,
		},
		{
			name: "generic mq fq_codel", backend: "generic", cfgKbit: 0,
			raw: `qdisc mq 0: root
 Sent 900000 bytes 9000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1 limit 10240p flows 1024 target 5ms interval 100ms
 Sent 400000 bytes 4000 pkt (dropped 2, overlimits 5 requeues 0)
 backlog 12b 2p requeues 0
 maxpacket 1500 drop_overlimit 8 new_flow_count 9 ecn_mark 10
 new_flows_len 6 old_flows_len 7
qdisc fq_codel 20: parent :2 limit 10240p flows 1024 target 5ms interval 100ms
 Sent 500000 bytes 5000 pkt (dropped 3, overlimits 6 requeues 0)
 backlog 20b 3p requeues 0
 maxpacket 1600 drop_overlimit 11 new_flow_count 12 ecn_mark 13
 new_flows_len 8 old_flows_len 9
`,
		},
		{
			name: "generic mixed mq", backend: "generic", cfgKbit: 0,
			raw: `qdisc mq 0: root
 Sent 900000 bytes 9000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1
 Sent 400000 bytes 4000 pkt (dropped 2, overlimits 5 requeues 0)
 backlog 12b 2p requeues 0
 maxpacket 1500 drop_overlimit 8 new_flow_count 9 ecn_mark 10
 new_flows_len 6 old_flows_len 7
qdisc pfifo_fast 20: parent :2
 Sent 500000 bytes 5000 pkt (dropped 3, overlimits 6 requeues 0)
 backlog 20b 3p requeues 0
`,
		},
		{
			name: "generic cake", backend: "generic", cfgKbit: 0,
			raw: `qdisc cake 8001: root bandwidth 10Mbit diffserv4
 Sent 200000 bytes 2000 pkt (dropped 4, overlimits 5 requeues 0)
 backlog 8b 1p requeues 0
 memory used: 1024b of 64Mb
 target 5ms 5ms 10ms
 sp_flows 3 5 7
 bk_flows 1 2 4
 max_len 1400 1500 1300
 marks 1 2 3
`,
		},
		{
			name: "generic cake_mq", backend: "generic", cfgKbit: 0,
			raw: `qdisc cake_mq 0: root
 Sent 500000 bytes 5000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc cake 10: parent :1 bandwidth 5Mbit diffserv4
 Sent 200000 bytes 2000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 8b 1p requeues 0
 memory used: 1024b of 64Mb
 target 5ms 5ms
 sp_flows 3 5
 bk_flows 1 2
 max_len 1400 1500
 marks 1 2
qdisc cake 20: parent :2 bandwidth 5Mbit diffserv4
 Sent 300000 bytes 3000 pkt (dropped 4, overlimits 5 requeues 0)
 backlog 9b 2p requeues 0
 memory used: 2048b of 64Mb
 target 10ms 10ms
 sp_flows 7 9
 bk_flows 2 3
 max_len 1300 1600
 marks 3 4
`,
		},
		{
			name: "cake_mq child without CAKE metric rows does not replace root display fields", backend: "generic", cfgKbit: 0,
			raw: `qdisc cake_mq 0: root limit 123p flows 77 target 7ms
 Sent 500000 bytes 5000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc cake 10: parent :1 limit 999p flows 888 target 99ms
 Sent 200000 bytes 2000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 8b 1p requeues 0
`,
		},
		{
			name: "CAKE Tin counters remain distinct from fq_codel xstats rows", backend: "generic", cfgKbit: 0,
			raw: `qdisc cake_mq 0: root limit 123p flows 77 target 7ms
 Sent 500000 bytes 5000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc cake 10: parent :1 limit 999p flows 888 target 99ms
 Sent 200000 bytes 2000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 8b 1p requeues 0
 target 5ms 10ms
 sp_flows 4 6
 max_len 1400.5 1500
 maxpacket 3000 drop_overlimit 11 new_flow_count 12 ecn_mark 13
 new_flows_len 88 old_flows_len 99
`,
		},
		{
			name: "bk_flows and max_len without a hascake row do not contribute", backend: "generic", cfgKbit: 0,
			raw: `qdisc cake 8001: root limit 123p flows 77 target 7ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
 bk_flows 4 6
 max_len 1400 1500
`,
		},
		{
			name:    "configured fallback rate uses AWK default percent g precision",
			backend: "generic", cfgKbit: 12345678,
			raw: `qdisc fq_codel 8001: root limit 10000p flows 1024 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
`,
		},
		{
			name:    "configured fallback rate uses AWK exponent notation",
			backend: "generic", cfgKbit: 1234567890,
			raw: `qdisc fq_codel 8001: root limit 10000p flows 1024 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
`,
		},
		{
			name:    "generic capitalized Bandwidth keyword is ignored in favor of configured fallback",
			backend: "generic", cfgKbit: 1500,
			raw: `qdisc cake 8001: root Bandwidth 50Mbit diffserv4
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
`,
		},
		{
			name:    "generic repeated bandwidth fields keep the first value",
			backend: "generic",
			raw: `qdisc cake 8001: root bandwidth 50Mbit bandwidth 90Mbit diffserv4
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
`,
		},
		{
			name:    "generic trailing target field overwrites previous target with AWK empty",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root target 5ms limit 100p flows 100 target
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
`,
		},
		{
			name: "generic tbf cfg fallback", backend: "generic", cfgKbit: 2500,
			raw: `qdisc tbf 8001: root rate 2500Kbit burst 32Kb latency 50ms
 Sent 100000 bytes 1000 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 3b 1p requeues 0
`,
		},
		{
			name: "nss qdisc", backend: "nss", cfgKbit: 0,
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11
 new_flows_len 3 old_flows_len 4
`,
		},
		{
			name:    "NSS capitalized Rate keyword is ignored",
			backend: "nss",
			raw: `qdisc nsstbl 1: root Rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
`,
		},
		{
			name:    "NSS trailing rate field clears previous rate like AWK $(NF+1)",
			backend: "nss",
			raw: `qdisc nsstbl 1: root rate 90Mbit rate
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
`,
		},
		{
			name: "nss table without nssfq_codel uses empty filter fields", backend: "nss", cfgKbit: 0,
			raw: `qdisc nsstbl 1: root rate 90Mbit limit 5000p flows 99 target 10ms
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
`,
		},
		{
			name: "nss generic qdisc only", backend: "nss", cfgKbit: 0,
			raw: `qdisc fq_codel 8001: root limit 10240p flows 1024 target 5ms
 Sent 123456 bytes 1234 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 9b 2p requeues 0
 maxpacket 1500 drop_overlimit 11 new_flow_count 12 ecn_mark 13
 new_flows_len 14 old_flows_len 15
`,
		},
		{
			name: "noqueue", backend: "generic", cfgKbit: 0,
			raw: `qdisc noqueue 0: root refcnt 2
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
`,
		},
		{
			name: "missing sent row", backend: "generic", cfgKbit: 1000,
			raw: `qdisc fq_codel 8001: root limit 10240p flows 1024 target 5ms
 backlog 9b 2p requeues 0
 maxpacket 1500 drop_overlimit 11 new_flow_count 12 ecn_mark 13
 new_flows_len 14 old_flows_len 15
`,
		},
		{
			name: "root no health metrics", backend: "generic", cfgKbit: 0,
			raw: `qdisc tbf 8001: root rate 10Mbit burst 32Kb latency 50ms
 Sent 100000 bytes 1000 pkt (dropped 1, overlimits 2 requeues 0)
`,
		},
		{
			name:    "NBSP before qdisc is not stripped",
			backend: "generic",
			raw:     "\u00a0qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms\n Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)\n backlog 3b 1p requeues 0\n",
		},
		{
			name:    "NBSP is not an awk field separator",
			backend: "generic",
			raw:     "qdisc fq_codel\u00a08001: root limit 10000p flows 100 target 5ms\n Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)\n backlog 3b 1p requeues 0\n",
		},
		{
			name:    "tab-indented Sent and backlog rows are ignored",
			backend: "generic",
			raw:     "qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms\n\tSent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)\n\tbacklog 3b 1p requeues 0\n",
		},
		{
			name:    "tab-indented marks row is accepted",
			backend: "generic",
			raw:     "qdisc cake 8001: root bandwidth 10Mbit diffserv4\n Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)\n\tmarks 1 2 3\n",
		},
		{
			name:    "AWK numeric prefixes in qdisc counters",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 100 bytes 10 pkt (dropped 0x1f, overlimits 1e3 requeues 0)
 backlog 1e3b 2p requeues 0
 maxpacket 0x20 drop_overlimit 1.25e2 new_flow_count 1.5e2 ecn_mark 2e2
 new_flows_len 3e1 old_flows_len 4e1
`,
		},
		{
			name:    "Sent JSON uses AWK numeric coercion while outer fields require digits",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 0x1f bytes 1e3 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 3b 1p requeues 0
`,
		},
		{
			name:    "invalid decimal root bytes suppress outer packets despite numeric qdisc packet token",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10240p flows 1024 target 5ms
 Sent invalid bytes 123 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 9b 2p requeues 0
`,
		},
		{
			name:    "multi-queue health sums use AWK double arithmetic above 2^53",
			backend: "generic",
			raw: `qdisc mq 0: root
 Sent 100 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 9007199254740992, overlimits 1 requeues 0)
 backlog 9007199254740992b 9007199254740992p requeues 0
 maxpacket 1500 drop_overlimit 1 new_flow_count 1 ecn_mark 9007199254740992
qdisc fq_codel 20: parent :2 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 1, overlimits 1 requeues 0)
 backlog 1b 1p requeues 0
 maxpacket 1500 drop_overlimit 1 new_flow_count 1 ecn_mark 1
`,
		},
		{
			name:    "multi-queue sub-unit counters are summed before AWK rounding",
			backend: "generic",
			raw: `qdisc mq 0: root
 Sent 100 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 0.5, overlimits 0.5 requeues 0)
 backlog 0.5b 0.5p requeues 0
 maxpacket 1500 drop_overlimit 0.5 new_flow_count 0.5 ecn_mark 0.5
 new_flows_len 0.5 old_flows_len 0.5
qdisc fq_codel 20: parent :2 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 0.5, overlimits 0.5 requeues 0)
 backlog 0.5b 0.5p requeues 0
 maxpacket 1500 drop_overlimit 0.5 new_flow_count 0.5 ecn_mark 0.5
 new_flows_len 0.5 old_flows_len 0.5
`,
		},
		{
			name:    "CAKE mark subtotals use AWK double arithmetic above 2^53",
			backend: "generic",
			raw: `qdisc cake 8001: root bandwidth 10Mbit diffserv4
 Sent 100 bytes 10 pkt (dropped 1, overlimits 1 requeues 0)
 backlog 1b 1p requeues 0
 marks 9007199254740992 1
`,
		},
		{
			name:    "truncated Sent row still creates zero-valued shaper JSON",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 
`,
		},
		{
			name:    "missing dropped and overlimits operands coerce to AWK zero",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 100 bytes 10 pkt dropped overlimits
 backlog 1b 1p requeues 0
`,
		},
		{
			name:    "truncated maxpacket xstats fields coerce to AWK zero",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
 maxpacket drop_overlimit new_flow_count ecn_mark
`,
		},
		{
			name:    "last valid backlog row wins",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 3b 1p requeues 0
 backlog 7b 2p requeues 0
`,
		},
		{
			name:    "maxpacket rule next skips later new_flows_len action",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 3b 1p requeues 0
 maxpacket 1500 drop_overlimit 11 new_flow_count 12 ecn_mark 13 new_flows_len 99 old_flows_len 88
`,
		},
		{
			name:    "flows JSON uses BusyBox AWK signed int formatting",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 2147483648 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
 maxpacket 1500 drop_overlimit 1 new_flow_count 2 ecn_mark 3
`,
		},
		{
			name:    "negative flows header uses signed AWK int formatting",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows -5 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
 maxpacket 1500 drop_overlimit 1 new_flow_count 2 ecn_mark 3
`,
		},
		{
			name:    "fractional flows header truncates like AWK percent d",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 1.9 target 5ms
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
 maxpacket 1500 drop_overlimit 1 new_flow_count 2 ecn_mark 3
`,
		},
		{
			name:    "CAKE marks accept the AWK digit-prefix regex",
			backend: "generic",
			raw: `qdisc cake 8001: root bandwidth 10Mbit diffserv4
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
 marks 1e2 3
`,
		},
		{
			name:    "CAKE flow-list values use AWK arithmetic",
			backend: "generic",
			raw: `qdisc cake 8001: root bandwidth 10Mbit diffserv4
 Sent 100 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1.5Kb 2p requeues 0
 memory used: 1024b of 64Mb
 target 5ms 5ms
 sp_flows 1e2 0x20
 bk_flows 2e2 3e1
 max_len 0x5dc 1.5e3
 marks 1 2 3
`,
		},
	}

	fixtures = append(fixtures,
		tcDevStatsFixture{
			name:    "Sent and packet JSON use AWK double rounding above 2^53",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 9007199254740993 bytes 9007199254740995 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
`,
		},
		tcDevStatsFixture{
			name:    "NSS nsstbl Sent and packet JSON use AWK double rounding above 2^53",
			backend: "nss",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 9007199254740993 bytes 9007199254740995 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
`,
		},
		tcDevStatsFixture{
			name:    "multi-queue oversized health and xstats stay numeric in shaper JSON",
			backend: "generic",
			raw: `qdisc mq 0: root
 Sent 100 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 9000000000000000000, overlimits 9000000000000000000 requeues 0)
 backlog 9000000000000000000b 9000000000000000000p requeues 0
 maxpacket 18446744073709551615 drop_overlimit 9000000000000000000 new_flow_count 9000000000000000000 ecn_mark 9000000000000000000
 new_flows_len 9000000000000000000 old_flows_len 9000000000000000000
qdisc fq_codel 20: parent :2 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 9000000000000000000, overlimits 9000000000000000000 requeues 0)
 backlog 9000000000000000000b 9000000000000000000p requeues 0
 maxpacket 18446744073709551615 drop_overlimit 9000000000000000000 new_flow_count 9000000000000000000 ecn_mark 9000000000000000000
 new_flows_len 9000000000000000000 old_flows_len 9000000000000000000
`,
		},
		tcDevStatsFixture{
			name:    "single root health counters above uint64 remain in shaper JSON",
			backend: "generic",
			raw: `qdisc fq_codel 8001: root limit 10000p flows 100 target 5ms
 Sent 100 bytes 10 pkt (dropped 18446744073709551615, overlimits 18446744073709551615 requeues 0)
 backlog 18446744073709551615b 18446744073709551615p requeues 0
 maxpacket 18446744073709551615 drop_overlimit 18446744073709551615 new_flow_count 18446744073709551615 ecn_mark 18446744073709551615
 new_flows_len 18446744073709551615 old_flows_len 18446744073709551615
`,
		},
		tcDevStatsFixture{
			name:    "cake mq oversized child health and tin metrics remain in JSON",
			backend: "generic",
			raw: `qdisc cake_mq 0: root
 Sent 100 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)
qdisc cake 10: parent :1 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 9000000000000000000, overlimits 9000000000000000000 requeues 0)
 backlog 9000000000000000000b 9000000000000000000p requeues 0
 memory used: 1024b of 64Mb
 target 5ms 10ms
 sp_flows 9000000000000000000 9000000000000000000
 bk_flows 9000000000000000000 9000000000000000000
 max_len 9000000000000000000 9000000000000000000
 marks 9000000000000000000
qdisc cake 20: parent :2 limit 10000p flows 100 target 5ms
 Sent 50 bytes 5 pkt (dropped 9000000000000000000, overlimits 9000000000000000000 requeues 0)
 backlog 9000000000000000000b 9000000000000000000p requeues 0
 memory used: 1024b of 64Mb
 target 10ms 15ms
 sp_flows 9000000000000000000 9000000000000000000
 bk_flows 9000000000000000000 9000000000000000000
 max_len 9000000000000000000 9000000000000000000
 marks 9000000000000000000
`,
		},
	)

	// Generated cross-product: keep the differential surface broader than the
	// hand-written regression cases above. Each fixture executes the actual
	// tc_dev_stats() AWK function from trafficchart-common under BusyBox.
	// Values are intentionally chosen to exercise shell numeric coercion,
	// qdisc-family selection, queue aggregation, and cfg-rate fallback.
	rootKinds := []string{"fq_codel", "cake", "tbf", "htb", "pfifo_fast", "noqueue"}
	backends := []string{"generic", "nss"}
	cfgRates := []uint64{0, 999, 1000, 1500}
	counterTokens := []string{"0", "1", "0x1f", "1e3", "1.5e2"}
	backlogTokens := []string{"0b", "1b", "1.5Kb", "2Mb", "3Gb"}
	for ri, kind := range rootKinds {
		for bi, backend := range backends {
			for ci, cfg := range cfgRates {
				idx := ri*len(backends)*len(cfgRates) + bi*len(cfgRates) + ci
				bytesToken := counterTokens[idx%len(counterTokens)]
				packetToken := counterTokens[(idx+1)%len(counterTokens)]
				dropToken := counterTokens[(idx+2)%len(counterTokens)]
				overToken := counterTokens[(idx+3)%len(counterTokens)]
				backlogToken := backlogTokens[idx%len(backlogTokens)]
				var raw strings.Builder
				header := fmt.Sprintf("qdisc %s 8001: root target 5ms limit 10000p flows 1024", kind)
				switch idx % 3 {
				case 1:
					header += " bandwidth 7Mbit"
				case 2:
					header += " rate 2500Kbit"
				}
				raw.WriteString(header + "\n")
				fmt.Fprintf(&raw, " Sent %s bytes %s pkt (dropped %s, overlimits %s requeues 0)\n", bytesToken, packetToken, dropToken, overToken)
				fmt.Fprintf(&raw, " backlog %s 2p requeues 0\n", backlogToken)
				raw.WriteString(" maxpacket 1500 drop_overlimit 0x1f new_flow_count 1e2 ecn_mark 2e2\n")
				raw.WriteString(" new_flows_len 0x20 old_flows_len 1.5e2\n")
				raw.WriteString(" marks 1 2 3\n")
				if kind == "cake" {
					raw.WriteString(" memory used: 1024b of 64Mb\n target 5ms 5ms 10ms\n sp_flows 1e2 0x20\n bk_flows 2e2 3e1\n max_len 0x5dc 1.5e3\n")
				}
				if kind == "noqueue" {
					// The noqueue early-exit takes precedence over every stats row.
					raw.WriteString(" backlog 99b 99p requeues 0\n")
				}
				fixtures = append(fixtures, tcDevStatsFixture{
					name:    fmt.Sprintf("generated root=%s backend=%s cfg=%d", kind, backend, cfg),
					backend: backend, cfgKbit: cfg, raw: raw.String(),
				})
			}
		}
	}

	// Multi-queue cross-product: complete fq_codel sets, mixed mq leaves,
	// CAKE-MQ tins, mixed CAKE-MQ leaves, and NSS table/filter selection.
	for _, childKind := range []string{"fq_codel", "pfifo_fast", "cake"} {
		for _, withStats := range []bool{false, true} {
			var raw strings.Builder
			rootKind := "mq"
			if childKind == "cake" {
				rootKind = "cake_mq"
			}
			fmt.Fprintf(&raw, "qdisc %s 0: root\n Sent 900000 bytes 9000 pkt (dropped 0, overlimits 0 requeues 0)\n", rootKind)
			for queue := 0; queue < 2; queue++ {
				kind := childKind
				if childKind == "fq_codel" && queue == 1 && !withStats {
					kind = "pfifo_fast"
				}
				fmt.Fprintf(&raw, "qdisc %s %x: parent :%x limit 10000p flows 100 target 5ms\n", kind, 0x10+queue, queue+1)
				fmt.Fprintf(&raw, " Sent %d bytes %d pkt (dropped %d, overlimits %d requeues 0)\n backlog %db %dp requeues 0\n", 400000+queue*100000, 4000+queue*1000, 2+queue, 5+queue, 12+queue, 2+queue)
				if kind == "fq_codel" {
					if withStats {
						fmt.Fprintf(&raw, " maxpacket %d drop_overlimit %d new_flow_count %d ecn_mark %d\n new_flows_len %d old_flows_len %d\n", 1500+queue, 8+queue, 9+queue, 10+queue, 6+queue, 7+queue)
					}
				} else if kind == "cake" {
					fmt.Fprintf(&raw, " memory used: %db of 64Mb\n target 5ms 10ms\n sp_flows %d %d\n bk_flows %d %d\n max_len %d %d\n marks %d %d\n", 1024+queue, 3+queue, 5+queue, 1+queue, 2+queue, 1400+queue, 1500+queue, 1+queue, 2+queue)
				}
			}
			fixtures = append(fixtures, tcDevStatsFixture{
				name:    fmt.Sprintf("generated multi root=%s child=%s stats=%t", rootKind, childKind, withStats),
				backend: "generic", raw: raw.String(),
			})
		}
	}

	fixtures = append(fixtures, tcDevStatsFixture{
		name:    "generated mixed cake_mq invalidates whole-device health metrics",
		backend: "generic",
		raw: `qdisc cake_mq 0: root
 Sent 900000 bytes 9000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc cake 10: parent :1 bandwidth 5Mbit
 Sent 400000 bytes 4000 pkt (dropped 2, overlimits 5 requeues 0)
 backlog 12b 2p requeues 0
 marks 1 2
qdisc pfifo_fast 20: parent :2
 Sent 500000 bytes 5000 pkt (dropped 3, overlimits 6 requeues 0)
 backlog 20b 3p requeues 0
`,
	})

	nssCases := []struct {
		name string
		raw  string
	}{
		{
			name: "generated NSS table and filter complete stats",
			raw: `qdisc nsstbl 1: root rate 90Mbit limit 5000p flows 99 target 10ms
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
 maxpacket 1600 drop_overlimit 4 new_flow_count 5 ecn_mark 6
 new_flows_len 7 old_flows_len 8
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11
 new_flows_len 3 old_flows_len 4
`,
		},
		{
			name: "generated NSS filter absent xstats falls back to table xstats",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
 maxpacket 1600 drop_overlimit 4 new_flow_count 5 ecn_mark 6
 new_flows_len 7 old_flows_len 8
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
`,
		},
		{
			name: "generated NSS filter only has no shaper JSON",
			raw: `qdisc nssfq_codel 2: root limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11
 new_flows_len 3 old_flows_len 4
`,
		},
		{
			name: "generated NSS table without Sent row emits no shaper JSON",
			raw: `qdisc nsstbl 1: root rate 90Mbit limit 5000p flows 99 target 10ms
 backlog 8b 1p requeues 0
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
`,
		},
		{
			name: "generated NSS repeated tables use last table",
			raw: `qdisc nsstbl 1: root rate 10Mbit
 Sent 100 bytes 1 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 1b 1p requeues 0
qdisc nsstbl 2: root rate 90Mbit
 Sent 200 bytes 2 pkt (dropped 3, overlimits 4 requeues 0)
 backlog 2b 2p requeues 0
qdisc nssfq_codel 3: parent 2:1 limit 10000p flows 1024 target 5ms
 Sent 300 bytes 3 pkt (dropped 5, overlimits 6 requeues 0)
 backlog 3b 3p requeues 0
 maxpacket 1500 drop_overlimit 7 new_flow_count 8 ecn_mark 9
 new_flows_len 10 old_flows_len 11
`,
		},
		{
			name: "generated NSS includes unrelated qdisc in output but not backlog sum",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
qdisc pfifo_fast 2: parent 1:2
 Sent 500 bytes 5 pkt (dropped 20, overlimits 30 requeues 0)
 backlog 100b 10p requeues 0
qdisc nssfq_codel 3: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
`,
		},
		{
			name: "generated NSS qf stats fallback field-by-field to qt",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
 maxpacket 1600 drop_overlimit 41 new_flow_count 42 ecn_mark 43
 new_flows_len 44 old_flows_len 45
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 1500 ecn_mark 11
`,
		},
		{
			name: "generated NSS qf stats take precedence over qt per field",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
 maxpacket 1600 drop_overlimit 41 new_flow_count 42 ecn_mark 43
 new_flows_len 44 old_flows_len 45
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11
 new_flows_len 3 old_flows_len 4
`,
		},
		{
			name: "generated NSS qf oversized xstats remain present instead of falling back to qt",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
 maxpacket 1600 drop_overlimit 41 new_flow_count 42 ecn_mark 43
 new_flows_len 44 old_flows_len 45
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 18446744073709551615 drop_overlimit 18446744073709551615 new_flow_count 18446744073709551615 ecn_mark 18446744073709551615
 new_flows_len 18446744073709551615 old_flows_len 18446744073709551615
`,
		},
		{
			name: "generated NSS qf explicit zero wins while absent fields fall back independently",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
 maxpacket 1600 drop_overlimit 41 new_flow_count 42 ecn_mark 43
 new_flows_len 44 old_flows_len 45
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 0 drop_overlimit 0
`,
		},
		{
			name: "generated NSS last qf is selected even if an earlier filter has more xstats",
			raw: `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000 bytes 10 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 8b 1p requeues 0
 maxpacket 1600 drop_overlimit 41 new_flow_count 42 ecn_mark 43
 new_flows_len 44 old_flows_len 45
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 900 bytes 9 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 16b 2p requeues 0
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11
 new_flows_len 3 old_flows_len 4
qdisc nssfq_codel 3: parent 1:2 limit 20000p flows 2048 target 10ms
 Sent 800 bytes 8 pkt (dropped 13, overlimits 14 requeues 0)
 backlog 24b 3p requeues 0
`,
		},
	}
	for _, fixture := range nssCases {
		fixtures = append(fixtures, tcDevStatsFixture{name: fixture.name, backend: "nss", raw: fixture.raw})
	}

	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			if err := os.WriteFile(qdiscFile, []byte(fixture.raw), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(busybox, "sh", runner)
			cmd.Env = append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"TC_COMMON="+common,
				"TC_SYSNET="+sysnet,
				"QDISC_FIXTURE="+qdiscFile,
				"BACKEND_FIXTURE="+fixture.backend,
				"CFG_FIXTURE="+strconv.FormatUint(fixture.cfgKbit, 10),
			)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("shipped tc_dev_stats failed: %v\n%s", err, output)
			}
			fields := strings.Fields(string(output))
			if len(fields) != 6 {
				t.Fatalf("tc_dev_stats returned %d fields, want 6: %q", len(fields), output)
			}

			qs, rootPackets := parseTCQdiscs(fixture.raw, fixture.backend, fixture.cfgKbit)
			shape, drops, ecn, backlog, _, rootBytes := shapeDetails(qs, fixture.backend, fixture.cfgKbit)
			if rootBytes == nil && rootPackets != nil {
				t.Fatalf("root packet column must be unavailable when root bytes are unavailable: bytes=%v packets=%v", rootBytes, rootPackets)
			}
			wantBytes, wantPackets := "-", "-"
			if rootBytes != nil {
				wantBytes = strconv.FormatUint(*rootBytes, 10)
			}
			if wantBytes != "-" && rootPackets != nil {
				wantPackets = strconv.FormatUint(*rootPackets, 10)
			}
			counter := func(value any) string {
				if value == nil {
					return "-"
				}
				switch number := value.(type) {
				case json.Number:
					return number.String()
				case uint64:
					return strconv.FormatUint(number, 10)
				case int64:
					return strconv.FormatInt(number, 10)
				default:
					t.Fatalf("unexpected counter JSON type %T (%v)", value, value)
					return "-"
				}
			}
			counterField := func(key string, fallback *uint64) string {
				if value, ok := shape[key]; ok {
					return counter(value)
				}
				if fallback == nil {
					return "-"
				}
				return strconv.FormatUint(*fallback, 10)
			}
			if fields[0] != wantBytes || fields[1] != counterField("dropped", drops) || fields[2] != counterField("ecn", ecn) || fields[3] != counterField("backlog_b", backlog) || fields[5] != wantPackets {
				t.Fatalf("counter mismatch\n shell: %s %s %s %s %s\n    go: %s %s %s %s %s", fields[0], fields[1], fields[2], fields[3], fields[5], wantBytes, counterField("dropped", drops), counterField("ecn", ecn), counterField("backlog_b", backlog), wantPackets)
			}
			var shellShape, goShape any
			shellDecoder := json.NewDecoder(strings.NewReader(fields[4]))
			shellDecoder.UseNumber()
			if err := shellDecoder.Decode(&shellShape); err != nil {
				t.Fatalf("decode shell shaper JSON: %v (%q)", err, fields[4])
			}
			goJSON, err := json.Marshal(shape)
			if err != nil {
				t.Fatal(err)
			}
			goDecoder := json.NewDecoder(bytes.NewReader(goJSON))
			goDecoder.UseNumber()
			if err := goDecoder.Decode(&goShape); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(shellShape, goShape) {
				t.Fatalf("shaper JSON mismatch\n shell: %s\n    go: %s", fields[4], goJSON)
			}
		})
	}
}
