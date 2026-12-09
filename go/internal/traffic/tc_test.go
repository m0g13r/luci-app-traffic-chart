package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func ptr(n uint64) *uint64 { return &n }

func TestTCNSSAWKNumericPresenceSurvivesUint64Overflow(t *testing.T) {
	got := tcAWKJSONNumberFromFloat(math.Exp2(64))
	number, ok := got.(json.Number)
	if !ok || number.String() != "18446744073709551616" {
		t.Fatalf("AWK JSON numeric preservation: %#v", got)
	}
	wrapped := tcAWKShellCounterPtrFromFloat(math.Exp2(64))
	if wrapped == nil || *wrapped != 0 {
		t.Fatalf("BusyBox ash signed-64 wrap of 2^64: %#v", wrapped)
	}
	if got := tcAWKShellCounterPtrFromFloat(math.Exp2(63)); got == nil || *got != uint64(1)<<63 {
		t.Fatalf("negative signed-64 result must retain its two's-complement value: %#v", got)
	}
	if got := tcAWKShellCounterPtrFromFloat(-1); got != nil {
		t.Fatalf("negative tc_dev_stats token must be unavailable: %#v", got)
	}
}

func TestRateToKbit(t *testing.T) {
	cases := map[string]uint64{"100Mbit": 100000, "9500kbit": 9500, "1Gbit": 1000000, "800000bit": 800, "25mbps": 25000}
	for input, want := range cases {
		if got := rateToKbit(input); got != want {
			t.Errorf("rateToKbit(%q)=%d want %d", input, got, want)
		}
	}
}

func TestParseTCQdiscsSuppressesPacketsWhenRootBytesInvalid(t *testing.T) {
	fixture := `qdisc cake 8001: root bandwidth 10Mbit diffserv4
 Sent invalid bytes 123 pkt (dropped 3, overlimits 7 requeues 0)
 backlog 4096b 4p requeues 0
`
	qs, packets := parseTCQdiscs(fixture, "generic", 0)
	if len(qs) != 1 {
		t.Fatalf("got %d qdiscs", len(qs))
	}
	if qs[0].SentBytes != nil {
		t.Fatalf("invalid root bytes parsed as %d", *qs[0].SentBytes)
	}
	if packets != nil {
		t.Fatalf("root packets = %d, want unavailable when root bytes are invalid", *packets)
	}
}

func TestParseTCQdiscsCake(t *testing.T) {
	fixture := `qdisc cake 8001: root refcnt 2 bandwidth 100Mbit diffserv4 triple-isolate nat nowash ack-filter split-gso rtt 100ms noatm overhead 22
 Sent 123456 bytes 1000 pkt (dropped 3, overlimits 7 requeues 0)
 backlog 4096b 4p requeues 0
 memory used: 1024b of 64Mb
 tin 0
  sent 10000 bytes 100 pkt
  marks 1 2 3
 tin 1
  sent 20000 bytes 200 pkt
  marks 4 5 6
`
	qs, packets := parseTCQdiscs(fixture, "generic", 0)
	if len(qs) != 1 {
		t.Fatalf("got %d qdiscs", len(qs))
	}
	if qs[0].SentBytes == nil || *qs[0].SentBytes != 123456 {
		t.Fatalf("sent bytes: %#v", qs[0].SentBytes)
	}
	if packets == nil || *packets != 1000 {
		t.Fatalf("packets: %#v", packets)
	}
	if qs[0].ECN == nil || *qs[0].ECN != 21 {
		t.Fatalf("cake ECN marks: %#v", qs[0].ECN)
	}
	shape, dropped, ecn, backlog, backlogP, _ := shapeDetails(qs, "generic", 0)
	if dropped == nil || *dropped != 3 {
		t.Fatalf("drops: %#v", dropped)
	}
	if ecn == nil || *ecn != 21 {
		t.Fatalf("ECN: %#v", ecn)
	}
	if backlog == nil || *backlog != 4096 || backlogP == nil || *backlogP != 4 {
		t.Fatalf("backlog: %#v %#v", backlog, backlogP)
	}
	if shape["rate"] != "100Mbit" {
		t.Fatalf("shape rate: %#v", shape["rate"])
	}
}

func TestParseTCQdiscsMQFQCoDelAggregation(t *testing.T) {
	fixture := `qdisc mq 0: root
 Sent 900000 bytes 9000 pkt (dropped 0, overlimits 0 requeues 0)
qdisc fq_codel 10: parent :1 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb
 Sent 400000 bytes 4000 pkt (dropped 2, overlimits 5 requeues 0)
 backlog 12b 2p requeues 0
 maxpacket 1500 drop_overlimit 8 new_flow_count 9 ecn_mark 10
qdisc fq_codel 20: parent :2 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb
 Sent 500000 bytes 5000 pkt (dropped 3, overlimits 6 requeues 0)
 backlog 20b 3p requeues 0
 maxpacket 1600 drop_overlimit 11 new_flow_count 12 ecn_mark 13
`
	qs, packets := parseTCQdiscs(fixture, "generic", 0)
	if len(qs) != 3 {
		t.Fatalf("got %d qdiscs", len(qs))
	}
	if packets == nil || *packets != 9000 {
		t.Fatalf("root packets %#v", packets)
	}
	_, dropped, ecn, backlog, backlogP, _ := shapeDetails(qs, "generic", 0)
	if dropped == nil || *dropped != 5 {
		t.Fatalf("summed drops: %#v", dropped)
	}
	if ecn == nil || *ecn != 23 {
		t.Fatalf("summed ECN: %#v", ecn)
	}
	if backlog == nil || *backlog != 32 || backlogP == nil || *backlogP != 5 {
		t.Fatalf("summed backlog %#v/%#v", backlog, backlogP)
	}
}

func TestParseTCQdiscsNoqueueHasNoSyntheticMetrics(t *testing.T) {
	fixture := "qdisc noqueue 0: root refcnt 2\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\n"
	qs, _ := parseTCQdiscs(fixture, "generic", 0)
	shape, d, e, b, bp, _ := shapeDetails(qs, "generic", 0)
	if len(shape) != 0 || d != nil || e != nil || b != nil || bp != nil {
		t.Fatalf("noqueue fabricated stats: %#v %#v %#v %#v %#v", shape, d, e, b, bp)
	}
}

func TestParseDevlinkGenericNetlinkMessages(t *testing.T) {
	param := appendGenericAttribute(nil, devlinkAttrParamName, append([]byte("uplink"), 0))
	param = appendGenericAttribute(param, devlinkAttrParamType, []byte{3})
	value := appendGenericAttribute(nil, devlinkAttrParamValueData, append([]byte("eth0"), 0))
	value = appendGenericAttribute(value, devlinkAttrParamValueCmode, []byte{devlinkParamCmodeRuntime})
	param = appendGenericAttribute(param, devlinkAttrParamValue, value)
	payload := make([]byte, genlHeaderLen)
	payload[0] = devlinkCommandParamGet
	payload = appendGenericAttribute(payload, devlinkAttrBusName, append([]byte("pci"), 0))
	payload = appendGenericAttribute(payload, devlinkAttrDevName, append([]byte("0000:01:00.0"), 0))
	payload = appendGenericAttribute(payload, devlinkAttrParam, param)
	device, ok, err := parseDevlinkParameterMessage(payload)
	if err != nil || !ok {
		t.Fatalf("parse parameter message: device=%#v ok=%v err=%v", device, ok, err)
	}
	if device.ID != "pci/0000:01:00.0" || device.Values["uplink"] != "eth0" {
		t.Fatalf("decoded devlink parameters: %#v", device)
	}

	portPayload := make([]byte, genlHeaderLen)
	portPayload[0] = devlinkCommandPortGet
	portPayload = appendGenericAttribute(portPayload, devlinkAttrBusName, append([]byte("pci"), 0))
	portPayload = appendGenericAttribute(portPayload, devlinkAttrDevName, append([]byte("0000:01:00.0"), 0))
	portPayload = appendGenericAttribute(portPayload, devlinkAttrPortNetdevName, append([]byte("eth0"), 0))
	port, ok, err := parseDevlinkPortMessage(portPayload)
	if err != nil || !ok || port.DeviceID != device.ID || port.Netdev != "eth0" {
		t.Fatalf("decoded devlink port: %#v ok=%v err=%v", port, ok, err)
	}
	if got := decodeDevlinkValue([]byte{0x39, 0x30, 0, 0}, 2); got != "12345" {
		t.Fatalf("decoded numeric parameter=%q", got)
	}
}

func TestUpdateTCBuildsLinkRatesAndHistory(t *testing.T) {
	cfg := Config{Interval: 4 * time.Second, OutputDir: t.TempDir()}
	a := NewAggregator(cfg)
	f := TCFragment{TCDiag: "test fixture", Backend: "generic", WAN: []tcWANJSON{}, Shapers: []tcPerWANShaper{}, Shaper: TCFragmentShaper{RX: map[string]any{"sent": uint64(200)}, TX: map[string]any{"sent": uint64(300)}}}
	t0 := time.Unix(100, 0)
	a.UpdateTC(TCResult{SampledAt: t0, Fragment: f, RXBytes: ptr(1000), TXBytes: ptr(2000), RXDropped: ptr(5), RXECN: ptr(2), TXDropped: ptr(7), TXECN: ptr(3), RXBacklog: ptr(20), TXBacklog: ptr(30)})
	a.UpdateTC(TCResult{SampledAt: t0.Add(4 * time.Second), Fragment: f, RXBytes: ptr(5000), TXBytes: ptr(6000), RXDropped: ptr(9), RXECN: ptr(4), TXDropped: ptr(10), TXECN: ptr(9), RXBacklog: ptr(10), TXBacklog: ptr(40)})
	snap := a.BuildSnapshot(t0.Add(4*time.Second), 2*time.Millisecond)
	if snap.Rate.TC != 1 || snap.Rate.RX != 1000 || snap.Rate.TX != 1000 {
		t.Fatalf("rates: %#v", snap.Rate)
	}
	if snap.TCDiag != "test fixture" || snap.Backend != "generic" || snap.Shaper.RX["sent"] != uint64(200) {
		t.Fatalf("snapshot TC contract: %#v", snap)
	}
	if a.tcHistory.RX != [3]float64{4, 2, 20} || a.tcHistory.TX != [3]float64{3, 6, 40} {
		t.Fatalf("history shaper deltas: %#v", a.tcHistory)
	}
	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"tc_diag"`, `"backend"`, `"iface"`, `"shaper"`, `"sqm"`, `"wan"`, `"shapers"`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("snapshot missing %s", key)
		}
	}
}

func TestTCFragmentContract(t *testing.T) {
	f := TCFragment{Backend: "generic", WAN: []tcWANJSON{}, Shapers: []tcPerWANShaper{}, Shaper: TCFragmentShaper{RX: map[string]any{}, TX: map[string]any{}}}
	if err := ValidateTCFragment(f); err != nil {
		t.Fatal(err)
	}
}

func TestNSSShaperUsesFQCoDelDropAndECNWithoutDoubleCounting(t *testing.T) {
	fixture := `qdisc nsstbl 1: root rate 90Mbit
 Sent 1000000 bytes 10000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 10b 1p requeues 0
qdisc nssfq_codel 2: parent 1:1 limit 10000p flows 1024 target 5ms
 Sent 1000000 bytes 10000 pkt (dropped 7, overlimits 8 requeues 0)
 backlog 20b 2p requeues 0
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11 new_flows_len 3 old_flows_len 4
`
	qs, _ := parseTCQdiscs(fixture, "nss", 0)
	shape, dropped, ecn, backlog, backlogP, _ := shapeDetails(qs, "nss", 0)
	if got := shape["drop_overlimit"]; got != uint64(9) {
		t.Fatalf("NSS drop_overlimit should prefer fq_codel: %#v", got)
	}
	if dropped == nil || *dropped != 7 {
		t.Fatalf("NSS drops should prefer fq_codel: %#v", dropped)
	}
	if ecn == nil || *ecn != 11 {
		t.Fatalf("NSS ECN should come from fq_codel: %#v", ecn)
	}
	if backlog == nil || *backlog != 30 || backlogP == nil || *backlogP != 3 {
		t.Fatalf("NSS backlog should sum table and fq_codel: %#v %#v", backlog, backlogP)
	}
}

func TestTCCollectorProducesLuCIFragmentFromKernelFixtures(t *testing.T) {
	root := t.TempDir()
	sysnet := root + "/sys/class/net"
	for _, dev := range []string{"eth0.2", "ifb4eth0.2"} {
		stats := sysnet + "/" + dev + "/statistics"
		if err := os.MkdirAll(stats, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"rx_bytes": "111", "tx_bytes": "222", "rx_packets": "3", "tx_packets": "4"} {
			if err := os.WriteFile(stats+"/"+name, []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	qdiscFile := filepath.Join(root, "qdisc")
	qdiscFixture := `qdisc cake 8001: root dev eth0.2 bandwidth 10Mbit diffserv4
 Sent 200000 bytes 2000 pkt (dropped 4, overlimits 5 requeues 0)
 backlog 8b 1p requeues 0
 marks 1 2 3
qdisc ingress ffff: dev eth0.2 ingress
qdisc cake 8002: root dev ifb4eth0.2 bandwidth 50Mbit diffserv4
 Sent 100000 bytes 1000 pkt (dropped 2, overlimits 3 requeues 0)
 backlog 16b 2p requeues 0
 marks 4 5 6
`
	if err := os.WriteFile(qdiscFile, []byte(qdiscFixture), 0600); err != nil {
		t.Fatal(err)
	}
	filterFile := filepath.Join(root, "filters")
	if err := os.WriteFile(filterFile, []byte("filter protocol all pref 10 dev eth0.2 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0.2)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	classFile := filepath.Join(root, "classes")
	if err := os.WriteFile(classFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("TC_CLASS_FILE", classFile)
	route4 := filepath.Join(root, "routes4")
	route6 := filepath.Join(root, "routes6")
	if err := os.WriteFile(route4, []byte("default via 192.0.2.1 dev eth0.2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(route6, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", route4)
	t.Setenv("ROUTE6_FILE", route6)
	uciFile := root + "/trafficchart"
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\n\toption backend 'generic'\n"), 0600); err != nil {
		t.Fatal(err)
	}

	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	got := collector.Sample(time.Now())
	if got.RXBytes == nil || *got.RXBytes != 100000 {
		t.Fatalf("RX bytes %#v", got.RXBytes)
	}
	if got.TXBytes == nil || *got.TXBytes != 200000 {
		t.Fatalf("TX bytes %#v", got.TXBytes)
	}
	if got.RXDropped == nil || *got.RXDropped != 2 || got.TXDropped == nil || *got.TXDropped != 4 {
		t.Fatalf("drop counters RX/TX %#v %#v", got.RXDropped, got.TXDropped)
	}
	if got.RXECN == nil || *got.RXECN != 15 || got.TXECN == nil || *got.TXECN != 6 {
		t.Fatalf("ECN counters RX/TX %#v %#v", got.RXECN, got.TXECN)
	}
	if got.Fragment.Backend != "generic" || got.Fragment.Iface.Name != "eth0.2" {
		t.Fatalf("fragment: %#v", got.Fragment)
	}
	if got.Fragment.SQM.DownloadKbit != 50000 || got.Fragment.SQM.UploadKbit != 10000 {
		t.Fatalf("SQM rates: %#v", got.Fragment.SQM)
	}
	if got.Fragment.Shaper.RX["sent"] != uint64(100000) || got.Fragment.Shaper.TX["sent"] != uint64(200000) {
		t.Fatalf("shaper contract: %#v", got.Fragment.Shaper)
	}
	if err := ValidateTCFragment(got.Fragment); err != nil {
		t.Fatal(err)
	}
}

func TestShaperDropsSurviveMissingECNAndBacklogThroughHistoryRPC(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "ifb4eth0"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev, "statistics"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	qdiscFile := filepath.Join(root, "qdisc")
	filterFile := filepath.Join(root, "filters")
	classFile := filepath.Join(root, "classes")
	if err := os.WriteFile(filterFile, []byte("filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(classFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\n\toption backend 'generic'\n\toption wan_dev 'eth0'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("TC_CLASS_FILE", classFile)
	t.Setenv("TC_QDISC_FILE", qdiscFile)

	writeQdisc := func(uploadDrops, downloadDrops uint64) {
		t.Helper()
		fixture := fmt.Sprintf(`qdisc cake 8001: root dev eth0 bandwidth 10Mbit diffserv4
 Sent 1000 bytes 10 pkt (dropped %d, overlimits 0 requeues 0)
qdisc ingress ffff: dev eth0 ingress
qdisc cake 8002: root dev ifb4eth0 bandwidth 50Mbit diffserv4
 Sent 2000 bytes 20 pkt (dropped %d, overlimits 0 requeues 0)
`, uploadDrops, downloadDrops)
		if err := os.WriteFile(qdiscFile, []byte(fixture), 0600); err != nil {
			t.Fatal(err)
		}
	}
	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	a := NewAggregator(Config{OutputDir: root, Interval: time.Second, HistoryEvery: time.Second})
	t0 := time.Unix(1_800_000_000, 0)
	a.histStarted = t0
	a.histHour.started = t0
	a.histDay.started = t0
	writeQdisc(100, 200)
	first := collector.Sample(t0)
	if first.RXDropped == nil || *first.RXDropped != 200 || first.TXDropped == nil || *first.TXDropped != 100 {
		t.Fatalf("collector discarded known drops because ECN/backlog were absent: RX=%v TX=%v", first.RXDropped, first.TXDropped)
	}
	if first.RXECN != nil || first.RXBacklog != nil || first.TXECN != nil || first.TXBacklog != nil {
		t.Fatalf("fixture should have no ECN/backlog measurements: %#v", first)
	}
	a.UpdateTC(first)

	writeQdisc(113, 207)
	second := collector.Sample(t0.Add(time.Second))
	if second.RXDropped == nil || *second.RXDropped != 207 || second.TXDropped == nil || *second.TXDropped != 113 {
		t.Fatalf("second sample lost cumulative drops: RX=%v TX=%v", second.RXDropped, second.TXDropped)
	}
	a.UpdateTC(second)

	if got := a.tcHistory.RX[0]; got != 7 {
		t.Fatalf("download drop delta before close = %v, want 7", got)
	}
	if got := a.tcHistory.TX[0]; got != 13 {
		t.Fatalf("upload drop delta before close = %v, want 13", got)
	}
	closeAt := t0.Add(32 * time.Second)
	if err := a.writeHistoryDaySnapshot(closeAt, historyAWKTimestamp(closeAt)); err != nil {
		t.Fatalf("write open daily history snapshot: %v", err)
	}
	currentDaily, err := os.ReadFile(historyCurrentSnapshotPath(root, 2))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(currentDaily, []byte(`"sh":{"rx":[7,0,0],"tx":[13,0,0]}`)) {
		t.Fatalf("open daily snapshot omitted shaper drops: %s", currentDaily)
	}

	closeTier := func(tier int, h *historyAccumulator) {
		t.Helper()
		if err := a.writeHistoryAccumulatorAt(tier, h, closeAt, historyAWKTimestamp(closeAt)); err != nil {
			t.Fatalf("persist history tier %d: %v", tier, err)
		}
	}
	if err := a.writeHistoryTierAt(0, closeAt, historyAWKTimestamp(closeAt)); err != nil {
		t.Fatalf("persist 5-minute history bucket: %v", err)
	}
	closeTier(1, a.histHour)
	closeTier(2, a.histDay)

	for _, item := range []struct{ file, tier string }{
		{"history.json", "5m"}, {"history_1h.json", "1h"}, {"history_1d.json", "1d"},
	} {
		persisted, err := os.ReadFile(filepath.Join(root, item.file))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(persisted, []byte(`"sh":{"rx":[7,0,0],"tx":[13,0,0]}`)) {
			t.Fatalf("%s omitted shaper drops: %s", item.file, persisted)
		}
		var rpc bytes.Buffer
		request := rpcHistoryRequest{History: 1, Tier: item.tier, Dim: "a", N: json.RawMessage(`50`)}
		if err := rpcHistory(&rpc, root, request); err != nil {
			t.Fatalf("%s history RPC: %v", item.tier, err)
		}
		if !strings.Contains(rpc.String(), `"sh":{"rx":[7,0,0],"tx":[13,0,0]}`) {
			t.Fatalf("%s history RPC omitted shaper drops: %s", item.tier, rpc.String())
		}
	}
}

func TestTCCollectorDeduplicatesSharedNSSIngressAcrossWANs(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "eth1", "nssifb"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev, "statistics"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	qdiscFile := filepath.Join(root, "qdisc")
	fixture := `qdisc nsstbl 1: root dev eth0 rate 90Mbit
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
 maxpacket 1500 drop_overlimit 9 new_flow_count 10 ecn_mark 11 new_flows_len 3 old_flows_len 4
`
	if err := os.WriteFile(qdiscFile, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	filterFile := filepath.Join(root, "filters")
	classFile := filepath.Join(root, "classes")
	for _, path := range []string{filterFile, classFile} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("TC_CLASS_FILE", classFile)
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\n\toption backend 'nss'\n\toption wan_dev 'eth0 eth1'\n"), 0600); err != nil {
		t.Fatal(err)
	}

	got := (&TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}).Sample(time.Now())
	if got.RXBytes == nil || *got.RXBytes != 3000 {
		t.Fatalf("shared nssifb RX bytes must be counted once, got %#v", got.RXBytes)
	}
	if got.TXBytes == nil || *got.TXBytes != 3000 {
		t.Fatalf("WAN TX bytes must be summed, got %#v", got.TXBytes)
	}
	if got.RXPackets == nil || *got.RXPackets != 30 || got.TXPackets == nil || *got.TXPackets != 30 {
		t.Fatalf("packet totals RX/TX = %#v/%#v", got.RXPackets, got.TXPackets)
	}
	if got.RXDropped == nil || *got.RXDropped != 7 || got.RXECN == nil || *got.RXECN != 11 || got.RXBacklog == nil || *got.RXBacklog != 24 {
		t.Fatalf("NSS RX health should use shared fq_codel + table backlog once: drop=%#v ECN=%#v backlog=%#v", got.RXDropped, got.RXECN, got.RXBacklog)
	}
	if got.Fragment.SQM.UploadKbit != 170000 || got.Fragment.SQM.DownloadKbit != 100000 {
		t.Fatalf("shared NSS ingress rate must be counted once in FOUND_DOWNLOAD totals: %#v", got.Fragment.SQM)
	}
	if len(got.Fragment.WAN) != 2 || got.Fragment.WAN[0].RXBytes != nil || got.Fragment.WAN[1].RXBytes != nil ||
		got.Fragment.WAN[0].DownloadKbit != 0 || got.Fragment.WAN[1].DownloadKbit != 0 {
		t.Fatalf("shared NSS ingress must not be attributed to each WAN: %#v", got.Fragment.WAN)
	}
	if got.Fragment.WAN[0].TXBytes == nil || *got.Fragment.WAN[0].TXBytes != 1000 || got.Fragment.WAN[1].TXBytes == nil || *got.Fragment.WAN[1].TXBytes != 2000 {
		t.Fatalf("per-WAN TX attribution: %#v", got.Fragment.WAN)
	}
	for i, shaper := range got.Fragment.Shapers {
		if len(shaper.RX) != 0 {
			t.Errorf("NSS per-WAN RX shaper %d must be {}, got %#v", i, shaper.RX)
		}
	}
	if !strings.Contains(got.Fragment.Iface.RXSource, "nssifb (tc qdisc, hw stats)") {
		t.Fatalf("shared NSS RX source: %q", got.Fragment.Iface.RXSource)
	}
}

func TestTCCollectorOmitsSourcesWhenNoCounterIsAvailable(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	if err := os.MkdirAll(filepath.Join(sysnet, "eth0"), 0700); err != nil {
		t.Fatal(err)
	}
	qdiscFile := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdiscFile, []byte("qdisc noqueue 0: root dev eth0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	filterFile := filepath.Join(root, "filters")
	classFile := filepath.Join(root, "classes")
	for _, path := range []string{filterFile, classFile} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("TC_CLASS_FILE", classFile)
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\n\toption backend 'generic'\n\toption wan_dev 'eth0'\n"), 0600); err != nil {
		t.Fatal(err)
	}

	got := (&TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}).Sample(time.Now())
	if got.Fragment.Iface.RXSource != "" || got.Fragment.Iface.TXSource != "" {
		t.Fatalf("sources must not claim devices with unavailable counters: RX=%q TX=%q", got.Fragment.Iface.RXSource, got.Fragment.Iface.TXSource)
	}
	if got.Fragment.Iface.RXBytes == nil || *got.Fragment.Iface.RXBytes != 0 || got.Fragment.Iface.TXBytes == nil || *got.Fragment.Iface.TXBytes != 0 {
		t.Fatalf("unavailable iface byte counters must serialize as zero: %#v", got.Fragment.Iface)
	}
}

func TestDevlinkUnboundPairOnlyMatchesSingleWAN(t *testing.T) {
	resolve := func(name string) string {
		if name == "pppoe-wan" {
			return "eth0"
		}
		return ""
	}
	if !devlinkRowMatchesWAN("-", "eth0", 1, 1, resolve) {
		t.Fatal("single unbound devlink pair should match a single WAN")
	}
	if devlinkRowMatchesWAN("-", "eth0", 1, 2, resolve) {
		t.Fatal("unbound devlink pair must not be assigned in multi-WAN setup")
	}
	if !devlinkRowMatchesWAN("pppoe-wan", "eth0", 2, 2, resolve) {
		t.Fatal("explicit logical uplink should resolve to physical WAN")
	}
	if devlinkRowMatchesWAN("wan2", "eth0", 2, 2, resolve) {
		t.Fatal("unrelated uplink must not match WAN")
	}
}

func TestFallbackIFBIsNeverGuessedAcrossMultipleWANs(t *testing.T) {
	root := t.TempDir()
	sysnet := root + "/sys/class/net"
	for _, dev := range []string{"eth0", "ifb0"} {
		if err := os.MkdirAll(sysnet+"/"+dev+"/statistics", 0700); err != nil {
			t.Fatal(err)
		}
	}
	c := &TCCollector{SysNet: sysnet}
	// tc_find_ifb selects by device existence, even when the candidate has
	// no configured rate. tc_resolve applies the active-rate check later.
	t.Setenv("TC_QDISC_FILE", filepath.Join(root, "qdisc"))
	if err := os.WriteFile(filepath.Join(root, "qdisc"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := c.findFallbackIFB("eth0", 2); got != "" {
		t.Fatalf("guessed IFB for multi-WAN: %q", got)
	}
	if got := c.findFallbackIFB("eth0", 1); got != "ifb0" {
		t.Fatalf("single-WAN fallback = %q, want ifb0", got)
	}
}

func TestFallbackIFBDiscoversSysClassNetSymlinks(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	targets := filepath.Join(root, "sys/devices/virtual/net")
	if err := os.MkdirAll(sysnet, 0700); err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{"eth0", "ifb-custom"} {
		target := filepath.Join(targets, dev)
		if err := os.MkdirAll(filepath.Join(target, "statistics"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(sysnet, dev)); err != nil {
			t.Fatal(err)
		}
	}
	c := &TCCollector{SysNet: sysnet}
	if got := c.listDevices(); !reflect.DeepEqual(got, []string{"eth0", "ifb-custom"}) {
		t.Fatalf("listDevices() = %#v, want both symlink-backed interfaces", got)
	}
	if got := c.findFallbackIFB("eth0", 1); got != "ifb-custom" {
		t.Fatalf("single-WAN IFB fallback = %q, want ifb-custom", got)
	}
}

func TestTCResolutionCacheInvalidatesImmediatelyOnDefaultWANFailover(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for i, dev := range []string{"eth0", "eth1"} {
		base := filepath.Join(sysnet, dev)
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{
			"ifindex": strconv.Itoa(i + 2), "address": "02:00:00:00:00:0" + strconv.Itoa(i+1),
			"operstate": "up", "carrier": "1",
		} {
			if err := os.WriteFile(filepath.Join(base, name), []byte(value+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	routeFile := filepath.Join(root, "routes")
	if err := os.WriteFile(routeFile, []byte("default via 192.0.2.1 dev eth0 metric 10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	route6File := filepath.Join(root, "routes6")
	if err := os.WriteFile(route6File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", routeFile)
	t.Setenv("ROUTE6_FILE", route6File)
	// Keep discovery deterministic: this fixture exercises only the default
	// route path, with no qdisc/class redirect or runtime ubus WAN available.
	qdiscFile := filepath.Join(root, "qdisc")
	classFile := filepath.Join(root, "classes")
	filterFile := filepath.Join(root, "filters")
	for _, path := range []string{qdiscFile, classFile, filterFile} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	t.Setenv("TC_CLASS_FILE", classFile)
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("UBUS_SOCKET", filepath.Join(root, "missing-ubus.sock"))
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\noption backend 'generic'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}

	t0 := time.Unix(1_800_100_000, 0)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].Iface != "eth0" {
		t.Fatalf("initial WAN resolution=%#v, want eth0", first.WANs)
	}
	if first.TopologyID == "" {
		t.Fatal("initial topology identity is empty")
	}
	if !first.Fallback || first.Diag != "no shaper found - using raw counters of eth0 (no configured rate)" {
		t.Fatalf("default-route fallback state = fallback:%v diag:%q", first.Fallback, first.Diag)
	}
	if err := os.WriteFile(routeFile, []byte("default via 198.51.100.1 dev eth1 metric 5\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// The normal resolver TTL is 60 seconds. A route change must bypass it
	// immediately so the next TC sample is not read from the old WAN.
	second := collector.resolve(t0.Add(4 * time.Second))
	if len(second.WANs) != 1 || second.WANs[0].Iface != "eth1" {
		t.Fatalf("WAN resolution after failover=%#v, want eth1", second.WANs)
	}
	if second.TopologyID == first.TopologyID {
		t.Fatal("WAN failover did not change topology identity")
	}
	if !second.Fallback || second.Diag != "no shaper found - using raw counters of eth1 (no configured rate)" {
		t.Fatalf("post-failover fallback state = fallback:%v diag:%q", second.Fallback, second.Diag)
	}
}

func TestTCResolutionCacheWaitsForTTLOnAddressAndIfindexChanges(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	dev := filepath.Join(sysnet, "pppoe-wan")
	if err := os.MkdirAll(dev, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dev, name), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ifindex", "17")
	write("address", "02:00:00:00:00:17")
	write("operstate", "up")
	write("carrier", "1")
	addrFile := filepath.Join(root, "addr")
	if err := os.WriteFile(addrFile, []byte("2: pppoe-wan inet 203.0.113.2/32 scope global pppoe-wan valid_lft 3599sec preferred_lft 3599sec\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADDR_FILE", addrFile)
	route4File := filepath.Join(root, "routes4")
	route6File := filepath.Join(root, "routes6")
	if err := os.WriteFile(route4File, []byte("default dev pppoe-wan\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(route6File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", route4File)
	t.Setenv("ROUTE6_FILE", route6File)
	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: filepath.Join(root, "missing-uci")}
	t0 := time.Unix(1_800_100_100, 0)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].Iface != "pppoe-wan" {
		t.Fatalf("initial WAN resolution=%#v", first.WANs)
	}

	// The original cache checks device existence, not address or ifindex
	// fingerprints. Both changes therefore remain invisible until the raw-RX
	// cache's 10-second TTL expires.
	if err := os.WriteFile(addrFile, []byte("2: pppoe-wan inet 203.0.113.3/32 scope global pppoe-wan valid_lft 3595sec preferred_lft 3595sec\n"), 0600); err != nil {
		t.Fatal(err)
	}
	write("ifindex", "29")
	second := collector.resolve(t0.Add(4 * time.Second))
	if second.TopologyID != first.TopologyID || !second.CacheAt.Equal(first.CacheAt) {
		t.Fatalf("address/ifindex changes bypassed AWK cache TTL: first=%#v second=%#v", first, second)
	}

	third := collector.resolve(t0.Add(10 * time.Second))
	if third.TopologyID == first.TopologyID || !third.CacheAt.After(first.CacheAt) {
		t.Fatalf("expired raw-RX cache was not rebuilt: first=%#v third=%#v", first, third)
	}
}

func TestTCResolutionCacheKeepsQdiscAndRedirectChangesUntilTTL(t *testing.T) {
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
	qdiscFile := filepath.Join(root, "qdisc")
	filterFile := filepath.Join(root, "filters")
	writeQdisc := func(text string) {
		t.Helper()
		if err := os.WriteFile(qdiscFile, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeFilter := func(dev string) {
		t.Helper()
		text := "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device " + dev + ")\n"
		if err := os.WriteFile(filterFile, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeQdisc("qdisc cake 8001: root dev eth0 bandwidth 10Mbit\nqdisc ingress ffff: dev eth0 ingress\nqdisc cake 8002: root dev ifb4eth0 bandwidth 20Mbit\n")
	writeFilter("ifb4eth0")
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes"))
	if err := os.WriteFile(filepath.Join(root, "classes"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	route4File, route6File := filepath.Join(root, "routes4"), filepath.Join(root, "routes6")
	if err := os.WriteFile(route4File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(route6File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", route4File)
	t.Setenv("ROUTE6_FILE", route6File)

	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	t0 := time.Unix(1_800_200_000, 0)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].RXRaw || first.WANs[0].RXDev != "ifb4eth0" {
		t.Fatalf("initial shaped resolution=%#v", first.WANs)
	}

	// A newly installed IFB and redirect become visible to AWK only after its
	// 60-second shaped-device TTL; the old device still exists, so cache hit is
	// intentional even though current qdisc/filter state has changed.
	writeQdisc("qdisc cake 8001: root dev eth0 bandwidth 10Mbit\nqdisc ingress ffff: dev eth0 ingress\nqdisc cake 8003: root dev ifb4eth1 bandwidth 40Mbit\n")
	writeFilter("ifb4eth1")
	second := collector.resolve(t0.Add(4 * time.Second))
	if len(second.WANs) != 1 || second.WANs[0].RXDev != "ifb4eth0" || second.TopologyID != first.TopologyID || !second.CacheAt.Equal(first.CacheAt) {
		t.Fatalf("qdisc/filter change bypassed AWK 60-second cache: first=%#v second=%#v", first, second)
	}

	third := collector.resolve(t0.Add(60 * time.Second))
	if len(third.WANs) != 1 || third.WANs[0].RXDev != "ifb4eth1" || third.CacheAt.Equal(first.CacheAt) {
		t.Fatalf("expired shaped cache did not adopt new IFB: %#v", third.WANs)
	}
}

func TestResolutionCacheTTLHonorsShellOverrideAndFallbackPrecedence(t *testing.T) {
	tests := []struct {
		name string
		env  string
		wan  []tcWAN
		want time.Duration
	}{
		{name: "empty uses shell default", env: "", wan: []tcWAN{{Iface: "eth0"}}, want: 60 * time.Second},
		{name: "custom shaped TTL", env: "7", wan: []tcWAN{{Iface: "eth0"}}, want: 7 * time.Second},
		{name: "shell numeric whitespace", env: " 5 \t", wan: []tcWAN{{Iface: "eth0"}}, want: 5 * time.Second},
		{name: "unicode whitespace is not shell numeric whitespace", env: "\u00a05", wan: []tcWAN{{Iface: "eth0"}}, want: 0},
		{name: "zero disables cache", env: "0", wan: []tcWAN{{Iface: "eth0"}}, want: 0},
		{name: "negative disables cache", env: "-1", wan: []tcWAN{{Iface: "eth0"}}, want: -time.Second},
		{name: "invalid value becomes cache miss", env: "invalid", wan: []tcWAN{{Iface: "eth0"}}, want: 0},
		{name: "raw fallback overrides custom TTL", env: "2", wan: []tcWAN{{Iface: "eth0", RXRaw: true}}, want: 10 * time.Second},
		{name: "unresolved overrides custom TTL", env: "2", wan: nil, want: 5 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TC_CACHE_TTL", tt.env)
			got := resolutionCacheTTL(tcResolution{WANs: tt.wan})
			if got != tt.want {
				t.Fatalf("resolutionCacheTTL() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestTCResolutionCacheHonorsCustomTC_CACHE_TTL(t *testing.T) {
	t.Setenv("TC_CACHE_TTL", "2")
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
	filterFile := filepath.Join(root, "filters")
	writeQdisc := func(text string) {
		t.Helper()
		if err := os.WriteFile(qdiscFile, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeFilter := func(dev string) {
		t.Helper()
		text := "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device " + dev + ")\n"
		if err := os.WriteFile(filterFile, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeQdisc("qdisc cake 8001: root dev eth0 bandwidth 10Mbit\nqdisc ingress ffff: dev eth0 ingress\nqdisc cake 8002: root dev ifb4eth0 bandwidth 20Mbit\n")
	writeFilter("ifb4eth0")
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes"))
	if err := os.WriteFile(filepath.Join(root, "classes"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	route4File, route6File := filepath.Join(root, "routes4"), filepath.Join(root, "routes6")
	if err := os.WriteFile(route4File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(route6File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", route4File)
	t.Setenv("ROUTE6_FILE", route6File)

	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	t0 := time.Unix(1_800_200_000, 0)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].RXRaw || first.WANs[0].RXDev != "ifb4eth0" {
		t.Fatalf("initial shaped resolution = %#v", first.WANs)
	}

	writeQdisc("qdisc cake 8001: root dev eth0 bandwidth 10Mbit\nqdisc ingress ffff: dev eth0 ingress\nqdisc cake 8003: root dev ifb4eth1 bandwidth 40Mbit\n")
	writeFilter("ifb4eth1")
	beforeExpiry := collector.resolve(t0.Add(time.Second))
	if len(beforeExpiry.WANs) != 1 || beforeExpiry.WANs[0].RXDev != "ifb4eth0" || !beforeExpiry.CacheAt.Equal(first.CacheAt) {
		t.Fatalf("custom 2-second TTL expired early: first=%#v second=%#v", first.WANs, beforeExpiry.WANs)
	}
	afterExpiry := collector.resolve(t0.Add(2 * time.Second))
	if len(afterExpiry.WANs) != 1 || afterExpiry.WANs[0].RXDev != "ifb4eth1" || !afterExpiry.CacheAt.After(first.CacheAt) {
		t.Fatalf("custom 2-second TTL was ignored: first=%#v after=%#v", first.WANs, afterExpiry.WANs)
	}
}

func TestTCResolutionCacheInvalidatesWhenConfigFileIsNewer(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "eth1"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev), 0700); err != nil {
			t.Fatal(err)
		}
	}
	uciFile := filepath.Join(root, "trafficchart")
	writeConfig := func(wan string) {
		t.Helper()
		text := "config trafficchart 'global'\noption backend 'generic'\noption wan_dev '" + wan + "'\n"
		if err := os.WriteFile(uciFile, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("eth0")
	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	t0 := time.Now().Add(2 * time.Second)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].Iface != "eth0" {
		t.Fatalf("initial configured WAN=%#v", first.WANs)
	}

	writeConfig("eth1")
	newer := t0.Add(time.Second)
	if err := os.Chtimes(uciFile, newer, newer); err != nil {
		t.Fatal(err)
	}
	second := collector.resolve(t0.Add(4 * time.Second))
	if len(second.WANs) != 1 || second.WANs[0].Iface != "eth1" || !second.CacheAt.After(first.CacheAt) {
		t.Fatalf("newer config file did not invalidate resolver cache: first=%#v second=%#v", first.WANs, second.WANs)
	}
}

func TestStableIPAddressOutputIgnoresOnlyLifetimeCountdowns(t *testing.T) {
	before := []byte("2: pppoe-wan inet 203.0.113.2 peer 203.0.113.1/32 scope global pppoe-wan\n   valid_lft 3599sec preferred_lft 3599sec\n")
	after := []byte("2: pppoe-wan inet 203.0.113.2 peer 203.0.113.1/32 scope global pppoe-wan\n   valid_lft 3595sec preferred_lft 3595sec\n")
	if gotA, gotB := string(stableIPAddressOutput(before)), string(stableIPAddressOutput(after)); gotA != gotB {
		t.Fatalf("address lifetime countdown changed stable identity: before=%q after=%q", gotA, gotB)
	}
	changed := []byte("2: pppoe-wan inet 203.0.113.9/32 scope global pppoe-wan valid_lft 3599sec preferred_lft 3599sec\n")
	if string(stableIPAddressOutput(before)) == string(stableIPAddressOutput(changed)) {
		t.Fatal("actual address change was stripped from stable identity")
	}
}

func TestStableTopologyOutputUsesAWKWhitespace(t *testing.T) {
	// BusyBox awk's default FS separates on ASCII space/tab only. Unicode
	// whitespace remains part of a field; strings.Fields would split it.
	route := []byte("default\u00a0via 192.0.2.1 dev eth0 metric 10 expires 120sec pref medium\n")
	wantRoute := "default\u00a0via 192.0.2.1 dev eth0 metric 10 pref medium"
	if got := string(stableRouteOutput(route)); got != wantRoute {
		t.Fatalf("stableRouteOutput()=%q, want %q", got, wantRoute)
	}

	address := []byte("2: pppoe-wan\u0085alias inet 203.0.113.2/32 scope global valid_lft 3599sec preferred_lft 3599sec\n")
	device := "pppoe-wan\u0085alias"
	got := string(stableIPAddressOutputForDevices(address, map[string]struct{}{device: {}}))
	want := "2: pppoe-wan\u0085alias inet 203.0.113.2/32 scope global"
	if got != want {
		t.Fatalf("stableIPAddressOutputForDevices()=%q, want %q", got, want)
	}
	if got := string(stableIPAddressOutputForDevices(address, map[string]struct{}{"pppoe-wan": {}})); got != "" {
		t.Fatalf("Unicode whitespace split device token: got %q, want no matching row", got)
	}
}

func TestStableRouteOutputIgnoresRAExpiryCountdown(t *testing.T) {
	before := []byte("default via fe80::1 dev pppoe-wan proto ra metric 512 expires 1799sec pref medium\n")
	after := []byte("default via fe80::1 dev pppoe-wan proto ra metric 512 expires 1759sec pref medium\n")
	if gotA, gotB := string(stableRouteOutput(before)), string(stableRouteOutput(after)); gotA != gotB {
		t.Fatalf("RA expiry countdown changed stable route: before=%q after=%q", gotA, gotB)
	}
	changed := []byte("default via fe80::2 dev pppoe-wan proto ra metric 512 expires 1799sec pref medium\n")
	if string(stableRouteOutput(before)) == string(stableRouteOutput(changed)) {
		t.Fatal("gateway change was removed from stable route identity")
	}
}

func TestTCResolutionCacheIgnoresStaticLogicalWANDeviceChanges(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for i, dev := range []string{"eth0", "eth1"} {
		base := filepath.Join(sysnet, dev)
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"ifindex": strconv.Itoa(i + 2), "address": "02:00:00:00:01:0" + strconv.Itoa(i+1), "operstate": "up", "carrier": "1"} {
			if err := os.WriteFile(filepath.Join(base, name), []byte(value+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	route4File, route6File := filepath.Join(root, "routes4"), filepath.Join(root, "routes6")
	if err := os.WriteFile(route4File, []byte("default dev eth0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(route6File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", route4File)
	t.Setenv("ROUTE6_FILE", route6File)
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\noption backend 'generic'\noption wan_dev 'wan'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	networkFile := filepath.Join(root, "network")
	writeNetwork := func(device string) {
		t.Helper()
		data := "config interface 'wan'\noption proto 'dhcp'\noption device '" + device + "'\n"
		if err := os.WriteFile(networkFile, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeNetwork("eth0")
	collector := &TCCollector{SysNet: sysnet, NetworkFile: networkFile, UCIFile: uciFile}
	t0 := time.Unix(1_800_100_300, 0)
	first := collector.resolve(t0)
	if len(first.WANs) != 1 || first.WANs[0].Iface != "eth0" {
		t.Fatalf("initial logical WAN resolution=%#v", first.WANs)
	}
	writeNetwork("eth1")
	second := collector.resolve(t0.Add(4 * time.Second))
	if len(second.WANs) != 1 || second.WANs[0].Iface != "eth0" {
		t.Fatalf("static UCI network.device must not override the live WAN resolution: %#v", second.WANs)
	}
	if second.TopologyID != first.TopologyID {
		t.Fatal("static-only network.device change unexpectedly changed runtime topology identity")
	}
}

func TestTopologyFingerprintTracksOnlyResolvedDeviceQdiscs(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for i, dev := range []string{"eth0", "br-lan"} {
		base := filepath.Join(sysnet, dev)
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{
			"ifindex": strconv.Itoa(i + 2), "address": "02:00:00:00:02:0" + strconv.Itoa(i+1),
			"operstate": "up", "carrier": "1",
		} {
			if err := os.WriteFile(filepath.Join(base, name), []byte(value+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}

	qdiscFile := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdiscFile, []byte("qdisc cake 8001: root bandwidth 100Mbit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(qdiscFile, []byte("qdisc cake 8001: root dev eth0 bandwidth 100Mbit\nqdisc fq_codel 0: root dev br-lan\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	classFile := filepath.Join(root, "classes")
	filterFile := filepath.Join(root, "filters")
	if err := os.WriteFile(classFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filterFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CLASS_FILE", classFile)
	t.Setenv("TC_FILTER_FILE", filterFile)

	route4File := filepath.Join(root, "routes4")
	route6File := filepath.Join(root, "routes6")
	if err := os.WriteFile(route4File, []byte("default dev eth0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(route6File, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", route4File)
	t.Setenv("ROUTE6_FILE", route6File)
	collector := &TCCollector{
		SysNet: sysnet, NetworkFile: filepath.Join(root, "network"),
		UCIFile: filepath.Join(root, "missing-uci"),
	}
	r := tcResolution{Backend: "generic", WANs: []tcWAN{{Iface: "eth0", TXDev: "eth0", RXDev: "eth0"}}}
	first := collector.topologyFingerprint(r)
	if err := os.WriteFile(qdiscFile, []byte("qdisc cake 8001: root dev eth0 bandwidth 200Mbit\nqdisc fq_codel 0: root dev br-lan\n"), 0600); err != nil {
		t.Fatal(err)
	}
	second := collector.topologyFingerprint(r)
	if first == second {
		t.Fatal("WAN qdisc change did not alter topology fingerprint")
	}

}

func TestTCResolveConfiguredWANHasPriorityOverOtherShapedInterfaces(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "ifb4eth0", "eth1", "ifb4eth1"} {
		stats := filepath.Join(sysnet, dev, "statistics")
		if err := os.MkdirAll(stats, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"rx_bytes": "0", "tx_bytes": "0", "rx_packets": "0", "tx_packets": "0"} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	qdisc := `qdisc cake 8001: root dev eth0 bandwidth 10Mbit
qdisc ingress ffff: dev eth0 ingress
qdisc cake 8002: root dev ifb4eth0 bandwidth 20Mbit
qdisc cake 8003: root dev eth1 bandwidth 30Mbit
qdisc ingress fffe: dev eth1 ingress
qdisc cake 8004: root dev ifb4eth1 bandwidth 40Mbit
`
	qdiscFile := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdiscFile, []byte(qdisc), 0600); err != nil {
		t.Fatal(err)
	}
	filterFile := filepath.Join(root, "filters")
	filters := "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n" +
		"filter protocol all pref 10 dev eth1 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth1)\n"
	if err := os.WriteFile(filterFile, []byte(filters), 0600); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"classes": nil, "routes4": nil, "routes6": nil} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	t.Setenv("TC_FILTER_FILE", filterFile)
	t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes"))
	t.Setenv("ROUTE4_FILE", filepath.Join(root, "routes4"))
	t.Setenv("ROUTE6_FILE", filepath.Join(root, "routes6"))
	uciFile := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uciFile, []byte("config trafficchart 'global'\noption backend 'generic'\noption wan_dev 'eth0'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	collector := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uciFile}
	got := collector.resolve(time.Unix(1_800_300_000, 0))
	if len(got.WANs) != 1 || got.WANs[0].Iface != "eth0" {
		t.Fatalf("explicit wan_dev must take precedence over unrelated shaped interfaces: %#v", got.WANs)
	}
}

// tc_resolve iterates `for w in $cfg`: only space/tab/newline split words, so
// "eth1,eth0" is one unusable word and resolution falls through to the shaped
// device (eth0) instead of picking the unshaped eth1 first.
func TestTCResolveWANDevUsesShellWordSplitting(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "ifb4eth0", "eth1"} {
		stats := filepath.Join(sysnet, dev, "statistics")
		if err := os.MkdirAll(stats, 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"rx_bytes", "tx_bytes", "rx_packets", "tx_packets"} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte("0"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write := func(name, data string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("TC_QDISC_FILE", write("qdisc", "qdisc cake 8001: root dev eth0 bandwidth 10Mbit\nqdisc ingress ffff: dev eth0 ingress\nqdisc cake 8002: root dev ifb4eth0 bandwidth 20Mbit\n"))
	t.Setenv("TC_FILTER_FILE", write("filters", "filter protocol all pref 10 dev eth0 ingress u32 action order 1: mirred (Egress Redirect to device ifb4eth0)\n"))
	t.Setenv("TC_CLASS_FILE", write("classes", ""))
	t.Setenv("ROUTE4_FILE", write("routes4", ""))
	t.Setenv("ROUTE6_FILE", write("routes6", ""))
	for name, tc := range map[string]struct {
		value string
		want  []string
	}{
		"comma-is-not-a-separator": {"eth1,eth0", []string{"eth0"}},
		"semicolon":                {"eth1;eth0", []string{"eth0"}},
		"space":                    {"eth1 eth0", []string{"eth1", "eth0"}},
		"tab":                      {"eth1\teth0", []string{"eth1", "eth0"}},
	} {
		tc := tc
		t.Run(name, func(t *testing.T) {
			uci := write("trafficchart", "config trafficchart 'global'\noption backend 'generic'\noption wan_dev '"+tc.value+"'\n")
			c := &TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uci}
			got := c.resolve(time.Unix(1_800_300_000, 0))
			var ifaces []string
			for _, w := range got.WANs {
				ifaces = append(ifaces, w.Iface)
			}
			if !reflect.DeepEqual(ifaces, tc.want) {
				t.Fatalf("wan_dev %q resolved %v, want %v", tc.value, ifaces, tc.want)
			}
		})
	}
}

func TestFindRedirectUsesIngressOnlyAndRequiresActiveRate(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "ifb0", "ifb1"} {
		if err := os.MkdirAll(filepath.Join(sysnet, dev), 0700); err != nil {
			t.Fatal(err)
		}
	}
	qdisc := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdisc, []byte("qdisc cake 1: root dev ifb0 bandwidth 10Mbit\nqdisc fq_codel 2: root dev ifb1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	filters := filepath.Join(root, "filters")
	if err := os.WriteFile(filters, []byte(
		"filter protocol all pref 1 u32 chain 0 dev eth0 egress action mirred egress redirect to device ifb0\n"+
			"filter protocol all pref 2 u32 chain 0 dev eth0 ingress action mirred egress redirect to device ifb1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_QDISC_FILE", qdisc)
	t.Setenv("TC_FILTER_FILE", filters)
	c := &TCCollector{SysNet: sysnet}
	if got := c.findRedirect("eth0"); got != "" {
		t.Fatalf("redirect without active ingress rate = %q, want empty", got)
	}
	if err := os.WriteFile(qdisc, []byte("qdisc cake 1: root dev ifb0 bandwidth 10Mbit\nqdisc cake 2: root dev ifb1 bandwidth 20Mbit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := c.findRedirect("eth0"); got != "ifb1" {
		t.Fatalf("ingress redirect = %q, want ifb1 (egress redirect must be ignored)", got)
	}
}

func TestTCCounterSourceMatchesTrafficchartTC(t *testing.T) {
	cases := []struct {
		name     string
		backend  string
		ppe      bool
		fallback bool
		raw      bool
		sysfs    bool
		want     string
	}{
		{name: "raw fallback", raw: true, fallback: true, want: "eth0 (raw, no shaper)"},
		{name: "raw inactive ingress", raw: true, want: "eth0 (raw, ingress shaping inactive)"},
		{name: "PPE raw RX", raw: true, ppe: true, want: "eth0 (raw WAN RX; download shaped by PPE CPU-port devlink rate)"},
		{name: "generic qdisc", want: "ifb0 (tc qdisc)"},
		{name: "NSS qdisc", backend: "nss", want: "nssifb (tc qdisc, hw stats)"},
		{name: "PPE qdisc", ppe: true, want: "eth0 (tc qdisc / hw_ppe.qos WAN TBF)"},
		{name: "generic sysfs", sysfs: true, want: "ifb0 (sysfs)"},
		{name: "NSS sysfs", backend: "nss", sysfs: true, want: "nssifb (sysfs, unreliable under NSS offload)"},
		{name: "PPE sysfs", ppe: true, sysfs: true, want: "eth0 (sysfs, hw_ppe.qos CPU-port download shaper; CPU-port queue stats unavailable)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dev := "ifb0"
			if tc.backend == "nss" {
				dev = "nssifb"
			}
			if tc.ppe || tc.raw {
				dev = "eth0"
			}
			if got := counterSource(dev, tc.raw, tc.backend, tc.ppe, tc.fallback, tc.sysfs); got != tc.want {
				t.Fatalf("counterSource()=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestNSSBackendDoesNotExposeGenericQdiscAsNSSShaper(t *testing.T) {
	fixture := `qdisc fq_codel 0: root dev eth0 limit 10240p flows 1024 target 5ms
 Sent 1234 bytes 12 pkt (dropped 1, overlimits 2 requeues 0)
 backlog 0b 0p requeues 0
 maxpacket 1500 drop_overlimit 3 new_flow_count 4 ecn_mark 5 new_flows_len 6 old_flows_len 7
`
	qs, _ := parseTCQdiscs(fixture, "nss", 0)
	shape, dropped, ecn, backlog, backlogP, _ := shapeDetails(qs, "nss", 0)
	if len(shape) != 0 {
		t.Fatalf("generic qdisc produced an NSS shaper object: %#v", shape)
	}
	if dropped != nil || ecn != nil || backlog != nil || backlogP != nil {
		t.Fatalf("generic qdisc produced NSS health counters: %v %v %v %v", dropped, ecn, backlog, backlogP)
	}
}

func TestNSSNestedVLANUsesPhysicalParentForUploadCounters(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	devices := []string{"eth0", "eth0.100", "eth0.100.200", "nssifb"}
	counterValues := map[string]string{
		"eth0": "1000", "eth0.100": "600", "eth0.100.200": "200", "nssifb": "3000",
	}
	for _, dev := range devices {
		stats := filepath.Join(sysnet, dev, "statistics")
		if err := os.MkdirAll(stats, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"rx_bytes": counterValues[dev], "tx_bytes": counterValues[dev], "rx_packets": "10", "tx_packets": "10"} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	qdisc := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdisc, []byte("qdisc nsstbl 1: root dev nssifb rate 80Mbit\n Sent 3000 bytes 30 pkt (dropped 0, overlimits 0 requeues 0)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"filters": "", "classes": ""} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_QDISC_FILE", qdisc)
	t.Setenv("TC_FILTER_FILE", filepath.Join(root, "filters"))
	t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes"))
	uci := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uci, []byte("config trafficchart 'global'\noption backend 'nss'\noption wan_dev 'eth0.100.200'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := (&TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uci}).Sample(time.Now())
	if got.TXBytes == nil || *got.TXBytes != 1000 {
		var actual any
		if got.TXBytes != nil {
			actual = *got.TXBytes
		}
		t.Fatalf("NSS nested-VLAN upload must use eth0 physical-parent counter 1000, got %#v (diag=%q)", actual, got.Fragment.TCDiag)
	}
}

func TestNSSNestedVLANUsesPhysicalParentWithoutNSSIFB(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for dev, value := range map[string]string{"eth0": "1000", "eth0.100": "600"} {
		stats := filepath.Join(sysnet, dev, "statistics")
		if err := os.MkdirAll(stats, 0700); err != nil {
			t.Fatal(err)
		}
		for name := range map[string]bool{"rx_bytes": true, "tx_bytes": true} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for name := range map[string]bool{"rx_packets": true, "tx_packets": true} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte("10"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	qdisc := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdisc, []byte("qdisc nsstbl 1: root dev eth0 rate 100Mbit\n Sent 1000 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"filters": "", "classes": ""} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_QDISC_FILE", qdisc)
	t.Setenv("TC_FILTER_FILE", filepath.Join(root, "filters"))
	t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes"))
	uci := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uci, []byte("config trafficchart 'global'\noption backend 'nss'\noption wan_dev 'eth0.100'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := (&TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uci}).Sample(time.Now())
	if got.TXBytes == nil || *got.TXBytes != 1000 {
		var actual any
		if got.TXBytes != nil {
			actual = *got.TXBytes
		}
		t.Fatalf("NSS VLAN upload must use eth0 even without nssifb, got %#v (diag=%q)", actual, got.Fragment.TCDiag)
	}
}

func TestNSSNestedVLANUploadRateUsesPhysicalParent(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "eth0.100", "nssifb"} {
		stats := filepath.Join(sysnet, dev, "statistics")
		if err := os.MkdirAll(stats, 0700); err != nil {
			t.Fatal(err)
		}
		for name := range map[string]bool{"rx_bytes": true, "tx_bytes": true} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte("1000"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for name := range map[string]bool{"rx_packets": true, "tx_packets": true} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte("10"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	qdisc := filepath.Join(root, "qdisc")
	fixture := "qdisc nsstbl 1: root dev eth0 rate 100Mbit\n Sent 1000 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)\n" +
		"qdisc nsstbl 2: root dev eth0.100 rate 10Mbit\n Sent 600 bytes 6 pkt (dropped 0, overlimits 0 requeues 0)\n" +
		"qdisc nsstbl 3: root dev nssifb rate 80Mbit\n Sent 800 bytes 8 pkt (dropped 0, overlimits 0 requeues 0)\n"
	if err := os.WriteFile(qdisc, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"filters": "", "classes": ""} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_QDISC_FILE", qdisc)
	t.Setenv("TC_FILTER_FILE", filepath.Join(root, "filters"))
	t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes"))
	uci := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uci, []byte("config trafficchart 'global'\noption backend 'nss'\noption wan_dev 'eth0.100'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := (&TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uci}).resolve(time.Now())
	if len(got.WANs) != 1 || got.WANs[0].UploadKbit != 100000 {
		t.Fatalf("NSS upload limit must come from the physical-parent qdisc (100000 kbit/s), got %#v", got.WANs)
	}
}

func TestNSSMultiWANDoesNotDuplicateSharedUploadCounterPerWAN(t *testing.T) {
	root := t.TempDir()
	sysnet := filepath.Join(root, "sys/class/net")
	for _, dev := range []string{"eth0", "eth0.100", "eth0.200", "nssifb"} {
		stats := filepath.Join(sysnet, dev, "statistics")
		if err := os.MkdirAll(stats, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"rx_bytes": "5000", "tx_bytes": "5000", "rx_packets": "50", "tx_packets": "50"} {
			if err := os.WriteFile(filepath.Join(stats, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	qdisc := filepath.Join(root, "qdisc")
	fixture := "qdisc nsstbl 1: root dev eth0 rate 100Mbit\n Sent 5000 bytes 50 pkt (dropped 2, overlimits 3 requeues 0)\n" +
		"qdisc nsstbl 2: root dev nssifb rate 80Mbit\n Sent 7000 bytes 70 pkt (dropped 4, overlimits 5 requeues 0)\n"
	if err := os.WriteFile(qdisc, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"filters": "", "classes": ""} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TC_QDISC_FILE", qdisc)
	t.Setenv("TC_FILTER_FILE", filepath.Join(root, "filters"))
	t.Setenv("TC_CLASS_FILE", filepath.Join(root, "classes"))
	uci := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(uci, []byte("config trafficchart 'global'\noption backend 'nss'\noption wan_dev 'eth0.100 eth0.200'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := (&TCCollector{SysNet: sysnet, NetworkFile: filepath.Join(root, "network"), UCIFile: uci}).Sample(time.Now())
	if got.TXBytes == nil || *got.TXBytes != 5000 {
		t.Fatalf("whole-link upload must count shared eth0 once, got %#v", got.TXBytes)
	}
	if got.Fragment.SQM.UploadKbit != 100000 || got.Fragment.SQM.DownloadKbit != 80000 {
		t.Fatalf("configured capacities must count shared upload/download qdiscs once: %#v", got.Fragment.SQM)
	}
	if len(got.Fragment.WAN) != 2 || len(got.Fragment.Shapers) != 2 {
		t.Fatalf("expected two per-WAN rows, got WAN=%#v shapers=%#v", got.Fragment.WAN, got.Fragment.Shapers)
	}
	for i, wan := range got.Fragment.WAN {
		if wan.TXBytes != nil || wan.UploadKbit != 0 {
			t.Errorf("WAN row %d fabricated per-WAN upload data from shared eth0: %#v", i, wan)
		}
		if wan.RXBytes != nil || wan.DownloadKbit != 0 {
			t.Errorf("WAN row %d fabricated per-WAN download data from shared nssifb: %#v", i, wan)
		}
	}
	for i, shaper := range got.Fragment.Shapers {
		if len(shaper.TX) != 0 {
			t.Errorf("WAN row %d duplicated shared eth0 upload shaper: %#v", i, shaper.TX)
		}
	}
	if got.Fragment.Shaper.TX["sent"] != uint64(5000) {
		t.Fatalf("aggregate upload shaper must remain available, got %#v", got.Fragment.Shaper.TX)
	}
}
