//go:build linux

package traffic

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tcTestAttr(kind uint16, value []byte) []byte {
	length := 4 + len(value)
	aligned := (length + 3) &^ 3
	out := make([]byte, aligned)
	hostNativeEndian.PutUint16(out[:2], uint16(length))
	hostNativeEndian.PutUint16(out[2:4], kind)
	copy(out[4:], value)
	return out
}

func tcTestU32(value uint32) []byte {
	out := make([]byte, 4)
	hostNativeEndian.PutUint32(out, value)
	return out
}

func tcTestU64(value uint64) []byte {
	out := make([]byte, 8)
	hostNativeEndian.PutUint64(out, value)
	return out
}

func TestParseTCQdiscMessageAndStats(t *testing.T) {
	cakeOptions := append([]byte{}, tcTestAttr(tcaCakeBaseRate64, tcTestU64(100_000_000))...)
	cakeOptions = append(cakeOptions, tcTestAttr(tcaCakeDiffserv, tcTestU32(1))...)
	cakeOptions = append(cakeOptions, tcTestAttr(tcaCakeRTT, tcTestU32(100_000))...)
	cakeOptions = append(cakeOptions, tcTestAttr(tcaCakeTarget, tcTestU32(5_000))...)

	basic := append(tcTestU64(1234), tcTestU32(99)...)
	queue := append(tcTestU32(1), tcTestU32(4096)...)
	queue = append(queue, tcTestU32(3)...)
	queue = append(queue, tcTestU32(4)...)
	queue = append(queue, tcTestU32(7)...)

	tin := tcTestAttr(tcaCakeECNPackets, tcTestU32(6))
	tins := tcTestAttr(1, tin)
	cakeStats := tcTestAttr(tcaCakeTinStats, tins)
	statsApp := tcTestAttr(tcaStatsApp, cakeStats)
	stats2 := append(tcTestAttr(tcaStatsBasic, basic), tcTestAttr(tcaStatsQueue, queue)...)
	stats2 = append(stats2, statsApp...)

	attrs := append(tcTestAttr(tcaKind, []byte("cake\x00")), tcTestAttr(tcaOptions, cakeOptions)...)
	attrs = append(attrs, tcTestAttr(tcaStats2, stats2)...)
	payload := make([]byte, tcMessageLen)
	payload[0] = 0 // AF_UNSPEC
	hostNativeEndian.PutUint32(payload[4:8], 2)
	hostNativeEndian.PutUint32(payload[8:12], 0x80010000)
	hostNativeEndian.PutUint32(payload[12:16], tcHandleRoot)
	payload = append(payload, attrs...)

	record, ok, err := parseTCQdiscMessage(payload)
	if err != nil || !ok {
		t.Fatalf("parse record: ok=%v err=%v", ok, err)
	}
	header := formatTCQdiscHeader(record, "eth0")
	for _, want := range []string{"qdisc cake 8001: root dev eth0", "bandwidth 800Mbit", "rtt 100.0ms", "target 5.0ms", "diffserv4"} {
		if !strings.Contains(header, want) {
			t.Errorf("header %q missing %q", header, want)
		}
	}
	stats := formatTCQdiscStats(record)
	for _, want := range []string{"Sent 1234 bytes 99 pkt", "dropped 3", "overlimits 7", "requeues 4", "backlog 4096b 1p", "marks 6"} {
		if !strings.Contains(stats, want) {
			t.Errorf("stats %q missing %q", stats, want)
		}
	}
}

func TestTCQdiscFixtureOverrideFiltersWholeRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qdisc.txt")
	fixture := "qdisc cake 8001: root dev eth0 bandwidth 20Mbit\n Sent 100 bytes 2 pkt\n backlog 3b 1p requeues 0\n" +
		"qdisc fq_codel 0: root dev br-lan limit 1024p\n Sent 200 bytes 3 pkt\n"
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readTCQdiscSnapshot(path, "eth0", true)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "qdisc cake 8001: root dev eth0 bandwidth 20Mbit\n Sent 100 bytes 2 pkt\n backlog 3b 1p requeues 0\n" {
		t.Fatalf("filtered fixture:\n%s", got)
	}
}

func TestTCQdiscFixtureTopologyOmitsDynamicStats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qdisc.txt")
	write := func(bytes string) {
		t.Helper()
		fixture := "qdisc cake 8001: root dev eth0 bandwidth 30Mbit\n Sent " + bytes + " bytes 2 pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\n"
		if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("100")
	first, err := readTCQdiscSnapshot(path, "eth0", false)
	if err != nil {
		t.Fatal(err)
	}
	write("200")
	second, err := readTCQdiscSnapshot(path, "eth0", false)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("volatile qdisc counters leaked into topology snapshot:\nfirst=%s\nsecond=%s", first, second)
	}
	if strings.Contains(string(first), "Sent ") {
		t.Fatalf("stats present in topology snapshot: %s", first)
	}
}

func TestTCCollectorUsesNativeQdiscFixtureByDefault(t *testing.T) {
	root := t.TempDir()
	dev := filepath.Join(root, "sys/class/net/eth0")
	if err := os.MkdirAll(dev, 0700); err != nil {
		t.Fatal(err)
	}
	qdiscFile := filepath.Join(root, "qdisc")
	if err := os.WriteFile(qdiscFile, []byte("qdisc cake 8001: root dev eth0 bandwidth 30Mbit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_QDISC_FILE", qdiscFile)
	collector := &TCCollector{SysNet: filepath.Join(root, "sys/class/net")}
	got := collector.readQdisc("eth0", false)
	if !strings.Contains(got, "bandwidth 30Mbit") {
		t.Fatalf("native fixture was not used: %q", got)
	}
}

func TestKernelTCQdiscDump(t *testing.T) {
	records, err := kernelTCQdiscDump()
	if err != nil {
		t.Fatal(err)
	}
	for i, record := range records {
		if record.kind == "" || record.ifindex <= 0 {
			t.Fatalf("invalid qdisc record %d: %#v", i, record)
		}
		if record.kind == "cake" && len(record.options) > 0 {
			if _, err := parseRouteAttributes(record.options); err != nil {
				t.Fatalf("cake options %d invalid: %v", i, err)
			}
		}
	}
}

func TestTCStatsLegacyLayout(t *testing.T) {
	legacy := make([]byte, 36)
	binary.LittleEndian.PutUint64(legacy[0:8], 800)
	binary.LittleEndian.PutUint32(legacy[8:12], 8)
	binary.LittleEndian.PutUint32(legacy[12:16], 2)
	binary.LittleEndian.PutUint32(legacy[16:20], 3)
	binary.LittleEndian.PutUint32(legacy[28:32], 4)
	binary.LittleEndian.PutUint32(legacy[32:36], 512)
	record := tcQdiscNetlinkRecord{kind: "fq_codel", attrs: map[uint16][]byte{tcaStats: legacy}}
	got := formatTCQdiscStats(record)
	for _, want := range []string{"Sent 800 bytes 8 pkt", "dropped 2", "overlimits 3", "backlog 512b 4p"} {
		if !strings.Contains(got, want) {
			t.Errorf("stats %q missing %q", got, want)
		}
	}
}

func TestParseTCQdiscFQCoDelXStats(t *testing.T) {
	// struct tc_fq_codel_xstats: type plus nine u32 qdisc counters.
	raw := make([]byte, 40)
	values := []uint32{tcaFQCoDelXStatsQdisc, 1500, 8, 9, 10, 11, 12, 13, 4096, 14}
	for i, value := range values {
		hostNativeEndian.PutUint32(raw[i*4:i*4+4], value)
	}
	stats2 := tcTestAttr(tcaStatsApp, raw)
	record := tcQdiscNetlinkRecord{kind: "fq_codel", attrs: map[uint16][]byte{tcaStats2: stats2}}
	got := formatTCQdiscStats(record)
	for _, want := range []string{
		"maxpacket 1500", "drop_overlimit 8", "new_flow_count 10",
		"ecn_mark 9", "new_flows_len 11", "old_flows_len 12",
		"ce_mark 13", "memory_usage 4096", "drop_overmemory 14",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("fq_codel xstats %q missing %q", got, want)
		}
	}
	// The textual output is the interface consumed by the existing tc parser.
	qdiscs, _ := parseTCQdiscs("qdisc fq_codel 0: root dev eth0\n"+got, "generic", 0)
	if len(qdiscs) != 1 {
		t.Fatalf("parsed %d qdiscs, want 1: %q", len(qdiscs), got)
	}
	q := qdiscs[0]
	for name, value := range map[string]*uint64{
		"maxpacket": q.MaxPacket, "drop_overlimit": q.DropOverlimit,
		"new_flow_count": q.NewFlowCount, "ecn_mark": q.ECN,
		"new_flows_len": q.FlowsNew, "old_flows_len": q.FlowsOld,
	} {
		if value == nil {
			t.Errorf("parsed %s = nil", name)
		}
	}
}

func TestCakeDiffservModeMatchesKernelUAPI(t *testing.T) {
	modes := []string{"diffserv3", "diffserv4", "diffserv8", "besteffort", "precedence"}
	for mode, want := range modes {
		record := tcQdiscNetlinkRecord{
			kind: "cake", handle: 0x80010000, parent: tcHandleRoot,
			options: tcTestAttr(tcaCakeDiffserv, tcTestU32(uint32(mode))),
		}
		got := formatTCQdiscHeader(record, "eth0")
		if !strings.Contains(got, want) {
			t.Errorf("CAKE diffserv mode %d header %q missing %q", mode, got, want)
		}
	}
}

func TestTCFormatBitRateMatchesIproute2(t *testing.T) {
	for _, test := range []struct {
		bps  uint64
		want string
	}{
		{500, "500bit"},
		{1_500, "1500bit"},
		{1_000_000, "1Mbit"},
		{1_500_000, "1500Kbit"},
		{90_000_000, "90Mbit"},
		{800_000_000, "800Mbit"},
	} {
		if got := tcFormatBitRate(test.bps); got != test.want {
			t.Errorf("tcFormatBitRate(%d) = %q, want %q", test.bps, got, test.want)
		}
	}
}

func TestTCFormatMicrosecondsMatchesIproute2(t *testing.T) {
	for _, test := range []struct {
		usec uint32
		want string
	}{
		{0, "0us"},
		{999, "999us"},
		{1_000, "1.0ms"},
		{1_500, "1.5ms"},
		{5_000, "5.0ms"},
		{100_000, "100.0ms"},
		{1_000_000, "1.0s"},
		{1_500_000, "1.5s"},
	} {
		if got := tcFormatMicroseconds(test.usec); got != test.want {
			t.Errorf("tcFormatMicroseconds(%d) = %q, want %q", test.usec, got, test.want)
		}
	}
}

func TestTCFormatSizeMatchesIproute2(t *testing.T) {
	for _, test := range []struct {
		size uint32
		want string
	}{
		{0, "0b"},
		{1234, "1234b"},
		{16 * 1024, "16Kb"},
		{64 * 1024, "64Kb"},
		{1024 * 1024, "1Mb"},
		{32 * 1024 * 1024, "32Mb"},
		{1536, "1536b"}, // outside iproute2's 16-byte Kb tolerance
	} {
		if got := tcFormatSize(test.size); got != test.want {
			t.Errorf("tcFormatSize(%d) = %q, want %q", test.size, got, test.want)
		}
	}
}

func TestParseTCQdiscCakeTinXStats(t *testing.T) {
	tin := func(target, sparse, bulk, maxLen, ecn uint32) []byte {
		attrs := append([]byte{}, tcTestAttr(tcaCakeTargetUS, tcTestU32(target))...)
		attrs = append(attrs, tcTestAttr(tcaCakeSparseFlows, tcTestU32(sparse))...)
		attrs = append(attrs, tcTestAttr(tcaCakeBulkFlows, tcTestU32(bulk))...)
		attrs = append(attrs, tcTestAttr(tcaCakeMaxSKBLen, tcTestU32(maxLen))...)
		attrs = append(attrs, tcTestAttr(tcaCakeECNPackets, tcTestU32(ecn))...)
		return attrs
	}
	tins := append([]byte{}, tcTestAttr(1, tin(5000, 3, 8, 1400, 2))...)
	tins = append(tins, tcTestAttr(2, tin(10000, 5, 13, 1500, 4))...)
	cake := append([]byte{}, tcTestAttr(tcaCakeMemoryLimit, tcTestU32(65536))...)
	cake = append(cake, tcTestAttr(tcaCakeMemoryUsed, tcTestU32(1234))...)
	cake = append(cake, tcTestAttr(tcaCakeTinStats, tins)...)
	record := tcQdiscNetlinkRecord{kind: "cake", attrs: map[uint16][]byte{
		tcaStats2: tcTestAttr(tcaStatsApp, cake),
	}}
	got := formatTCQdiscStats(record)
	for _, want := range []string{
		"memory used: 1234b of 64Kb", "target 5.0ms 10.0ms", "sp_flows 3 5",
		"bk_flows 8 13", "max_len 1400 1500", "marks 6",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("cake xstats %q missing %q", got, want)
		}
	}
}

func TestParseTCQdiscNSSFQCoDelXStats(t *testing.T) {
	// The Qualcomm NSS UAPI does not use upstream tc_fq_codel_xstats. Its
	// app payload is three u64 counters followed by three u32 queue fields.
	raw := make([]byte, 40)                   // sizeof(struct tc_nssfq_codel_xstats), including padding.
	hostNativeEndian.PutUint64(raw[0:8], 21)  // ecn_mark
	hostNativeEndian.PutUint64(raw[8:16], 34) // new_flow_count
	hostNativeEndian.PutUint64(raw[16:24], 55)
	hostNativeEndian.PutUint32(raw[24:28], 3) // new_flows_len
	hostNativeEndian.PutUint32(raw[28:32], 5) // old_flows_len
	hostNativeEndian.PutUint32(raw[32:36], 1500)
	record := tcQdiscNetlinkRecord{kind: "nssfq_codel", attrs: map[uint16][]byte{
		tcaStats2: tcTestAttr(tcaStatsApp, raw),
	}}
	got := formatTCQdiscStats(record)
	for _, want := range []string{
		"maxpacket 1500", "drop_overlimit 55", "new_flow_count 34",
		"ecn_mark 21", "new_flows_len 3", "old_flows_len 5",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("NSS xstats %q missing %q", got, want)
		}
	}
	qdiscs, _ := parseTCQdiscs("qdisc nssfq_codel 10: parent 1:1 limit 10000p flows 1024 target 5ms\n"+got, "nss", 90000)
	if len(qdiscs) != 1 {
		t.Fatalf("parsed %d qdiscs, want 1", len(qdiscs))
	}
	q := qdiscs[0]
	if q.DropOverlimit == nil || *q.DropOverlimit != 55 || q.NewFlowCount == nil || *q.NewFlowCount != 34 || q.ECN == nil || *q.ECN != 21 {
		t.Fatalf("NSS xstats did not survive textual parser: %#v", q)
	}
}

func TestFormatNSSQdiscOptionsFromNativeUAPI(t *testing.T) {
	nssTbl := encodeNSSNSSTBLQopt(6000, 11_250_000, 0, 1500, tcNSSAccelModePPE)
	tblRecord := tcQdiscNetlinkRecord{kind: "nsstbl", ifindex: 1, handle: tcNSSRootHandle, parent: tcHandleRoot,
		options: tcTestAttr(tcaNSSNSSTBLParms, nssTbl)}
	tblHeader := formatTCQdiscHeader(tblRecord, "eth0")
	if !strings.Contains(tblHeader, "rate 90Mbit") {
		t.Fatalf("nsstbl rate was not decoded from its UAPI options: %q", tblHeader)
	}

	codel := encodeNSSNSSCODELQopt(nssFQCoDelOptions{targetUS: 5000, limit: 10000, interval: 100000, flows: 1024, quantum: 300, accelMode: tcNSSAccelModeNSSFW})
	codelRecord := tcQdiscNetlinkRecord{kind: "nssfq_codel", ifindex: 1, handle: tcNSSLeafHandle, parent: tcNSSRootHandle,
		options: tcTestAttr(tcaNSSNSSCODELParms, codel)}
	codelHeader := formatTCQdiscHeader(codelRecord, "eth0")
	for _, want := range []string{"limit 10000p", "flows 1024", "target 5.0ms", "interval 100.0ms"} {
		if !strings.Contains(codelHeader, want) {
			t.Errorf("nssfq_codel header %q missing %q", codelHeader, want)
		}
	}
}

func TestCakeNativeStatsReachShaperJSON(t *testing.T) {
	tin := func(target, sparse, bulk, maxLen, ecn uint32) []byte {
		attrs := append([]byte{}, tcTestAttr(tcaCakeTargetUS, tcTestU32(target))...)
		attrs = append(attrs, tcTestAttr(tcaCakeSparseFlows, tcTestU32(sparse))...)
		attrs = append(attrs, tcTestAttr(tcaCakeBulkFlows, tcTestU32(bulk))...)
		attrs = append(attrs, tcTestAttr(tcaCakeMaxSKBLen, tcTestU32(maxLen))...)
		attrs = append(attrs, tcTestAttr(tcaCakeECNPackets, tcTestU32(ecn))...)
		return attrs
	}
	tins := append([]byte{}, tcTestAttr(1, tin(5000, 3, 8, 1400, 2))...)
	tins = append(tins, tcTestAttr(2, tin(10000, 5, 13, 1500, 4))...)
	cake := append([]byte{}, tcTestAttr(tcaCakeMemoryLimit, tcTestU32(65536))...)
	cake = append(cake, tcTestAttr(tcaCakeMemoryUsed, tcTestU32(1234))...)
	cake = append(cake, tcTestAttr(tcaCakeTinStats, tins)...)
	basic := append(tcTestU64(1234), tcTestU32(99)...)
	queue := append(tcTestU32(2), tcTestU32(4096)...)
	queue = append(queue, tcTestU32(3)...)
	queue = append(queue, tcTestU32(4)...)
	queue = append(queue, tcTestU32(7)...)
	stats2 := append(tcTestAttr(tcaStatsBasic, basic), tcTestAttr(tcaStatsQueue, queue)...)
	stats2 = append(stats2, tcTestAttr(tcaStatsApp, cake)...)
	record := tcQdiscNetlinkRecord{kind: "cake", attrs: map[uint16][]byte{tcaStats2: stats2}}
	textStats := formatTCQdiscStats(record)
	qdiscs, _ := parseTCQdiscs("qdisc cake 8001: root dev eth0 bandwidth 90Mbit\n"+textStats, "generic", 0)
	if len(qdiscs) != 1 {
		t.Fatalf("parsed %d qdiscs, stats: %s", len(qdiscs), textStats)
	}
	shape, _, ecn, backlogB, backlogP, _ := shapeDetails(qdiscs, "generic", 0)
	for key, want := range map[string]any{
		"target": "5.0ms/10.0ms", "limit": "64Kb", "flows_new": uint64(8),
		"flows_old": uint64(21), "maxpacket": uint64(1500), "sent": uint64(1234),
		"pkts": uint64(99), "backlog_b": uint64(4096), "backlog_p": uint64(2),
	} {
		if got := shape[key]; got != want {
			t.Errorf("shape[%q] = %#v, want %#v", key, got, want)
		}
	}
	if ecn == nil || *ecn != 6 || backlogB == nil || *backlogB != 4096 || backlogP == nil || *backlogP != 2 {
		t.Fatalf("Cake health counters not preserved: ecn=%v backlog=%v/%v", ecn, backlogB, backlogP)
	}
}

func TestTCInterfaceNameFromSnapshotUsesPreloadedSysfsIndex(t *testing.T) {
	fallback := make(map[int]string)
	got := tcInterfaceNameFromSnapshot(17, map[int]string{17: "br-lan"}, fallback)
	if got != "br-lan" {
		t.Fatalf("tcInterfaceNameFromSnapshot() = %q, want br-lan", got)
	}
	if len(fallback) != 0 {
		t.Fatalf("preloaded sysfs hit unexpectedly used net.InterfaceByIndex fallback: %#v", fallback)
	}
}

func TestFilterTCQdiscOutputFromSharedSnapshot(t *testing.T) {
	shared := []byte("qdisc cake 8001: root dev eth0 bandwidth 20Mbit\n Sent 100 bytes 2 pkt\n" +
		"qdisc fq_codel 0: root dev br-lan limit 1024p\n Sent 200 bytes 3 pkt\n")
	got := string(filterTCQdiscOutput(shared, "br-lan", true))
	want := "qdisc fq_codel 0: root dev br-lan limit 1024p\n Sent 200 bytes 3 pkt\n"
	if got != want {
		t.Fatalf("filterTCQdiscOutput(shared snapshot) = %q, want %q", got, want)
	}
}
