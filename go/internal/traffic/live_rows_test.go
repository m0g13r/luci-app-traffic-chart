package traffic

import (
	"fmt"
	"testing"
	"time"
)

func TestFoldLiveDevicesKeepsTopRateAndVolumeAndRouter(t *testing.T) {
	rows := make(map[string]*DeviceRow)
	for i := 0; i < 10; i++ {
		key := string(rune('a' + i))
		rows[key] = &DeviceRow{
			Name: key, IP: "192.0.2." + string(rune('1'+i)),
			Counts: Counts{InBytes: uint64(10-i) * 100, InPackets: uint64(i + 1), OutBytes: uint64(10-i) * 10,
				OutPackets: uint64(i + 1), InBPS: float64(i), OutBPS: float64(i)},
			ViaIn: uint64(i), ViaOut: uint64(i * 2), Top: []any{[]any{key, uint64(i), uint64(i)}},
		}
	}
	rows["router"] = &DeviceRow{Name: "Router", IP: "192.0.2.1", Counts: Counts{InBytes: 1, OutBytes: 2}}
	got := foldLiveDevices(rows, 2)
	for _, key := range []string{"router", "j", "i", "a", "b"} {
		if got[key] == nil {
			t.Errorf("expected %q to be kept", key)
		}
	}
	if got["(other)"] == nil {
		t.Fatal("expected folded (other) row")
	}
	if got["(other)"].Count == 0 {
		t.Fatal("folded row should report count")
	}
	var gotIn, gotOut, gotPackets uint64
	for _, row := range got {
		gotIn += row.InBytes
		gotOut += row.OutBytes
		gotPackets += row.InPackets + row.OutPackets
	}
	var wantIn, wantOut, wantPackets uint64
	for _, row := range rows {
		wantIn += row.InBytes
		wantOut += row.OutBytes
		wantPackets += row.InPackets + row.OutPackets
	}
	if gotIn != wantIn || gotOut != wantOut || gotPackets != wantPackets {
		t.Fatalf("fold lost counters: in=%d/%d out=%d/%d packets=%d/%d", gotIn, wantIn, gotOut, wantOut, gotPackets, wantPackets)
	}
	if len(rows) != 11 {
		t.Fatalf("source map was mutated: len=%d", len(rows))
	}
	if got["(other)"].Top == nil || len(got["(other)"].Top) != 0 {
		t.Fatalf("folded tooltip should be empty: %#v", got["(other)"].Top)
	}
}

func TestFoldLiveHostsMergesRatesAndCounts(t *testing.T) {
	rows := make(map[string]*HostRow)
	for i := 0; i < 12; i++ {
		key := "host-" + string(rune('a'+i))
		rows[key] = &HostRow{Counts: Counts{
			InBytes: uint64(i + 1), OutBytes: uint64(i+1) * 2,
			InPackets: uint64(i + 1), OutPackets: uint64(i + 1),
			InBPS: float64(i), OutBPS: float64(i) / 2,
		}}
	}
	got := foldLiveHosts(rows, 3)
	other := got["(other)"]
	if other == nil {
		t.Fatal("expected (other) host")
	}
	if other.Count == 0 {
		t.Fatal("expected folded count")
	}
	var in, out, inPackets, outPackets uint64
	var inRate, outRate float64
	for _, row := range got {
		in += row.InBytes
		out += row.OutBytes
		inPackets += row.InPackets
		outPackets += row.OutPackets
		inRate += row.InBPS
		outRate += row.OutBPS
	}
	var wantIn, wantOut, wantInPackets, wantOutPackets uint64
	var wantInRate, wantOutRate float64
	for _, row := range rows {
		wantIn += row.InBytes
		wantOut += row.OutBytes
		wantInPackets += row.InPackets
		wantOutPackets += row.OutPackets
		wantInRate += row.InBPS
		wantOutRate += row.OutBPS
	}
	if in != wantIn || out != wantOut || inPackets != wantInPackets || outPackets != wantOutPackets || inRate != wantInRate || outRate != wantOutRate {
		t.Fatalf("fold lost totals: in/out=%d/%d want %d/%d packets=%d/%d want %d/%d rates=%f/%f want %f/%f", in, out, wantIn, wantOut, inPackets, outPackets, wantInPackets, wantOutPackets, inRate, outRate, wantInRate, wantOutRate)
	}
}

func TestRowKeepZeroDisablesFolding(t *testing.T) {
	rows := map[string]*HostRow{"a": {}, "b": {}, "c": {}, "d": {}, "e": {}, "f": {}, "g": {}, "h": {}}
	if got := foldLiveHosts(rows, 0); len(got) != len(rows) {
		t.Fatalf("ROW_KEEP=0 folded entries: got=%d want=%d", len(got), len(rows))
	}
}

func TestBuildSnapshotAppliesRowKeepWithoutMutatingAccountingTables(t *testing.T) {
	cfg := Config{Interval: 4 * time.Second, OutputDir: t.TempDir(), RowKeep: 2}
	a := NewAggregator(cfg)
	for i := 0; i < 12; i++ {
		key := fmt.Sprintf("device-%02d", i)
		a.devices[key] = &DeviceRow{Name: key, IP: fmt.Sprintf("192.0.2.%d", i+1), Counts: Counts{
			InBytes: uint64(1000 - i*10), OutBytes: uint64(100 - i), InPackets: uint64(i + 1),
			InBPS: float64(i), OutBPS: float64(i),
		}}
		host := fmt.Sprintf("198.51.100.%d", i+1)
		a.hosts[host] = &HostRow{Name: host, IP: host, Counts: Counts{
			InBytes: uint64(i + 1), OutBytes: uint64(i + 2), InBPS: float64(12 - i),
		}}
	}
	originalDevices, originalHosts := len(a.devices), len(a.hosts)
	snapshot := a.BuildSnapshot(time.Now(), 0)
	if len(snapshot.Devices) >= originalDevices || len(snapshot.Hosts) >= originalHosts {
		t.Fatalf("snapshot was not compacted: devices=%d/%d hosts=%d/%d", len(snapshot.Devices), originalDevices, len(snapshot.Hosts), originalHosts)
	}
	if a.devices == nil || len(a.devices) != originalDevices || len(a.hosts) != originalHosts {
		t.Fatal("BuildSnapshot mutated the full accounting maps")
	}
	if snapshot.Devices["(other)"] == nil || snapshot.Hosts["(other)"] == nil {
		t.Fatal("compacted snapshot lacks other rows")
	}
}

func TestFoldLiveHostsUsesAWKHashWalkOrderForEqualTopK(t *testing.T) {
	rows := make(map[string]*HostRow)
	for _, key := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		rows[key] = &HostRow{Counts: Counts{InBytes: 100, InBPS: 10}}
	}
	// BusyBox awk's hseen traversal is intentionally not lexical here.
	order := []string{"f", "c", "h", "a", "g", "b", "e", "d"}
	got := foldLiveHosts(rows, 2, order)
	if got["f"] == nil || got["c"] == nil {
		t.Fatalf("first two equal-score AWK candidates were not retained: %#v", got)
	}
	for _, key := range []string{"a", "b", "d", "e", "g", "h"} {
		if got[key] != nil {
			t.Fatalf("equal-score host %q should be folded after AWK's first two candidates", key)
		}
	}
}
