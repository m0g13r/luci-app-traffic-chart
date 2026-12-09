package traffic

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeepAuditCaptureMACSnapshotAdvancesWhenCompatibilityWriteFails(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	ip := netip.MustParseAddr("192.0.2.88")
	packet := networkPacket{src: ip}
	tracker := newCaptureMACTracker(dir)

	var macA, macB [6]byte
	copy(macA[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 0x11})
	copy(macB[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 0x22})

	tracker.observe(packet, macA, true, now)
	if err := tracker.flush(now, true); err != nil {
		t.Fatalf("flush initial MAC: %v", err)
	}
	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, nil, nil, tracker)
	if got := store.current().CaptureMACs[ip.String()]; got != captureMACString(macA) {
		t.Fatalf("initial snapshot MAC = %q, want %q", got, captureMACString(macA))
	}

	// The capture worker has already observed a changed source MAC in memory.
	tracker.observe(packet, macB, true, now.Add(time.Second))

	// Simulate a real flush failure (for example a read-only/full output
	// filesystem) deterministically: a regular file blocks the parent path.
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	tracker.path = filepath.Join(blocker, captureMACMapFile)
	if err := tracker.flush(now.Add(time.Second), false); err == nil {
		t.Fatal("flush unexpectedly succeeded through a regular-file parent")
	}

	// The in-process aggregator must still see the newer capture observation
	// even though writing the legacy compatibility file failed.
	store.publishFrom(now.Add(time.Second), nil, nil, nil, nil, tracker)
	if got := store.current().CaptureMACs[ip.String()]; got != captureMACString(macB) {
		t.Fatalf("snapshot retained stale MAC %q after capture observed %q", got, captureMACString(macB))
	}
}

func TestDeepAuditSNISnapshotAdvancesWhenMapWriteFails(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	sni := newSNIReader(dir, time.Hour)
	if err := sni.load(now); err != nil {
		t.Fatalf("load initial empty SNI state: %v", err)
	}
	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, sni, nil, nil, nil)
	if snapshot := store.current(); snapshot == nil || !snapshot.SNIPublished || len(snapshot.SNIRows) != 0 {
		t.Fatalf("initial empty SNI snapshot was not published: %+v", snapshot)
	}

	key := sniKey{client: "192.0.2.90", server: "203.0.113.90", sport: 51000, dport: 443}
	sni.learn(key, "new.example.test", now.Add(time.Second))

	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	sni.mapPath = filepath.Join(blocker, "sni.map")
	if err := sni.flush(now.Add(time.Second), false); err == nil {
		t.Fatal("SNI map flush unexpectedly succeeded through a regular-file parent")
	}

	store.publishFrom(now.Add(time.Second), nil, sni, nil, nil, nil)
	if snapshot := store.current(); snapshot == nil || !snapshot.SNIPublished || len(snapshot.SNIRows) != 1 || snapshot.SNIRows[0].Host != "new.example.test" {
		t.Fatalf("snapshot did not advance to the in-memory SNI observation after disk failure: %+v", snapshot)
	}
}

func TestDeepAuditNativeDPISnapshotAdvancesWhenMapWriteFails(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	dpi := newNativeDPIReader(dir)
	if err := dpi.flush(now, true); err != nil {
		t.Fatalf("flush initial DPI state: %v", err)
	}
	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, dpi, nil, nil)

	key := tupleKey("tcp", "192.0.2.91", "203.0.113.91", 51001, 443)
	dpi.record(key, "HTTPS", now.Add(time.Second))
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	dpi.path = filepath.Join(blocker, nativeDPIMapFile)
	if err := dpi.flush(now.Add(time.Second), false); err == nil {
		t.Fatal("DPI map flush unexpectedly succeeded through a regular-file parent")
	}

	store.publishFrom(now.Add(time.Second), nil, nil, dpi, nil, nil)
	snapshot := store.current()
	if snapshot == nil || !snapshot.NativeDPIPublished || snapshot.NativeDPI[key].App != "HTTPS" {
		t.Fatalf("snapshot did not advance to the in-memory DPI observation after disk failure: %+v", snapshot)
	}
}

func TestDeepAuditNativeVLANSnapshotAdvancesWhenMapWriteFails(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	vlan := newNativeVLANTracker(dir, "")
	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, nil, vlan, nil)

	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.92"), dst: netip.MustParseAddr("203.0.113.92"),
		protocol: ipProtoTCP, srcPort: 51002, dstPort: 443, vlanID: 92, vlanKnown: true,
	}
	vlan.observe(packet, now.Add(time.Second))
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	vlan.path = filepath.Join(blocker, nativeVLANMapFile)
	if err := vlan.flush(now.Add(time.Second), false); err == nil {
		t.Fatal("VLAN map flush unexpectedly succeeded through a regular-file parent")
	}

	store.publishFrom(now.Add(time.Second), nil, nil, nil, vlan, nil)
	snapshot := store.current()
	if snapshot == nil || !snapshot.NativeVLANPublished {
		t.Fatalf("VLAN snapshot was not published after disk failure: %+v", snapshot)
	}
	flow := Flow{Protocol: "tcp", Src: packet.src, Dst: packet.dst, SrcPort: packet.srcPort, DstPort: packet.dstPort}
	agg := NewAggregator(Config{OutputDir: dir})
	agg.SetCaptureMetadataStore(store)
	agg.loadNativeVLANMapAtEpoch(now.Add(time.Second).Unix())
	if got, ok := agg.lookupFlowNativeVLANID(flow, now.Add(time.Second).Unix()); !ok || got != 92 {
		t.Fatalf("VLAN snapshot lookup=(%d,%v), want (92,true); snapshot=%+v", got, ok, snapshot.NativeVLAN)
	}
}
