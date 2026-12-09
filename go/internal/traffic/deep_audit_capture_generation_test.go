package traffic

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestDeepAuditCaptureGenerationDoesNotReusePreviousMACFile(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	ip := netip.MustParseAddr("192.0.2.77")
	packet := networkPacket{src: ip}

	// Generation 1 observed a device and flushed its compatibility map.
	first := newCaptureMACTracker(dir)
	var oldMAC [6]byte
	copy(oldMAC[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 0x11})
	first.observe(packet, oldMAC, true, now)
	if err := first.flush(now, true); err != nil {
		t.Fatalf("flush generation 1 MAC map: %v", err)
	}

	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, nil, nil, first)
	if snapshot := store.current(); snapshot == nil || !snapshot.CaptureMACPublished {
		t.Fatal("generation 1 MAC map was not published")
	}

	// Capture supervisor restarts only its worker. Its new tracker has no
	// observations yet; the old compatibility file is still present on disk.
	second := newCaptureMACTracker(dir)
	store.publishFrom(now.Add(time.Second), nil, nil, nil, nil, second)
	if snapshot := store.current(); snapshot == nil || !snapshot.CaptureMACPublished || len(snapshot.CaptureMACs) != 0 {
		t.Fatalf("new empty capture generation should publish an authoritative empty MAC snapshot: %+v", snapshot)
	}

	agg := NewAggregator(Config{OutputDir: dir})
	agg.SetCaptureMetadataStore(store)
	agg.loadCaptureMACMap()
	if got := agg.captureMACForFlow(ip, 0, false); got != "" {
		t.Fatalf("stale MAC mapping from previous capture generation was reused: %q", got)
	}
}
