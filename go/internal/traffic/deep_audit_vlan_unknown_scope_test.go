package traffic

import (
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestDeepAuditUnknownVLANObservationPreventsScopedDNSStreamGuess(t *testing.T) {
	tracker := newNativeVLANTracker(t.TempDir(), "test-generation")
	assembler := newDNSTCPAssembler()
	now := time.Unix(1_800_200_000, 0)
	query := testDNSQuery(0x7101, "unscoped-origin.example.test", 1)
	frame := dnsTCPFrame(query)
	split := len(frame) / 2
	if split == 0 {
		t.Fatal("DNS/TCP fixture unexpectedly too short")
	}

	mk := func(known bool, vlan uint16, seq uint32, payload []byte, flags uint8) networkPacket {
		return networkPacket{
			src: netip.MustParseAddr("192.0.2.71"), dst: netip.MustParseAddr("198.51.100.53"),
			protocol: ipProtoTCP, srcPort: 53100, dstPort: 53,
			tcpFlags: flags, seq: seq, payload: payload,
			vlanID: vlan, vlanKnown: known,
		}
	}
	feed := func(packet networkPacket, at time.Time) [][]byte {
		t.Helper()
		tracker.observe(packet, at)
		packet.vlanAmbiguous = tracker.ambiguous(packet, at)
		frames, _, _, _ := assembler.pushScoped(packet, at)
		return frames
	}

	// The capture starts while the tuple has no VLAN ancillary data. These
	// bytes are deliberately retained as an unscoped mid-capture stream.
	if got := feed(mk(false, 0, 1000, nil, 0x02), now); len(got) != 0 {
		t.Fatalf("SYN unexpectedly emitted %d DNS frames", len(got))
	}
	if got := feed(mk(false, 0, 1001, frame[:split], 0x18), now.Add(time.Millisecond)); len(got) != 0 {
		t.Fatalf("partial unscoped message unexpectedly emitted %d DNS frames", len(got))
	}

	// A later packet with the same tuple but known VLAN metadata cannot prove
	// that the earlier unscoped bytes belonged to this VLAN. The capture path
	// must invalidate the tuple instead of migrating/attributing the stream.
	known := mk(true, 20, 1001+uint32(split), frame[split:], 0x18)
	tracker.observe(known, now.Add(2*time.Millisecond))
	known.vlanAmbiguous = tracker.ambiguous(known, now.Add(2*time.Millisecond))
	if !known.vlanAmbiguous {
		t.Fatal("mixed known/unknown VLAN observations were not marked ambiguous")
	}
	if got, _, _, _ := assembler.pushScoped(known, now.Add(2*time.Millisecond)); len(got) != 0 {
		t.Fatalf("DNS/TCP stream was emitted after ambiguous scope transition: %d frames", len(got))
	}
	if len(assembler.streams) != 0 {
		t.Fatalf("ambiguous scope transition retained %d DNS/TCP streams", len(assembler.streams))
	}
}

func TestDeepAuditUnknownOnlyVLANObservationRemainsUnscoped(t *testing.T) {
	tracker := newNativeVLANTracker(t.TempDir(), "")
	now := time.Unix(1_800_200_100, 0)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.72"), dst: netip.MustParseAddr("198.51.100.53"),
		protocol: ipProtoUDP, srcPort: 53200, dstPort: 53,
	}
	tracker.observe(packet, now)
	if tracker.ambiguous(packet, now) {
		t.Fatal("unknown-only tuple was incorrectly marked VLAN-ambiguous")
	}
	if len(tracker.flows) != 2 {
		t.Fatalf("unknown-only forward/reverse observations=%d, want 2 tracked identities", len(tracker.flows))
	}
	for key, state := range tracker.flows {
		if !state.unscopedOnly || state.ambiguous {
			t.Fatalf("unknown-only tuple %v has invalid state: %+v", key, state)
		}
	}
	if err := tracker.flush(now.Add(time.Second), true); err != nil {
		t.Fatalf("flush unknown-only VLAN observations: %v", err)
	}
	b, err := os.ReadFile(tracker.path)
	if err != nil {
		t.Fatalf("read flushed VLAN map: %v", err)
	}
	if len(b) != 0 {
		t.Fatalf("unknown-only observations were exported as VLAN metadata: %q", b)
	}
	store := NewCaptureMetadataStore()
	store.publishFrom(now.Add(2*time.Second), nil, nil, nil, tracker, nil)
	snapshot := store.current()
	if snapshot == nil || !snapshot.NativeVLANPublished {
		t.Fatal("unknown-only observations did not publish an authoritative VLAN snapshot")
	}
	if len(snapshot.NativeVLAN) != 0 {
		t.Fatalf("unknown-only observations entered in-process VLAN snapshot: %#v", snapshot.NativeVLAN)
	}
}

func TestDeepAuditKnownVLANFollowedByUnknownObservationIsAmbiguous(t *testing.T) {
	tracker := newNativeVLANTracker(t.TempDir(), "")
	now := time.Unix(1_800_200_200, 0)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.73"), dst: netip.MustParseAddr("198.51.100.53"),
		protocol: ipProtoTCP, srcPort: 53300, dstPort: 53,
		vlanID: 30, vlanKnown: true,
	}
	tracker.observe(packet, now)
	packet.vlanKnown = false
	packet.vlanID = 0
	tracker.observe(packet, now.Add(time.Millisecond))
	if !tracker.ambiguous(packet, now.Add(time.Millisecond)) {
		t.Fatal("known-to-unknown VLAN transition was not marked ambiguous")
	}
	if err := tracker.flush(now.Add(2*time.Millisecond), true); err != nil {
		t.Fatalf("flush ambiguous VLAN observations: %v", err)
	}
	b, err := os.ReadFile(tracker.path)
	if err != nil {
		t.Fatalf("read flushed VLAN map: %v", err)
	}
	if len(b) != 0 {
		t.Fatalf("ambiguous known-to-unknown tuple was exported: %q", b)
	}
}
