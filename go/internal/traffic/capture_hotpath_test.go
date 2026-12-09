package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestNativeVLANTypedTupleKeyPreservesLegacySerialization(t *testing.T) {
	cases := []struct {
		name     string
		protocol uint8
		src      string
		dst      string
		srcPort  uint16
		dstPort  uint16
	}{
		{name: "IPv4 TCP", protocol: ipProtoTCP, src: "192.0.2.1", dst: "198.51.100.2", srcPort: 49152, dstPort: 443},
		{name: "IPv6 UDP", protocol: ipProtoUDP, src: "2001:db8:1234::1", dst: "2001:db8:5678::2", srcPort: 53000, dstPort: 443},
		{name: "IPv4-mapped IPv6 TCP", protocol: ipProtoTCP, src: "::ffff:192.0.2.1", dst: "::ffff:198.51.100.2", srcPort: 49152, dstPort: 443},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src, dst := netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst)
			key := nativeVLANFlowKey{protocol: tc.protocol, src: src, dst: dst, srcPort: tc.srcPort, dstPort: tc.dstPort}
			want := tupleKey(protocolName(tc.protocol), src.String(), dst.String(), int(tc.srcPort), int(tc.dstPort))
			if got := key.stringKey(); got != want {
				t.Fatalf("typed tuple serialization=%q, want legacy key %q", got, want)
			}
		})
	}
}

func TestNativeVLANTrackerStoresBothDirectionsWithTypedKeys(t *testing.T) {
	tracker := newNativeVLANTracker(t.TempDir(), "")
	now := time.Unix(1_800_000_000, 0)
	packet := networkPacket{
		src: netip.MustParseAddr("2001:db8::1"), dst: netip.MustParseAddr("2001:db8::2"),
		protocol: ipProtoTCP, srcPort: 49152, dstPort: 443, vlanID: 37, vlanKnown: true,
	}
	tracker.observe(packet, now)
	forward := nativeVLANFlowKey{protocol: packet.protocol, src: packet.src, dst: packet.dst, srcPort: packet.srcPort, dstPort: packet.dstPort}
	reverse := nativeVLANFlowKey{protocol: packet.protocol, src: packet.dst, dst: packet.src, srcPort: packet.dstPort, dstPort: packet.srcPort}
	if len(tracker.flows) != 2 {
		t.Fatalf("typed VLAN flow entries=%d, want forward and reverse", len(tracker.flows))
	}
	for _, key := range []nativeVLANFlowKey{forward, reverse} {
		state := tracker.flows[key]
		if state == nil || state.vlanID != 37 || !state.expires.Equal(now.Add(nativeVLANMapTTL)) {
			t.Fatalf("VLAN state for %q = %#v", key.stringKey(), state)
		}
	}
}

func TestCaptureMACTrackerTypedKeyExpiresWithEntry(t *testing.T) {
	tracker := newCaptureMACTracker(t.TempDir())
	now := time.Unix(1_800_000_000, 0)
	packet := networkPacket{src: netip.MustParseAddr("2001:db8:1234::1"), vlanID: 12, vlanKnown: true}
	mac := [6]byte{0x02, 0, 0, 0, 0, 1}
	tracker.observe(packet, mac, true, now)
	key := newCaptureMACKey(packet.src, 12, true)
	entry, ok := tracker.entries[key]
	if len(tracker.entries) != 1 || !ok || entry.macBytes != mac {
		t.Fatalf("typed capture MAC entry=%#v present=%v rows=%d", entry, ok, len(tracker.entries))
	}
	if got, want := captureMACMapKey(key.ip, key.vlanID, key.vlanKnown), "vlan:12|"+expandIPv6(packet.src); got != want {
		t.Fatalf("typed key serialization=%q", got)
	}
	if err := tracker.flush(now.Add(captureMACTTL+time.Second), false); err != nil {
		t.Fatalf("flush expired MAC map: %v", err)
	}
	if len(tracker.entries) != 0 {
		t.Fatalf("expired capture MAC rows=%d, want 0", len(tracker.entries))
	}
}

func TestQUICTupleIndexLookupAndDrop(t *testing.T) {
	r := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_000, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")
	tuple := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: 51000, dport: 443}
	key := quicInitialFlowKey{tuple: tuple, version: quicVersion1, dcid: "test-dcid"}
	state := &quicInitialState{clientInitialSeen: true, clientSCIDSet: true, clientSCID: []byte("client-cid"), last: now}
	r.quicInitial[key] = state
	r.indexQUICInitial(key, quicClientTuple(networkPacket{src: client, dst: server, srcPort: 51000, dstPort: 443}))

	serverPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51000}
	if !r.hasQUICClientFlowForServerPacketAt(serverPacket, now) {
		t.Fatal("indexed reverse QUIC packet was not matched")
	}
	_, gotState, ok := r.findQUICClientStateForServerPacket(serverPacket, quicLongHeader{initial: true, version: quicVersion1, dcid: []byte("client-cid")}, now)
	if !ok || gotState != state {
		t.Fatalf("indexed QUIC server-state lookup=(%p,%v), want (%p,true)", gotState, ok, state)
	}
	r.dropQUICInitial(key)
	if len(r.quicInitial) != 0 || len(r.quicInitialByTuple) != 0 {
		t.Fatalf("QUIC state/index after drop=%d/%d, want 0/0", len(r.quicInitial), len(r.quicInitialByTuple))
	}
}
