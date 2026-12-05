package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestNativeDPIDetectionFlowKeyIsBidirectionalAndProtocolSpecific(t *testing.T) {
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("2001:db8::20")
	forward := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 49152, dstPort: 443}
	reverse := networkPacket{src: server, dst: client, protocol: ipProtoTCP, srcPort: 443, dstPort: 49152}
	if got, want := nativeDPIDetectionFlowKey(forward), nativeDPIDetectionFlowKey(reverse); got != want {
		t.Fatalf("forward/reverse flow keys differ: forward=%+v reverse=%+v", got, want)
	}
	udp := forward
	udp.protocol = ipProtoUDP
	if nativeDPIDetectionFlowKey(forward) == nativeDPIDetectionFlowKey(udp) {
		t.Fatal("TCP and UDP flows aliased")
	}
	differentPort := forward
	differentPort.dstPort++
	if nativeDPIDetectionFlowKey(forward) == nativeDPIDetectionFlowKey(differentPort) {
		t.Fatal("different port tuple aliased")
	}
}

func TestNativeDPIEndpointOrderUsesBinaryAddressesAndNumericPorts(t *testing.T) {
	cases := []struct {
		name string
		a    netip.Addr
		ap   uint16
		b    netip.Addr
		bp   uint16
	}{
		{
			name: "IPv4 binary address order",
			a:    netip.MustParseAddr("10.0.0.1"), ap: 99,
			b: netip.MustParseAddr("2.0.0.1"), bp: 100,
		},
		{
			name: "numeric port order",
			a:    netip.MustParseAddr("192.0.2.1"), ap: 80,
			b: netip.MustParseAddr("192.0.2.1"), bp: 10000,
		},
		{
			name: "IPv4 before IPv6",
			a:    netip.MustParseAddr("255.255.255.255"), ap: 65535,
			b: netip.MustParseAddr("::1"), bp: 1,
		},
		{
			name: "IPv6 binary address order",
			a:    netip.MustParseAddr("2001:db8::10"), ap: 443,
			b: netip.MustParseAddr("2001:db8::2"), bp: 443,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.a.Compare(tc.b)
			if want == 0 {
				switch {
				case tc.ap < tc.bp:
					want = -1
				case tc.ap > tc.bp:
					want = 1
				}
			}
			got := compareNativeDPIEndpoints(tc.a, tc.ap, tc.b, tc.bp)
			if (got < 0) != (want < 0) || (got > 0) != (want > 0) {
				t.Fatalf("binary comparator order=%d; want=%d (%s:%d vs %s:%d)", got, want, tc.a, tc.ap, tc.b, tc.bp)
			}
		})
	}
}

func TestNativeDPITCPDirectionIsStableAndReversible(t *testing.T) {
	forward := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 49152, dstPort: 443,
	}
	reverse := networkPacket{
		src: forward.dst, dst: forward.src,
		protocol: ipProtoTCP, srcPort: forward.dstPort, dstPort: forward.srcPort,
	}
	if got, want := nativeDPITCPDirection(forward)+nativeDPITCPDirection(reverse), 1; got != want {
		t.Fatalf("opposite directions sum to %d; want 1", got)
	}
	if got, want := nativeDPIDetectionFlowKey(forward), nativeDPIDetectionFlowKey(reverse); got != want {
		t.Fatalf("direction change altered flow identity: forward=%+v reverse=%+v", got, want)
	}
}

func TestNativeDPIDetectionFlowKeyRejectsInvalidAddressesAndProtocol(t *testing.T) {
	valid := networkPacket{
		src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("192.0.2.2"),
		protocol: ipProtoTCP, srcPort: 1, dstPort: 2,
	}
	if nativeDPIDetectionFlowKey(valid) == (nativeDPIFlowKey{}) {
		t.Fatal("valid TCP tuple produced an empty key")
	}
	invalidAddress := valid
	invalidAddress.src = netip.Addr{}
	if nativeDPIDetectionFlowKey(invalidAddress) != (nativeDPIFlowKey{}) {
		t.Fatal("invalid address produced a flow key")
	}
	invalidProtocol := valid
	invalidProtocol.protocol = 250
	if nativeDPIDetectionFlowKey(invalidProtocol) != (nativeDPIFlowKey{}) {
		t.Fatal("unsupported protocol produced a flow key")
	}
}

func TestNativeDPIFlowKeyPreservesBidirectionalGTPRows(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 49152, dstPort: 2152,
		gtp: &gtpPacketMetadata{
			Version: 1, OuterIPVersion: 4,
			OuterSrc: netip.MustParseAddr("203.0.113.1"),
			OuterDst: netip.MustParseAddr("203.0.113.2"),
			TEID:     0x12345678,
		},
	}
	reader.updateGTPFlow(packet, now)
	if len(reader.gtpFlows) != 1 {
		t.Fatalf("GTP flow states = %d, want 1", len(reader.gtpFlows))
	}
	rows := nativeGTPRowsFromReader(reader, now)
	forward := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverse := tupleKey("udp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	for _, key := range []string{forward, reverse} {
		entry, ok := rows[key]
		if !ok {
			t.Fatalf("GTP snapshot omitted tuple %q; rows=%v", key, rows)
		}
		if entry.Version != 1 || entry.OuterIPVersion != 4 {
			t.Fatalf("GTP tuple %q has metadata %+v", key, entry)
		}
	}
}

func TestNativeDPIFlowMapKeyCachePreservesCanonicalDirections(t *testing.T) {
	cases := []struct {
		name   string
		packet networkPacket
	}{
		{
			name: "IPv4",
			packet: networkPacket{
				src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
				protocol: ipProtoTCP, srcPort: 49152, dstPort: 443,
			},
		},
		{
			name: "IPv6",
			packet: networkPacket{
				src: netip.MustParseAddr("2001:db8:1234:5678::10"), dst: netip.MustParseAddr("2001:db8:abcd:9876::20"),
				protocol: ipProtoUDP, srcPort: 53000, dstPort: 53,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forward := tc.packet
			reverse := tc.packet
			reverse.src, reverse.dst = tc.packet.dst, tc.packet.src
			reverse.srcPort, reverse.dstPort = tc.packet.dstPort, tc.packet.srcPort
			state := &nativeDPIDetectionFlowState{}
			forwardKey := tupleKey(protocolName(forward.protocol), forward.src.String(), forward.dst.String(), int(forward.srcPort), int(forward.dstPort))
			reverseKey := tupleKey(protocolName(reverse.protocol), reverse.src.String(), reverse.dst.String(), int(reverse.srcPort), int(reverse.dstPort))
			if got := state.cacheDPIMapKey(forward, forwardKey); got != forwardKey {
				t.Fatalf("cached forward key = %q, want %q", got, forwardKey)
			}
			if got := state.dpiMapKeyForPacket(reverse); got != reverseKey {
				t.Fatalf("cached reverse key = %q, want %q", got, reverseKey)
			}
			if got := state.dpiMapKeyForPacket(forward); got != forwardKey {
				t.Fatalf("cached forward key after reverse lookup = %q, want %q", got, forwardKey)
			}
		})
	}
}

func TestNativeDPICompletedFlowRefreshIsRateLimitedWithoutLosingLiveEntry(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	reader := newNativeDPIReader("")
	reader.dirty = false
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 49152, dstPort: 443,
		payload: []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00},
	}
	state := &nativeDPIDetectionFlowState{
		application: "HTTPS", detectionComplete: true, firstSeen: now, lastSeen: now,
	}
	key := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	state.cacheDPIMapKey(packet, key)
	state.dpiMapLastRefresh[nativeDPITCPDirection(packet)] = now.Unix()
	reader.flowStates[nativeDPIDetectionFlowKey(packet)] = state
	originalExpiry := now.Add(nativeDPIEntryTTL).Unix()
	reader.entries[key] = nativeDPIEntry{App: "HTTPS", ExpiryUnix: originalExpiry}

	// Activity inside the five-second refresh window must not rebuild/write the
	// DPI map row, but the existing row remains live with ample TTL remaining.
	reader.processPacket(packet, now.Add(4*time.Second))
	if got := reader.entries[key].ExpiryUnix; got != originalExpiry {
		t.Fatalf("expiry refreshed inside throttle window: got %d want %d", got, originalExpiry)
	}
	if reader.dirty {
		t.Fatal("DPI map became dirty inside refresh window")
	}

	// At the refresh boundary the in-memory expiry is extended again; the
	// existing record ten-second dirty threshold remains unchanged.
	refreshAt := now.Add(nativeDPIEntryRefreshInterval)
	reader.processPacket(packet, refreshAt)
	wantExpiry := refreshAt.Add(nativeDPIEntryTTL).Unix()
	if got := reader.entries[key].ExpiryUnix; got != wantExpiry {
		t.Fatalf("expiry after refresh = %d, want %d", got, wantExpiry)
	}
}

func TestNativeDPICompletedFlowRefreshRecreatesMissingDirectionalRow(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 53000, dstPort: 443,
		payload: []byte{0x01},
	}
	state := &nativeDPIDetectionFlowState{
		application: "HTTPS", detectionComplete: true, firstSeen: now, lastSeen: now,
	}
	reader.flowStates[nativeDPIDetectionFlowKey(packet)] = state
	reader.processPacket(packet, now)
	key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	entry, ok := reader.entries[key]
	if !ok {
		t.Fatal("completed active flow did not recreate missing DPI map row")
	}
	if entry.App != "HTTPS" || entry.ExpiryUnix != now.Add(nativeDPIEntryTTL).Unix() {
		t.Fatalf("recreated DPI map row = %+v", entry)
	}
}

func TestNativeDPICompletedFlowChecksTCPStreamLazilyAndDirectionally(t *testing.T) {
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("2001:db8::10"), dst: netip.MustParseAddr("2001:db8::20"),
		protocol: ipProtoTCP, srcPort: 49152, dstPort: 443,
	}
	forwardKey := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	reader.tcpStreams[forwardKey] = &nativeDPITCPStream{}
	if !reader.hasTCPStreamForPacket(packet) {
		t.Fatal("forward TCP stream was not found")
	}
	packet.src, packet.dst = packet.dst, packet.src
	packet.srcPort, packet.dstPort = packet.dstPort, packet.srcPort
	if reader.hasTCPStreamForPacket(packet) {
		t.Fatal("reverse packet unexpectedly matched forward-only stream key")
	}
	packet.protocol = ipProtoUDP
	if reader.hasTCPStreamForPacket(packet) {
		t.Fatal("UDP packet matched a TCP stream")
	}
}
