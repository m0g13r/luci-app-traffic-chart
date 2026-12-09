package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestDeepAuditGTPInnerTupleCollisionDoesNotExportWrongTunnel(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("10.10.0.10"), dst: netip.MustParseAddr("10.20.0.20"),
		protocol: ipProtoUDP, srcPort: 49152, dstPort: 443,
		gtp: &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
			OuterSrc: netip.MustParseAddr("198.51.100.1"), OuterDst: netip.MustParseAddr("198.51.100.2"), TEID: 0x11111111},
	}
	reader.updateGTPFlow(packet, now)
	secondTunnel := packet
	secondTunnel.gtp = &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
		OuterSrc: netip.MustParseAddr("203.0.113.1"), OuterDst: netip.MustParseAddr("203.0.113.2"), TEID: 0x22222222}
	reader.updateGTPFlow(secondTunnel, now.Add(time.Second))

	rows := nativeGTPRowsFromReader(reader, now.Add(2*time.Second))
	if len(rows) != 0 {
		t.Fatalf("ambiguous inner tuple exported as if it belonged to one tunnel: rows=%+v", rows)
	}
}

func TestDeepAuditGTPBidirectionalTEIDsRemainPaired(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	reader := newNativeDPIReader("")
	forwardPacket := networkPacket{
		src: netip.MustParseAddr("10.10.0.10"), dst: netip.MustParseAddr("10.20.0.20"),
		protocol: ipProtoUDP, srcPort: 49152, dstPort: 443,
		gtp: &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
			OuterSrc: netip.MustParseAddr("198.51.100.1"), OuterDst: netip.MustParseAddr("198.51.100.2"), TEID: 0x11111111},
	}
	reversePacket := networkPacket{
		src: forwardPacket.dst, dst: forwardPacket.src,
		protocol: forwardPacket.protocol, srcPort: forwardPacket.dstPort, dstPort: forwardPacket.srcPort,
		gtp: &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
			OuterSrc: forwardPacket.gtp.OuterDst, OuterDst: forwardPacket.gtp.OuterSrc, TEID: 0x22222222},
	}
	reader.updateGTPFlow(forwardPacket, now)
	reader.updateGTPFlow(reversePacket, now.Add(time.Second))

	rows := nativeGTPRowsFromReader(reader, now.Add(2*time.Second))
	forward := tupleKey("udp", forwardPacket.src.String(), forwardPacket.dst.String(), int(forwardPacket.srcPort), int(forwardPacket.dstPort))
	entry, ok := rows[forward]
	if !ok || entry.LowerTEID != 0x11111111 || entry.UpperTEID != 0x22222222 {
		t.Fatalf("valid bidirectional tunnel metadata = %+v, exists=%v; want lower/upper TEIDs 0x11111111/0x22222222", entry, ok)
	}
}

func TestDeepAuditGTPSameTunnelEndpointsButConflictingSameDirectionTEIDIsAmbiguous(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("10.10.0.10"), dst: netip.MustParseAddr("10.20.0.20"),
		protocol: ipProtoUDP, srcPort: 49152, dstPort: 443,
		gtp: &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
			OuterSrc: netip.MustParseAddr("198.51.100.1"), OuterDst: netip.MustParseAddr("198.51.100.2"), TEID: 0x11111111},
	}
	reader.updateGTPFlow(packet, now)
	conflict := packet
	conflict.gtp = &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
		OuterSrc: packet.gtp.OuterSrc, OuterDst: packet.gtp.OuterDst, TEID: 0x22222222}
	reader.updateGTPFlow(conflict, now.Add(time.Second))
	if rows := nativeGTPRowsFromReader(reader, now.Add(2*time.Second)); len(rows) != 0 {
		t.Fatalf("same-direction TEID collision exported ambiguous tunnel metadata: %+v", rows)
	}
}

func TestDeepAuditGTPAmbiguityClearsOnlyAfterInnerFlowIdleTimeout(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("10.10.0.10"), dst: netip.MustParseAddr("10.20.0.20"),
		protocol: ipProtoUDP, srcPort: 49152, dstPort: 443,
		gtp: &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
			OuterSrc: netip.MustParseAddr("198.51.100.1"), OuterDst: netip.MustParseAddr("198.51.100.2"), TEID: 0x11111111},
	}
	otherTunnel := packet
	otherTunnel.gtp = &gtpPacketMetadata{Version: 1, OuterIPVersion: 4,
		OuterSrc: netip.MustParseAddr("203.0.113.1"), OuterDst: netip.MustParseAddr("203.0.113.2"), TEID: 0x22222222}
	reader.updateGTPFlow(packet, now)
	reader.updateGTPFlow(otherTunnel, now.Add(time.Second))

	// Activity on only one of the colliding tunnels must not silently clear the
	// ambiguity while the shared inner tuple is still inside its idle window.
	reader.updateGTPFlow(packet, now.Add(2*time.Second))
	if rows := nativeGTPRowsFromReader(reader, now.Add(3*time.Second)); len(rows) != 0 {
		t.Fatalf("still-active ambiguous tuple became exportable: %+v", rows)
	}
	if len(reader.gtpFlows) != 1 || !reader.gtpFlows[nativeDPIDetectionFlowKey(packet)].ambiguous {
		t.Fatal("ambiguous tunnel state was not retained while the inner tuple remained active")
	}

	// Once the inner tuple has been idle for the full state TTL, a new packet
	// is allowed to establish a fresh, unambiguous tunnel association.
	newTunnel := otherTunnel
	reader.updateGTPFlow(newTunnel, now.Add(nativeDPIStateTTL+3*time.Second))
	rows := nativeGTPRowsFromReader(reader, now.Add(nativeDPIStateTTL+4*time.Second))
	key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	entry, ok := rows[key]
	lower, upper := newTunnel.gtp.OuterSrc, newTunnel.gtp.OuterDst
	if lower.Compare(upper) > 0 {
		lower, upper = upper, lower
	}
	if !ok || entry.LowerIP != lower || entry.UpperIP != upper || entry.LowerTEID != newTunnel.gtp.TEID {
		t.Fatalf("fresh post-idle tunnel association = %+v, exists=%v; want endpoints %s/%s and lower TEID %#x", entry, ok, lower, upper, newTunnel.gtp.TEID)
	}
}
