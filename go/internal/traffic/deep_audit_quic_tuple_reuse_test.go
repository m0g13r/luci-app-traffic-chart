package traffic

import (
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
)

func TestDeepAuditQUICTupleReuseWithoutSNIInvalidatesPriorHostname(t *testing.T) {
	reader := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_000, 0)
	client := netip.MustParseAddr("192.0.2.90")
	server := netip.MustParseAddr("198.51.100.90")
	firstDCID, _ := hex.DecodeString("8394c8f03e515708")
	secondDCID, _ := hex.DecodeString("0102030405060708")
	packet := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 52000, dstPort: 443}
	key := sniKey{client: client.String(), server: server.String(), sport: 52000, dport: 443}

	packet.payload = makeQUICInitialTestPacket(t, quicVersion1, firstDCID, 0, 0, makeClientHelloSNI("old.example.com")[5:])
	reader.processNetworkPacket(packet, now)
	if got := reader.entries[key].host; got != "old.example.com" {
		t.Fatalf("initial SNI=%q", got)
	}

	// A new QUIC connection reuses the same UDP 5-tuple but sends a fresh DCID
	// and a valid ClientHello without a server_name extension.
	packet.payload = makeQUICInitialTestPacket(t, quicVersion1, secondDCID, 0, 0, makeClientHelloSNI("")[5:])
	reader.processNetworkPacket(packet, now.Add(time.Second))
	if got := reader.entries[key].host; got != "" {
		t.Fatalf("stale QUIC hostname survived tuple reuse without SNI: %q", got)
	}
}

func TestDeepAuditQUICTupleReuseSuppressesAmbiguousClientAndRecoversAfterIdle(t *testing.T) {
	reader := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_100, 0)
	client := netip.MustParseAddr("192.0.2.91")
	server := netip.MustParseAddr("198.51.100.91")
	firstDCID, _ := hex.DecodeString("8394c8f03e515708")
	secondDCID, _ := hex.DecodeString("1112131415161718")
	thirdDCID, _ := hex.DecodeString("2122232425262728")
	packet := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 52001, dstPort: 443}
	key := sniKey{client: client.String(), server: server.String(), sport: 52001, dport: 443}

	packet.payload = makeQUICInitialTestPacket(t, quicVersion1, firstDCID, 0, 0, makeClientHelloSNI("old.example.com")[5:])
	reader.processNetworkPacket(packet, now)
	if got := reader.entries[key].host; got != "old.example.com" {
		t.Fatalf("initial SNI=%q", got)
	}

	// A second DCID appears on the same UDP tuple before the prior QUIC
	// connection's Initial idle window expires. Its hostname is not safe to
	// publish into the tuple-only SNI/TLS compatibility maps.
	packet.payload = makeQUICInitialTestPacket(t, quicVersion1, secondDCID, 0, 0, makeClientHelloSNI("new.example.com")[5:])
	reader.processNetworkPacket(packet, now.Add(time.Second))
	if _, ok := reader.entries[key]; ok {
		t.Fatalf("QUIC SNI was published while tuple was ambiguous: %+v", reader.entries[key])
	}
	if _, ok := reader.tlsFingerprints[key]; ok {
		t.Fatalf("QUIC TLS fingerprint was published while tuple was ambiguous")
	}

	// Once the ambiguity/Initial state idle window expires, a fresh connection
	// on the same tuple may be classified again.
	reader.clean(now.Add(quicInitialStateTTL + 2*time.Second))
	packet.payload = makeQUICInitialTestPacket(t, quicVersion1, thirdDCID, 0, 0, makeClientHelloSNI("recovered.example.com")[5:])
	reader.processNetworkPacket(packet, now.Add(quicInitialStateTTL+3*time.Second))
	if got := reader.entries[key].host; got != "recovered.example.com" {
		t.Fatalf("QUIC SNI did not recover after idle expiry: %q", got)
	}
}

func TestDeepAuditQUICTupleReuseAfterInitialExpiryInvalidatesPriorHostname(t *testing.T) {
	reader := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_200, 0)
	client := netip.MustParseAddr("192.0.2.92")
	server := netip.MustParseAddr("198.51.100.92")
	firstDCID, _ := hex.DecodeString("8394c8f03e515708")
	secondDCID, _ := hex.DecodeString("3132333435363738")
	packet := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 52002, dstPort: 443}
	key := sniKey{client: client.String(), server: server.String(), sport: 52002, dport: 443}

	packet.payload = makeQUICInitialTestPacket(t, quicVersion1, firstDCID, 0, 0, makeClientHelloSNI("old.example.com")[5:])
	reader.processNetworkPacket(packet, now)
	if got := reader.entries[key].host; got != "old.example.com" {
		t.Fatalf("initial SNI=%q", got)
	}
	if fp, ok := reader.tlsFingerprints[key]; !ok || fp.Fingerprint.Transport != 'q' {
		t.Fatalf("expected live QUIC fingerprint after first connection, got %+v exists=%v", fp, ok)
	}

	// The Initial state expires sooner than the SNI/TLS compatibility maps.
	reader.clean(now.Add(quicInitialStateTTL + 2*time.Second))
	if len(reader.quicInitial) != 0 || len(reader.quicClientFlows) != 0 {
		t.Fatalf("Initial state did not expire: initials=%d flows=%d", len(reader.quicInitial), len(reader.quicClientFlows))
	}
	if _, ok := reader.tlsFingerprints[key]; !ok {
		t.Fatalf("QUIC fingerprint unexpectedly expired with Initial state")
	}

	// A replacement connection without SNI must not inherit the still-live
	// hostname merely because the previous Initial state has already expired.
	packet.payload = makeQUICInitialTestPacket(t, quicVersion1, secondDCID, 0, 0, makeClientHelloSNI("")[5:])
	reader.processNetworkPacket(packet, now.Add(quicInitialStateTTL+3*time.Second))
	if got := reader.entries[key].host; got != "" {
		t.Fatalf("stale QUIC hostname survived tuple reuse after Initial idle expiry: %q", got)
	}
}
