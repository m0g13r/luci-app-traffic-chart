package traffic

import (
	"net/netip"
	"testing"
	"time"
)

var sniCPUDiagSink bool

func TestSNIACKTupleIndexKeepsExpiryRefreshAndReverseFingerprintLookup(t *testing.T) {
	r := newSNIReader("", time.Hour)
	now := time.Unix(1_800_000_000, 0)
	client := netip.MustParseAddr("2001:db8:1234::1")
	server := netip.MustParseAddr("2001:db8:5678::2")
	key := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: 49152, dport: 443}
	r.entries[key] = sniEntry{key: key, host: "example.test", expiry: now.Add(30 * time.Second), expiryUnix: float64(now.Add(30*time.Second).UnixNano()) / 1e9}
	packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 49152, dstPort: 443}
	r.processNetworkPacket(packet, now)
	if got := r.entries[key].expiry; !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("ACK did not refresh indexed SNI row: got %v", got)
	}
	if got := r.entryTupleIndex[sniTupleFromPacket(packet)]; got != key {
		t.Fatalf("SNI tuple index key = %#v, want %#v", got, key)
	}

	r.tlsFingerprints[key] = tlsFingerprintMapEntry{Key: key, Fingerprint: tlsClientHelloFingerprint{JA3: "00000000000000000000000000000000", JA4: "t13d1516h2_8daaf6152771_02713d6af862", Transport: 't'}, ExpiryUnix: float64(now.Add(time.Hour).UnixNano()) / 1e9}
	serverPacket := networkPacket{src: server, dst: client, protocol: ipProtoTCP, srcPort: 443, dstPort: 49152}
	if !r.hasTLSClientFlowForServerPacketAt(serverPacket, now) {
		t.Fatal("reverse-direction server packet did not find indexed TLS client flow")
	}
	serverPacket.srcPort = 8443
	if r.hasTLSClientFlowForServerPacketAt(serverPacket, now) {
		t.Fatal("reverse-direction lookup matched a different server port")
	}
}

func BenchmarkCPUDiagSNIProcessACKv4(b *testing.B) {
	r := newSNIReader("", time.Hour)
	now := time.Unix(1_800_000_000, 0)
	client, server := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.2")
	key := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: 49152, dport: 443}
	r.entries[key] = sniEntry{key: key, host: "example.test", expiry: now.Add(time.Hour), expiryUnix: float64(now.Add(time.Hour).Unix())}
	packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 49152, dstPort: 443, seq: 1000}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.processNetworkPacket(packet, now)
	}
}

func BenchmarkCPUDiagSNIProcessACKv6(b *testing.B) {
	r := newSNIReader("", time.Hour)
	now := time.Unix(1_800_000_000, 0)
	client, server := netip.MustParseAddr("2001:db8:1234::1"), netip.MustParseAddr("2001:db8:5678::2")
	key := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: 49152, dport: 443}
	r.entries[key] = sniEntry{key: key, host: "example.test", expiry: now.Add(time.Hour), expiryUnix: float64(now.Add(time.Hour).Unix())}
	packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 49152, dstPort: 443, seq: 1000}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.processNetworkPacket(packet, now)
	}
}

func BenchmarkCPUDiagSNIServerACKv4(b *testing.B) {
	r := newSNIReader("", time.Hour)
	now := time.Unix(1_800_000_000, 0)
	client, server := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.2")
	key := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: 49152, dport: 443}
	r.tlsFingerprints[key] = tlsFingerprintMapEntry{Fingerprint: tlsClientHelloFingerprint{Transport: 't'}, ExpiryUnix: float64(now.Add(time.Hour).Unix())}
	packet := networkPacket{src: server, dst: client, protocol: ipProtoTCP, srcPort: 443, dstPort: 49152}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sniCPUDiagSink = r.hasTLSClientFlowForServerPacketAt(packet, now)
	}
}

func BenchmarkCPUDiagSNIServerACKv6(b *testing.B) {
	r := newSNIReader("", time.Hour)
	now := time.Unix(1_800_000_000, 0)
	client, server := netip.MustParseAddr("2001:db8:1234::1"), netip.MustParseAddr("2001:db8:5678::2")
	key := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: 49152, dport: 443}
	r.tlsFingerprints[key] = tlsFingerprintMapEntry{Fingerprint: tlsClientHelloFingerprint{Transport: 't'}, ExpiryUnix: float64(now.Add(time.Hour).Unix())}
	packet := networkPacket{src: server, dst: client, protocol: ipProtoTCP, srcPort: 443, dstPort: 49152}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sniCPUDiagSink = r.hasTLSClientFlowForServerPacketAt(packet, now)
	}
}
