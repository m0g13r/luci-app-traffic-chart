package traffic

import (
	"net/netip"
	"testing"
	"time"
)

var cpuDiagSink bool

func BenchmarkCPUDiagCaptureVLANObserveV4(b *testing.B) {
	tracker := newNativeVLANTracker("/tmp", "1")
	p := networkPacket{src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("198.51.100.2"), protocol: ipProtoTCP, srcPort: 49152, dstPort: 443, vlanKnown: true}
	now := time.Unix(1800000000, 0)
	tracker.observe(p, now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tracker.observe(p, now.Add(time.Duration(i)*time.Millisecond))
	}
}
func BenchmarkCPUDiagCaptureVLANObserveV6(b *testing.B) {
	tracker := newNativeVLANTracker("/tmp", "1")
	p := networkPacket{src: netip.MustParseAddr("2001:db8:1234::1"), dst: netip.MustParseAddr("2001:db8:5678::2"), protocol: ipProtoTCP, srcPort: 49152, dstPort: 443, vlanKnown: true}
	now := time.Unix(1800000000, 0)
	tracker.observe(p, now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tracker.observe(p, now.Add(time.Duration(i)*time.Millisecond))
	}
}
func BenchmarkCPUDiagCaptureMACObserveV4(b *testing.B) {
	tracker := newCaptureMACTracker("/tmp")
	p := networkPacket{src: netip.MustParseAddr("192.0.2.1")}
	mac := [6]byte{0x02, 0, 0, 0, 0, 1}
	now := time.Unix(1800000000, 0)
	tracker.observe(p, mac, true, now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tracker.observe(p, mac, true, now.Add(time.Duration(i)*time.Millisecond))
	}
}
func BenchmarkCPUDiagCaptureMACObserveV6(b *testing.B) {
	tracker := newCaptureMACTracker("/tmp")
	p := networkPacket{src: netip.MustParseAddr("2001:db8:1234::1")}
	mac := [6]byte{0x02, 0, 0, 0, 0, 1}
	now := time.Unix(1800000000, 0)
	tracker.observe(p, mac, true, now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tracker.observe(p, mac, true, now.Add(time.Duration(i)*time.Millisecond))
	}
}
func BenchmarkCPUDiagQUICReverseCandidateScan(b *testing.B) {
	r := newSNIReader("", time.Hour)
	now := time.Unix(1800000000, 0)
	// Fill the bounded global QUIC map with 64 unrelated client flows.
	for i := 0; i < quicInitialMaxStates; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i), 0, 1})
		z := netip.AddrFrom4([4]byte{10, byte(i), 0, 2})
		tuple := sniKey{client: sniPacketAddress(a), server: sniPacketAddress(z), sport: uint16(40000 + i), dport: 443}
		key := quicInitialFlowKey{tuple: tuple, version: quicVersion1, dcid: string([]byte{byte(i + 1)})}
		r.quicInitial[key] = &quicInitialState{clientInitialSeen: true, clientSCIDSet: true, last: now}
	}
	packet := networkPacket{src: netip.MustParseAddr("192.0.2.2"), dst: netip.MustParseAddr("192.0.2.1"), protocol: ipProtoUDP, srcPort: 443, dstPort: 49152}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cpuDiagSink = r.hasQUICClientFlowForServerPacketAt(packet, now)
	}
}
func BenchmarkCPUDiagQUICReverseCandidateMatch(b *testing.B) {
	r := newSNIReader("", time.Hour)
	now := time.Unix(1800000000, 0)
	for i := 0; i < quicInitialMaxStates-1; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i), 0, 1})
		z := netip.AddrFrom4([4]byte{10, byte(i), 0, 2})
		tuple := sniKey{client: sniPacketAddress(a), server: sniPacketAddress(z), sport: uint16(40000 + i), dport: 443}
		key := quicInitialFlowKey{tuple: tuple, version: quicVersion1, dcid: string([]byte{byte(i + 1)})}
		r.quicInitial[key] = &quicInitialState{clientInitialSeen: true, clientSCIDSet: true, last: now}
	}
	client := netip.MustParseAddr("192.0.2.1")
	server := netip.MustParseAddr("192.0.2.2")
	tuple := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: 49152, dport: 443}
	key := quicInitialFlowKey{tuple: tuple, version: quicVersion1, dcid: "target"}
	r.quicInitial[key] = &quicInitialState{clientInitialSeen: true, clientSCIDSet: true, last: now}
	packet := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 49152}
	cpuDiagSink = r.hasQUICClientFlowForServerPacketAt(packet, now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cpuDiagSink = r.hasQUICClientFlowForServerPacketAt(packet, now)
	}
}

func BenchmarkCPUDiagNativeDPIUDP443(b *testing.B) {
	r := newNativeDPIReader("")
	packet := networkPacket{src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("198.51.100.2"), protocol: ipProtoUDP, srcPort: 50000, dstPort: 443, payload: make([]byte, 1200)}
	now := time.Unix(1800000000, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cpuDiagSink = r.processPacket(packet, now)
	}
}
func BenchmarkCPUDiagNativeDPIUDPGeneric(b *testing.B) {
	r := newNativeDPIReader("")
	packet := networkPacket{src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("198.51.100.2"), protocol: ipProtoUDP, srcPort: 50000, dstPort: 12345, payload: make([]byte, 1200)}
	now := time.Unix(1800000000, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cpuDiagSink = r.processPacket(packet, now)
	}
}
