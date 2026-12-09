package traffic

import (
	"net/netip"
	"testing"
	"time"
)

var hotPathBenchmarkSink bool
var hotPathDirectionSink int

func BenchmarkNativeDPIDetectionFlowKey(b *testing.B) {
	packet := networkPacket{
		src:      netip.MustParseAddr("192.0.2.123"),
		dst:      netip.MustParseAddr("2001:db8:1234:5678::abcd"),
		protocol: ipProtoTCP,
		srcPort:  49152,
		dstPort:  443,
	}
	reader := newNativeDPIReader("")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hotPathBenchmarkSink = reader.flowStates[nativeDPIDetectionFlowKey(packet)] != nil
	}
}

func BenchmarkNativeDPITCPDirection(b *testing.B) {
	packet := networkPacket{
		src:      netip.MustParseAddr("192.0.2.123"),
		dst:      netip.MustParseAddr("2001:db8:1234:5678::abcd"),
		protocol: ipProtoTCP,
		srcPort:  49152,
		dstPort:  443,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hotPathDirectionSink = nativeDPITCPDirection(packet)
	}
}

func BenchmarkNativeDPIProcessPacketTCP(b *testing.B) {
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src:      netip.MustParseAddr("192.0.2.123"),
		dst:      netip.MustParseAddr("198.51.100.44"),
		protocol: ipProtoTCP,
		srcPort:  49152,
		dstPort:  23456,
		payload:  []byte("not-a-known-protocol-payload"),
	}
	now := time.Unix(1_800_000_000, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hotPathBenchmarkSink = reader.processPacket(packet, now)
	}
}

func BenchmarkNativeDPIProcessPacketTCPManyFlows(b *testing.B) {
	reader := newNativeDPIReader("")
	packets := make([]networkPacket, 256)
	for i := range packets {
		packets[i] = networkPacket{
			src:      netip.MustParseAddr("192.0.2.123"),
			dst:      netip.MustParseAddr("198.51.100.44"),
			protocol: ipProtoTCP,
			srcPort:  uint16(40000 + i),
			dstPort:  23456,
			payload:  []byte("not-a-known-protocol-payload"),
		}
	}
	now := time.Unix(1_800_000_000, 0)
	// Populate per-flow state before timing so map growth and first-packet
	// setup do not hide the steady-state per-packet key cost.
	for _, packet := range packets {
		reader.processPacket(packet, now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hotPathBenchmarkSink = reader.processPacket(packets[i&255], now)
	}
}

func BenchmarkNativeDPIProcessPacketUDPManyFlows(b *testing.B) {
	reader := newNativeDPIReader("")
	packets := make([]networkPacket, 256)
	for i := range packets {
		packets[i] = networkPacket{
			src:      netip.MustParseAddr("192.0.2.123"),
			dst:      netip.MustParseAddr("198.51.100.44"),
			protocol: ipProtoUDP,
			srcPort:  uint16(40000 + i),
			dstPort:  23456,
			payload:  []byte("not-a-known-udp-payload"),
		}
	}
	now := time.Unix(1_800_000_000, 0)
	// Populate per-flow state before timing so map growth and first-packet
	// setup do not hide the steady-state per-packet key cost.
	for _, packet := range packets {
		reader.processPacket(packet, now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hotPathBenchmarkSink = reader.processPacket(packets[i&255], now)
	}
}

func BenchmarkNativeDPIGTPProcessPacketManyFlows(b *testing.B) {
	reader := newNativeDPIReader("")
	outerSrc := netip.MustParseAddr("203.0.113.1")
	outerDst := netip.MustParseAddr("203.0.113.2")
	gtp := &gtpPacketMetadata{Version: 1, OuterIPVersion: 4, OuterSrc: outerSrc, OuterDst: outerDst}
	packets := make([]networkPacket, 256)
	for i := range packets {
		packets[i] = networkPacket{
			src:      netip.MustParseAddr("192.0.2.123"),
			dst:      netip.MustParseAddr("198.51.100.44"),
			protocol: ipProtoUDP,
			srcPort:  uint16(40000 + i),
			dstPort:  2152,
			payload:  []byte("gtp-user-data"),
			gtp:      gtp,
		}
	}
	now := time.Unix(1_800_000_000, 0)
	// Populate per-flow state before timing so map growth and first-packet
	// setup do not hide the steady-state per-packet key cost.
	for _, packet := range packets {
		reader.processPacket(packet, now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hotPathBenchmarkSink = reader.processPacket(packets[i&255], now)
	}
}

func BenchmarkNativeDPITLSExtraFlowMatchesPacket(b *testing.B) {
	extra := nativeDPITLSExtraFlowState{
		clientAddr: netip.MustParseAddr("192.0.2.123"),
		serverAddr: netip.MustParseAddr("2001:db8:1234:5678::abcd"),
		clientPort: 49152,
		serverPort: 443,
	}
	packet := networkPacket{
		src: extra.serverAddr, dst: extra.clientAddr,
		srcPort: extra.serverPort, dstPort: extra.clientPort,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hotPathBenchmarkSink = extra.matchesPacket(packet)
	}
}
