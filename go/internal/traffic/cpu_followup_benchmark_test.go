package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func benchmarkCompletedDPIFlows(b *testing.B, protocol uint8, ipv6 bool) {
	b.Helper()
	reader := newNativeDPIReader("")
	now := time.Unix(1_800_000_000, 0)
	packets := make([]networkPacket, 256)
	for i := range packets {
		var src, dst netip.Addr
		if ipv6 {
			src = netip.MustParseAddr("2001:db8:1234:5678::123")
			dst = netip.MustParseAddr("2001:db8:abcd:9876::456")
		} else {
			src = netip.MustParseAddr("192.0.2.123")
			dst = netip.MustParseAddr("198.51.100.44")
		}
		packet := networkPacket{
			src: src, dst: dst, protocol: protocol,
			srcPort: uint16(40000 + i), dstPort: 443,
			payload: []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00},
		}
		packets[i] = packet
		flowKey := nativeDPIDetectionFlowKey(packet)
		state := &nativeDPIDetectionFlowState{
			application: "HTTPS", detectionComplete: true, firstSeen: now, lastSeen: now,
		}
		key := tupleKey(protocolName(protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
		state.cacheDPIMapKey(packet, key)
		state.dpiMapLastRefresh[nativeDPITCPDirection(packet)] = now.Unix()
		reader.flowStates[flowKey] = state
		reader.entries[key] = nativeDPIEntry{App: "HTTPS", ExpiryUnix: now.Add(nativeDPIEntryTTL).Unix()}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		completedDPIPacketSink = reader.processPacket(packets[i&255], now)
	}
}

var completedDPIPacketSink bool

func BenchmarkNativeDPICompletedHTTPSv4TCP(b *testing.B) {
	benchmarkCompletedDPIFlows(b, ipProtoTCP, false)
}

func BenchmarkNativeDPICompletedHTTPSv4UDP(b *testing.B) {
	benchmarkCompletedDPIFlows(b, ipProtoUDP, false)
}

func BenchmarkNativeDPICompletedHTTPSv6TCP(b *testing.B) {
	benchmarkCompletedDPIFlows(b, ipProtoTCP, true)
}

func BenchmarkNativeDPICompletedHTTPSv6UDP(b *testing.B) {
	benchmarkCompletedDPIFlows(b, ipProtoUDP, true)
}
