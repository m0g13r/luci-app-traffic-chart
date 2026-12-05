package traffic

import (
	"net/netip"
	"testing"
	"time"
)

var dpiRegistryCPUSink bool

func benchmarkDPIRegistryACK(b *testing.B) {
	b.Helper()
	now := time.Unix(1_800_000_000, 0)
	native := newNativeDPIReader("")
	sni := newSNIReader("", time.Hour)
	sni.shareNativeDPI = true
	native.quicMetadata = sni
	registry := newDPIEngineRegistry()
	if err := registry.Register(native); err != nil {
		b.Fatal(err)
	}
	if err := registry.Register(newSNIMetadataEngine(sni, nil, nil)); err != nil {
		b.Fatal(err)
	}
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 52000, dstPort: 443, seq: 1000, tcpFlags: 0x10,
	}
	flowKey := nativeDPIDetectionFlowKey(packet)
	state := &nativeDPIDetectionFlowState{
		application: "HTTPS", detectionComplete: true, firstSeen: now, lastSeen: now,
	}
	mapKey := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	state.cacheDPIMapKey(packet, mapKey)
	native.flowStates[flowKey] = state
	native.entries[mapKey] = nativeDPIEntry{App: "HTTPS", ExpiryUnix: now.Add(nativeDPIEntryTTL).Unix()}
	raw := makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 443, 1000, nil)
	parsed, ok := parseNetworkPacket(raw)
	if !ok {
		b.Fatal("ACK fixture did not parse")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dpiRegistryCPUSink = registry.ProcessPacket(parsed, raw, now)
	}
}

func BenchmarkDPIEngineRegistryHTTPSACK(b *testing.B) {
	benchmarkDPIRegistryACK(b)
}

func BenchmarkNativeDPIHTTPSACK(b *testing.B) {
	b.Helper()
	now := time.Unix(1_800_000_000, 0)
	native := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 52000, dstPort: 443, seq: 1000, tcpFlags: 0x10,
	}
	flowKey := nativeDPIDetectionFlowKey(packet)
	state := &nativeDPIDetectionFlowState{application: "HTTPS", detectionComplete: true, firstSeen: now, lastSeen: now}
	mapKey := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	state.cacheDPIMapKey(packet, mapKey)
	native.flowStates[flowKey] = state
	native.entries[mapKey] = nativeDPIEntry{App: "HTTPS", ExpiryUnix: now.Add(nativeDPIEntryTTL).Unix()}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dpiRegistryCPUSink = native.processPacket(packet, now)
	}
}
