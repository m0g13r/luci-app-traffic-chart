package traffic

import (
	"net/netip"
	"testing"
)

func BenchmarkLookupFlowNativeDPIEntry(b *testing.B) {
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")
	translatedServer := netip.MustParseAddr("10.0.0.20")
	flow := Flow{
		Protocol: "tcp",
		Src:      client, Dst: server, SrcPort: 52000, DstPort: 443,
		ReplySrc: translatedServer, ReplyDst: client, ReplySPort: 443, ReplyDPort: 52000,
	}
	now := int64(1_800_000_000)
	keyA := tupleKey("tcp", client.String(), server.String(), 52000, 443)
	keyB := tupleKey("tcp", client.String(), translatedServer.String(), 52000, 443)
	a := &Aggregator{nativeDPIMap: map[string]nativeDPIMapEntry{
		keyA: {App: "HTTPS", ProtocolID: uint16(netifyProtoHTTPS), MasterID: uint16(netifyProtoHTTPS), ExpiryUnix: now + 60},
		keyB: {App: "HTTPS", ProtocolID: uint16(netifyProtoHTTPS), MasterID: uint16(netifyProtoHTTPS), ExpiryUnix: now + 60},
	}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = a.lookupFlowNativeDPIEntry(flow, now)
	}
}
