//go:build linux

package traffic

import (
	"net/netip"
	"syscall"
	"testing"
)

// These fuzz targets exercise parsers with both valid protocol-shaped seeds and
// arbitrary malformed input. They intentionally assert the safety contract:
// malformed kernel/userspace payloads may be rejected, but must never panic.
func FuzzDeepAuditConntrackEntryParser(f *testing.F) {
	flow := Flow{
		Protocol: "tcp",
		Src:      netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.20"),
		ReplySrc: netip.MustParseAddr("203.0.113.20"), ReplyDst: netip.MustParseAddr("192.0.2.10"),
		SrcPort: 51000, DstPort: 443, ReplySPort: 443, ReplyDPort: 51000,
		Bytes: [2]uint64{400, 300}, Packets: [2]uint64{4, 3}, State: "ESTABLISHED", Zone: "5",
	}
	f.Add(testConntrackDumpEntry(f, flow)[nlmsgHeaderLen:])
	f.Add([]byte{})
	f.Add([]byte{syscall.AF_INET, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseConntrackDumpEntry(data)
	})
}

func FuzzDeepAuditRouteMessageParser(f *testing.F) {
	seed := routeMessage(syscall.AF_INET, 0, 0, rtTableMain, 16, rtScopeUniverse, rtnUnicast, 0,
		routeAttribute(rtaGateway, []byte{192, 0, 2, 1}),
		routeAttribute(rtaOutput, routeUint32Bytes(2)),
		routeAttribute(rtaPriority, routeUint32Bytes(100)),
	)
	f.Add(seed, uint8(syscall.AF_INET), uint8(routeDumpDefault))
	f.Add([]byte{}, uint8(syscall.AF_INET6), uint8(routeDumpIPv6Global))
	f.Fuzz(func(t *testing.T, data []byte, family, mode uint8) {
		var af byte
		if family&1 == 0 {
			af = syscall.AF_INET
		} else {
			af = syscall.AF_INET6
		}
		dumpMode := routeDumpDefault
		if mode&1 != 0 {
			dumpMode = routeDumpIPv6Global
		}
		_, _, _ = formatRouteMessage(data, af, dumpMode)
	})
}

func FuzzDeepAuditRouteAttributeParser(f *testing.F) {
	seed := append(routeAttribute(rtaGateway, []byte{192, 0, 2, 1}), routeAttribute(rtaPriority, routeUint32Bytes(77))...)
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseRouteAttributes(data)
	})
}

func FuzzDeepAuditBlobMessageDecoder(f *testing.F) {
	f.Add(encodeBlobMessageTable(map[string]any{
		"up":     true,
		"device": "wan",
		"metric": uint32(10),
		"nested": map[string]any{"ifname": "eth0"},
	}))
	f.Add([]byte{})
	f.Add([]byte{0x87, 0, 0, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeBlobMessageList(data, true)
	})
}
