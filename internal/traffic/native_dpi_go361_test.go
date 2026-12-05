package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestNativeDPIIdentifiesGo361LineCallIPv4Signatures(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
	}{
		{"110-byte header", append([]byte{0xb6, 0x18, 0x00, 0x6a}, make([]byte, 106)...)},
		{"large DA packet", go361LargeLinePacket(738, 0xda, 0, 0x06, 0x02)},
		{"large DB packet", go361LargeLinePacket(740, 0xdb, 0, 0x06, 0x02)},
		{"D9 subtype 9", go361LargeLinePacket(150, 0xd9, 0x90, 0x06, 0x02)},
		{"D8 subtype D", go361LargeLinePacket(151, 0xd8, 0xd0, 0x06, 0x02)},
		{"D9 subtype E", go361LargeLinePacket(152, 0xd9, 0xe0, 0x06, 0x02)},
		{"46-byte header", go361LinePacket(46, 0xb6130006)},
		{"8-byte header", go361LinePacket(8, 0xb6070004)},
		{"16-byte header", go361LinePacket(16, 0xb609000c)},
		{"D0 B3", []byte{0xd0, 0xb3}},
		{"D0 B4", []byte{0xd0, 0xb4}},
		{"D0 DA", []byte{0xd0, 0xda}},
		{"D0 DB", []byte{0xd0, 0xdb}},
	}
	now := time.Unix(1_801_600_000, 0)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			packet := extraUDPPacket(50000, 50002, tc.payload)
			packet.dst = netip.MustParseAddr("103.2.28.7")
			if !reader.processPacket(packet, now) {
				t.Fatal("LINE IPv4 signature was not accepted")
			}
			key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
			entry := reader.entries[key]
			if entry.App != "LineCall" || entry.ProtocolID != 310 {
				t.Fatalf("dpi.map entry=%#v", entry)
			}
		})
	}
}

func TestNativeDPIGo361LineCallIPv4SignaturesRequireLINEAddress(t *testing.T) {
	payload := go361LinePacket(8, 0xb6070004)
	for _, addr := range []netip.Addr{
		netip.MustParseAddr("198.51.100.20"),
		netip.MustParseAddr("2400:dcc0::1"),
	} {
		packet := extraUDPPacket(50000, 50002, payload)
		packet.dst = addr
		if got := observeNativeLineCall(packet, &nativeDPIDetectionFlowState{}); got != "" {
			t.Errorf("signature classified for non-IPv4-LINE address %s: %q", addr, got)
		}
	}
	if !nativeLineIPv4Address(netip.MustParseAddr("147.92.200.1")) {
		t.Fatal("LINE IPv4 range lookup missed an address in 147.92.128.0/17")
	}
	if nativeLineIPv4Address(netip.MustParseAddr("147.93.0.1")) {
		t.Fatal("LINE IPv4 range lookup accepted an address outside 147.92.128.0/17")
	}
}

func go361LargeLinePacket(size int, first, second, fifth, sixth byte) []byte {
	payload := make([]byte, size)
	payload[0], payload[1], payload[4], payload[5] = first, second, fifth, sixth
	return payload
}

func go361LinePacket(size int, signature uint32) []byte {
	payload := make([]byte, size)
	payload[0], payload[1], payload[2], payload[3] =
		byte(signature>>24), byte(signature>>16), byte(signature>>8), byte(signature)
	return payload
}
