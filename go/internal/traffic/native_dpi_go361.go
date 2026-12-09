package traffic

import (
	"encoding/binary"
	"net/netip"
)

var nativeLineIPv4Prefixes = [...]netip.Prefix{
	netip.MustParsePrefix("43.223.0.0/16"),
	netip.MustParsePrefix("103.2.28.0/24"),
	netip.MustParsePrefix("103.2.30.0/23"),
	netip.MustParsePrefix("119.235.224.0/24"),
	netip.MustParsePrefix("119.235.232.0/24"),
	netip.MustParsePrefix("119.235.235.0/24"),
	netip.MustParsePrefix("119.235.236.0/23"),
	netip.MustParsePrefix("125.209.252.0/24"),
	netip.MustParsePrefix("147.92.128.0/17"),
	netip.MustParsePrefix("203.104.128.0/20"),
	netip.MustParsePrefix("203.104.144.0/21"),
	netip.MustParsePrefix("203.104.152.0/22"),
	netip.MustParsePrefix("203.104.156.0/23"),
	netip.MustParsePrefix("203.104.158.0/24"),
}

func nativeLineIPv4Address(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	for _, prefix := range nativeLineIPv4Prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isNativeLineIPv4CallSignature(payload []byte) bool {
	if len(payload) == 110 && len(payload) >= 4 &&
		payload[0] == 0xb6 && payload[1] == 0x18 && payload[2] == 0 && payload[3] == 0x6a {
		return true
	}
	if len(payload) >= 738 && (payload[0] == 0xda || payload[0] == 0xdb) &&
		payload[4] == 0x06 && payload[5] == 0x02 {
		return true
	}
	if len(payload) >= 150 && (payload[0] == 0xd9 || payload[0] == 0xd8) &&
		(payload[1]&0xf0 == 0x90 || payload[1]&0xf0 == 0xd0 || payload[1]&0xf0 == 0xe0) &&
		payload[4] == 0x06 && payload[5] == 0x02 {
		return true
	}
	if len(payload) == 46 && binary.BigEndian.Uint32(payload[:4]) == 0xb6130006 {
		return true
	}
	if len(payload) == 8 && binary.BigEndian.Uint32(payload[:4]) == 0xb6070004 {
		return true
	}
	if len(payload) == 16 && binary.BigEndian.Uint32(payload[:4]) == 0xb609000c {
		return true
	}
	if len(payload) >= 2 && payload[0] == 0xd0 {
		switch payload[1] {
		case 0xb3, 0xb4, 0xda, 0xdb:
			return true
		}
	}
	return false
}
