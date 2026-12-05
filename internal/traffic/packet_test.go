package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func makeIPv4UDP(src, dst string, srcPort, dstPort uint16, payload []byte) []byte {
	srcIP := netip.MustParseAddr(src).As4()
	dstIP := netip.MustParseAddr(dst).As4()
	packet := make([]byte, 20+8+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8], packet[9] = 64, ipProtoUDP
	copy(packet[12:16], srcIP[:])
	copy(packet[16:20], dstIP[:])
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet
}

func makeIPv6UDP(src, dst string, srcPort, dstPort uint16, payload []byte) []byte {
	srcIP := netip.MustParseAddr(src).As16()
	dstIP := netip.MustParseAddr(dst).As16()
	packet := make([]byte, 40+8+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(8+len(payload)))
	packet[6], packet[7] = ipProtoUDP, 64
	copy(packet[8:24], srcIP[:])
	copy(packet[24:40], dstIP[:])
	binary.BigEndian.PutUint16(packet[40:42], srcPort)
	binary.BigEndian.PutUint16(packet[42:44], dstPort)
	binary.BigEndian.PutUint16(packet[44:46], uint16(8+len(payload)))
	copy(packet[48:], payload)
	return packet
}

func makeIPv4TCP(src, dst string, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	srcIP := netip.MustParseAddr(src).As4()
	dstIP := netip.MustParseAddr(dst).As4()
	packet := make([]byte, 20+20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8], packet[9] = 64, ipProtoTCP
	copy(packet[12:16], srcIP[:])
	copy(packet[16:20], dstIP[:])
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
	binary.BigEndian.PutUint32(packet[24:28], seq)
	packet[32] = 0x50
	packet[33] = 0x18
	copy(packet[40:], payload)
	return packet
}

func makeIPv6TCP(src, dst string, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	srcIP := netip.MustParseAddr(src).As16()
	dstIP := netip.MustParseAddr(dst).As16()
	packet := make([]byte, 40+20+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(20+len(payload)))
	packet[6], packet[7] = ipProtoTCP, 64
	copy(packet[8:24], srcIP[:])
	copy(packet[24:40], dstIP[:])
	binary.BigEndian.PutUint16(packet[40:42], srcPort)
	binary.BigEndian.PutUint16(packet[42:44], dstPort)
	binary.BigEndian.PutUint32(packet[44:48], seq)
	packet[52] = 0x50
	packet[53] = 0x18
	copy(packet[60:], payload)
	return packet
}

func TestParseNetworkPacketIPv4UDPAndTCP(t *testing.T) {
	udp := makeIPv4UDP("192.0.2.10", "198.51.100.53", 53000, 53, []byte{1, 2, 3})
	parsed, ok := parseNetworkPacket(udp)
	if !ok || parsed.protocol != ipProtoUDP || parsed.src.String() != "192.0.2.10" || parsed.dst.String() != "198.51.100.53" || parsed.srcPort != 53000 || parsed.dstPort != 53 || len(parsed.payload) != 3 {
		t.Fatalf("unexpected UDP decode: %#v, ok=%v", parsed, ok)
	}
	tcp := makeIPv4TCP("192.0.2.10", "198.51.100.53", 53001, 443, 99, []byte("payload"))
	parsed, ok = parseNetworkPacket(tcp)
	if !ok || parsed.protocol != ipProtoTCP || parsed.seq != 99 || parsed.dstPort != 443 || string(parsed.payload) != "payload" {
		t.Fatalf("unexpected TCP decode: %#v, ok=%v", parsed, ok)
	}
}

func TestParseNetworkPacketRejectsFragmentsAndTruncation(t *testing.T) {
	packet := makeIPv4UDP("192.0.2.1", "192.0.2.2", 53, 53, []byte{1, 2})
	packet[6] = 0x20 // More Fragments bit.
	if _, ok := parseNetworkPacket(packet); ok {
		t.Fatal("fragmented IPv4 datagram accepted")
	}
	packet = makeIPv4UDP("192.0.2.1", "192.0.2.2", 53, 53, []byte{1, 2})
	if _, ok := parseNetworkPacket(packet[:len(packet)-1]); ok {
		t.Fatal("truncated IPv4 datagram accepted")
	}
}

func TestParseNetworkPacketIPv6UDPAndExtensionHeader(t *testing.T) {
	payload := []byte{1, 2, 3, 4}
	packet := makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 53, payload)
	parsed, ok := parseNetworkPacket(packet)
	if !ok || parsed.protocol != ipProtoUDP || parsed.src.String() != "2001:db8::10" || parsed.dst.String() != "2001:db8::53" || parsed.srcPort != 53000 || parsed.dstPort != 53 || string(parsed.payload) != string(payload) {
		t.Fatalf("unexpected IPv6 UDP decode: %#v, ok=%v", parsed, ok)
	}

	// Insert an eight-byte Destination Options header before UDP.
	extended := make([]byte, len(packet)+8)
	copy(extended[:40], packet[:40])
	binary.BigEndian.PutUint16(extended[4:6], uint16(len(extended)-40))
	extended[6] = 60
	extended[40] = ipProtoUDP
	extended[41] = 0
	copy(extended[48:], packet[40:])
	parsed, ok = parseNetworkPacket(extended)
	if !ok || parsed.protocol != ipProtoUDP || parsed.srcPort != 53000 || string(parsed.payload) != string(payload) {
		t.Fatalf("IPv6 extension-header packet did not decode: %#v, ok=%v", parsed, ok)
	}
}

func addIPv6FragmentHeader(packet []byte, fragmentField uint16) []byte {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return nil
	}
	out := make([]byte, len(packet)+8)
	copy(out[:40], packet[:40])
	binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
	out[6] = 44 // Fragment header
	out[40] = packet[6]
	out[41] = 0
	binary.BigEndian.PutUint16(out[42:44], fragmentField)
	binary.BigEndian.PutUint32(out[44:48], 0x12345678)
	copy(out[48:], packet[40:])
	return out
}

func TestParseNetworkPacketIPv6AtomicFragmentNeedsNoReassembly(t *testing.T) {
	base := makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 53, []byte("dns-message"))
	for _, tc := range []struct {
		name          string
		reserved      byte
		fragmentField uint16
		wantOK        bool
	}{
		{name: "atomic", fragmentField: 0, wantOK: true},
		{name: "more-fragments", fragmentField: 1, wantOK: false},
		{name: "non-initial-fragment", fragmentField: 8, wantOK: false},
		{name: "reserved-fragment-bits", fragmentField: 2, wantOK: false},
		{name: "reserved-byte", reserved: 1, fragmentField: 0, wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := addIPv6FragmentHeader(base, tc.fragmentField)
			packet[41] = tc.reserved
			parsed, ok := parseNetworkPacket(packet)
			if ok != tc.wantOK {
				t.Fatalf("parseNetworkPacket accepted=%v want=%v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if parsed.protocol != ipProtoUDP || parsed.srcPort != 53000 || parsed.dstPort != 53 || string(parsed.payload) != "dns-message" {
				t.Fatalf("atomic fragment payload decoded incorrectly: %#v", parsed)
			}
		})
	}
}

func makeIPv4ProtocolPacket(src, dst string, protocol uint8, payload []byte) []byte {
	srcIP := netip.MustParseAddr(src).As4()
	dstIP := netip.MustParseAddr(dst).As4()
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8], packet[9] = 64, protocol
	copy(packet[12:16], srcIP[:])
	copy(packet[16:20], dstIP[:])
	copy(packet[20:], payload)
	return packet
}

func makeIPv6ProtocolPacket(src, dst string, protocol uint8, payload []byte) []byte {
	srcIP := netip.MustParseAddr(src).As16()
	dstIP := netip.MustParseAddr(dst).As16()
	packet := make([]byte, 40+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6], packet[7] = protocol, 64
	copy(packet[8:24], srcIP[:])
	copy(packet[24:40], dstIP[:])
	copy(packet[40:], payload)
	return packet
}

func TestParseNetworkPacketNonTCPUDPProtocols(t *testing.T) {
	icmp := []byte{8, 0, 0, 0, 0, 1, 0, 1}
	icmp6 := []byte{128, 0, 0, 0, 0, 1, 0, 1}
	gre := []byte{0, 0, 8, 0, 1, 2, 3, 4}
	sctp := make([]byte, 12)
	binary.BigEndian.PutUint16(sctp[0:2], 5000)
	binary.BigEndian.PutUint16(sctp[2:4], 5001)

	cases := []struct {
		name       string
		packet     []byte
		protocol   uint8
		srcPort    uint16
		dstPort    uint16
		payloadLen int
	}{
		{"IPv4 ICMP", makeIPv4ProtocolPacket("192.0.2.10", "198.51.100.20", ipProtoICMP, icmp), ipProtoICMP, 0, 0, len(icmp)},
		{"IPv6 ICMP", makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::20", ipProtoICMPv6, icmp6), ipProtoICMPv6, 0, 0, len(icmp6)},
		{"IPv6 AH remains IPSEC", makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::20", ipProtoAH, []byte{ipProtoTCP, 0, 0, 0, 1, 2, 3, 4}), ipProtoAH, 0, 0, 8},
		{"IPv4 GRE", makeIPv4ProtocolPacket("192.0.2.10", "198.51.100.20", ipProtoGRE, gre), ipProtoGRE, 0, 0, len(gre)},
		{"IPv4 SCTP", makeIPv4ProtocolPacket("192.0.2.10", "198.51.100.20", ipProtoSCTP, sctp), ipProtoSCTP, 5000, 5001, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, ok := parseNetworkPacket(tc.packet)
			if !ok || parsed.protocol != tc.protocol || parsed.srcPort != tc.srcPort || parsed.dstPort != tc.dstPort || len(parsed.payload) != tc.payloadLen {
				t.Fatalf("parsed=%#v ok=%v; want proto=%d ports=%d/%d payloadLen=%d", parsed, ok, tc.protocol, tc.srcPort, tc.dstPort, tc.payloadLen)
			}
		})
	}

	hopByHopThenAH := makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::20", 0, []byte{ipProtoAH, 0, 0, 0, 0, 0, 0, 0, ipProtoTCP, 0, 0, 0, 1, 2, 3, 4})
	if parsed, ok := parseNetworkPacket(hopByHopThenAH); !ok || parsed.protocol != ipProtoAH || len(parsed.payload) != 8 {
		t.Fatalf("IPv6 Hop-by-Hop/AH chain parsed=%#v ok=%v; want AH exposed to IPSEC dispatcher", parsed, ok)
	}

	unknown := makeIPv4ProtocolPacket("192.0.2.10", "198.51.100.20", 99, []byte{1, 2, 3})
	if _, ok := parseNetworkPacket(unknown); ok {
		t.Fatal("unsupported IP protocol 99 was accepted")
	}
}
