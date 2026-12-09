package traffic

import (
	"encoding/binary"
	"hash/crc32"
	"net/netip"
)

const (
	ipProtoICMP    = 1
	ipProtoIGMP    = 2
	ipProtoIPIP    = 4
	ipProtoTCP     = 6
	ipProtoEGP     = 8
	ipProtoUDP     = 17
	ipProtoGRE     = 47
	ipProtoESP     = 50
	ipProtoAH      = 51
	ipProtoICMPv6  = 58
	ipProtoOSPF    = 89
	ipProtoPIM     = 103
	ipProtoVRRP    = 112
	ipProtoPGM     = 113
	ipProtoSCTP    = 132
	ipProtoUDPLite = 136
)

type gtpPacketMetadata struct {
	Version        uint8
	OuterIPVersion uint8
	OuterSrc       netip.Addr
	OuterDst       netip.Addr
	OuterSrcPort   uint16
	OuterDstPort   uint16
	TEID           uint32
}

type networkPacket struct {
	src       netip.Addr
	dst       netip.Addr
	ipVersion uint8
	protocol  uint8
	srcPort   uint16
	dstPort   uint16
	seq       uint32
	tcpFlags  uint8
	sctpVTag  uint32
	// sctpChecksumInvalid is set when the SCTP common header carries a
	// non-zero CRC32c (RFC 9260 appendix A) that does not match the packet. A
	// zero checksum is treated as "unknown": locally generated packets are
	// captured before NIC checksum offload fills the field in.
	sctpChecksumInvalid bool
	// vlanID is the 802.1Q VLAN identifier supplied by PACKET_AUXDATA. vlanKnown
	// is true only when this packet carried the auxiliary-data control message;
	// a message without TP_STATUS_VLAN_VALID means observed untagged VLAN 0.
	// Missing ancillary data stays unknown instead of being guessed as VLAN 0.
	vlanID        uint16
	vlanKnown     bool
	vlanAmbiguous bool // tuple was observed on multiple VLANs; tuple-only metadata is unsafe
	gtp           *gtpPacketMetadata
	// gtpFlowObserved records that the capture owner has already fed this
	// packet to the GTP tunnel-identity tracker before any tuple-keyed consumer
	// (DNS/TCP, SNI or Native DPI) sees it. gtpAmbiguous is set when the inner
	// transport tuple was observed through conflicting outer GTP tunnels.
	gtpFlowObserved bool
	gtpAmbiguous    bool
	payload         []byte
	// dnsDecoded is populated once by the capture pipeline for UDP/53 packets.
	// Both the DNS metadata observer and Native DPI consume the same validated
	// wire result instead of reparsing the identical payload independently.
	dnsDecoded     *dnsWireResult
	dnsDecodeDone  bool
	dnsDecodeValid bool

	// dnsTCPMessages are framed/reassembled once by dnsTCPAssembler and then
	// shared by Native DPI and the DNS observer. dnsTCPDecodeDone distinguishes
	// an incomplete/invalid frame from a packet that has not been through the
	// shared DNS/TCP path at all (for standalone DPI or capture modes).
	dnsTCPMessages   []dnsTCPWireMessage
	dnsTCPDecodeDone bool
}

// parseNetworkPacket decodes an unfragmented IPv4/IPv6 packet supplied by an
// AF_PACKET SOCK_DGRAM socket. Link-layer headers are removed by the kernel.
// Non-atomic IP fragments are handled by ipFragmentReassembler first. AH is
// deliberately retained as the final IP protocol: Netify/nDPI classifies
// protocol 51 as IPSEC rather than decoding the authenticated inner transport.
func parseNetworkPacket(raw []byte) (networkPacket, bool) {
	var packet networkPacket
	if len(raw) < 1 {
		return packet, false
	}
	version := raw[0] >> 4
	packet.ipVersion = version
	offset := 0
	end := len(raw)
	switch version {
	case 4:
		if len(raw) < 20 {
			return packet, false
		}
		headerLen := int(raw[0]&0x0f) * 4
		totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
		fragment := binary.BigEndian.Uint16(raw[6:8])
		if headerLen < 20 || totalLen < headerLen || totalLen > len(raw) || fragment&0x3fff != 0 {
			return packet, false
		}
		var src, dst [4]byte
		copy(src[:], raw[12:16])
		copy(dst[:], raw[16:20])
		packet.src, packet.dst = netip.AddrFrom4(src), netip.AddrFrom4(dst)
		packet.protocol = raw[9]
		offset, end = headerLen, totalLen
	case 6:
		if len(raw) < 40 {
			return packet, false
		}
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		if payloadLen == 0 || 40+payloadLen > len(raw) {
			return packet, false
		}
		var src, dst [16]byte
		copy(src[:], raw[8:24])
		copy(dst[:], raw[24:40])
		packet.src, packet.dst = netip.AddrFrom16(src), netip.AddrFrom16(dst)
		packet.protocol = raw[6]
		offset, end = 40, 40+payloadLen
		for extensions := 0; extensions < 8; extensions++ {
			switch packet.protocol {
			case 0, 43, 60, 135: // Hop-by-Hop, Routing, Destination Options, Mobility
				if offset+2 > end {
					return networkPacket{}, false
				}
				next := raw[offset]
				extLen := (int(raw[offset+1]) + 1) * 8
				if extLen < 8 || offset+extLen > end {
					return networkPacket{}, false
				}
				packet.protocol = next
				offset += extLen
			case 44: // Fragment header. Atomic fragments need no reassembly.
				if offset+8 > end {
					return networkPacket{}, false
				}
				fragment := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
				// Offset=0 and M=0 is an IPv6 atomic fragment: its payload is the
				// complete packet and can be decoded just like an unfragmented one.
				// Non-atomic fragments still require reassembly, which this capture
				// reader deliberately does not attempt. The two reserved fields must
				// be zero as required by RFC 8200.
				if raw[offset+1] != 0 || fragment != 0 {
					return networkPacket{}, false
				}
				packet.protocol = raw[offset]
				offset += 8
			default:
				extensions = 8
			}
		}
	default:
		return packet, false
	}

	decoded, ok := parseTransportPayload(packet.src, packet.dst, packet.protocol, raw[offset:end])
	return decoded, ok
}

func parseTransportPayload(src, dst netip.Addr, protocol uint8, payload []byte) (networkPacket, bool) {
	packet := networkPacket{src: src, dst: dst, protocol: protocol}
	switch protocol {
	case ipProtoTCP:
		if len(payload) < 20 {
			return networkPacket{}, false
		}
		headerLen := int(payload[12]>>4) * 4
		if headerLen < 20 || headerLen > len(payload) {
			return networkPacket{}, false
		}
		packet.srcPort = binary.BigEndian.Uint16(payload[0:2])
		packet.dstPort = binary.BigEndian.Uint16(payload[2:4])
		packet.seq = binary.BigEndian.Uint32(payload[4:8])
		packet.tcpFlags = payload[13]
		packet.payload = payload[headerLen:]
	case ipProtoUDP:
		if len(payload) < 8 {
			return networkPacket{}, false
		}
		length := int(binary.BigEndian.Uint16(payload[4:6]))
		if length < 8 || length > len(payload) {
			return networkPacket{}, false
		}
		packet.srcPort = binary.BigEndian.Uint16(payload[0:2])
		packet.dstPort = binary.BigEndian.Uint16(payload[2:4])
		packet.payload = payload[8:length]
	case ipProtoSCTP:
		// SCTP's common header carries transport ports in the first four
		// bytes. nDPI's non-TCP/UDP dispatcher classifies SCTP by IP protocol
		// number; retain the ports as well so dpi.map tuple keys still match
		// conntrack's SCTP tuples.
		if len(payload) >= 12 {
			packet.srcPort = binary.BigEndian.Uint16(payload[0:2])
			packet.dstPort = binary.BigEndian.Uint16(payload[2:4])
			packet.sctpVTag = binary.BigEndian.Uint32(payload[4:8])
			packet.sctpChecksumInvalid = sctpChecksumInvalid(payload)
			packet.payload = payload[12:]
		} else {
			packet.payload = payload
		}
	default:
		if !isNativeNonTCPUDPProtocol(protocol) {
			return networkPacket{}, false
		}
		// IP-level protocols (ICMP, GRE, ESP/AH, OSPF, and related
		// protocols) have no TCP/UDP-style ports. Preserve their complete
		// L4 payload for their bounded protocol-specific checks.
		packet.payload = payload
	}
	return packet, true
}

// stripIPv6ExtensionHeaders walks ordinary IPv6 extension headers which begin
// at protocol. AH (51) is deliberately not stripped: it is a Netify/nDPI IPSEC
// detection signal, not a transparent transport extension for this decoder.
// Fragment headers are not expected in an already reassembled fragmentable part.
func stripIPv6ExtensionHeaders(protocol uint8, payload []byte) (uint8, []byte, bool) {
	for extensions := 0; extensions < 8; extensions++ {
		switch protocol {
		case 0, 43, 60, 135: // Hop-by-Hop, Routing, Destination Options, Mobility
			if len(payload) < 2 {
				return 0, nil, false
			}
			next := payload[0]
			extLen := (int(payload[1]) + 1) * 8
			if extLen < 8 || extLen > len(payload) {
				return 0, nil, false
			}
			protocol, payload = next, payload[extLen:]
		default:
			return protocol, payload, true
		}
	}
	return 0, nil, false
}

var sctpCRC32cTable = crc32.MakeTable(crc32.Castagnoli)

// sctpChecksumInvalid verifies the CRC32c over a complete SCTP packet with the
// checksum field treated as zero. The wire value is the CRC32c result stored in
// little-endian byte order (RFC 9260 appendix A), i.e. the checksum field read
// big-endian equals the byte-swapped CRC. A zero field is not rejected, see
// networkPacket.sctpChecksumInvalid.
func sctpChecksumInvalid(packet []byte) bool {
	if len(packet) < 12 {
		return false
	}
	field := binary.LittleEndian.Uint32(packet[8:12])
	if field == 0 {
		return false
	}
	crc := crc32.Update(0, sctpCRC32cTable, packet[:8])
	crc = crc32.Update(crc, sctpCRC32cTable, []byte{0, 0, 0, 0})
	crc = crc32.Update(crc, sctpCRC32cTable, packet[12:])
	return crc != field
}
