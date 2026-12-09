package traffic

import (
	"bytes"
	"encoding/binary"
)

// These are packet-level translations of the nDPI 4.14 Diameter, DNSCrypt,
// H.323, SOCKS and ZeroMQ dissectors. Stateful signatures are kept in the
// bounded per-flow state already used by the native DPI reader.

func isDiameterMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || len(p) < 20 || p[0] != 1 {
		return false
	}
	switch p[4] {
	case 0x80, 0x40, 0x20, 0x10:
	default:
		return false
	}
	// Preserve the byte shifts in nDPI 4.14's is_diameter() verbatim. The
	// source uses << 8 for both the first and second command-code octets.
	commandCode := int(p[10]) + int(p[9])<<8 + int(p[8])<<8
	switch commandCode {
	case 271, 274, 272, 257, 280, 282, 258, 275:
		return true
	default:
		return false
	}
}

func isDNSCryptMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || state == nil || state.dnscryptExcluded {
		return false
	}
	p := packet.payload
	// DNSCrypt v1 encrypted queries carry this fixed eight-byte magic.
	if len(p) >= 64 && bytes.HasPrefix(p, []byte("r6fnvWj8")) {
		return true
	}
	// Resolver ping for DNSCrypt v1/v2: offset 13, case-insensitive.
	const resolverPing = "2\rdnscrypt"
	if len(p) > 13+len(resolverPing) && bytes.EqualFold(p[13:13+len(resolverPing)], []byte(resolverPing)) {
		return true
	}
	// nDPI waits for a response in the other direction, but no longer than
	// eight payload packets. Counters are direction-specific and incremented
	// here once per inspected packet, matching the dissector's call cadence.
	direction := nativeDPITCPDirection(packet)
	if state.dnscryptDirectionPackets[direction] < 255 {
		state.dnscryptDirectionPackets[direction]++
	}
	if (state.dnscryptDirectionPackets[0] >= 1 && state.dnscryptDirectionPackets[1] >= 1) || state.packets >= 8 {
		state.dnscryptExcluded = true
	}
	return false
}

func isH323Message(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol == ipProtoTCP {
		// tpkt_verify_hdr() from nDPI requires a full, length-matched TPKT PDU.
		if len(p) <= 20 || len(p) < 4 || p[0] != 3 || p[1] != 0 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
			return false
		}
		// H.245 protocolIdentifier OID.
		if p[7] == 0x06 && binary.BigEndian.Uint32(p[8:12]) == 0x00088175 {
			return true
		}
		// H.225.0 Q.931 Protocol Discriminator and bounded call-reference length.
		return p[4] == 0x08 && p[5]&0x0f <= 3
	}
	if packet.protocol == ipProtoUDP && (packet.srcPort == 1719 || packet.dstPort == 1719) && len(p) > 20 {
		// H.225.0 RAS protocolIdentifier OID.
		return p[4] == 0x06 && binary.BigEndian.Uint32(p[5:9]) == 0x0008914a
	}
	return false
}

func observeSOCKSMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if packet.protocol != ipProtoTCP || state == nil || state.packets >= 10 {
		return false
	}
	p := packet.payload
	direction := uint8(nativeDPITCPDirection(packet))

	// SOCKS4 request/response handshake. A same-direction follow-up is ignored
	// until the opposite direction supplies a possible server response.
	if state.socks4Stage == 0 {
		if len(p) >= 9 && p[0] == 0x04 && (p[1] == 0x01 || p[1] == 0x02) && p[len(p)-1] == 0 {
			state.socks4Stage = direction + 1
		}
	} else if state.socks4Stage-direction != 1 {
		if len(p) == 8 && p[0] == 0 && p[1] >= 0x5a && p[1] <= 0x5d {
			return true
		}
		state.socks4Stage = 0
	}

	// SOCKS5 method negotiation. nDPI accepts only its two observed request
	// forms and either an empty response or the no-authentication response.
	if state.socks5Stage == 0 {
		if (len(p) == 3 && p[0] == 0x05 && p[1] == 0x01 && p[2] == 0x00) ||
			(len(p) == 4 && p[0] == 0x05 && p[1] == 0x02 && p[2] == 0x00 && p[3] == 0x01) {
			state.socks5Stage = direction + 1
		}
	} else if state.socks5Stage-direction != 1 {
		if len(p) == 0 || (len(p) == 2 && p[0] == 0x05 && p[1] == 0x00) {
			return true
		}
		state.socks5Stage = 0
	}
	return false
}

func observeZMQMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if packet.protocol != ipProtoTCP || state == nil || state.packets > 10 {
		return false
	}
	p := packet.payload
	if state.zmqPreviousPacketLength == 0 {
		n := len(p)
		if n > len(state.zmqPreviousPacket) {
			n = len(state.zmqPreviousPacket)
		}
		copy(state.zmqPreviousPacket[:], p[:n])
		state.zmqPreviousPacketLength = uint8(n)
		return false
	}
	previous := state.zmqPreviousPacket[:state.zmqPreviousPacketLength]
	if len(p) == 2 {
		if len(previous) == 2 && bytes.Equal(p, []byte{0x01, 0x01}) && bytes.Equal(previous, []byte{0x01, 0x02}) {
			return true
		}
		if len(previous) == 9 && bytes.Equal(previous, []byte{0x00, 0x00, 0x00, 0x05, 0x01, 'f', 'l', 'o', 'w'}) && bytes.Equal(p, []byte{0x00, 0x00}) {
			return true
		}
		if len(previous) == 10 && bytes.Equal(previous, []byte{0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x7f}) && bytes.Equal(p, []byte{0x01, 0x02}) {
			return true
		}
	} else if len(p) >= 10 && len(previous) == 10 {
		p1 := []byte{0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x7f}
		p2 := []byte{'(', 'f', 'l', 'o', 'w', 0x00}
		if (bytes.Equal(p[:10], p1) && bytes.Equal(previous, p1)) ||
			(bytes.Equal(p[1:7], p2) && bytes.Equal(previous[1:7], p2)) {
			return true
		}
	}
	return false
}
