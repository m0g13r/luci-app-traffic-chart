package traffic

import "encoding/binary"

// These bounded packet predicates port the corresponding nDPI 4.14
// industrial-protocol dissectors. They deliberately preserve each source
// dissector's transport and packet-shape requirements.

func isCANMessage(packet networkPacket) (matched, malformedVersion bool) {
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(packet.payload) < 10 {
		return false, false
	}
	if string(packet.payload[:8]) != "ISO11898" {
		return false, false
	}
	return true, packet.payload[8] != 0x01
}

func validKNXnetIPServiceID(serviceID uint16) bool {
	family, code := byte(serviceID>>8), byte(serviceID)
	switch family {
	case 0x02: // Core
		return code > 0 && code < 0x0d
	case 0x03: // Management
		return code >= 0x10 && code <= 0x11
	case 0x04: // Tunneling
		return code >= 0x20 && code <= 0x25
	case 0x05: // Routing
		return code >= 0x30 && code <= 0x33
	case 0x07: // Remote diagnostics/configuration
		return code >= 0x40 && code <= 0x43
	case 0x09: // Security
		return code >= 0x50 && code <= 0x55
	default:
		return false
	}
}

func isKNXnetIPMessage(packet networkPacket) bool {
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(packet.payload) < 10 {
		return false
	}
	p := packet.payload
	if p[0] != 0x06 || p[1] != 0x10 {
		return false
	}
	serviceID := binary.BigEndian.Uint16(p[2:4])
	totalLength := int(binary.BigEndian.Uint16(p[4:6]))
	if !validKNXnetIPServiceID(serviceID) {
		return false
	}
	if totalLength == len(p) {
		return true
	}
	// nDPI also accepts a TCP payload with a following KNXnet/IP message.
	// Match its second-header check at the first header's declared length.
	if packet.protocol != ipProtoTCP || totalLength < 0 || totalLength+10 > len(p) {
		return false
	}
	second := p[totalLength:]
	return second[0] == 0x06 && second[1] == 0x10 &&
		validKNXnetIPServiceID(binary.BigEndian.Uint16(second[2:4]))
}

func isEtherNetIPMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoTCP || (packet.srcPort != 44818 && packet.dstPort != 44818) || len(packet.payload) < 24 {
		return false
	}
	return int(binary.LittleEndian.Uint16(packet.payload[2:4]))+24 == len(packet.payload)
}

func isSOMEIPMessage(packet networkPacket) bool {
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(packet.payload) < 16 {
		return false
	}
	p := packet.payload
	messageID := binary.BigEndian.Uint32(p[0:4])
	messageLength := binary.BigEndian.Uint32(p[4:8])
	requestID := binary.BigEndian.Uint32(p[8:12])
	if uint64(messageLength)+8 != uint64(len(p)) || p[12] != 0x01 {
		return false
	}
	messageType := p[14] &^ 0x20 // Clear SOME/IP-TP flag.
	switch messageType {
	case 0x00, 0x01, 0x02, 0x40, 0x41, 0x42, 0x80, 0x81, 0xc0, 0xc1:
	default:
		return false
	}
	if p[15] >= 0x40 {
		return false
	}
	if messageID == 0xffff0000 || messageID == 0xffff8000 {
		return messageLength == 8 && requestID == 0xdeadbeef && p[13] == 0x01 && messageType == 0x01 && p[15] == 0
	}
	return true
}

func isCIPMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoUDP || packet.srcPort != 2222 || packet.dstPort != 2222 || len(packet.payload) < 12 || len(packet.payload) >= 64 {
		return false
	}
	p := packet.payload
	if p[1] != 0 {
		return false
	}
	numItems := int(p[0])
	offset := uint8(2) // nDPI uses u_int8_t; preserve its byte-offset wrap.
	for numItems > 0 && len(p) > int(offset)+4 {
		itemOffset := int(offset)
		itemLength := int(p[itemOffset+3])<<8 | int(p[itemOffset+2])
		offset += uint8(4 + itemLength)
		numItems--
	}
	return int(offset) == len(p)
}

// PROFINET/IO is an application carried over connectionless DCE/RPC. nDPI's
// detector is registered for UDP and is called only after DCE/RPC is the
// parent detector; its object UUID fields are checked at the same offsets.
func isPROFINETIOMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoUDP || len(packet.payload) <= 43 {
		return false
	}
	p := packet.payload
	if ((p[4] >> 4) & 0x0f) == 0 { // Big-endian data representation
		return binary.BigEndian.Uint32(p[8:12]) == 0xdea00000 &&
			binary.BigEndian.Uint16(p[12:14]) == 0x6c97 &&
			binary.BigEndian.Uint16(p[14:16]) == 0x11d1
	}
	return binary.LittleEndian.Uint32(p[8:12]) == 0xdea00000 &&
		binary.LittleEndian.Uint16(p[12:14]) == 0x6c97 &&
		binary.LittleEndian.Uint16(p[14:16]) == 0x11d1
}
