package traffic

import "encoding/binary"

// The following bounded packet predicates follow the nDPI 4.14 dissectors.
// They intentionally inspect one captured transport payload only; no new
// stream reassembly or port-gating behavior is introduced here.

func isBACnetMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoUDP || len(packet.payload) < 4 {
		return false
	}
	p := packet.payload
	return p[0] == 0x81 && p[1] <= 0x0b && int(binary.BigEndian.Uint16(p[2:4])) == len(p)
}

func isDNP3Message(packet networkPacket) bool {
	return packet.protocol == ipProtoTCP && len(packet.payload) >= 10 &&
		packet.payload[0] == 0x05 && packet.payload[1] == 0x64
}

func isIEC60870Message(packet networkPacket) bool {
	if packet.protocol != ipProtoTCP {
		return false
	}
	p := packet.payload
	offset := 0
	for offset+1 < len(p) {
		if p[offset] != 0x68 {
			break
		}
		length := int(p[offset+1])
		if length == 0 {
			break
		}
		if length+offset+2 == len(p) {
			return true
		}
		offset += length + 2
	}
	return false
}

// crc16X25 ports ndpi_crc16_x25 (reflected CRC-16/X-25, init/xorout 0xffff).
func crc16X25(data []byte) uint16 {
	crc := uint16(0xffff)
	for _, value := range data {
		crc ^= uint16(value)
		for bit := 0; bit < 8; bit++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return crc ^ 0xffff
}

func isIEC62056Message(packet networkPacket) bool {
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(packet.payload) <= 8 {
		return false
	}
	p := packet.payload
	if p[0] != 0x7e || p[1] != 0xa0 || p[len(p)-1] != 0x7e {
		return false
	}
	want := crc16X25(p[1 : len(p)-3])
	got := binary.LittleEndian.Uint16(p[len(p)-3 : len(p)-1])
	return want == got
}

func isHARTIPMessage(packet networkPacket) bool {
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(packet.payload) < 8 {
		return false
	}
	p := packet.payload
	if (p[0] != 1 && p[0] != 2) || int(binary.BigEndian.Uint16(p[6:8])) != len(p) {
		return false
	}
	messageType := p[1] & 0x0f
	if (messageType > 2 && messageType != 15) && p[2] > 5 {
		return false
	}
	return true
}

func validFINSNode(value byte) bool {
	return value == 0x00 || value == 0xfe || value == 0xe1 || (value >= 0x10 && value <= 0x1f)
}

func isFINSMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol == ipProtoTCP {
		return len(p) >= 20 && string(p[:4]) == "FINS"
	}
	if packet.protocol != ipProtoUDP || len(p) <= 10 {
		return false
	}
	if (p[0] != 0x80 && p[0] != 0xc0 && p[0] != 0xc1) || p[1] != 0 || p[2] != 2 || p[3] > 0x7f || p[6] > 0x7f {
		return false
	}
	return validFINSNode(p[5]) && validFINSNode(p[8])
}
