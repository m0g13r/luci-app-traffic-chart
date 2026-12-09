package traffic

import (
	"bytes"
	"encoding/binary"
)

// Packet-level translations of the nDPI 4.14 LISP, Zabbix, Munin, collectd,
// FIX and DRDA dissectors. The original dissectors inspect individual payloads;
// this file intentionally does not add TCP stream reassembly.

func isLISPMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol == ipProtoUDP {
		return (packet.srcPort == 4341 && packet.dstPort == 4341) ||
			(packet.srcPort == 4342 && packet.dstPort == 4342)
	}
	if packet.protocol != ipProtoTCP || (packet.srcPort != 4342 && packet.dstPort != 4342) || len(p) < 8 {
		return false
	}
	messageLength := int(binary.BigEndian.Uint16(p[2:4]))
	return messageLength >= len(p) && bytes.Equal(p[len(p)-4:], []byte{0xe9, 0xad, 0xac, 0x9f})
}

func isZabbixMessage(packet networkPacket) bool {
	return packet.protocol == ipProtoTCP && len(packet.payload) >= 4 && bytes.Equal(packet.payload[:4], []byte("ZBXD"))
}

func isNativeMuninMessage(packet networkPacket) bool {
	const prefix = "# munin node at "
	p := packet.payload
	if packet.protocol != ipProtoTCP || len(p) < len(prefix) || !bytes.HasPrefix(p, []byte(prefix)) || p[len(p)-1] != '\n' {
		return false
	}
	return len(p) > len(prefix)+1
}

var collectdValidBlockTypes = map[uint16]struct{}{
	0x0000: {}, // HOST
	0x0001: {}, // TIME
	0x0002: {}, // PLUGIN
	0x0003: {}, // PLUGIN_INSTANCE
	0x0004: {}, // TYPE
	0x0005: {}, // TYPE_INSTANCE
	0x0006: {}, // VALUES
	0x0007: {}, // INTERVAL
	0x0008: {}, // TIME_HR
	0x0009: {}, // INTERVAL_HR
	0x0100: {}, // MESSAGE
	0x0101: {}, // SEVERITY
	0x0200: {}, // SIGN_SHA256
	0x0210: {}, // ENCR_AES256
}

func isCollectdMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoUDP {
		return false
	}
	p := packet.payload
	blockOffset := 0
	blocks := 0
	for blocks < 5 {
		if blockOffset+4 > len(p) {
			break
		}
		blockType := binary.BigEndian.Uint16(p[blockOffset : blockOffset+2])
		blockLength := int(binary.BigEndian.Uint16(p[blockOffset+2 : blockOffset+4]))
		if _, ok := collectdValidBlockTypes[blockType]; !ok || blockLength <= 0 || blockOffset+blockLength > len(p) {
			break
		}
		if blockType == 0x0210 {
			// Validate the encrypted collectd block framing without reading
			// or retaining its username field.
			if blockLength != len(p) || blockLength < 6 || len(p) < 22 {
				return false
			}
			usernameLength := int(binary.BigEndian.Uint16(p[4:6]))
			if usernameLength > len(p)-6-16 {
				return false
			}
			return true
		}
		blocks++
		blockOffset += blockLength
	}
	return blocks >= 3
}

func isFIXMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || len(p) <= 5 || p[0] != '8' || p[1] != '=' {
		return false
	}
	if p[2] == 'F' && p[3] == 'I' && p[4] == 'X' {
		return true
	}
	return p[2] == 'O' && p[3] == 0x01 && p[4] == '9' && p[5] == '='
}

func isDRDAMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoTCP || len(packet.payload) < 10 {
		return false
	}
	p := packet.payload
	parseHeader := func(offset int) (length int, valid bool) {
		if offset < 0 || offset+10 > len(p) {
			return 0, false
		}
		length = int(binary.BigEndian.Uint16(p[offset : offset+2]))
		length2 := int(binary.BigEndian.Uint16(p[offset+6 : offset+8]))
		return length, p[offset+2] == 0xd0 && length == length2+6
	}
	firstLength, ok := parseHeader(0)
	if !ok {
		return false
	}
	if len(p) <= firstLength {
		return true
	}
	count := firstLength
	for count+10 < len(p) {
		length, valid := parseHeader(count)
		if !valid {
			return false
		}
		count += length
	}
	return count == len(p)
}
