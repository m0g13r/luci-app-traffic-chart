package traffic

import (
	"bytes"
	"encoding/binary"
)

const nativeSTUNHeaderLength = 20

func isNativeDTLSRecord(payload []byte) bool {
	if len(payload) <= 13 {
		return false
	}
	switch payload[0] {
	case 0x14, 0x15, 0x16, 0x17:
	default:
		return false
	}
	if !((payload[1] == 0xfe && (payload[2] == 0xff || payload[2] == 0xfd || payload[2] == 0xfc)) ||
		(payload[1] == 0x01 && payload[2] == 0x00)) {
		return false
	}
	recordLength := int(binary.BigEndian.Uint16(payload[11:13]))
	return recordLength != 0 && recordLength+12 < len(payload)
}

// nativeSTUNDetectionResult mirrors the return values used by nDPI's RTP
// dissector: -1 for malformed STUN-shaped input, 0 for non-STUN, and 1 for
// recognized STUN. RTP uses the distinction to decide whether to reset.
func nativeSTUNDetectionResult(packet networkPacket) int {
	payload := packet.payload
	if len(payload) < nativeSTUNHeaderLength {
		return -1
	}
	if bytes.HasPrefix(payload, []byte("RSP/")) && bytes.Equal(payload[7:13], []byte(" STUN_")) {
		return 1
	}
	if packet.protocol == ipProtoTCP && len(payload) >= nativeSTUNHeaderLength+2 &&
		int(binary.BigEndian.Uint16(payload[:2]))+2 == len(payload) {
		payload = payload[2:]
	}
	if len(payload) >= nativeSTUNHeaderLength+12 &&
		binary.BigEndian.Uint16(payload[:2]) == 0xff10 &&
		int(binary.BigEndian.Uint16(payload[2:4]))+4 == len(payload) {
		payload = payload[12:]
	}

	messageType := binary.BigEndian.Uint16(payload[:2])
	messageLength := int(binary.BigEndian.Uint16(payload[2:4]))
	magicCookie := binary.BigEndian.Uint32(payload[4:8])
	if packet.protocol == ipProtoTCP && magicCookie != 0x2112a442 {
		return 0
	}
	if packet.protocol == ipProtoTCP {
		if messageLength+nativeSTUNHeaderLength > len(payload) {
			return 0
		}
		payload = payload[:messageLength+nativeSTUNHeaderLength]
	}
	if messageType == 0 || messageLength+nativeSTUNHeaderLength != len(payload) {
		return -1
	}
	if messageType&0x3eef > 0x000b &&
		messageType != 0x0800 && messageType != 0x0801 && messageType != 0x0802 &&
		messageType != 0x0804 && messageType != 0x0805 {
		return -1
	}
	if magicCookie != 0x2112a442 {
		if !isNativeClassicSTUNType(messageType) {
			return 0
		}
		offset := nativeSTUNHeaderLength
		for offset+4 < len(payload) {
			attributeLength := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
			offset += 4 + ((attributeLength + 3) &^ 3)
		}
		if offset != len(payload) {
			return 0
		}
	}
	return 1
}

func isNativeClassicSTUNType(messageType uint16) bool {
	switch messageType {
	case 0x0001, 0x0101, 0x0111,
		0x0002, 0x0102, 0x0112,
		0x0003, 0x0103, 0x0113,
		0x0004, 0x0104, 0x0114,
		0x0115,
		0x0006, 0x0106, 0x0116:
		return true
	default:
		return false
	}
}
