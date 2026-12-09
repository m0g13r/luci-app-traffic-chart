package traffic

import "encoding/binary"

// parseDNSTCPFrame validates the two-octet length prefix used by DNS over TCP
// and returns the first complete DNS message. The frame length is bounded by
// the existing DPI TCP stream budget before invoking the shared strict DNS
// decoder.
func parseDNSTCPFrame(stream []byte) ([]byte, bool) {
	if len(stream) < 14 {
		return nil, false
	}
	length := int(binary.BigEndian.Uint16(stream[:2]))
	if length < 12 || length > nativeDPIMaxTCPBytes || len(stream) < length+2 {
		return nil, false
	}
	message := stream[2 : length+2]
	if _, err := decodeDNSMessage(message); err != nil {
		return nil, false
	}
	return message, true
}

func looksLikeDNSTCPPrefix(payload []byte) bool {
	if len(payload) < 2 {
		return false
	}
	length := int(binary.BigEndian.Uint16(payload[:2]))
	return length >= 12 && length <= nativeDPIMaxTCPBytes
}
