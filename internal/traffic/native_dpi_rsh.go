package traffic

import "bytes"

// ndpi46RSHPacket recognizes the bounded two-packet RSH client handshake.
// Payload fields are validated only to identify the protocol and are not
// retained as flow metadata.
func ndpi46RSHPacket(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || state.rshExcluded || len(packet.payload) == 0 {
		return ""
	}
	// Port 514 is only the midstream fallback, not a requirement for a
	// complete RSH handshake.
	if nativeTCPPort(packet.srcPort, packet.dstPort, 514) && packet.payload[len(packet.payload)-1] == '\n' {
		if state.packets > 5 {
			state.rshExcluded = true
			return "RSH"
		}
		return ""
	}
	switch state.packets {
	case 1:
		if len(packet.payload) < 2 || len(packet.payload) > 6 {
			state.rshExcluded = true
			return ""
		}
		for _, value := range packet.payload[:len(packet.payload)-1] {
			if value < '0' || value > '9' {
				state.rshExcluded = true
				return ""
			}
		}
		state.rshFirstPacketValid = true
		return ""
	case 2:
		if !state.rshFirstPacketValid || len(packet.payload) < 3 || packet.payload[len(packet.payload)-1] != 0 {
			state.rshExcluded = true
			return ""
		}
		firstSeparator := bytes.IndexByte(packet.payload, 0)
		if firstSeparator < 0 {
			state.rshExcluded = true
			return ""
		}
		secondRelative := bytes.IndexByte(packet.payload[firstSeparator+1:], 0)
		if secondRelative < 0 {
			state.rshExcluded = true
			return ""
		}
		secondSeparator := firstSeparator + 1 + secondRelative
		if !ndpi46PrintableBuffer(packet.payload[:firstSeparator]) ||
			!ndpi46PrintableBuffer(packet.payload[firstSeparator+1:secondSeparator]) {
			state.rshExcluded = true
			return ""
		}
		state.rshExcluded = true
		return "RSH"
	default:
		state.rshExcluded = true
		return ""
	}
}

// ndpi_is_printable_buffer() uses ndpi_isprint(), which accepts ASCII 0x20-0x7e.
func ndpi46PrintableBuffer(value []byte) bool {
	for _, b := range value {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}
