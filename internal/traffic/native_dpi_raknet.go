package traffic

import (
	"bytes"
	"encoding/binary"
)

// Go406 ports ndpi_search_raknet from nDPI 4.14 (src/lib/protocols/raknet.c).
// Netify protocol ID 291 (Games) and nDPI detector ID 286 are taken from the
// published Netify catalog and ndpi_protocol_ids.h.
//
// Deliberate differences from the C code, all on malformed/short input:
//   - every payload access is bounds-checked; the C helpers read raw packet
//     memory, so a read past the payload would return unrelated buffer bytes.
//     Here such a read can never match and the packet is treated as invalid.
//     (In raknet.c the checked loop conditions keep the frame-set and ACK/NACK
//     walks inside the payload, so this only matters for hostile lengths.)
//   - u_int8_t ip_addr_offset in the C code cannot wrap for any valid walk
//     (maximum 212), so plain int arithmetic is equivalent.

// go406ExcludeRakNet extends the Go406 per-flow exclusion bit set
// (NDPI_EXCLUDE_PROTO for RakNet).
const go406ExcludeRakNet uint16 = 1 << 7

var rakNetMagic = []byte{
	0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE,
	0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56, 0x78,
}

// rakNetCustomVersion mirrors is_custom_version(): the Roblox-style variant
// is recognised only on a full-MTU first packet carrying the offline-message
// magic at one of four fixed offsets.
func rakNetCustomVersion(p []byte) bool {
	if len(p) < 1200 {
		return false
	}
	for _, off := range [...]int{1, 9, 17, 32} {
		if bytes.Equal(p[off:off+len(rakNetMagic)], rakNetMagic) {
			return true
		}
	}
	return false
}

// rakNetIPLength mirrors raknet_dissect_ip(): 4 for an IPv4 marker, 16 for
// IPv6, 0 when the marker is absent or at/after the last byte.
func rakNetIPLength(p []byte, offset int) int {
	if offset < 0 || offset+1 >= len(p) || (p[offset] != 0x04 && p[offset] != 0x06) {
		return 0
	}
	if p[offset] == 0x04 {
		return 4
	}
	return 16
}

func rakNetU16(p []byte, offset int) (uint16, bool) {
	if offset < 0 || offset+2 > len(p) {
		return 0, false
	}
	return binary.BigEndian.Uint16(p[offset:]), true
}

// isRakNetMessage reports whether RakNet is classified on this packet. It
// follows nDPI's per-flow state machine: a packet that is not valid RakNet
// removes the detector from the flow (unless the first packet matched the
// custom/encrypted variant, which is then classified as RakNet instead), and
// message types that need corroboration wait until the flow's payload packet
// counter reaches the required count.
func isRakNetMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeRakNet) {
		return false
	}
	p := packet.payload
	if state.packets == 1 {
		state.raknetCustom = rakNetCustomVersion(p)
	}
	// exclude_proto(): classify as RakNet when the cached custom flag is set.
	reject := func() bool {
		if state.raknetCustom {
			return true
		}
		state.go406Exclude(go406ExcludeRakNet)
		return false
	}
	if len(p) < 7 {
		return reject()
	}
	required := uint32(3)
	switch op := p[0]; op {
	case 0x00: // Connected Ping
		if len(p) != 8 {
			return reject()
		}
		required = 6
	case 0x01, 0x02: // Unconnected Ping
		if len(p) != 32 {
			return reject()
		}
		required = 6
	case 0x03: // Connected Pong
		if len(p) != 16 {
			return reject()
		}
		required = 6
	case 0x05: // Open Connection Request 1
		if len(p) < 18 || p[17] > 10 {
			return reject()
		}
		required = 6
	case 0x06: // Open Connection Reply 1
		if len(p) != 28 || p[25] > 0x01 {
			return reject()
		}
		if mtu, ok := rakNetU16(p, 26); !ok || mtu > 1500 {
			return reject()
		}
		required = 4
	case 0x07: // Open Connection Request 2
		ipLen := rakNetIPLength(p, 17)
		if ipLen == 0 || !((ipLen == 16 && len(p) == 46) || (ipLen == 4 && len(p) == 34)) {
			return reject()
		}
		if mtu, ok := rakNetU16(p, 20+ipLen); !ok || mtu > 1500 {
			return reject()
		}
	case 0x08: // Open Connection Reply 2
		ipLen := rakNetIPLength(p, 25)
		if ipLen == 0 || !((ipLen == 16 && len(p) == 47) || (ipLen == 4 && len(p) == 35)) {
			return reject()
		}
		if mtu, ok := rakNetU16(p, 28+ipLen); !ok || mtu > 1500 {
			return reject()
		}
	case 0x10, 0x13: // Connection Request Accepted / New Incoming Connection
		offset := 4 + rakNetIPLength(p, 0)
		if op == 0x10 {
			offset += 2 // System Index
		}
		for i := 0; i < 10; i++ {
			offset += 3 + rakNetIPLength(p, offset)
		}
		offset += 16
		if offset != len(p) {
			return reject()
		}
	case 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d:
		return rakNetFrameSet(p, state, reject)
	case 0x09: // Connection Request
		if len(p) != 16 {
			return reject()
		}
		required = 6
	case 0x15: // Disconnect
		required = 8
	case 0x19: // Incompatible Protocol
		if len(p) != 25 || p[17] > 10 {
			return reject()
		}
	case 0x1c: // Unconnected Pong
		if len(p) < 35 {
			return reject()
		}
		motd, ok := rakNetU16(p, 33)
		if !ok || motd == 0 || int(motd)+35 != len(p) {
			return reject()
		}
	case 0xa0, 0xc0: // NACK / ACK
		return rakNetAckNack(p, state, reject)
	case 0xfe: // Game Packet
		required = 8
	default:
		return reject()
	}
	return state.packets >= required
}

// rakNetFrameSet walks the frames of a Frame Set Packet and classifies only
// when they exactly cover the datagram.
func rakNetFrameSet(p []byte, state *nativeDPIDetectionFlowState, reject func() bool) bool {
	offset := 4
	for {
		flags := p[offset]
		if flags&0x0F != 0 {
			return reject()
		}
		size, _ := rakNetU16(p, offset+1)
		size /= 8
		if size == 0 {
			// raknet.c calls exclude_proto and then breaks out of the loop. The
			// loop only continues while offset+3 <= len, so the length
			// comparison below cannot succeed after a zero-size frame and
			// exclude_proto runs a second time; for the custom variant both
			// calls classify the flow as RakNet.
			reject()
			break
		}
		reliability := (flags & 0xE0) >> 5
		if reliability >= 2 && reliability <= 4 { // reliable
			offset += 3
		}
		if reliability == 1 || reliability == 4 { // sequenced
			offset += 3
		}
		if reliability == 3 || reliability == 7 { // ordered
			offset += 4
		}
		if flags&0x10 != 0 { // fragmented
			offset += 10
		}
		offset += int(size) + 3
		if offset+3 > len(p) {
			break
		}
	}
	if offset == len(p) {
		// A datagram that is also RTP/RTCP is left to the RTP dissector.
		return state.rtpStage == 0 && state.rtcpStage == 0
	}
	return reject()
}

// rakNetAckNack validates the record list of an ACK/NACK datagram.
func rakNetAckNack(p []byte, state *nativeDPIDetectionFlowState, reject func() bool) bool {
	count, _ := rakNetU16(p, 1)
	records, offset := 0, 3
	for {
		switch p[offset] {
		case 0x00: // range
			offset += 7
		case 0x01: // single
			offset += 4
		default:
			return reject()
		}
		records++
		if !(records < int(count) && offset+4 <= len(p)) {
			break
		}
	}
	if records == int(count) && offset == len(p) {
		if state.rtpStage == 0 && state.rtcpStage == 0 {
			return true
		}
		return false
	}
	return reject()
}
