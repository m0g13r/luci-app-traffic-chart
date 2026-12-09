package traffic

import (
	"bytes"
	"crypto/sha256"
)

const (
	nativeFreeFireTCPPacketLimit = 4
	nativeFreeFireTCPSetupSize   = 770
)

// isNativeFreeFireUDP mirrors the nDPI 6.0 Free Fire UDP signature: gameplay
// ports 10011-10015 and a validated payload marker at byte offset two.
func isNativeFreeFireUDP(packet networkPacket) bool {
	if packet.protocol != ipProtoUDP || len(packet.payload) < 8 {
		return false
	}
	if !nativeFreeFireGameplayPort(packet.srcPort) && !nativeFreeFireGameplayPort(packet.dstPort) {
		return false
	}
	switch packet.payload[2] {
	case 0xa0, 0xa5, 0xa7:
		return true
	default:
		return false
	}
}

func nativeFreeFireGameplayPort(port uint16) bool {
	return port >= 10011 && port <= 10015
}

// observeNativeFreeFireTCP mirrors nDPI's TCP detector. When a complete flow
// start is visible, it validates the first client payload before accepting
// later content markers; midstream captures fall back to bounded signatures.
func observeNativeFreeFireTCP(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoTCP || len(packet.payload) == 0 || state.freeFireExcluded {
		return false
	}
	if nativeFreeFireTCPPayloadIsRetransmission(packet, state) {
		return false
	}
	state.freeFireTCPPayloadPackets++
	direction := nativeDPITCPDirection(packet)
	if state.radminClientDirectionSet && direction == int(state.radminClientDirection) {
		state.freeFireClientPayloads++
	} else if !state.radminClientDirectionSet {
		// processPacket normally sets this from the SYN or first payload; keep
		// the helper safe for isolated detector tests and midstream replays.
		state.radminClientDirection = uint8(direction)
		state.radminClientDirectionSet = true
		state.freeFireClientPayloads++
	}

	flowBeginningObserved := state.tcpSYNSSeen[0] && state.tcpSYNSSeen[1] && !state.tcpHandshakeACK.IsZero()
	if flowBeginningObserved && direction == int(state.radminClientDirection) && state.freeFireClientPayloads == 1 {
		payload := packet.payload
		if len(payload) != nativeFreeFireTCPSetupSize || !bytes.Equal(payload[2:6], []byte{0, 0, 0, 0}) {
			state.freeFireExcluded = true
			return false
		}
		state.freeFireTCPSetupSeen = true
		return false
	}

	payload := packet.payload
	if len(payload) == 10 && payload[0] == 0xa0 && string(payload[5:10]) == "vj73p" {
		return true
	}
	if len(payload) >= len("freefiremobile") && bytes.Contains(payload, []byte("freefiremobile")) {
		return true
	}
	if len(payload) >= len("FREE FIRE") && bytes.Contains(payload, []byte("FREE FIRE")) {
		return true
	}
	if state.freeFireTCPPayloadPackets >= nativeFreeFireTCPPacketLimit {
		state.freeFireExcluded = true
	}
	return false
}

// nativeFreeFireTCPPayloadIsRetransmission is intentionally separate from the
// shared retransmission cache used by the legacy detector group: each nDPI
// dissector maintains its own selection state, so one detector must not
// suppress another detector's first look at a payload.
func nativeFreeFireTCPPayloadIsRetransmission(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoTCP || len(packet.payload) == 0 {
		return false
	}
	direction := nativeDPITCPDirection(packet)
	digest := sha256.Sum256(packet.payload)
	for _, seen := range state.freeFireFingerprints[direction] {
		if seen.valid && seen.seq == packet.seq && seen.length == uint32(len(packet.payload)) && seen.digest == digest {
			return true
		}
	}
	index := state.freeFireFingerprintNext[direction] % nativeDPITCPRetransmissionWindow
	state.freeFireFingerprints[direction][index] = nativeDPITCPPayloadFingerprint{
		seq: packet.seq, length: uint32(len(packet.payload)), digest: digest, valid: true,
	}
	state.freeFireFingerprintNext[direction] = (index + 1) % nativeDPITCPRetransmissionWindow
	return false
}
