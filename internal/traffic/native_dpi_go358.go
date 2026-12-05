package traffic

import "encoding/binary"

func observeNativeEpicGames(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || state.epicGamesExcluded || state.epicGamesMatched {
		return false
	}
	direction := nativeDPITCPDirection(packet)
	if state.packets == 1 {
		payload := packet.payload
		if len(payload) >= 34 &&
			binary.BigEndian.Uint32(payload[:4])&0x08 == 0 &&
			binary.BigEndian.Uint64(payload[10:18]) == 0 &&
			binary.BigEndian.Uint64(payload[18:26]) == 0 &&
			binary.BigEndian.Uint64(payload[26:34]) == 0 {
			state.epicGamesStage = uint8(1 + direction)
			state.epicGamesWord = binary.BigEndian.Uint32(payload[:4])
			return false
		}
		state.epicGamesExcluded = true
		return false
	}
	if state.epicGamesStage == uint8(2-direction) {
		payload := packet.payload
		if len(payload) > 4 &&
			binary.BigEndian.Uint32(payload[:4]) == state.epicGamesWord|0x08 {
			state.epicGamesMatched = true
			return true
		}
		state.epicGamesExcluded = true
		return false
	}
	if state.packets >= 4 {
		state.epicGamesExcluded = true
	}
	return false
}
