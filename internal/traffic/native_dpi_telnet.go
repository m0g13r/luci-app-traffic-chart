package traffic

// ndpi46TelnetInitialPacket ports the initial Telnet IAC heuristic from
// nDPI 4.6. It is a generic TCP dissector: the service port is not part of
// the initial match. packet_counter is already advanced by processPacket.
func ndpi46TelnetInitialPacket(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || state.telnetExcluded || state.telnetDetected || state.application != "" || len(packet.payload) == 0 {
		return ""
	}
	if ndpi46TelnetSearchIAC(packet.payload) {
		if state.telnetStage == 2 {
			state.telnetDetected = true
			return "TELNET"
		}
		state.telnetStage++
		return ""
	}

	// nDPI waits longer once it has seen one valid IAC packet. With no
	// progress it stops considering Telnet after payload packet six; with
	// partial progress it keeps the candidate through packet eleven.
	if (state.packets < 12 && state.telnetStage > 0) || state.packets < 6 {
		return ""
	}
	state.telnetExcluded = true
	return ""
}

// ndpi46TelnetSearchIAC mirrors the byte-level initial IAC predicate. Note
// that the scan advances one byte at a time (not by three) and excludes the
// last two bytes, exactly as the nDPI 4.6 implementation does.
func ndpi46TelnetSearchIAC(payload []byte) bool {
	if len(payload) < 3 || payload[0] != 0xff || payload[1] <= 0xf9 || payload[1] == 0xff || payload[2] >= 0x28 {
		return false
	}
	for a := 3; a < len(payload)-2; a++ {
		if payload[a] != 0xff {
			continue
		}
		if payload[a+1] >= 0xf0 && payload[a+1] <= 0xfa {
			continue
		}
		if payload[a+1] >= 0xfb && payload[a+1] != 0xff && payload[a+2] <= 0x28 {
			continue
		}
		return false
	}
	return true
}
