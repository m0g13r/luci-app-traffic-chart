package traffic

import "bytes"

// ndpi46IRCSearch recognizes plaintext IRC command sequences. Its bounded
// payload checks are used only for application classification.
func ndpi46IRCSearch(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || packet.protocol != ipProtoTCP || len(packet.payload) == 0 ||
		state.application == "IRC" || state.ircExcluded {
		return ""
	}
	if state.packets > 10 {
		state.ircExcluded = true
		return ""
	}
	if consumed, detected := ndpi46IRCSSLFastDetect(packet, state); consumed {
		if detected {
			state.ircStage = 3
			return "IRC"
		}
		return ""
	}
	if len(packet.payload) < 8 || !ndpi46IRCPayloadEndsWithLineFeed(packet.payload) {
		return ""
	}
	if packet.payload[0] == ':' {
		if packet.payload[len(packet.payload)-1] == '\n' {
			state.ircColonCount += ndpi46IRCColonPrefixedLines(packet.payload)
		} else {
			state.ircColonCount++
		}
		if state.ircColonCount >= 7 {
			state.ircStage = 3
			return "IRC"
		}
	}
	if !ndpi46IRCCandidateCommand(packet.payload) {
		return ""
	}
	if state.ircStage == 2 {
		state.ircStage = 3
		return "IRC"
	}
	if state.ircStage == 1 {
		state.ircStage = 2
	} else if state.ircStage == 0 {
		state.ircStage = 1
	}
	if ndpi46IRCSecondaryIdentityCommand(packet.payload) {
		state.ircStage = 3
		return "IRC"
	}
	return ""
}

// ndpi46IRCSecondaryIdentityCommand mirrors the post-command multi-line
// shortcut in ndpi_search_irc_tcp(). nDPI selects its strict parser when the
// packet ends in CRLF; otherwise it selects the LF-tolerant parser. Those
// parsers do not treat mixed line-ending styles as interchangeable.
func ndpi46IRCSecondaryIdentityCommand(payload []byte) bool {
	if len(payload) < 2 || payload[len(payload)-1] != '\n' {
		return false
	}

	var secondLine []byte
	if len(payload) >= 2 && payload[len(payload)-2] == '\r' {
		// ndpi_parse_packet_line_info(): only CRLF separates lines. The second
		// parsed line exists only when a second CRLF terminator is present.
		firstEnd := bytes.Index(payload, []byte("\r\n"))
		if firstEnd < 0 {
			return false
		}
		rest := payload[firstEnd+2:]
		secondEnd := bytes.Index(rest, []byte("\r\n"))
		if secondEnd < 0 {
			return false
		}
		secondLine = rest[:secondEnd]
	} else {
		// ndpi_parse_packet_line_info_any(): the next parsed line is finalized
		// only at the following LF. A preceding CR is excluded from its length.
		firstEnd := bytes.IndexByte(payload, '\n')
		if firstEnd < 0 {
			return false
		}
		rest := payload[firstEnd+1:]
		secondEnd := bytes.IndexByte(rest, '\n')
		if secondEnd < 0 {
			return false
		}
		secondLine = rest[:secondEnd]
		secondLine = bytes.TrimSuffix(secondLine, []byte{'\r'})
	}
	return len(secondLine) > 4 &&
		(bytes.HasPrefix(secondLine, []byte("NICK ")) || bytes.HasPrefix(secondLine, []byte("USER ")))
}

func ndpi46IRCPayloadEndsWithLineFeed(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	if payload[len(payload)-1] == '\n' {
		return true
	}
	// nDPI 4.6 also accepts the network-order 0x0a00 suffix used by its
	// 16-bit line-ending check.
	return len(payload) >= 2 && payload[len(payload)-2] == '\n' && payload[len(payload)-1] == 0
}

func ndpi46IRCCandidateCommand(payload []byte) bool {
	for _, prefix := range [][]byte{
		[]byte("USER "),
		[]byte("NICK "),
		[]byte("PASS "),
		[]byte("PONG "),
		[]byte("PING "),
		[]byte("JOIN "),
		[]byte("MODE "),
		[]byte("NOTICE "),
		[]byte("PRIVMSG "),
		[]byte("VERSION "),
	} {
		if bytes.HasPrefix(payload, prefix) {
			return true
		}
	}
	return payload[0] == ':' && ndpi46IRCCheckForNOTICEOrPRIVMSG(payload)
}

// ndpi46IRCCheckForNOTICEOrPRIVMSG follows the C helper's scan window: it
// looks for NOTICE/PRIVMSG anywhere in a colon-prefixed packet, but stops
// after the second LF. The match is intentionally case-sensitive.
func ndpi46IRCCheckForNOTICEOrPRIVMSG(payload []byte) bool {
	lineFeeds := 0
	for i := 0; i < len(payload)-7; i++ {
		switch payload[i] {
		case 'N':
			if bytes.HasPrefix(payload[i+1:], []byte("OTICE ")) {
				return true
			}
		case 'P':
			if bytes.HasPrefix(payload[i+1:], []byte("RIVMSG ")) {
				return true
			}
		case '\n':
			lineFeeds++
			if lineFeeds == 2 {
				return false
			}
		}
	}
	return false
}

// ndpi46IRCColonPrefixedLines counts the parsed lines whose first byte is
// ':'. Empty lines are ignored, as in ndpi_parse_packet_line_info[_any]().
func ndpi46IRCColonPrefixedLines(payload []byte) uint8 {
	var count uint8
	for _, line := range bytes.Split(payload, []byte{'\n'}) {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) > 0 && line[0] == ':' && count < 7 {
			count++
		}
	}
	return count
}

// ndpi46IRCSSLFastDetect ports nDPI 4.6's encrypted-IRC packet-size state
// machine. nDPI does not inspect TLS records here: it recognizes several
// characteristic client-to-server payload-length sequences followed by a
// four-byte server payload whose final uint16 is the expected aggregate size.
//
// consumed is true for every intermediate transition as well as a final
// match. Upstream returns from the IRC dissector on intermediate transitions,
// so plaintext IRC parsing must not inspect those packets afterwards.
func ndpi46IRCSSLFastDetect(packet networkPacket, state *nativeDPIDetectionFlowState) (consumed, detected bool) {
	if state == nil || packet.protocol != ipProtoTCP || state.application == "IRC" || state.ircExcluded {
		return false, false
	}
	payload := packet.payload
	length := len(payload)
	direction := uint8(nativeDPITCPDirection(packet))
	storedDirection := uint8(1 + direction)
	oppositeDirection := uint8(2 - direction)

	responseLength := uint16(0)
	if length == 4 {
		responseLength = uint16(payload[2])<<8 | uint16(payload[3])
	}

	// Case 1: 1460, 1460, 1176 -> 4096 or 8192.
	if length == 1460 && ((state.ircStage2 == 0 && state.ircDirection == 0) ||
		(state.ircStage2 == 3 && state.ircDirection == storedDirection)) {
		state.ircStage2 = 1
		state.ircDirection = storedDirection
		return true, false
	}
	if length == 1460 && state.ircStage2 == 1 && state.ircDirection == storedDirection {
		state.ircStage2 = 2
		return true, false
	}
	if length == 1176 && state.ircStage2 == 2 && state.ircDirection == storedDirection {
		state.ircStage2 = 3
		state.irc0x1000Full = true
		return true, false
	}
	if length == 4 && (state.ircStage2 == 3 || state.irc0x1000Full) &&
		state.ircDirection == oppositeDirection && (responseLength == 0x1000 || responseLength == 0x2000) {
		return true, true
	}

	// Case 2: 1448, 1448, 1200 -> 4096 or 8192.
	if length == 1448 && ((state.ircStage2 == 0 && state.ircDirection == 0) ||
		(state.ircStage2 == 6 && state.ircDirection == storedDirection)) {
		state.ircStage2 = 4
		state.ircDirection = storedDirection
		return true, false
	}
	if length == 1448 && state.ircStage2 == 4 && state.ircDirection == storedDirection {
		state.ircStage2 = 5
		return true, false
	}
	if length == 1200 && state.ircStage2 == 5 && state.ircDirection == storedDirection {
		state.ircStage2 = 6
		state.irc0x1000Full = true
		return true, false
	}
	if length == 4 && (state.ircStage2 == 6 || state.irc0x1000Full) &&
		state.ircDirection == oppositeDirection && (responseLength == 0x1000 || responseLength == 0x2000) {
		return true, true
	}

	// Case 3: single large client payload followed by an equal-size (or
	// doubled-size) four-byte response.
	if length == 1380 && ((state.ircStage2 == 0 && state.ircDirection == 0) ||
		(state.ircStage2 == 7 && state.ircDirection == storedDirection)) {
		state.ircStage2 = 7
		state.ircDirection = storedDirection
		return true, false
	}
	if length == 4 && state.ircStage2 == 7 && state.ircDirection == oppositeDirection &&
		(responseLength == 1380 || responseLength == 2760) {
		return true, true
	}
	if length == 1200 && ((state.ircStage2 == 0 && state.ircDirection == 0) ||
		(state.ircStage2 == 8 && state.ircDirection == storedDirection)) {
		state.ircStage2 = 8
		state.ircDirection = storedDirection
		return true, false
	}
	if length == 4 && state.ircStage2 == 8 && state.ircDirection == oppositeDirection &&
		(responseLength == 1200 || responseLength == 2400) {
		return true, true
	}
	if length == 1024 && ((state.ircStage2 == 0 && state.ircDirection == 0) ||
		(state.ircStage2 == 9 && state.ircDirection == storedDirection)) {
		state.ircStage2 = 9
		state.ircDirection = storedDirection
		return true, false
	}
	if length == 4 && (state.ircStage2 == 9 || state.ircStage2 == 15) &&
		state.ircDirection == oppositeDirection && (responseLength == 1024 || responseLength == 2048) {
		return true, true
	}
	if length == 1248 && ((state.ircStage2 == 0 && state.ircDirection == 0) ||
		(state.ircStage2 == 10 && state.ircDirection == storedDirection)) {
		state.ircStage2 = 10
		state.ircDirection = storedDirection
		return true, false
	}
	if length == 4 && state.ircStage2 == 10 && state.ircDirection == oppositeDirection &&
		(responseLength == 1248 || responseLength == 2496) {
		return true, true
	}

	// The 1448 response pattern can branch into the longer 5x1448 + 952
	// sequence. Keep the upstream stage transitions and order exactly.
	if length == 1448 && state.ircStage2 == 5 && state.ircDirection == storedDirection {
		state.ircStage2 = 11
		return true, false
	}
	if length == 4 && (state.ircStage2 == 4 || state.ircStage2 == 5 || state.ircStage2 == 11 || state.ircStage2 == 13) &&
		state.ircDirection == oppositeDirection && (responseLength == 1448 || responseLength == 2896) {
		return true, true
	}

	// Case 4: five 1448-byte payloads, then 952, followed by 8192.
	if length == 1448 && state.ircStage2 == 11 && state.ircDirection == storedDirection {
		state.ircStage2 = 12
		return true, false
	}
	if length == 1448 && state.ircStage2 == 12 && state.ircDirection == storedDirection {
		state.ircStage2 = 13
		return true, false
	}
	if length == 952 && state.ircStage2 == 13 && state.ircDirection == storedDirection {
		state.ircStage2 = 14
		return true, false
	}
	if length == 4 && state.ircStage2 == 14 && state.ircDirection == oppositeDirection && responseLength == 8192 {
		return true, true
	}

	// Case 5: 1024, 1448, 1448, 1200, 1448, 600 -> 7168.
	if length == 1448 && state.ircStage2 == 9 && state.ircDirection == storedDirection {
		state.ircStage2 = 15
		return true, false
	}
	if length == 1448 && state.ircStage2 == 15 && state.ircDirection == storedDirection {
		state.ircStage2 = 16
		return true, false
	}
	if length == 1200 && state.ircStage2 == 16 && state.ircDirection == storedDirection {
		state.ircStage2 = 17
		return true, false
	}
	if length == 1448 && state.ircStage2 == 17 && state.ircDirection == storedDirection {
		state.ircStage2 = 18
		return true, false
	}
	if length == 600 && state.ircStage2 == 18 && state.ircDirection == storedDirection {
		state.ircStage2 = 19
		return true, false
	}
	if length == 4 && state.ircStage2 == 19 && state.ircDirection == oppositeDirection && responseLength == 7168 {
		return true, true
	}

	// Alternate short fingerprint: 1024, 1380 -> 2404.
	if length == 1380 && state.ircStage2 == 9 && state.ircDirection == storedDirection {
		state.ircStage2 = 20
		return true, false
	}
	if length == 4 && state.ircStage2 == 20 && state.ircDirection == oppositeDirection && responseLength == 2404 {
		return true, true
	}

	return false, false
}
