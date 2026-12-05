package traffic

import "bytes"

// ndpi46IRCWebSearch mirrors the HTTP POST web-chat branch in nDPI 4.6's
// IRC dissector. It deliberately works on the current TCP payload rather than
// the assembled HTTP stream: upstream parses packet line metadata and checks
// the body bytes that are present in that packet. ircStage is shared with the
// plaintext IRC detector, matching flow->l4.tcp.irc_stage in nDPI.
//
// A POST request whose request line or Referer contains the case-sensitive
// marker "irc." arms stage 1. The body then identifies a web IRC form through
// either interface= + a Nick/ickname field, or item= + cmd=.
func ndpi46IRCWebSearch(payload []byte, state *nativeDPIDetectionFlowState) string {
	if state == nil || state.application == "IRC" || state.ircExcluded {
		return ""
	}

	// ndpi_search_irc_tcp() gives up after the eleventh payload packet before
	// it reaches either the plaintext or Web-IRC branch.
	if state.packets > 10 {
		state.ircExcluded = true
		return ""
	}

	bodyOffset := 0
	if state.ircStage == 0 && len(payload) > 5 && bytes.HasPrefix(payload, []byte("POST ")) {
		// ndpi_parse_packet_line_info() exposes a request once its first CRLF
		// line is complete; it does not require the entire header terminator.
		// A split/incomplete header can therefore arm stage 1 even though its
		// body is only inspected when it arrives in a later packet.
		lineEnd := bytes.Index(payload, []byte("\r\n"))
		if lineEnd >= 0 {
			requestLine := payload[:lineEnd]
			hasIRCTrace := ndpi46IRCTrace(requestLine)
			if !hasIRCTrace {
				headerLines := payload[lineEnd+2:]
				if headerEnd := bytes.Index(headerLines, []byte("\r\n\r\n")); headerEnd >= 0 {
					headerLines = headerLines[:headerEnd]
				}
				for _, line := range bytes.Split(headerLines, []byte("\r\n")) {
					name, value, ok := bytes.Cut(line, []byte{':'})
					if ok && bytes.EqualFold(name, []byte("Referer")) && ndpi46IRCTrace(value) {
						hasIRCTrace = true
						break
					}
				}
			}
			if hasIRCTrace {
				state.ircStage = 1
				bodyOffset = len(payload)
				if headerEnd := bytes.Index(payload, []byte("\r\n\r\n")); headerEnd >= 0 {
					bodyOffset = headerEnd + 4
				}
				// The upstream detector returns immediately when the POST
				// body is not present in the request packet.
				if bodyOffset >= len(payload) {
					return ""
				}
			}
		}
	}

	if state.ircStage != 1 || bodyOffset > len(payload) {
		return ""
	}
	body := payload[bodyOffset:]
	if len(body) > len("interface=") && bytes.HasPrefix(body, []byte("interface=")) && ndpi46IRCCheckForNickname(payload) {
		return "IRC"
	}
	if len(body) > len("item=") && bytes.HasPrefix(body, []byte("item=")) && ndpi46IRCCheckForCommand(payload) {
		return "IRC"
	}
	return ""
}

// ndpi46IRCTrace mirrors ndpi_check_for_IRC_traces(): it is case-sensitive,
// requires at least one byte after the four-byte "irc." marker due to the C
// loop bound, and therefore does not match the bare string "irc.".
func ndpi46IRCTrace(value []byte) bool {
	if len(value) < 4 {
		return false
	}
	for i := 0; i < len(value)-4; i++ {
		if value[i] == 'i' && bytes.HasPrefix(value[i+1:], []byte("rc.")) {
			return true
		}
	}
	return false
}

// ndpi46IRCCheckForNickname follows the exact case variants in
// ndpi_check_for_Nickname(): Nick=, nick=, Nickname=, nickname= and NickName=.
func ndpi46IRCCheckForNickname(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	for i := 0; i < len(payload)-4; i++ {
		if payload[i] != 'N' && payload[i] != 'n' {
			continue
		}
		tail := payload[i+1:]
		if bytes.HasPrefix(tail, []byte("ick=")) ||
			bytes.HasPrefix(tail, []byte("ickname=")) ||
			bytes.HasPrefix(tail, []byte("ickName=")) {
			return true
		}
	}
	return false
}

// ndpi46IRCCheckForCommand mirrors the case-sensitive "cmd=" scan and its
// upstream loop bound (at least one byte must follow the four-byte token).
func ndpi46IRCCheckForCommand(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	for i := 0; i < len(payload)-4; i++ {
		if payload[i] == 'c' && bytes.HasPrefix(payload[i+1:], []byte("md=")) {
			return true
		}
	}
	return false
}
