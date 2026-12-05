package traffic

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
)

// nativeTCPPort keeps the recognizer surface explicit: a port only chooses a
// candidate parser; it never creates an application label by itself.
func nativeTCPPort(src, dst uint16, ports ...uint16) bool {
	for _, port := range ports {
		if src == port || dst == port {
			return true
		}
	}
	return false
}

func isHTTPToken(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", r) {
			continue
		}
		return false
	}
	return true
}

const nativeHTTP2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// isHTTP2PriorKnowledgePreface mirrors nDPI 4.14's HTTP/2 dissector: the
// complete 24-byte client connection preface must begin at payload byte zero.
// This is an exact signature check, not an HTTP/2 frame/settings parser.
func isHTTP2PriorKnowledgePreface(payload []byte) bool {
	return bytes.HasPrefix(payload, []byte(nativeHTTP2ClientPreface))
}

// looksLikeHTTPPrefix recognizes an HTTP/1.x response prefix or a request line
// with a method, request-target and HTTP/1.x version. The latter matters when
// a known HTTP flow carries additional requests after initial classification.
func looksLikeHTTPPrefix(payload []byte) bool {
	if bytes.HasPrefix(payload, []byte("HTTP/")) {
		return true
	}
	lineEnd := bytes.Index(payload, []byte("\r\n"))
	if lineEnd < 0 {
		lineEnd = len(payload)
	}
	if lineEnd == 0 || lineEnd > 512 {
		return false
	}
	line := payload[:lineEnd]
	firstSpace := bytes.IndexByte(line, ' ')
	if firstSpace <= 0 || firstSpace > 32 || !isHTTPToken(string(line[:firstSpace])) {
		return false
	}
	rest := line[firstSpace+1:]
	secondSpace := bytes.IndexByte(rest, ' ')
	if secondSpace <= 0 || secondSpace == len(rest)-1 {
		return false
	}
	return bytes.HasPrefix(rest[secondSpace+1:], []byte("HTTP/1."))
}

// ndpiHTTPMessageIsResponse reports a validated HTTP/1.x response start line.
// The caller first validates the complete header with isHTTPMessage.

// isHTTPMessage checks an HTTP/1.x request/status line and the complete
// header section. HTTP/2 prior-knowledge is classified separately by its
// nDPI-compatible connection-preface signature. Bodies are intentionally not
// parsed: they may be large, compressed, or streamed.
// isNDPI414WebSocketHTTPUpgrade mirrors the HTTP-header branch in nDPI
// 4.14's websocket dissector. It is called only after isHTTPMessage has
// validated the complete HTTP/1.x header block. nDPI recognizes either an
// Upgrade header whose value ends in "websocket" or any Sec-WebSocket header.
// Header-prefix and suffix comparisons are ASCII case-insensitive, matching
// LINE_STARTS/LINE_ENDS in ndpi_private.h.
func isNDPI414WebSocketHTTPUpgrade(message []byte) bool {
	headerEnd := bytes.Index(message, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return false
	}
	lines := bytes.Split(message[:headerEnd], []byte("\r\n"))
	for _, line := range lines[1:] {
		if len(line) >= len("upgrade:") && asciiCaseEqualBytes(line[:len("upgrade:")], []byte("upgrade:")) &&
			len(line) >= len("websocket") && asciiCaseEqualBytes(line[len(line)-len("websocket"):], []byte("websocket")) {
			return true
		}
		if len(line) >= len("sec-websocket") && asciiCaseEqualBytes(line[:len("sec-websocket")], []byte("sec-websocket")) {
			return true
		}
	}
	return false
}

func asciiCaseEqualBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func isHTTPMessage(message []byte) bool {
	if len(message) < 16 || len(message) > nativeDPIMaxTCPBytes {
		return false
	}
	headerEnd := bytes.Index(message, []byte("\r\n\r\n"))
	if headerEnd < 0 || headerEnd > nativeDPIMaxTCPBytes {
		return false
	}
	header := string(message[:headerEnd])
	if strings.ContainsRune(header, '\x00') {
		return false
	}
	lines := strings.Split(header, "\r\n")
	if len(lines) == 0 || len(lines[0]) > 2048 {
		return false
	}
	request := false
	if strings.HasPrefix(lines[0], "HTTP/1.0 ") || strings.HasPrefix(lines[0], "HTTP/1.1 ") {
		statusLine := strings.SplitN(lines[0], " ", 3)
		if len(statusLine) < 2 {
			return false
		}
		status := statusLine[1]
		statusCode, statusErr := strconv.Atoi(status)
		if len(status) != 3 || statusErr != nil || statusCode < 100 || statusCode > 509 {
			return false
		}
		if len(statusLine) == 3 {
			for _, b := range []byte(statusLine[2]) {
				if (b < 0x20 && b != '\t') || b == 0x7f {
					return false
				}
			}
		}
	} else {
		start := strings.Split(lines[0], " ")
		if len(start) != 3 || (start[2] != "HTTP/1.0" && start[2] != "HTTP/1.1") ||
			!isHTTPToken(start[0]) || start[1] == "" {
			return false
		}
		for _, b := range []byte(start[1]) {
			if b <= 0x20 || b == 0x7f {
				return false
			}
		}
		request = true
	}

	hostSeen := false
	for _, line := range lines[1:] {
		if line == "" || len(line) > 2048 || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			return false
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !isHTTPToken(name) {
			return false
		}
		value = strings.Trim(value, " \t")
		for _, b := range []byte(value) {
			if (b < 0x20 && b != '\t') || b == 0x7f {
				return false
			}
		}
		if strings.EqualFold(name, "host") && value != "" {
			hostSeen = true
		}
	}
	if request && strings.HasSuffix(lines[0], "HTTP/1.1") && !hostSeen {
		return false
	}
	return true
}

// ndpi46HTTPHostnameSNISet mirrors nDPI's hostname normalization for the
// active TLS/HTTP metadata path.
func ndpi46HTTPHostnameSNISet(host string) string {
	if len(host) > 255 {
		host = host[len(host)-255:]
	}
	data := []byte(host)
	for i, value := range data {
		if value >= 'A' && value <= 'Z' {
			data[i] = value + ('a' - 'A')
		}
	}
	return string(data)
}

func readNativeProtocolLine(message []byte, max int) (string, bool) {
	if len(message) < 2 || len(message) > max {
		return "", false
	}
	end := bytes.Index(message, []byte("\r\n"))
	if end < 0 || end > max-2 {
		return "", false
	}
	line := message[:end]
	for _, b := range line {
		if b < 0x20 || b > 0x7e {
			return "", false
		}
	}
	return string(line), true
}

func validThreeDigitReply(line string, min, max int) (int, bool) {
	if len(line) < 4 || line[0] < '0' || line[0] > '9' ||
		line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9' ||
		(line[3] != ' ' && line[3] != '-') {
		return 0, false
	}
	code := int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
	return code, code >= min && code <= max
}

var ftpCommands = map[string]bool{
	"ABOR": true, "ACCT": true, "ALLO": true, "APPE": true, "AUTH": true,
	"CDUP": true, "CWD": true, "DELE": true, "EPRT": true, "EPSV": true,
	"FEAT": true, "HELP": true, "LANG": true, "LIST": true, "MDTM": true,
	"MIC": true, "MKD": true, "MLSD": true, "MLST": true, "MODE": true,
	"NLST": true, "NOOP": true, "OPTS": true, "PASS": true, "PASV": true,
	"PBSZ": true, "PORT": true, "PROT": true, "PWD": true, "QUIT": true,
	"REIN": true, "REST": true, "RETR": true, "RMD": true, "RNFR": true,
	"RNTO": true, "SITE": true, "SIZE": true, "SMNT": true, "STAT": true,
	"STOR": true, "STOU": true, "STRU": true, "SYST": true, "TYPE": true,
	"USER": true, "XCUP": true, "XMKD": true, "XPWD": true, "XRMD": true,
}

func looksLikeTextProtocolPrefix(payload []byte, protocol string) bool {
	if len(payload) == 0 || len(payload) > 64 {
		return false
	}
	line := strings.ToUpper(string(payload))
	if strings.HasPrefix(line, "220 ") || strings.HasPrefix(line, "220-") ||
		strings.HasPrefix(line, "421 ") || strings.HasPrefix(line, "421-") {
		switch protocol {
		case "FTP", "SMTP":
			return true
		}
	}
	if strings.HasPrefix(line, "+OK") || strings.HasPrefix(line, "-ERR") {
		return protocol == "POP3"
	}
	if strings.HasPrefix(line, "* ") || strings.HasPrefix(line, "+ ") {
		return protocol == "IMAP"
	}
	end := strings.IndexAny(line, " \r\n")
	command := line
	if end >= 0 {
		command = line[:end]
	}
	if end < 0 {
		for candidate := range nativeProtocolCommands(protocol) {
			if strings.HasPrefix(candidate, command) {
				return true
			}
		}
		return false
	}
	return nativeProtocolCommands(protocol)[command]
}

func nativeProtocolCommands(protocol string) map[string]bool {
	switch protocol {
	case "FTP":
		return ftpCommands
	case "SMTP":
		return smtpCommands
	case "POP3":
		return pop3Commands
	case "IMAP":
		return imapCommands
	default:
		return nil
	}
}

// looksLikeNativeTextProtocolCandidate is a conservative, port-independent
// first-packet gate for text protocols. The final protocol parsers still
// validate the complete line. Shared commands such as USER/PASS/QUIT/NOOP and
// generic 220 replies are intentionally excluded because they are ambiguous
// between FTP, SMTP and POP3 on arbitrary ports.
func looksLikeNativeTextProtocolCandidate(payload []byte, protocol string) bool {
	if len(payload) == 0 || len(payload) > 512 {
		return false
	}
	line := string(payload)
	if end := strings.IndexAny(line, "\r\n"); end >= 0 {
		line = line[:end]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return false
	}
	upper := strings.ToUpper(line)
	fields := strings.Fields(upper)
	if len(fields) == 0 {
		return false
	}
	command := fields[0]
	switch protocol {
	case "FTP":
		if (strings.HasPrefix(upper, "220 ") || strings.HasPrefix(upper, "220-")) && strings.Contains(upper, "FTP") {
			return true
		}
		switch command {
		case "ABOR", "ACCT", "APPE", "CDUP", "EPRT", "EPSV", "FEAT", "LIST", "MDTM", "MKD", "MLSD", "MLST", "MODE", "NLST", "OPTS", "PASV", "PORT", "PROT", "PBSZ", "REIN", "REST", "RETR", "RMD", "RNFR", "RNTO", "SITE", "SIZE", "STOR", "STOU", "STRU", "SYST", "TYPE", "XCUP", "XMKD", "XPWD", "XRMD":
			return true
		}
	case "SMTP":
		switch command {
		case "BDAT", "DATA", "EHLO", "ETRN", "EXPN", "HELO", "MAIL", "RCPT", "STARTTLS", "VRFY":
			return true
		}
		return (strings.HasPrefix(upper, "220 ") || strings.HasPrefix(upper, "220-")) &&
			(strings.Contains(upper, "SMTP") || strings.Contains(upper, "ESMTP"))
	case "POP3":
		// RESP2/RESP3 uses the same +OK simple-string prefix as POP3.
		// On arbitrary ports accept a server greeting only when it carries
		// POP3-specific context; otherwise wait for an unambiguous POP3 command.
		if (strings.HasPrefix(upper, "+OK ") || strings.HasPrefix(upper, "-ERR ")) &&
			(strings.Contains(upper, "POP3") || strings.Contains(upper, "MAILDROP") || strings.Contains(upper, "MAIL SERVER")) {
			return true
		}
		switch command {
		case "APOP", "CAPA", "DELE", "LIST", "RETR", "STAT", "STLS", "TOP", "UIDL":
			return true
		}
	case "IMAP":
		if len(fields) >= 2 && fields[0] == "*" {
			switch fields[1] {
			case "OK", "PREAUTH", "BYE", "CAPABILITY", "FLAGS", "LIST", "LSUB", "STATUS", "SEARCH", "NAMESPACE", "ID", "ENABLED":
				return true
			}
		}
		if len(fields) >= 2 && isIMAPAtom(fields[0]) {
			return imapCommands[fields[1]]
		}
	}
	return false
}

func isFTPControlMessage(message []byte) bool {
	line, ok := readNativeProtocolLine(message, 512)
	if !ok || line == "" {
		return false
	}
	if _, ok := validThreeDigitReply(line, 100, 599); ok {
		return true
	}
	command, argument, hasArgument := strings.Cut(line, " ")
	command = strings.ToUpper(command)
	if !ftpCommands[command] {
		return false
	}
	if command == "NOOP" || command == "QUIT" || command == "PWD" || command == "XPWD" ||
		command == "SYST" || command == "FEAT" || command == "HELP" || command == "STAT" ||
		command == "PASV" || command == "EPSV" || command == "CDUP" || command == "REIN" || command == "ABOR" {
		return !hasArgument || strings.TrimSpace(argument) != ""
	}
	return hasArgument && strings.TrimSpace(argument) != ""
}

var smtpCommands = map[string]bool{
	"AUTH": true, "BDAT": true, "DATA": true, "EHLO": true, "EXPN": true,
	"HELO": true, "HELP": true, "MAIL": true, "NOOP": true, "QUIT": true,
	"RCPT": true, "RSET": true, "STARTTLS": true, "TURN": true, "VRFY": true,
}

func isSMTPMessage(message []byte) bool {
	line, ok := readNativeProtocolLine(message, 512)
	if !ok || line == "" {
		return false
	}
	if _, ok := validThreeDigitReply(line, 200, 599); ok {
		return true
	}
	command, argument, hasArgument := strings.Cut(line, " ")
	command = strings.ToUpper(command)
	if !smtpCommands[command] {
		return false
	}
	switch command {
	case "DATA", "NOOP", "QUIT", "RSET", "STARTTLS", "TURN", "HELP":
		return !hasArgument || strings.TrimSpace(argument) != ""
	default:
		return hasArgument && strings.TrimSpace(argument) != ""
	}
}

var pop3Commands = map[string]bool{
	"APOP": true, "AUTH": true, "CAPA": true, "DELE": true, "LIST": true,
	"NOOP": true, "PASS": true, "QUIT": true, "RETR": true, "RSET": true,
	"STAT": true, "STLS": true, "TOP": true, "UIDL": true, "USER": true,
}

func isPOP3Message(message []byte) bool {
	line, ok := readNativeProtocolLine(message, 512)
	if !ok || line == "" {
		return false
	}
	upper := strings.ToUpper(line)
	if upper == "+OK" || strings.HasPrefix(upper, "+OK ") ||
		upper == "-ERR" || strings.HasPrefix(upper, "-ERR ") {
		return true
	}
	command, argument, hasArgument := strings.Cut(line, " ")
	command = strings.ToUpper(command)
	if !pop3Commands[command] {
		return false
	}
	switch command {
	case "CAPA", "NOOP", "QUIT", "RSET", "STAT", "STLS":
		return !hasArgument || strings.TrimSpace(argument) != ""
	default:
		return hasArgument && strings.TrimSpace(argument) != ""
	}
}

var imapCommands = map[string]bool{
	"APPEND": true, "AUTHENTICATE": true, "CAPABILITY": true, "CHECK": true,
	"CLOSE": true, "COMPRESS": true, "COPY": true, "CREATE": true,
	"DELETE": true, "ENABLE": true, "EXAMINE": true, "EXPUNGE": true,
	"FETCH": true, "ID": true, "IDLE": true, "LIST": true, "LOGIN": true,
	"LOGOUT": true, "LSUB": true, "MOVE": true, "NAMESPACE": true,
	"NOOP": true, "RENAME": true, "SEARCH": true, "SELECT": true,
	"SORT": true, "STARTTLS": true, "STATUS": true, "STORE": true,
	"SUBSCRIBE": true, "THREAD": true, "UID": true, "UNSUBSCRIBE": true,
}

func isIMAPAtom(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if r <= 0x20 || strings.ContainsRune("(){%*\\\"]", r) {
			return false
		}
	}
	return true
}

func isIMAPMessage(message []byte) bool {
	line, ok := readNativeProtocolLine(message, 8192)
	if !ok || line == "" {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	if fields[0] == "*" {
		if strings.EqualFold(fields[1], "OK") || strings.EqualFold(fields[1], "PREAUTH") ||
			strings.EqualFold(fields[1], "BYE") || strings.EqualFold(fields[1], "CAPABILITY") ||
			strings.EqualFold(fields[1], "FLAGS") || strings.EqualFold(fields[1], "LIST") ||
			strings.EqualFold(fields[1], "LSUB") || strings.EqualFold(fields[1], "STATUS") ||
			strings.EqualFold(fields[1], "SEARCH") || strings.EqualFold(fields[1], "NAMESPACE") ||
			strings.EqualFold(fields[1], "ID") || strings.EqualFold(fields[1], "ENABLED") {
			return true
		}
		// Numeric untagged responses: * 3 EXISTS / RECENT / EXPUNGE / FETCH.
		if _, err := strconv.ParseUint(fields[1], 10, 64); err == nil && len(fields) >= 3 {
			return strings.EqualFold(fields[2], "EXISTS") || strings.EqualFold(fields[2], "RECENT") ||
				strings.EqualFold(fields[2], "EXPUNGE") || strings.EqualFold(fields[2], "FETCH")
		}
		return false
	}
	if fields[0] == "+" {
		return true
	}
	if !isIMAPAtom(fields[0]) {
		return false
	}
	if strings.EqualFold(fields[1], "OK") || strings.EqualFold(fields[1], "NO") || strings.EqualFold(fields[1], "BAD") {
		return true
	}
	return imapCommands[strings.ToUpper(fields[1])]
}

func looksLikeSMBPrefix(message []byte) bool {
	if len(message) >= 4 && (bytes.Equal(message[:4], []byte{0xfe, 'S', 'M', 'B'}) ||
		bytes.Equal(message[:4], []byte{0xff, 'S', 'M', 'B'})) {
		return true
	}
	return len(message) >= 8 && message[0] == 0x00 &&
		(message[4] == 0xfe || message[4] == 0xff) &&
		bytes.Equal(message[5:8], []byte("SMB"))
}

// ndpiSMBApplication ports the nDPI 4.6 SMB protocol split. SMB is only
// detected on TCP/445 inside an RFC 1002 Session Message: SMB1 (except its
// NEGOTIATE request) is SMBV1, while the SMB2 signature is SMBV23. Both use
// NETBIOS as the master protocol. Full-frame validation is deliberately
// stricter than nDPI's packet-prefix heuristic to avoid truncated false hits.
func ndpiSMBApplication(message []byte, srcPort, dstPort uint16) string {
	if srcPort != 445 && dstPort != 445 || len(message) <= 40 || len(message) > nativeDPIMaxTCPBytes || message[0] != 0x00 {
		return ""
	}
	length := int(message[1]&0x01)<<16 | int(message[2])<<8 | int(message[3])
	if length < 37 || length != len(message)-4 {
		return ""
	}
	smb := message[4:]
	switch {
	case bytes.Equal(smb[:4], []byte{0xff, 'S', 'M', 'B'}):
		// nDPI returns without setting a protocol for SMB_COM_NEGOTIATE.
		if smb[4] == 0x72 {
			return ""
		}
		return "SMBV1"
	case bytes.Equal(smb[:4], []byte{0xfe, 'S', 'M', 'B'}):
		if len(smb) < 64 || binary.LittleEndian.Uint16(smb[4:6]) != 64 {
			return ""
		}
		return "SMBV23"
	default:
		return ""
	}
}

func isSMBApplication(app string) bool {
	return app == "SMB" || app == "SMBV1" || app == "SMBV23"
}

func isSMB1NegotiateSessionFrame(message []byte) bool {
	if len(message) <= 40 || message[0] != 0x00 {
		return false
	}
	length := int(message[1]&0x01)<<16 | int(message[2])<<8 | int(message[3])
	return length == len(message)-4 && length >= 37 &&
		bytes.Equal(message[4:8], []byte{0xff, 'S', 'M', 'B'}) && message[8] == 0x72
}

// isSMBMessage validates a direct-hosted SMB1/SMB2 header or an RFC 1002
// NetBIOS session-message wrapper before returning the protocol family.
func isSMBMessage(message []byte) bool {
	if len(message) < 32 || len(message) > nativeDPIMaxTCPBytes {
		return false
	}
	if len(message) >= 4 && message[0] == 0x00 {
		length := int(message[1]&0x01)<<16 | int(message[2])<<8 | int(message[3])
		if length < 32 || length > len(message)-4 {
			return false
		}
		message = message[4 : 4+length]
	}
	if len(message) >= 64 && bytes.Equal(message[:4], []byte{0xfe, 'S', 'M', 'B'}) {
		structureSize := binary.LittleEndian.Uint16(message[4:6])
		command := binary.LittleEndian.Uint16(message[12:14])
		return structureSize == 64 && command <= 0x0013
	}
	if len(message) >= 32 && bytes.Equal(message[:4], []byte{0xff, 'S', 'M', 'B'}) {
		// SMB1 command values are sparse; accept only commands defined by the
		// classic protocol rather than every possible byte after the signature.
		command := message[4]
		switch command {
		case 0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
			0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
			0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
			0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x2b, 0x2d,
			0x2e, 0x2f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
			0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f:
			return true
		}
	}
	return false
}

func looksLikeLDAPPrefix(message []byte) bool {
	return len(message) > 0 && message[0] == 0x30
}

func ndpi46HTTPMethod(method string) string {
	if len(method) < 3 {
		return ""
	}
	switch method[0] {
	case 'O':
		return "OPTIONS"
	case 'G':
		return "GET"
	case 'H':
		return "HEAD"
	case 'P':
		switch method[1] {
		case 'A':
			return "PATCH"
		case 'O':
			return "POST"
		case 'U':
			return "PUT"
		}
	case 'D':
		return "DELETE"
	case 'T':
		return "TRACE"
	case 'C':
		return "CONNECT"
	}
	return ""
}

// ndpi46CString returns the part of a Go string visible to C-style parsers
// that consume NUL-terminated strings.
func ndpi46CString(value string) string {
	if nul := strings.IndexByte(value, 0); nul >= 0 {
		return value[:nul]
	}
	return value
}
