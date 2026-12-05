package traffic

import (
	"bytes"
	"encoding/binary"
	"math"
	"strconv"
	"strings"
)

// isPostgreSQLMessage recognizes bounded PostgreSQL startup/control messages
// and selected typed frontend/backend messages. It intentionally validates
// framing and operation-specific fields, not SQL syntax or server semantics.
func isPostgreSQLMessage(message []byte) bool {
	if len(message) < 5 || len(message) > nativeDPIMaxTCPBytes {
		return false
	}

	// StartupMessage, SSLRequest, GSSENCRequest and CancelRequest do not have
	// a leading message-type byte: their first four bytes are the packet length.
	if len(message) >= 8 {
		packetLength := int(binary.BigEndian.Uint32(message[:4]))
		if packetLength >= 8 && packetLength <= nativeDPIMaxTCPBytes && packetLength <= len(message) {
			code := binary.BigEndian.Uint32(message[4:8])
			switch code {
			case 196608: // protocol 3.0 StartupMessage
				return packetLength >= 9 && validPostgreSQLStartupParameters(message[8:packetLength])
			case 80877103, 80877104: // SSLRequest / GSSENCRequest
				return packetLength == 8
			case 80877102: // CancelRequest
				return packetLength == 16
			}
		}
	}

	// All regular PostgreSQL messages have type + int32 length (including the
	// four length bytes). Only high-confidence message forms are accepted.
	if len(message) < 5 {
		return false
	}
	length := int(binary.BigEndian.Uint32(message[1:5]))
	if length < 4 || length > nativeDPIMaxTCPBytes || length+1 > len(message) {
		return false
	}
	payload := message[5 : length+1]
	switch message[0] {
	case 'Q': // Query: one non-empty, NUL-terminated SQL string.
		return len(payload) >= 2 && payload[len(payload)-1] == 0 &&
			bytes.IndexByte(payload[:len(payload)-1], 0) < 0 &&
			bytes.TrimSpace(payload[:len(payload)-1]) != nil &&
			len(bytes.TrimSpace(payload[:len(payload)-1])) != 0
	case 'R': // Authentication request/response.
		if len(payload) < 4 {
			return false
		}
		authType := binary.BigEndian.Uint32(payload[:4])
		return authType <= 12 && (authType != 0 || len(payload) == 4)
	case 'Z': // ReadyForQuery.
		return len(payload) == 1 && (payload[0] == 'I' || payload[0] == 'T' || payload[0] == 'E')
	case 'S': // ParameterStatus: name NUL value NUL.
		first := bytes.IndexByte(payload, 0)
		return first > 0 && first < len(payload)-1 && payload[len(payload)-1] == 0 &&
			bytes.IndexByte(payload[first+1:len(payload)-1], 0) < 0
	case 'E', 'N': // ErrorResponse / NoticeResponse field sequence.
		return validPostgreSQLErrorFields(payload)
	default:
		return false
	}
}

func validPostgreSQLStartupParameters(payload []byte) bool {
	if len(payload) < 1 || payload[len(payload)-1] != 0 {
		return false
	}
	// Startup parameters are alternating key/value C strings followed by an
	// empty key. A zero-length payload is not a valid protocol-3 startup.
	fields := bytes.Split(payload, []byte{0})
	// The final value terminator is followed by the empty-key terminator, so
	// bytes.Split retains two trailing empty fields.
	if len(fields) < 4 || len(fields)%2 != 0 || len(fields[len(fields)-1]) != 0 || len(fields[len(fields)-2]) != 0 {
		return false
	}
	for i := 0; i < len(fields)-2; i++ {
		if i%2 == 0 && len(fields[i]) == 0 {
			return false
		}
		if len(fields[i]) > 256 {
			return false
		}
		for _, c := range fields[i] {
			if c < 0x20 || c == 0x7f {
				return false
			}
		}
	}
	return true
}

func validPostgreSQLErrorFields(payload []byte) bool {
	if len(payload) < 3 || payload[len(payload)-1] != 0 {
		return false
	}
	seenCode := false
	for offset := 0; offset < len(payload)-1; {
		field := payload[offset]
		end := bytes.IndexByte(payload[offset+1:], 0)
		if end < 0 || end > 1024 {
			return false
		}
		value := payload[offset+1 : offset+1+end]
		if len(value) == 0 {
			return false
		}
		if field == 'C' && len(value) == 5 {
			validCode := true
			for _, c := range value {
				if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
					validCode = false
					break
				}
			}
			seenCode = validCode
		}
		offset += 2 + end
	}
	return seenCode && payload[len(payload)-1] == 0
}

func looksLikePostgreSQLPrefix(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	if len(payload) >= 4 {
		code := binary.BigEndian.Uint32(payload[:4])
		if code >= 8 && code <= nativeDPIMaxTCPBytes {
			return true
		}
	}
	switch payload[0] {
	case 'Q', 'R', 'Z', 'S', 'E', 'N':
		return true
	default:
		return false
	}
}

// isMySQLMessage validates a MySQL packet envelope and recognizes the
// protocol-10 server greeting or a protocol-4.1 client handshake response.
func isMySQLMessage(message []byte) bool {
	if len(message) < 5 || len(message) > nativeDPIMaxTCPBytes {
		return false
	}
	payloadLength := int(message[0]) | int(message[1])<<8 | int(message[2])<<16
	if payloadLength < 1 || payloadLength > nativeDPIMaxTCPBytes-4 || payloadLength+4 > len(message) {
		return false
	}
	payload := message[4 : payloadLength+4]
	if payload[0] == 10 && message[3] == 0 {
		versionEnd := bytes.IndexByte(payload[1:], 0)
		if versionEnd < 1 || versionEnd > 128 {
			return false
		}
		version := payload[1 : 1+versionEnd]
		for _, c := range version {
			if c < 0x21 || c > 0x7e {
				return false
			}
		}
		// connection-id + auth-plugin-data prefix + filler + lower capability bits
		offset := 1 + versionEnd + 1
		return len(payload) >= offset+4+8+1+2 && payload[offset+4+8] == 0
	}
	if payloadLength < 33 {
		return false
	}
	capabilities := binary.LittleEndian.Uint32(payload[:4])
	if message[3] != 1 || capabilities&0x00000200 == 0 { // seq=1, CLIENT_PROTOCOL_41
		return false
	}
	for _, reserved := range payload[9:32] {
		if reserved != 0 {
			return false
		}
	}
	// A HandshakeResponse41 has capability flags, max packet, charset, 23
	// reserved bytes, then a NUL-terminated username.
	usernameStart := 32
	usernameEnd := bytes.IndexByte(payload[usernameStart:], 0)
	if usernameEnd < 1 || usernameEnd > 64 {
		return false
	}
	for _, c := range payload[usernameStart : usernameStart+usernameEnd] {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func looksLikeMySQLPrefix(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	if len(payload) <= 3 {
		length := int(payload[0])
		if len(payload) > 1 {
			length |= int(payload[1]) << 8
		}
		if len(payload) > 2 {
			length |= int(payload[2]) << 16
		}
		return length >= 1 && length <= nativeDPIMaxTCPBytes-4
	}
	if len(payload) == 4 {
		return payload[3] <= 1
	}
	return payload[4] == 10 || len(payload) >= 36
}

var redisMinimumArguments = map[string]int{
	"APPEND": 3, "AUTH": 2, "CLIENT": 2, "COMMAND": 1,
	"DBSIZE": 1, "DECR": 2, "DECRBY": 3, "DEL": 2,
	"ECHO": 2, "EVAL": 3, "EVALSHA": 3, "EXISTS": 2,
	"EXPIRE": 3, "FLUSHALL": 1, "FLUSHDB": 1, "GET": 2, "HELLO": 1,
	"GETDEL": 2, "GETEX": 2, "HDEL": 3, "HEXISTS": 3,
	"HGET": 3, "HGETALL": 2, "HSET": 4, "INCR": 2,
	"INCRBY": 3, "INFO": 1, "KEYS": 2, "LRANGE": 4,
	"MGET": 2, "MONITOR": 1, "MSET": 3, "MULTI": 1,
	"PING": 1, "PUBLISH": 3, "PUBSUB": 2, "QUIT": 1,
	"RENAME": 3, "ROLE": 1, "SADD": 3, "SCAN": 2,
	"SELECT": 2, "SET": 3, "SHUTDOWN": 1, "SISMEMBER": 3,
	"SMEMBERS": 2, "SUBSCRIBE": 2, "UNSUBSCRIBE": 1,
	"TIME": 1, "TTL": 2, "TYPE": 2, "UNWATCH": 1,
	"WATCH": 2, "ZADD": 4, "ZRANGE": 4, "ZREM": 3,
}

// isRedisMessage accepts RESP arrays of bulk strings with a known command in
// the first element. Inline commands and server replies are deliberately not
// used as positive signatures to keep port-based false positives low.
func isRedisMessage(message []byte) bool {
	if len(message) < 10 || len(message) > nativeDPIMaxTCPBytes {
		return false
	}
	offset := 0
	commands := 0
	for offset < len(message) {
		command, count, next, ok := parseRedisCommand(message, offset)
		if !ok || next <= offset || !validRedisCommandArity(command, count) {
			return false
		}
		offset = next
		commands++
		if commands > 64 {
			return false
		}
	}
	return commands > 0 && offset == len(message)
}

// parseRedisCommand validates one client-to-server RESP array command and
// returns its command name, argument count, and first byte after the frame.
// A caller can therefore validate an entire pipelined TCP payload without
// silently accepting malformed trailing bytes.
func parseRedisCommand(message []byte, offset int) (string, int, int, bool) {
	if offset < 0 || offset >= len(message) || message[offset] != '*' {
		return "", 0, offset, false
	}
	lineEnd := bytes.Index(message[offset:], []byte("\r\n"))
	if lineEnd < 2 || lineEnd > 5 {
		return "", 0, offset, false
	}
	lineEnd += offset
	count, ok := parseRESPInteger(message[offset+1 : lineEnd])
	if !ok || count < 1 || count > 16 {
		return "", 0, offset, false
	}
	cursor := lineEnd + 2
	command := ""
	for i := 0; i < count; i++ {
		if cursor >= len(message) || message[cursor] != '$' {
			return "", 0, offset, false
		}
		end := bytes.Index(message[cursor:], []byte("\r\n"))
		if end < 2 || end > 8 {
			return "", 0, offset, false
		}
		end += cursor
		length, valid := parseRESPInteger(message[cursor+1 : end])
		if !valid || length < 1 || length > 1024 {
			return "", 0, offset, false
		}
		dataStart := end + 2
		dataEnd := dataStart + length
		if dataEnd+2 > len(message) || message[dataEnd] != '\r' || message[dataEnd+1] != '\n' {
			return "", 0, offset, false
		}
		value := message[dataStart:dataEnd]
		if i == 0 {
			for _, c := range value {
				if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
					return "", 0, offset, false
				}
			}
			command = strings.ToUpper(string(value))
		}
		cursor = dataEnd + 2
	}
	return command, count, cursor, true
}

func validRedisCommandArity(command string, count int) bool {
	minimum, known := redisMinimumArguments[command]
	if !known || count < minimum {
		return false
	}
	switch command {
	case "PING", "AUTH", "INFO", "FLUSHALL", "FLUSHDB", "SHUTDOWN":
		return count <= minimum+1
	default:
		return true
	}
}

func parseRESPInteger(value []byte) (int, bool) {
	if len(value) == 0 || len(value) > 6 {
		return 0, false
	}
	n := 0
	for _, c := range value {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// isRedisServerMessage validates a complete sequence of RESP2/RESP3 server values. RESP3
// adds booleans, doubles, big numbers, blob errors, verbatim strings, maps,
// sets, pushes and attribute-prefixed values; all are parsed recursively with
// strict byte, depth and element budgets. This is used only for the server
// direction (source port 6379), while client requests still require a known
// command in an array of bulk strings.
func isRedisServerMessage(message []byte) bool {
	if len(message) < 3 || len(message) > nativeDPIMaxTCPBytes {
		return false
	}
	budget := 256
	offset := 0
	frames := 0
	for offset < len(message) {
		_, next, ok := parseRESPValue(message, offset, 0, &budget)
		if !ok || next <= offset {
			return false
		}
		offset = next
		frames++
		if frames > 64 {
			return false
		}
	}
	return frames > 0 && offset == len(message)
}

func parseRESPValue(data []byte, offset, depth int, budget *int) (byte, int, bool) {
	if budget == nil || depth > 8 || *budget <= 0 || offset < 0 || offset >= len(data) {
		return 0, offset, false
	}
	(*budget)--
	typ := data[offset]
	lineEnd := bytes.Index(data[offset:], []byte("\r\n"))
	if lineEnd < 0 || lineEnd > 1024 {
		return 0, offset, false
	}
	lineEnd += offset
	line := data[offset+1 : lineEnd]
	next := lineEnd + 2
	switch typ {
	case '+', '-': // RESP2/3 simple string or error.
		return typ, next, len(line) <= 1024 && bytes.IndexAny(line, "\r\n") < 0
	case ':': // Signed 64-bit integer.
		_, ok := parseRESPSignedInteger(line)
		return typ, next, ok
	case ',': // RESP3 double (including the protocol's inf/nan tokens).
		value := string(line)
		if value == "inf" || value == "-inf" || value == "nan" {
			return typ, next, true
		}
		number, err := strconv.ParseFloat(value, 64)
		return typ, next, err == nil && !math.IsNaN(number) && !math.IsInf(number, 0)
	case '(': // RESP3 arbitrary-precision integer.
		return typ, next, validRESPBigNumber(line)
	case '#': // RESP3 boolean.
		return typ, next, bytes.Equal(line, []byte("t")) || bytes.Equal(line, []byte("f"))
	case '_': // RESP3 null.
		return typ, next, len(line) == 0
	case '$', '!', '=': // Bulk string, blob error, verbatim string.
		if typ == '$' && bytes.Equal(line, []byte("?")) {
			end, ok := parseRESPStreamedString(data, next, budget)
			return typ, end, ok
		}
		length, valid := parseRESPSignedInteger(line)
		if !valid {
			return 0, offset, false
		}
		if length == -1 && typ == '$' { // RESP2 null bulk string.
			return typ, next, true
		}
		if length < 0 || length > nativeDPIMaxTCPBytes || next+int(length)+2 > len(data) {
			return 0, offset, false
		}
		end := next + int(length)
		if data[end] != '\r' || data[end+1] != '\n' {
			return 0, offset, false
		}
		if typ == '=' && (length < 4 || data[next+3] != ':' ||
			(!bytes.Equal(data[next:next+3], []byte("txt")) && !bytes.Equal(data[next:next+3], []byte("mkd")))) {
			return 0, offset, false
		}
		return typ, end + 2, true
	case '*', '~', '>': // Array, set, push.
		if typ != '>' && bytes.Equal(line, []byte("?")) {
			end, ok := parseRESPStreamedAggregate(data, next, depth, budget, typ)
			return typ, end, ok
		}
		count, valid := parseRESPSignedInteger(line)
		if !valid || count < -1 || (count == -1 && typ != '*') || count > 128 || (typ == '>' && count < 1) {
			return 0, offset, false
		}
		if count == -1 {
			return typ, next, true
		}
		for i := int64(0); i < count; i++ {
			_, after, ok := parseRESPValue(data, next, depth+1, budget)
			if !ok || after <= next {
				return 0, offset, false
			}
			next = after
		}
		return typ, next, true
	case '%', '|': // RESP3 map or attribute key/value pairs.
		if typ == '%' && bytes.Equal(line, []byte("?")) {
			end, ok := parseRESPStreamedAggregate(data, next, depth, budget, typ)
			return typ, end, ok
		}
		count, valid := parseRESPSignedInteger(line)
		if !valid || count < 0 || count > 64 {
			return 0, offset, false
		}
		for i := int64(0); i < count*2; i++ {
			_, after, ok := parseRESPValue(data, next, depth+1, budget)
			if !ok || after <= next {
				return 0, offset, false
			}
			next = after
		}
		if typ == '|' {
			nestedType, after, ok := parseRESPValue(data, next, depth+1, budget)
			if !ok || after <= next {
				return 0, offset, false
			}
			return nestedType, after, true
		}
		return typ, next, true
	default:
		return 0, offset, false
	}
}

// parseRESPStreamedString validates RESP3 streamed blob strings. Each chunk
// is introduced by ;<length>\r\n and the final zero-length chunk closes the
// value. Both the total payload and chunk count are bounded by the surrounding
// parser budgets.
func parseRESPStreamedString(data []byte, offset int, budget *int) (int, bool) {
	total := 0
	chunks := 0
	for {
		if budget == nil || *budget <= 0 || offset >= len(data) || data[offset] != ';' {
			return offset, false
		}
		(*budget)--
		lineEnd := bytes.Index(data[offset:], []byte("\r\n"))
		if lineEnd < 2 || lineEnd > 21 {
			return offset, false
		}
		lineEnd += offset
		length, ok := parseRESPSignedInteger(data[offset+1 : lineEnd])
		if !ok || length < 0 || length > nativeDPIMaxTCPBytes {
			return offset, false
		}
		chunkStart := lineEnd + 2
		if length == 0 {
			return chunkStart, true
		}
		if int64(total)+length > nativeDPIMaxTCPBytes || length > int64(len(data)-chunkStart-2) {
			return offset, false
		}
		chunkEnd := chunkStart + int(length)
		if data[chunkEnd] != '\r' || data[chunkEnd+1] != '\n' {
			return offset, false
		}
		total += int(length)
		offset = chunkEnd + 2
		chunks++
		if chunks > 128 {
			return offset, false
		}
	}
}

// parseRESPStreamedAggregate validates RESP3 streamed arrays, maps, sets and
// sets. The .\r\n terminator closes the aggregate; maps must contain an
// even number of key/value elements. Nested elements share the caller's byte,
// recursion-depth and element budgets.
func parseRESPStreamedAggregate(data []byte, offset, depth int, budget *int, typ byte) (int, bool) {
	elements := 0
	for {
		if offset+3 <= len(data) && bytes.Equal(data[offset:offset+3], []byte(".\r\n")) {
			if typ == '%' && elements%2 != 0 {
				return offset, false
			}
			return offset + 3, true
		}
		if budget == nil || *budget <= 0 || elements >= 128 || offset >= len(data) {
			return offset, false
		}
		_, next, ok := parseRESPValue(data, offset, depth+1, budget)
		if !ok || next <= offset {
			return offset, false
		}
		offset = next
		elements++
	}
}

func parseRESPSignedInteger(value []byte) (int64, bool) {
	if len(value) == 0 || len(value) > 20 {
		return 0, false
	}
	start := 0
	if value[0] == '-' {
		start = 1
	}
	if start == len(value) {
		return 0, false
	}
	for _, c := range value[start:] {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseInt(string(value), 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func validRESPBigNumber(value []byte) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	start := 0
	if value[0] == '-' {
		start = 1
	}
	if start == len(value) {
		return false
	}
	for _, c := range value[start:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func looksLikeRedisPrefix(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	switch payload[0] {
	case '*', '+', '-', ':', '$', '_', '#', ',', '(', '!', '=', '%', '~', '>', '|':
		return true
	default:
		return false
	}
}
