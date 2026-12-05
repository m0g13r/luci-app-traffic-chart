package traffic

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func postgresStartupPacket(parameters []byte) []byte {
	packet := make([]byte, 8, 8+len(parameters))
	binary.BigEndian.PutUint32(packet[:4], uint32(8+len(parameters)))
	binary.BigEndian.PutUint32(packet[4:8], 196608)
	return append(packet, parameters...)
}

func postgresTypedMessage(kind byte, payload []byte) []byte {
	message := make([]byte, 5, 5+len(payload))
	message[0] = kind
	binary.BigEndian.PutUint32(message[1:5], uint32(4+len(payload)))
	return append(message, payload...)
}

func mysqlHandshakeResponse() []byte {
	payload := make([]byte, 32, 32+6)
	binary.LittleEndian.PutUint32(payload[:4], 0x00000200) // CLIENT_PROTOCOL_41
	payload[8] = 45
	payload = append(payload, []byte("alice\x00")...)
	packet := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), 1}
	return append(packet, payload...)
}

func mysqlGreeting() []byte {
	payload := []byte{10}
	payload = append(payload, []byte("8.0.36")...)
	payload = append(payload, 0)
	payload = append(payload, 1, 0, 0, 0)             // connection id
	payload = append(payload, 1, 2, 3, 4, 5, 6, 7, 8) // auth-plugin-data prefix
	payload = append(payload, 0, 0x85, 0x00)          // filler and low capabilities
	packet := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), 0}
	return append(packet, payload...)
}

func redisCommand(args ...string) []byte {
	out := []byte{'*'}
	out = append(out, strconv.Itoa(len(args))...)
	out = append(out, '\r', '\n')
	for _, arg := range args {
		out = append(out, '$')
		out = append(out, strconv.Itoa(len(arg))...)
		out = append(out, '\r', '\n')
		out = append(out, arg...)
		out = append(out, '\r', '\n')
	}
	return out
}

func TestNativeDPIEnterpriseDatabaseParsers(t *testing.T) {
	validStartup := postgresStartupPacket([]byte("user\x00alice\x00database\x00appdb\x00\x00"))
	validQuery := postgresTypedMessage('Q', []byte("SELECT 1\x00"))
	validReady := postgresTypedMessage('Z', []byte{'I'})
	validAuth := postgresTypedMessage('R', []byte{0, 0, 0, 0})
	validStatus := postgresTypedMessage('S', []byte("server_version\x0016.2\x00"))
	validError := postgresTypedMessage('E', []byte{'S', 'E', 'R', 'R', 'O', 'R', 0, 'C', '0', '0', '0', '0', '1', 0, 0})
	for name, message := range map[string][]byte{"startup": validStartup, "query": validQuery, "ready": validReady, "auth": validAuth, "parameter status": validStatus, "error": validError} {
		if !isPostgreSQLMessage(message) {
			t.Errorf("valid PostgreSQL %s message was rejected: %x", name, message)
		}
	}
	sslRequest := make([]byte, 8)
	binary.BigEndian.PutUint32(sslRequest[:4], 8)
	binary.BigEndian.PutUint32(sslRequest[4:], 80877103)
	if !isPostgreSQLMessage(sslRequest) {
		t.Fatal("valid PostgreSQL SSLRequest was rejected")
	}
	for name, malformed := range map[string][]byte{
		"truncated startup":      validStartup[:len(validStartup)-1],
		"invalid protocol code":  append(append([]byte(nil), validStartup[:4]...), 0, 1, 2, 3),
		"odd startup parameters": postgresStartupPacket([]byte("user\x00alice\x00database\x00")),
		"missing startup key":    postgresStartupPacket([]byte("\x00value\x00\x00")),
		"query missing NUL":      postgresTypedMessage('Q', []byte("SELECT 1")),
		"query embedded NUL":     postgresTypedMessage('Q', []byte("SELECT\x001\x00")),
		"invalid ready status":   postgresTypedMessage('Z', []byte{'X'}),
		"unknown auth type":      postgresTypedMessage('R', []byte{0, 0, 0, 99}),
		"oversized typed length": append([]byte{'Q', 0xff, 0xff, 0xff, 0xff}, []byte("x")...),
	} {
		if isPostgreSQLMessage(malformed) {
			t.Errorf("malformed PostgreSQL %s was accepted", name)
		}
	}

	if !isMySQLMessage(mysqlGreeting()) || !isMySQLMessage(mysqlHandshakeResponse()) {
		t.Fatal("valid MySQL protocol-10 greeting or Protocol-4.1 handshake response was rejected")
	}
	badResponse := append([]byte(nil), mysqlHandshakeResponse()...)
	badResponse[3] = 0
	if isMySQLMessage(badResponse) {
		t.Fatal("MySQL handshake response with invalid sequence ID was accepted")
	}
	badResponse = append([]byte(nil), mysqlHandshakeResponse()...)
	badResponse[4+9] = 1
	if isMySQLMessage(badResponse) {
		t.Fatal("MySQL handshake response with nonzero reserved byte was accepted")
	}
	badMySQL := append([]byte(nil), mysqlGreeting()...)
	badMySQL[4] = 9
	if isMySQLMessage(badMySQL) || isMySQLMessage([]byte{1, 0, 0, 0, 10}) {
		t.Fatal("malformed MySQL packet was accepted")
	}
	badMySQL = append([]byte(nil), mysqlGreeting()...)
	badMySQL[4+1+len("8.0.36")+1+4+8] = 1 // protocol greeting filler must be zero
	if isMySQLMessage(badMySQL) {
		t.Fatal("MySQL greeting with invalid filler was accepted")
	}

	if !isRedisMessage(redisCommand("PING")) || !isRedisMessage(redisCommand("GET", "cache:key")) ||
		!isRedisMessage(redisCommand("SET", "cache:key1", "1234567890")) ||
		!isRedisMessage(redisCommand("UNSUBSCRIBE", "channel-a", "channel-b")) {
		t.Fatal("valid Redis RESP command was rejected")
	}
	pipelined := append(redisCommand("PING"), redisCommand("GET", "cache:key")...)
	if !isRedisMessage(pipelined) {
		t.Fatal("valid pipelined Redis commands were rejected")
	}
	for name, malformed := range map[string][]byte{
		"inline command":                 []byte("PING\r\n"),
		"server response":                []byte("+PONG\r\n"),
		"unknown command":                redisCommand("NOTACOMMAND", "x"),
		"invalid command arity":          redisCommand("SET"),
		"bad array count":                []byte("*0\r\n"),
		"missing bulk CRLF":              []byte("*1\r\n$4\r\nPINGxx"),
		"invalid bulk length":            []byte("*1\r\n$9999999\r\nPING"),
		"nested non-bulk item":           []byte("*1\r\n+PING\r\n"),
		"trailing garbage after command": append(redisCommand("PING"), []byte("junk")...),
		"unknown pipelined command":      append(redisCommand("PING"), redisCommand("NOTACOMMAND", "x")...),
	} {
		if isRedisMessage(malformed) {
			t.Errorf("malformed Redis %s was accepted", name)
		}
	}
}

func TestNativeDPIRedisRESP2RESP3ServerFrames(t *testing.T) {
	valid := map[string][]byte{
		"RESP2 simple string":      []byte("+OK\r\n"),
		"RESP2 error":              []byte("-ERR unknown command\r\n"),
		"RESP2 integer":            []byte(":42\r\n"),
		"RESP2 int64 max":          []byte(":9223372036854775807\r\n"),
		"RESP2 int64 min":          []byte(":-9223372036854775808\r\n"),
		"RESP2 bulk string":        []byte("$5\r\nhello\r\n"),
		"RESP2 null bulk":          []byte("$-1\r\n"),
		"RESP2 array":              []byte("*2\r\n+OK\r\n:1\r\n"),
		"RESP3 null":               []byte("_\r\n"),
		"RESP3 boolean":            []byte("#t\r\n"),
		"RESP3 double":             []byte(",1.25e3\r\n"),
		"RESP3 big number":         []byte("(34928903284092385093285093284903285093285\r\n"),
		"RESP3 blob error":         []byte("!9\r\nERR wrong\r\n"),
		"RESP3 verbatim":           []byte("=9\r\ntxt:hello\r\n"),
		"RESP3 map":                []byte("%1\r\n+key\r\n+value\r\n"),
		"RESP3 set":                []byte("~2\r\n+one\r\n+two\r\n"),
		"RESP3 push":               []byte(">3\r\n+message\r\n$7\r\nchannel\r\n$5\r\nhello\r\n"),
		"RESP3 attribute":          []byte("|1\r\n+ttl\r\n:5\r\n+OK\r\n"),
		"RESP3 streamed blob":      []byte("$?\r\n;5\r\nhello\r\n;6\r\n world\r\n;0\r\n"),
		"RESP3 streamed array":     []byte("*?\r\n:1\r\n:2\r\n.\r\n"),
		"RESP3 streamed map":       []byte("%?\r\n+key\r\n+value\r\n.\r\n"),
		"RESP3 streamed set":       []byte("~?\r\n+one\r\n+two\r\n.\r\n"),
		"RESP3 nested streamed":    []byte("*?\r\n$?\r\n;3\r\nfoo\r\n;0\r\n:2\r\n.\r\n"),
		"pipelined server replies": []byte("+OK\r\n:1\r\n"),
		"push between replies":     []byte("+OK\r\n>2\r\n+invalidate\r\n+key\r\n:1\r\n"),
	}
	for name, frame := range valid {
		t.Run(name, func(t *testing.T) {
			if !isRedisServerMessage(frame) {
				t.Fatalf("valid Redis server frame was rejected: %q", frame)
			}
		})
	}

	invalid := map[string][]byte{
		"invalid boolean":              []byte("#yes\r\n"),
		"invalid double":               []byte(",1.2.3\r\n"),
		"invalid big number":           []byte("(12x\r\n"),
		"wrong bulk length":            []byte("$5\r\nhello!\r\n"),
		"missing bulk terminator":      []byte("$5\r\nhelloXX"),
		"invalid verbatim format":      []byte("=9\r\nabc:hello\r\n"),
		"odd map payload":              []byte("%1\r\n+only-key\r\n"),
		"negative set length":          []byte("~-1\r\n"),
		"truncated push":               []byte(">2\r\n+message\r\n"),
		"attribute without value":      []byte("|1\r\n+ttl\r\n:5\r\n"),
		"unknown type":                 []byte("?x\r\n"),
		"oversized value":              []byte("$4097\r\n"),
		"invalid signed integer":       []byte(":+1\r\n"),
		"streamed blob missing end":    []byte("$?\r\n;3\r\nabc\r\n"),
		"streamed blob negative chunk": []byte("$?\r\n;-1\r\n;0\r\n"),
		"streamed blob bad terminator": []byte("$?\r\n;3\r\nabcXX;0\r\n"),
		"streamed array missing end":   []byte("*?\r\n:1\r\n"),
		"streamed map odd elements":    []byte("%?\r\n+only-key\r\n.\r\n"),
		"trailing server garbage":      []byte("+OK\r\njunk"),
		"simple string embedded LF":    []byte("+bad\nline\r\n"),
		"simple error embedded CR":     []byte("-bad\rline\r\n"),
		"trailing incomplete frame":    []byte("+OK\r\n$5\r\nhel"),
	}
	for name, frame := range invalid {
		t.Run(name, func(t *testing.T) {
			if isRedisServerMessage(frame) {
				t.Fatalf("invalid Redis server frame was accepted: %q", frame)
			}
		})
	}

	deep := []byte("+leaf\r\n")
	for i := 0; i < 10; i++ {
		deep = append([]byte("*1\r\n"), deep...)
	}
	if isRedisServerMessage(deep) {
		t.Fatal("RESP nesting beyond the parser depth budget was accepted")
	}
	if isRedisServerMessage(make([]byte, nativeDPIMaxTCPBytes+1)) {
		t.Fatal("oversized RESP frame was accepted")
	}
}

func TestNativeDPIRecognizesRedisRESP3ServerDirection(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.40")

	// RESP3 HELLO is still an array of bulk strings on the client side.
	request := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52030, dstPort: 6379, seq: 100, payload: redisCommand("HELLO", "3")}
	if got := newNativeDPIReader("").detectTCP(request, now); got != "Redis" {
		t.Fatalf("RESP3 HELLO request classification=%q, want Redis", got)
	}

	// A RESP3 attribute + simple-string reply is classified on the server
	// direction after reassembly, not from an arbitrary client-side payload.
	response := []byte("|1\r\n+ttl\r\n:5\r\n+OK\r\n")
	reply := networkPacket{src: server, dst: client, protocol: ipProtoTCP,
		srcPort: 6379, dstPort: 52031, seq: 200, payload: response}
	split := len(response) / 2
	reader := newNativeDPIReader("")
	first := reply
	first.payload = response[:split]
	if got := reader.detectTCP(first, now); got != "" {
		t.Fatalf("partial RESP3 response classified early as %q", got)
	}
	second := reply
	second.seq += uint32(split)
	second.payload = response[split:]
	if got := reader.detectTCP(second, now.Add(time.Millisecond)); got != "Redis" {
		t.Fatalf("reassembled RESP3 server response classification=%q, want Redis", got)
	}

	// A server-style RESP frame on the client direction is not enough: only
	// known client commands are positive signatures there.
	wrongDirection := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52032, dstPort: 6379, seq: 300, payload: []byte("+OK\r\n")}
	if got := newNativeDPIReader("").detectTCP(wrongDirection, now); got != "" {
		t.Fatalf("server reply signature classified in client direction as %q", got)
	}

	malformedReply := networkPacket{src: server, dst: client, protocol: ipProtoTCP,
		srcPort: 6379, dstPort: 52033, seq: 400, payload: []byte("%1\r\n+key\r\n")}
	if got := newNativeDPIReader("").detectTCP(malformedReply, now); got != "" {
		t.Fatalf("malformed RESP3 server response classified as %q", got)
	}
}

func TestNativeDPIRecognizesDatabaseServicesByValidatedTCPPayload(t *testing.T) {
	now := time.Unix(1_800_000_400, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.30")
	tests := []struct {
		name    string
		port    uint16
		message []byte
		want    string
	}{
		{"MySQL", 3306, mysqlGreeting(), "MySQL"},
		{"PostgreSQL startup", 5432, postgresStartupPacket([]byte("user\x00alice\x00database\x00appdb\x00\x00")), "PostgreSQL"},
		{"PostgreSQL query", 5432, postgresTypedMessage('Q', []byte("SELECT 1\x00")), "PostgreSQL"},
		{"Redis", 6379, redisCommand("PING"), "Redis"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
				srcPort: 52010, dstPort: test.port, seq: 1000, payload: test.message}
			if got := newNativeDPIReader("").detectTCP(packet, now); got != test.want {
				t.Fatalf("classification=%q, want %q", got, test.want)
			}
		})
	}

	// PostgreSQL startup framing must survive TCP segmentation and must not
	// produce a label until the declared startup packet is complete.
	postgres := postgresStartupPacket([]byte("user\x00alice\x00database\x00appdb\x00\x00"))
	split := len(postgres) / 2
	first := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52011, dstPort: 5432, seq: 2000, payload: postgres[:split]}
	second := first
	second.seq += uint32(len(first.payload))
	second.payload = postgres[split:]
	reader := newNativeDPIReader("")
	if got := reader.detectTCP(first, now); got != "" {
		t.Fatalf("partial PostgreSQL packet classified early as %q", got)
	}
	if got := reader.detectTCP(second, now.Add(time.Millisecond)); got != "PostgreSQL" {
		t.Fatalf("reassembled PostgreSQL packet classified as %q", got)
	}

	wrongPort := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52012, dstPort: 9999, seq: 3000, payload: redisCommand("PING")}
	if got := newNativeDPIReader("").detectTCP(wrongPort, now); got != "" {
		t.Fatalf("database protocol on unconfigured port classified as %q", got)
	}
	for _, candidate := range []struct {
		name string
		port uint16
		data []byte
	}{
		{"MySQL", 3306, []byte("not a MySQL packet")},
		{"PostgreSQL", 5432, []byte("SELECT 1 without framing")},
		{"Redis", 6379, []byte("PING\r\n")},
	} {
		packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
			srcPort: 52013, dstPort: candidate.port, seq: 4000, payload: candidate.data}
		if got := newNativeDPIReader("").detectTCP(packet, now); got != "" {
			t.Errorf("invalid %s payload on its candidate port classified as %q", candidate.name, got)
		}
	}
}

func TestNativeDPIRedisServerReplyPublishesReverseFlowTuple(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_600, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.41")
	reader := newNativeDPIReader(dir)
	reader.processPacket(networkPacket{src: server, dst: client, protocol: ipProtoTCP,
		srcPort: 6379, dstPort: 52040, seq: 1000,
		payload: []byte("%1\r\n+connected_clients\r\n:12\r\n")}, now)
	if err := reader.flush(now, true); err != nil {
		t.Fatalf("publish RESP3 Redis server tuple: %v", err)
	}

	aggregator := NewAggregator(Config{Apps: true, OutputDir: dir, Interval: time.Second})
	aggregator.loadNativeDPIMapAtEpoch(now.Unix())
	clientFlow := Flow{Protocol: "tcp", Src: client, Dst: server, SrcPort: 52040, DstPort: 6379}
	if got, ok := aggregator.lookupFlowNativeDPI(clientFlow, now.Unix()); !ok || got != "Redis" {
		t.Fatalf("client conntrack tuple lookup=(%q,%v), want Redis", got, ok)
	}
}

func TestDatabaseServiceFallbackNames(t *testing.T) {
	for _, test := range []struct{ port, want string }{
		{"3306", "MySQL"}, {"5432", "PostgreSQL"}, {"6379", "Redis"},
	} {
		if got := fbname("tcp|"+test.port, "tcp"); got != test.want {
			t.Errorf("fallback name for TCP/%s = %q, want %q", test.port, got, test.want)
		}
	}
}
