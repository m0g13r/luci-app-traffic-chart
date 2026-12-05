package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestNativeDPIHTTPAndTextProtocolParsers(t *testing.T) {
	httpRequest := []byte("GET /index.html HTTP/1.1\r\nHost: example.test\r\nAccept: */*\r\n\r\n")
	httpResponse := []byte("HTTP/1.1 200 OK content returned\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
	http2Preface := []byte(nativeHTTP2ClientPreface)
	if !isHTTPMessage(httpRequest) || !isHTTPMessage(httpResponse) {
		t.Fatal("valid HTTP/1.x message was rejected")
	}
	if isHTTPMessage(http2Preface) || !isHTTP2PriorKnowledgePreface(http2Preface) {
		t.Fatal("HTTP/2 prior-knowledge preface was not kept separate from HTTP/1.x")
	}
	for name, malformed := range map[string][]byte{
		"missing host": []byte("GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"),
		"bad method":   []byte("GE T / HTTP/1.1\r\nHost: example.test\r\n\r\n"),
		"bad status":   []byte("HTTP/1.1 700 Invalid\r\nContent-Length: 0\r\n\r\n"),
		"bad header":   []byte("GET / HTTP/1.1\r\nnot-a-header\r\nHost: example.test\r\n\r\n"),
		"bare LF":      []byte("GET / HTTP/1.1\nHost: example.test\n\n"),
	} {
		if isHTTPMessage(malformed) {
			t.Errorf("malformed HTTP %s was accepted", name)
		}
	}

	for _, message := range [][]byte{
		[]byte("USER alice\r\n"),
		[]byte("220-mail.example.test ESMTP service ready\r\n"),
	} {
		if !isFTPControlMessage(message) {
			t.Errorf("valid FTP control line %q was rejected", message)
		}
	}
	if isFTPControlMessage([]byte("GET / HTTP/1.1\r\n")) || isFTPControlMessage([]byte("USER\r\n")) {
		t.Fatal("invalid FTP control line was accepted")
	}

	for _, message := range [][]byte{
		[]byte("EHLO client.example.test\r\n"),
		[]byte("MAIL FROM:<alice@example.test>\r\n"),
		[]byte("250-mail.example.test\r\n"),
		[]byte("220 mail.example.test ESMTP ready\r\n"),
	} {
		if !isSMTPMessage(message) {
			t.Errorf("valid SMTP control line %q was rejected", message)
		}
	}
	if isSMTPMessage([]byte("GET / HTTP/1.1\r\n")) || isSMTPMessage([]byte("999 invalid\r\n")) {
		t.Fatal("invalid SMTP control line was accepted")
	}

	for _, message := range [][]byte{
		[]byte("+OK POP3 server ready\r\n"),
		[]byte("USER alice\r\n"),
		[]byte("-ERR mailbox unavailable\r\n"),
	} {
		if !isPOP3Message(message) {
			t.Errorf("valid POP3 control line %q was rejected", message)
		}
	}
	if isPOP3Message([]byte("GET / HTTP/1.1\r\n")) || isPOP3Message([]byte("PASS\r\n")) {
		t.Fatal("invalid POP3 control line was accepted")
	}

	for _, message := range [][]byte{
		[]byte("* OK IMAP4rev1 server ready\r\n"),
		[]byte("A001 LOGIN alice secret\r\n"),
		[]byte("A001 OK LOGIN completed\r\n"),
		[]byte("* 3 EXISTS\r\n"),
	} {
		if !isIMAPMessage(message) {
			t.Errorf("valid IMAP control line %q was rejected", message)
		}
	}
	if isIMAPMessage([]byte("GET / HTTP/1.1\r\n")) || isIMAPMessage([]byte("INVALID COMMAND\r\n")) {
		t.Fatal("invalid IMAP control line was accepted")
	}
}

func TestNativeDPISMBHeaders(t *testing.T) {
	smb2 := make([]byte, 64)
	copy(smb2[:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb2[4:6], 64)
	binary.LittleEndian.PutUint16(smb2[12:14], 0) // NEGOTIATE.
	if !isSMBMessage(smb2) {
		t.Fatal("valid SMB2 header was rejected")
	}

	netbios := make([]byte, 4+len(smb2))
	netbios[0] = 0x00
	netbios[1] = byte(len(smb2) >> 16)
	netbios[2] = byte(len(smb2) >> 8)
	netbios[3] = byte(len(smb2))
	copy(netbios[4:], smb2)
	if !isSMBMessage(netbios) {
		t.Fatal("valid NetBIOS-session-wrapped SMB2 message was rejected")
	}

	smb1 := make([]byte, 32)
	copy(smb1[:4], []byte{0xff, 'S', 'M', 'B'})
	smb1[4] = 0x72 // SMB_COM_NEGOTIATE.
	if !isSMBMessage(smb1) {
		t.Fatal("valid SMB1 negotiate header was rejected")
	}

	badSMB2 := append([]byte(nil), smb2...)
	binary.LittleEndian.PutUint16(badSMB2[4:6], 63)
	if isSMBMessage(badSMB2) || isSMBMessage([]byte("not SMB traffic")) {
		t.Fatal("malformed SMB header was accepted")
	}
	badNetBIOS := append([]byte(nil), netbios...)
	badNetBIOS[3]++ // Declared session length exceeds captured bytes.
	if isSMBMessage(badNetBIOS) {
		t.Fatal("truncated NetBIOS session payload was accepted")
	}
}

func TestNativeDPIRecognizesHTTPFileTransferMailAndSMB(t *testing.T) {
	now := time.Unix(1_800_000_300, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")
	reader := newNativeDPIReader("")

	tests := []struct {
		name    string
		port    uint16
		message []byte
		want    string
	}{
		{"HTTP", 80, []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"), "HTTP"},
		{"FTP", 21, []byte("USER alice\r\n"), "FTP"},
		{"SMTP", 587, []byte("EHLO client.example.test\r\n"), "SMTP"},
		{"POP3", 110, []byte("+OK ready\r\n"), "POP3"},
		{"IMAP", 143, []byte("* OK IMAP4rev1 ready\r\n"), "IMAP"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
				srcPort: 52000, dstPort: test.port, seq: 1000, payload: test.message}
			if got := reader.detectTCP(packet, now); got != test.want {
				t.Fatalf("%s classification=%q, want %q", test.name, got, test.want)
			}
		})
	}

	httpReader := newNativeDPIReader("")
	http := []byte("GET /split HTTP/1.1\r\nHost: split.example.test\r\n\r\n")
	split := len(http) / 2
	first := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52001, dstPort: 80, seq: 2000, payload: http[:split]}
	second := first
	second.seq += uint32(len(first.payload))
	second.payload = http[split:]
	if got := httpReader.detectTCP(first, now); got != "" {
		t.Fatalf("incomplete HTTP header classified early as %q", got)
	}
	if got := httpReader.detectTCP(second, now.Add(time.Millisecond)); got != "HTTP" {
		t.Fatalf("reassembled HTTP classification=%q, want HTTP", got)
	}

	smb := makeSMB2Message()
	smbPacket := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52002, dstPort: 445, seq: 3000, payload: smb}
	if got := newNativeDPIReader("").detectTCP(smbPacket, now); got != "SMBV23" {
		t.Fatalf("SMB classification=%q, want SMBV23", got)
	}

	wrongPort := first
	wrongPort.srcPort, wrongPort.dstPort = 52003, 9999
	if got := newNativeDPIReader("").detectTCP(wrongPort, now); got != "" {
		t.Fatalf("HTTP signature on unconfigured port classified as %q", got)
	}
}

func berTestTLV(tag byte, value []byte) []byte {
	encoded := []byte{tag}
	switch length := len(value); {
	case length < 128:
		encoded = append(encoded, byte(length))
	case length <= 255:
		encoded = append(encoded, 0x81, byte(length))
	case length <= 65535:
		encoded = append(encoded, 0x82, byte(length>>8), byte(length))
	default:
		panic("test BER helper length exceeds two-octet form")
	}
	return append(encoded, value...)
}

func ldapTestMessage(messageID byte, operationTag byte, operation []byte, controls ...[]byte) []byte {
	body := append(berTestTLV(0x02, []byte{messageID}), berTestTLV(operationTag, operation)...)
	if len(controls) != 0 {
		var allControls []byte
		for _, control := range controls {
			allControls = append(allControls, berTestTLV(0x30, control)...)
		}
		body = append(body, berTestTLV(0xa0, allControls)...)
	}
	return berTestTLV(0x30, body)
}

func radiusTestMessage(code byte, attributes ...byte) []byte {
	message := make([]byte, 20, 20+len(attributes))
	message[0] = code
	message[1] = 7
	copy(message[4:20], []byte("0123456789abcdef"))
	message = append(message, attributes...)
	binary.BigEndian.PutUint16(message[2:4], uint16(len(message)))
	return message
}

func TestNativeDPIEnterpriseProtocolParsers(t *testing.T) {
	bindOperation := append(berTestTLV(0x02, []byte{3}), berTestTLV(0x04, []byte("cn=admin,dc=example"))...)
	bindOperation = append(bindOperation, berTestTLV(0x80, []byte("secret"))...)
	bindRequest := ldapTestMessage(1, 0x60, bindOperation)
	if !isLDAPMessage(bindRequest) {
		t.Fatal("valid LDAP BindRequest was rejected")
	}

	searchOperation := append(berTestTLV(0x04, []byte("dc=example")), berTestTLV(0x0a, []byte{2})...)
	searchOperation = append(searchOperation, berTestTLV(0x02, []byte{0})...)
	searchRequest := ldapTestMessage(2, 0x63, searchOperation)
	if !isLDAPMessage(searchRequest) {
		t.Fatal("valid LDAP SearchRequest envelope was rejected")
	}
	largeDN := make([]byte, 200)
	for index := range largeDN {
		largeDN[index] = 'a'
	}
	largeEntry := ldapTestMessage(4, 0x64, append(berTestTLV(0x04, largeDN), berTestTLV(0x30, nil)...))
	if !isLDAPMessage(largeEntry) {
		t.Fatal("valid LDAP frame with long-form BER lengths was rejected")
	}

	control := append(berTestTLV(0x04, []byte("1.2.3.4")), berTestTLV(0x01, []byte{0xff})...)
	control = append(control, berTestTLV(0x04, []byte("value"))...)
	// Controls use LDAPOID's OCTET STRING wire tag (0x04).
	withControl := ldapTestMessage(3, 0x61, berTestTLV(0x0a, []byte{0}), control)
	if !isLDAPMessage(withControl) {
		t.Fatal("valid LDAP response with control was rejected")
	}

	unbound := ldapTestMessage(0, 0x42, nil)
	if !isLDAPMessage(unbound) {
		t.Fatal("valid LDAP UnbindRequest was rejected")
	}
	nonMinimalID := berTestTLV(0x30, append(berTestTLV(0x02, []byte{0, 1}), berTestTLV(0x60, bindOperation)...))
	nonMinimalLengthBody := []byte{0x02, 0x81, 0x01, 0x01}
	nonMinimalLengthBody = append(nonMinimalLengthBody, berTestTLV(0x60, bindOperation)...)
	nonMinimalLength := berTestTLV(0x30, nonMinimalLengthBody)
	for name, malformed := range map[string][]byte{
		"negative message id":    ldapTestMessage(1, 0x60, bindOperation),
		"non-minimal message id": nonMinimalID,
		"non-minimal BER length": nonMinimalLength,
		"unknown operation":      ldapTestMessage(1, 0x7f, bindOperation),
		"empty constructed op":   ldapTestMessage(1, 0x63, nil),
		"trailing bytes":         append(append([]byte(nil), bindRequest...), 0),
		"bad operation child":    berTestTLV(0x30, append(berTestTLV(0x02, []byte{1}), append(berTestTLV(0x63, []byte{0x04, 0x05, 'x'}), nil...)...)),
		"bad controls tag":       ldapTestMessage(1, 0x61, berTestTLV(0x0a, []byte{0}), berTestTLV(0x02, []byte{1})),
		"empty control OID":      ldapTestMessage(1, 0x61, berTestTLV(0x0a, []byte{0}), berTestTLV(0x04, nil)),
		"invalid control OID":    ldapTestMessage(1, 0x61, berTestTLV(0x0a, []byte{0}), berTestTLV(0x04, []byte("1.02.3"))),
	} {
		if name == "negative message id" {
			malformed = ldapTestMessage(1, 0x60, bindOperation)
			// Change the INTEGER payload to a negative BER value.
			malformed[4] = 0xff
		}
		if isLDAPMessage(malformed) {
			t.Errorf("malformed LDAP %s was accepted", name)
		}
	}

	for _, oid := range []string{"0.0", "1.2.840.113549", "2.5.4.3"} {
		if !validLDAPOID([]byte(oid)) {
			t.Errorf("valid LDAP OID %q was rejected", oid)
		}
	}
	for _, oid := range []string{"", "1", "3.1", "1.40", "1..2", "1.02.3", "1.a.3"} {
		if validLDAPOID([]byte(oid)) {
			t.Errorf("invalid LDAP OID %q was accepted", oid)
		}
	}

	radiusAttrs := []byte{1, 6, 'a', 'l', 'i', 'c', 80, 18}
	radiusAttrs = append(radiusAttrs, []byte("0123456789abcdef")...)
	radiusRequest := radiusTestMessage(1, radiusAttrs...)
	if !isRADIUSMessage(radiusRequest) {
		t.Fatal("valid RADIUS Access-Request was rejected")
	}
	if !isRADIUSMessage(append(radiusTestMessage(1), 0, 0, 0)) {
		t.Fatal("RADIUS packet with RFC 2865 trailing padding was rejected")
	}
	if !isRADIUSMessage(radiusTestMessage(2)) || !isRADIUSMessage(radiusTestMessage(43)) {
		t.Fatal("valid RADIUS response or dynamic-authorization packet was rejected")
	}
	for name, malformed := range map[string][]byte{
		"unknown code":           radiusTestMessage(99),
		"short header":           []byte{1, 2, 0, 19},
		"declared too short":     append([]byte(nil), radiusRequest...),
		"declared beyond packet": append([]byte(nil), radiusTestMessage(1)...),
		"attribute too short":    radiusTestMessage(1, 1, 1),
		"attribute overrun":      radiusTestMessage(1, 1, 22, 'x'),
		"attribute type zero":    radiusTestMessage(1, 0, 2),
	} {
		switch name {
		case "declared too short":
			binary.BigEndian.PutUint16(malformed[2:4], 19)
		case "declared beyond packet":
			binary.BigEndian.PutUint16(malformed[2:4], 21)
		case "short header":
			// Already malformed by construction.
		}
		if isRADIUSMessage(malformed) {
			t.Errorf("malformed RADIUS %s was accepted", name)
		}
	}
}

func TestNativeDPIRecognizesLDAPAndRadiusByValidatedPayload(t *testing.T) {
	now := time.Unix(1_800_000_400, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")
	ldap := ldapTestMessage(1, 0x60, append(berTestTLV(0x02, []byte{3}), append(berTestTLV(0x04, []byte("cn=admin")), berTestTLV(0x80, []byte("pw"))...)...))
	radius := radiusTestMessage(1, 1, 6, 'a', 'l', 'i', 'c')

	udpReader := newNativeDPIReader("")
	ldapPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52000, dstPort: 389, payload: ldap}
	if got := udpReader.detectUDP(ldapPacket, now); got != "LDAP" {
		t.Fatalf("CLDAP classification=%q, want LDAP", got)
	}
	radiusPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52001, dstPort: 1812, payload: radius}
	for _, port := range []uint16{1812, 1813, 1645, 1646} {
		radiusPacket.dstPort = port
		if got := udpReader.detectUDP(radiusPacket, now); got != "RADIUS" {
			t.Errorf("RADIUS port %d classification=%q, want RADIUS", port, got)
		}
	}
	wrongRadiusPort := radiusPacket
	wrongRadiusPort.dstPort = 9999
	if got := newNativeDPIReader("").detectUDP(wrongRadiusPort, now); got != "" {
		t.Fatalf("RADIUS payload on unrelated port classified as %q", got)
	}

	tcpReader := newNativeDPIReader("")
	firstHalf := len(ldap) / 2
	first := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52002, dstPort: 389, seq: 1000, payload: ldap[:firstHalf]}
	second := first
	second.seq += uint32(len(first.payload))
	second.payload = ldap[firstHalf:]
	if got := tcpReader.detectTCP(first, now); got != "" {
		t.Fatalf("incomplete LDAP frame classified early as %q", got)
	}
	if got := tcpReader.detectTCP(second, now.Add(time.Millisecond)); got != "LDAP" {
		t.Fatalf("reassembled LDAP classification=%q, want LDAP", got)
	}
	wrongLDAPPort := first
	wrongLDAPPort.dstPort = 9999
	if got := newNativeDPIReader("").detectTCP(wrongLDAPPort, now); got != "" {
		t.Fatalf("LDAP payload on unrelated port classified as %q", got)
	}
}

func TestNDPI46TelnetSearchIACMatchesReferenceEdges(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
		want    bool
	}{
		{name: "minimal subnegotiation", payload: []byte{0xff, 0xfa, 0x01}, want: true},
		{name: "will with valid option", payload: []byte{0xff, 0xfb, 0x20}, want: true},
		{name: "allowed IAC command inside payload", payload: []byte{0xff, 0xfa, 0x01, 0xff, 0xfc, 0x01}, want: true},
		{name: "short payload", payload: []byte{0xff, 0xfa}, want: false},
		{name: "second byte must be above F9", payload: []byte{0xff, 0xf9, 0x01}, want: false},
		{name: "second byte cannot be FF", payload: []byte{0xff, 0xff, 0x01}, want: false},
		{name: "initial option must be below 0x28", payload: []byte{0xff, 0xfa, 0x28}, want: false},
		{name: "invalid embedded IAC command", payload: []byte{0xff, 0xfa, 0x01, 0xff, 0x01, 0x00}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ndpi46TelnetSearchIAC(tc.payload); got != tc.want {
				t.Fatalf("ndpi46TelnetSearchIAC(%x)=%v, want %v", tc.payload, got, tc.want)
			}
		})
	}
}

func TestNDPI46TelnetInitialDetectionWindow(t *testing.T) {
	state := &nativeDPIDetectionFlowState{}
	client := netip.MustParseAddr("192.0.2.77")
	server := netip.MustParseAddr("198.51.100.77")
	for i := uint32(1); i <= 2; i++ {
		state.packets = i
		packet := networkPacket{protocol: ipProtoTCP, src: client, dst: server, srcPort: 49152, dstPort: 23, payload: []byte{0xff, 0xfa, 0x01}}
		if app := ndpi46TelnetInitialPacket(packet, state); app != "" {
			t.Fatalf("Telnet was identified after IAC packet %d: %s", i, app)
		}
	}
	state.packets = 3
	packet := networkPacket{protocol: ipProtoTCP, src: client, dst: server, srcPort: 49152, dstPort: 23, payload: []byte{0xff, 0xfa, 0x01}}
	if app := ndpi46TelnetInitialPacket(packet, state); app != "TELNET" || !state.telnetDetected || state.telnetStage != 2 {
		t.Fatalf("third IAC packet=(%q,%v,%d), want TELNET/recognized/stage2", app, state.telnetDetected, state.telnetStage)
	}

	for _, tc := range []struct {
		name    string
		packets uint32
		stage   uint8
		wantEx  bool
	}{
		{name: "no progress remains eligible before packet six", packets: 5},
		{name: "no progress excluded at packet six", packets: 6, wantEx: true},
		{name: "partial progress remains eligible at packet eleven", packets: 11, stage: 1},
		{name: "partial progress excluded at packet twelve", packets: 12, stage: 1, wantEx: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := &nativeDPIDetectionFlowState{packets: tc.packets, telnetStage: tc.stage}
			packet := networkPacket{protocol: ipProtoTCP, src: client, dst: server, srcPort: 49152, dstPort: 23, payload: []byte("ordinary data")}
			if app := ndpi46TelnetInitialPacket(packet, candidate); app != "" || candidate.telnetExcluded != tc.wantEx {
				t.Fatalf("candidate=(%q,excluded=%v), want no app/excluded=%v", app, candidate.telnetExcluded, tc.wantEx)
			}
		})
	}
}
