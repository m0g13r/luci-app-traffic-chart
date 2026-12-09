package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestNativeJSONDissector(t *testing.T) {
	valid := [][]byte{
		[]byte(`{"hello":"world","n":42}`),
		[]byte(" \n[1, true, null, {\"x\":\"y\"}]\r\n"),
	}
	for _, payload := range valid {
		if !isNativeJSONMessage(payload) {
			t.Errorf("valid JSON not detected: %q", payload)
		}
	}
	invalid := [][]byte{
		[]byte(`{not json}`), []byte(`{"truncated":`), []byte(`"top-level string"`),
		[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		[]byte("{} trailing"), []byte("{}\x00"),
	}
	for _, payload := range invalid {
		if isNativeJSONMessage(payload) {
			t.Errorf("invalid/non-object JSON falsely detected: %q", payload)
		}
	}
}

func TestNativeMessagePackDissector(t *testing.T) {
	valid := [][]byte{
		{0x82, 0xa1, 'a', 0x01, 0xa1, 'b', 0x02}, // {"a":1,"b":2}
		{0x91, 0x82, 0xa1, 'x', 0xc3, 0xa1, 'y', 0xc2},
	}
	for _, payload := range valid {
		if !isNativeMessagePackMessage(payload) {
			t.Errorf("valid MessagePack not detected: %x", payload)
		}
	}
	invalid := [][]byte{
		{0xc1, 0x00, 0x00, 0x00},                  // reserved marker
		{0x82, 0xa1, 'a', 0x01},                   // truncated map
		{0x82, 0xa1, 'a', 0x01, 0xa1, 'b'},        // missing value
		{0x91, 0x01},                              // tiny integer-only array
		{0x82, 0xa1, 0xff, 0x01, 0xa1, 'b', 0x02}, // invalid UTF-8 map key
	}
	for _, payload := range invalid {
		if isNativeMessagePackMessage(payload) {
			t.Errorf("invalid MessagePack falsely detected: %x", payload)
		}
	}
}

func TestNativeMeshtasticFramingAndProtobuf(t *testing.T) {
	payload := []byte{0x94, 0xc3, 0x00, 0x02, 0x08, 0x01} // magic + length + protobuf field 1 = 1
	if !isNativeMeshtasticMessage(payload) {
		t.Fatal("valid Meshtastic frame not detected")
	}
	bad := append([]byte(nil), payload...)
	bad[3] = 0x03
	if isNativeMeshtasticMessage(bad) {
		t.Fatal("length mismatch was accepted")
	}
	bad = append([]byte(nil), payload...)
	bad[4] = 0x00 // protobuf field number zero
	if isNativeMeshtasticMessage(bad) {
		t.Fatal("invalid protobuf field was accepted")
	}
}

func TestNativeSBEDissector(t *testing.T) {
	payload := make([]byte, 14)
	binary.BigEndian.PutUint32(payload[:4], uint32(len(payload)))
	payload[4], payload[5] = 0xeb, 0x50
	binary.LittleEndian.PutUint16(payload[6:8], 0)
	binary.LittleEndian.PutUint16(payload[8:10], 1)  // template ID
	binary.LittleEndian.PutUint16(payload[10:12], 1) // schema ID
	if !isNativeSBEMessage(payload, false) || !isNativeSBEMessage(payload, true) {
		t.Fatal("valid SBE frame not detected")
	}
	if isNativeSBEMessage(payload[:13], false) {
		t.Fatal("truncated UDP frame was accepted")
	}
	bad := append([]byte(nil), payload...)
	bad[4], bad[5] = 0, 0
	if isNativeSBEMessage(bad, false) {
		t.Fatal("invalid encoding type was accepted")
	}
	bad = append([]byte(nil), payload...)
	binary.BigEndian.PutUint32(bad[:4], 13)
	if isNativeSBEMessage(bad, true) {
		t.Fatal("TCP payload longer than declared SBE frame was accepted")
	}
}

func TestNativeNetMotionStatefulDetection(t *testing.T) {
	state := &nativeDPIDetectionFlowState{}
	makePayload := func(cid uint16, token uint32) []byte {
		p := make([]byte, 16)
		binary.BigEndian.PutUint16(p[:2], 16)
		p[2], p[3] = 0x4c, 0
		binary.BigEndian.PutUint16(p[4:6], cid)
		binary.BigEndian.PutUint32(p[12:16], token)
		return p
	}
	if observeNativeNetMotion(makePayload(0x1111, 0xaaaa0001), 0, state) {
		t.Fatal("first NetMotion packet classified too early")
	}
	if observeNativeNetMotion(makePayload(0x2222, 0xbbbb0002), 1, state) {
		t.Fatal("second NetMotion packet classified too early")
	}
	if !observeNativeNetMotion(makePayload(0x1111, 0xaaaa0001), 0, state) {
		t.Fatal("third valid NetMotion packet did not classify")
	}

	bad := &nativeDPIDetectionFlowState{}
	observeNativeNetMotion(makePayload(0x1111, 0xaaaa0001), 0, bad)
	if observeNativeNetMotion(makePayload(0x1111, 0xbbbb0002), 1, bad) {
		t.Fatal("same connection ID in both directions was accepted")
	}
}

func TestNativeNebulaAndDiscordCallDetectors(t *testing.T) {
	nebula := make([]byte, 16)
	nebula[0] = 0x01 // version=1, type=0
	binary.BigEndian.PutUint64(nebula[8:16], 1)
	if !isNativeNebulaMessage(nebula, 1) {
		t.Fatal("valid Nebula first packet not detected")
	}
	if isNativeNebulaMessage(nebula, 2) {
		t.Fatal("Nebula packet counter mismatch accepted")
	}
	bad := append([]byte(nil), nebula...)
	bad[0] = 0x02
	if isNativeNebulaMessage(bad, 1) {
		t.Fatal("unsupported Nebula version accepted")
	}
	marker := []byte{0x13, 0x37, 0xca, 0xfe, 0, 0, 0, 0}
	if !observeNativeDiscordCallMessage(marker, 1, 0, &nativeDPIDetectionFlowState{}) {
		t.Fatal("Discord call marker not detected")
	}
	clientHello := make([]byte, 74)
	binary.BigEndian.PutUint32(clientHello[:4], 0x00010046)
	serverHello := append([]byte(nil), clientHello...)
	binary.BigEndian.PutUint32(serverHello[:4], 0x00020046)
	withoutRequest := &nativeDPIDetectionFlowState{}
	if observeNativeDiscordCallMessage(serverHello, 2, 1, withoutRequest) {
		t.Fatal("Discord call response without a preceding request was accepted")
	}
	state := &nativeDPIDetectionFlowState{}
	if observeNativeDiscordCallMessage(clientHello, 1, 0, state) {
		t.Fatal("Discord call request classified before server response")
	}
	if observeNativeDiscordCallMessage(serverHello, 2, 0, state) {
		t.Fatal("Discord call response from the request direction was accepted")
	}
	if !observeNativeDiscordCallMessage(serverHello, 3, 1, state) {
		t.Fatal("valid opposite-direction Discord call response not detected")
	}
	if observeNativeDiscordCallMessage(marker, 5, 0, &nativeDPIDetectionFlowState{}) {
		t.Fatal("late Discord marker accepted")
	}
}

func TestNativeYggdrasilAndIrisDetectors(t *testing.T) {
	if !isNativeYggdrasilMessage([]byte("meta\x00")) {
		t.Fatal("Yggdrasil meta preamble not detected")
	}
	ws := []byte("GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: ygg-ws\r\n\r\n")
	if !isNativeYggdrasilMessage(ws) {
		t.Fatal("Yggdrasil WebSocket subprotocol not detected")
	}
	if isNativeYggdrasilMessage([]byte("GET / HTTP/1.1\r\nX-Note: ygg-ws\r\n\r\n")) {
		t.Fatal("unrelated HTTP header falsely detected as Yggdrasil")
	}

	iris := make([]byte, 15)
	binary.LittleEndian.PutUint32(iris[:4], uint32(len(iris)-14))
	binary.LittleEndian.PutUint16(iris[12:14], 21320) // HANDSHAKE
	if !isNativeIrisMessage(iris) {
		t.Fatal("valid Iris frame not detected")
	}
	iris[12], iris[13] = 0xff, 0xff
	if isNativeIrisMessage(iris) {
		t.Fatal("unknown Iris message type accepted")
	}
}

func TestNativeGo415NewProtocolDispatchAndPolicy(t *testing.T) {
	reader := newNativeDPIReader("")
	reader.protocolPolicy = defaultNetifyProtocolPolicy()
	now := time.Unix(1_812_345_678, 0)
	tcp := func(payload []byte) networkPacket {
		return networkPacket{src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"), protocol: ipProtoTCP, srcPort: 49152, dstPort: 49153, seq: 100, payload: payload}
	}
	udp := func(payload []byte) networkPacket {
		return networkPacket{src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"), protocol: ipProtoUDP, srcPort: 49152, dstPort: 49153, payload: payload}
	}
	cases := []struct {
		name   string
		packet networkPacket
		want   string
	}{
		{"JSON TCP", tcp([]byte(`{"a":1}`)), "JSON"},
		{"JSON UDP", udp([]byte(`[1,2,3]`)), "JSON"},
		{"MessagePack TCP", tcp([]byte{0x82, 0xa1, 'a', 1, 0xa1, 'b', 2}), "MessagePack"},
		{"MessagePack UDP", udp([]byte{0x82, 0xa1, 'a', 1, 0xa1, 'b', 2}), "MessagePack"},
		{"Meshtastic TCP", tcp([]byte{0x94, 0xc3, 0, 2, 8, 1}), "Meshtastic"},
		{"Yggdrasil TCP", tcp([]byte("meta\x00")), "Yggdrasil"},
	}
	for _, tc := range cases {
		if got := func() string {
			if tc.packet.protocol == ipProtoTCP {
				return reader.detectTCP(tc.packet, now)
			}
			return reader.detectUDP(tc.packet, now)
		}(); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
	sbe := make([]byte, 14)
	binary.BigEndian.PutUint32(sbe[:4], uint32(len(sbe)))
	sbe[4], sbe[5] = 0xeb, 0x50
	if got := reader.detectTCP(tcp(sbe), now); got != "SBE" {
		t.Errorf("SBE TCP: got %q", got)
	}
	if got := reader.detectUDP(udp(sbe), now); got != "SBE" {
		t.Errorf("SBE UDP: got %q", got)
	}
	nebula := make([]byte, 16)
	nebula[0] = 0x01
	binary.BigEndian.PutUint64(nebula[8:16], 1)
	udpState := &nativeDPIDetectionFlowState{packets: 1}
	if got := reader.detectUDP(udp(nebula), now, udpState); got != "Nebula" {
		t.Errorf("Nebula UDP: got %q", got)
	}
	discordReader := newNativeDPIReader("")
	discordReader.protocolPolicy = defaultNetifyProtocolPolicy()
	discordState := &nativeDPIDetectionFlowState{packets: 1}
	discordRequest := make([]byte, 74)
	binary.BigEndian.PutUint32(discordRequest[:4], 0x00010046)
	discordResponse := make([]byte, 74)
	binary.BigEndian.PutUint32(discordResponse[:4], 0x00020046)
	if got := discordReader.detectUDP(udp(discordRequest), now, discordState); got != "" {
		t.Fatalf("Discord request prematurely classified: %q", got)
	}
	discordState.packets = 2
	reverseDiscord := udp(discordResponse)
	reverseDiscord.src, reverseDiscord.dst = reverseDiscord.dst, reverseDiscord.src
	reverseDiscord.srcPort, reverseDiscord.dstPort = reverseDiscord.dstPort, reverseDiscord.srcPort
	if got := discordReader.detectUDP(reverseDiscord, now, discordState); got != "Discord Call" {
		t.Fatalf("Discord call response dispatch = %q, want Discord Call", got)
	}
	iris := make([]byte, 15)
	binary.LittleEndian.PutUint32(iris[:4], 1)
	binary.LittleEndian.PutUint16(iris[12:14], 21320)
	irisPacket := tcp(iris)
	irisPacket.dstPort = 1972
	if got := reader.detectTCP(irisPacket, now); got != "Iris" {
		t.Errorf("Iris TCP: got %q", got)
	}

	reader.protocolPolicy, _ = parseNetifyProtocolPolicy("ALL=exclude")
	if got := reader.detectTCP(tcp([]byte(`{"a":1}`)), now); got != "" {
		t.Fatalf("ALL=exclude still detected JSON: %q", got)
	}
}

func TestNativeTLSApplicationHintsMatchNDPISix(t *testing.T) {
	hostCases := map[string]string{
		"githubcopilot.com":                               "GithubCopilot",
		"api.githubcopilot.com":                           "GithubCopilot",
		"docker.pkg.github.com":                           "GithubPackages",
		"registry.ghcr.io":                                "GithubPackages",
		"pipelinesghubeus4.actions.githubusercontent.com": "GithubActions",
		"kids.youtube.com":                                "YouTubeKids",
		"mail-api.proton.me":                              "ProtonMail",
		"pass.proton.me":                                  "ProtonPass",
		"drive-api.proton.me":                             "ProtonDrive",
		"calendar.proton.me":                              "ProtonCalendar",
		"docs.proton.me":                                  "ProtonDocs",
		"wallet.proton.me":                                "ProtonWallet",
		"lumo.proton.me":                                  "ProtonLumo",
		"meet.proton.me":                                  "ProtonMeet",
		"vpn-api.proton.me":                               "ProtonVPN",
		"account.proton.me":                               "Proton",
		"proton.black":                                    "Proton",
	}
	for host, want := range hostCases {
		if got := nativeTLSApplicationForHost(host); got != want {
			t.Errorf("host %q classified as %q, want %q", host, got, want)
		}
	}
	for _, host := range []string{"notgithubcopilot.com", "kids.youtube.com.evil", "proton.me.example", ""} {
		if got := nativeTLSApplicationForHost(host); got != "" {
			t.Errorf("unrelated host %q classified as %q", host, got)
		}
	}

	alpnCases := map[string]string{
		"anydesk/1.0":  "AnyDesk",
		"/yamux/1.0.0": "Libp2p",
		"libp2p":       "Libp2p",
		"libp2p/1.0.0": "Libp2p",
	}
	for alpn, want := range alpnCases {
		if got := nativeTLSApplicationFromOfferedALPN(alpn); got != want {
			t.Errorf("ALPN %q classified as %q, want %q", alpn, got, want)
		}
	}
	for _, alpn := range []string{"anydesk/", "/yamux/", "libp", "http/1.1", "h2"} {
		if got := nativeTLSApplicationFromOfferedALPN(alpn); got != "" {
			t.Errorf("unrelated ALPN %q classified as %q", alpn, got)
		}
	}
}

func TestNativeTLSApplicationHintsUseValidatedClientHello(t *testing.T) {
	clientHello, _ := makeFingerprintClientHello(0x0303, []uint16{0x1301, 0x1302}, []testTLSExtension{
		{typ: 0, value: tlsSNIExtension("kids.youtube.com")},
		{typ: 16, value: tlsALPNExtension("h2")},
	})
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 50123, dstPort: 443, seq: 100, payload: clientHello,
	}
	reader := newNativeDPIReader("")
	now := time.Unix(1_812_345_678, 0)
	if !reader.processPacket(packet, now) {
		t.Fatal("validated TLS ClientHello did not publish its application label")
	}
	flowKey := nativeDPIDetectionFlowKey(packet)
	if state := reader.flowStates[flowKey]; state == nil || state.application != "YouTubeKids" {
		t.Fatalf("validated ClientHello SNI state = %#v, want YouTubeKids", state)
	}

	excluded := newNativeDPIReader("")
	excluded.protocolPolicy, _ = parseNetifyProtocolPolicy("ALL=exclude")
	if excluded.processPacket(packet, now) {
		t.Fatal("name-only SNI application bypassed ALL=exclude")
	}
}
