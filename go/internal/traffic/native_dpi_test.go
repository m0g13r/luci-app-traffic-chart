package traffic

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeDPIXMPPAndDCERPCGenericDissectors(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")

	xmppPayloads := [][]byte{
		[]byte("<presence xmlns='http://jabber.org/protocol/client'/>"),
		[]byte("<iq type='get' xmlns='http://jabber.org/protocol/commands'/>"),
		[]byte("<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams'>"),
		[]byte(`<stream:stream xmlns:stream="http://etherx.jabber.org/streams">`),
		[]byte("</stream:stream>"),
	}
	for index, payload := range xmppPayloads {
		t.Run("XMPP-pattern-"+strconv.Itoa(index), func(t *testing.T) {
			packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
				srcPort: 52000, dstPort: 49152, seq: 1000, payload: payload}
			if got := newNativeDPIReader("").detectTCP(packet, now); got != "XMPP" {
				t.Fatalf("generic XMPP packet classified as %q, want XMPP", got)
			}
		})
	}
	if isXMPPTCPMessage([]byte("<?xml version='1.0'?><stream:stream xmlns='not-xmpp'>"), nil) {
		t.Fatal("XML with no XMPP stream namespace was accepted")
	}
	if isXMPPTCPMessage([]byte("<presence xmlns='http://example.test/not-jabber'>"), nil) {
		t.Fatal("presence-like XML with an unrelated namespace was accepted")
	}

	// nDPI's old-style Jabber SSL framing requires a flow packet counter > 3.
	legacy := []byte{0x25, 0x00, 0x04, 0xaa}
	if isXMPPTCPMessage(legacy, &nativeDPIDetectionFlowState{packets: 3}) {
		t.Fatal("legacy Jabber SSL was accepted before the packet threshold")
	}
	if !isXMPPTCPMessage(legacy, &nativeDPIDetectionFlowState{packets: 4}) {
		t.Fatal("legacy Jabber SSL was not accepted after the packet threshold")
	}

	// Connection-oriented DCE/RPC v5 bind PDU, total fragment length 64.
	tcpRPC := make([]byte, 64)
	tcpRPC[0], tcpRPC[2] = 5, 11
	binary.LittleEndian.PutUint16(tcpRPC[8:10], uint16(len(tcpRPC)))
	tcpPacket := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52001, dstPort: 49152, seq: 2000, payload: tcpRPC}
	if got := newNativeDPIReader("").detectTCP(tcpPacket, now); got != "RPC" {
		t.Fatalf("generic DCE/RPC TCP packet classified as %q, want RPC", got)
	}
	badTCPRPC := append([]byte(nil), tcpRPC...)
	badTCPRPC[8]--
	if isDCERPCMessage(ipProtoTCP, badTCPRPC) {
		t.Fatal("DCE/RPC TCP fragment with inconsistent length was accepted")
	}

	// Connectionless DCE/RPC v4 fragment: NDR little-endian flag and body
	// length are validated independently of the UDP source/destination ports.
	udpRPC := make([]byte, 84)
	udpRPC[0], udpRPC[1], udpRPC[4] = 4, 0, 0x10
	udpRPC[74] = 4 // nDPI's little-endian fragment-length byte ordering.
	udpPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52002, dstPort: 49152, payload: udpRPC}
	if got := newNativeDPIReader("").detectUDP(udpPacket, now); got != "RPC" {
		t.Fatalf("generic DCE/RPC UDP packet classified as %q, want RPC", got)
	}
	badUDPRPC := append([]byte(nil), udpRPC...)
	badUDPRPC[3] = 0x80
	if isDCERPCMessage(ipProtoUDP, badUDPRPC) {
		t.Fatal("DCE/RPC UDP packet with reserved flags was accepted")
	}
	if isDCERPCMessage(ipProtoUDP, udpRPC[:79]) {
		t.Fatal("truncated DCE/RPC UDP packet was accepted")
	}

	// Exercise the full stateful detection hand-off and stable Netify IDs,
	// not only the isolated wire recognizers above.
	for _, tc := range []struct {
		name     string
		packet   networkPacket
		app      string
		protocol uint16
	}{
		{"XMPP", networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 52010, dstPort: 49152, seq: 3000, payload: xmppPayloads[2]}, "XMPP", 67},
		{"RPC", networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 52011, dstPort: 49152, payload: udpRPC}, "RPC", 127},
	} {
		t.Run("process-"+tc.name, func(t *testing.T) {
			r := newNativeDPIReader("")
			if !r.processPacket(tc.packet, now) {
				t.Fatalf("processPacket did not publish %s", tc.name)
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := r.entries[key]
			if !ok || entry.App != tc.app || entry.ProtocolID != tc.protocol || entry.MasterID != tc.protocol {
				t.Fatalf("native dpi.map entry=%#v present=%v; want app=%s protocol/master=%d", entry, ok, tc.app, tc.protocol)
			}
		})
	}
}

func TestNativeDPIWireGuardSignatures(t *testing.T) {
	handshake := make([]byte, 148)
	handshake[0] = 1
	if !isWireGuardMessage(handshake) {
		t.Fatal("valid WireGuard handshake initiation was rejected")
	}
	badReserved := append([]byte(nil), handshake...)
	badReserved[2] = 1
	if isWireGuardMessage(badReserved) {
		t.Fatal("non-zero reserved byte was accepted")
	}
	if isWireGuardMessage(handshake[:147]) {
		t.Fatal("short handshake initiation was accepted")
	}
	transport := make([]byte, 32)
	transport[0] = 4
	if !isWireGuardMessage(transport) {
		t.Fatal("minimum padded transport-data message was rejected")
	}
	if isWireGuardMessage(append(transport, 0)) {
		t.Fatal("non-block-aligned transport-data message was accepted")
	}
}

func TestNativeDPIOpenVPNUDPRequiresSignatureAndHandshake(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 50000, dstPort: 1194,
		payload: append([]byte{byte(1 << 3)}, make([]byte, 13)...),
	}
	if got := r.detectUDP(packet, now); got != "OpenVPN" {
		t.Fatalf("handshake label=%q, want OpenVPN", got)
	}
	packet.payload = append([]byte{byte(6 << 3)}, make([]byte, 12)...)
	if got := r.detectUDP(packet, now.Add(time.Second)); got != "OpenVPN" {
		t.Fatalf("known peer data label=%q, want OpenVPN", got)
	}
	unknown := newNativeDPIReader("")
	if got := unknown.detectUDP(packet, now); got != "" {
		t.Fatalf("unconfirmed OpenVPN data label=%q, want unknown", got)
	}
	packet.dstPort = 9999
	if got := unknown.detectUDP(packet, now); got != "" {
		t.Fatalf("OpenVPN signature on unrelated port label=%q, want unknown", got)
	}
}

func TestNativeDPISTUNAndTURNSignatures(t *testing.T) {
	stun := make([]byte, 20)
	binary.BigEndian.PutUint16(stun[:2], 0x0001) // Binding Request.
	binary.BigEndian.PutUint32(stun[4:8], 0x2112a442)
	if app, ok := parseSTUNApplication(stun); !ok || app != "STUN" {
		t.Fatalf("STUN binding parse=(%q,%v), want STUN", app, ok)
	}
	turn := make([]byte, 20)
	binary.BigEndian.PutUint16(turn[:2], 0x0003) // Allocate Request.
	binary.BigEndian.PutUint32(turn[4:8], 0x2112a442)
	if app, ok := parseSTUNApplication(turn); !ok || app != "TURN" {
		t.Fatalf("TURN allocate parse=(%q,%v), want TURN", app, ok)
	}
	malformed := append([]byte(nil), stun...)
	binary.BigEndian.PutUint16(malformed[2:4], 2) // Length must be 32-bit aligned and present.
	if _, ok := parseSTUNApplication(malformed); ok {
		t.Fatal("malformed STUN length was accepted")
	}
}

func TestNativeDPISSHBannerAndOpenVPNTCPFraming(t *testing.T) {
	if !parseSSHIdentification([]byte("SSH-2.0-OpenSSH_9.6\r\n")) {
		t.Fatal("valid SSH identification was rejected")
	}
	if !parseSSHIdentification([]byte("NOTICE\r\nSSH-1.99-legacy\r\n")) {
		t.Fatal("valid SSH pre-banner followed by identification was rejected")
	}
	if parseSSHIdentification([]byte("SSH-2.0-\x01bad\r\n")) {
		t.Fatal("non-printable SSH identification was accepted")
	}
	if parseSSHIdentification(make([]byte, nativeDPIMaxTCPBytes+1)) {
		t.Fatal("oversized SSH banner was accepted")
	}
	payload := append([]byte{byte(1 << 3)}, make([]byte, 13)...)
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	if !parseOpenVPNTCPMessage(frame) {
		t.Fatal("valid length-prefixed OpenVPN TCP handshake was rejected")
	}
	frame[1]++
	if parseOpenVPNTCPMessage(frame) {
		t.Fatal("OpenVPN TCP frame with inconsistent length was accepted")
	}
}

func TestNativeDPIRecognizesDHCPNTPAndCoAP(t *testing.T) {
	// DHCPv4 Discover: BOOTP fixed header, magic cookie, DHCP Message Type.
	dhcp := make([]byte, 244)
	dhcp[0], dhcp[1], dhcp[2] = 1, 1, 6
	binary.BigEndian.PutUint32(dhcp[236:240], 0x63825363)
	dhcp[240], dhcp[241], dhcp[242], dhcp[243] = 53, 1, 1, 255
	if !isDHCPv4Message(dhcp) {
		t.Fatal("valid DHCPv4 Discover was rejected")
	}
	for _, hlen := range []byte{1, 16} {
		variant := append([]byte(nil), dhcp...)
		variant[2] = hlen
		if !isDHCPv4Message(variant) {
			t.Fatalf("valid BOOTP hardware address length %d was rejected", hlen)
		}
	}
	for _, hlen := range []byte{0, 17} {
		variant := append([]byte(nil), dhcp...)
		variant[2] = hlen
		if isDHCPv4Message(variant) {
			t.Fatalf("invalid BOOTP hardware address length %d was accepted", hlen)
		}
	}
	dhcpv6 := []byte{1, 0x12, 0x34, 0x56, 0x00, 0x01, 0x00, 0x02, 0xaa, 0xbb}
	if !isDHCPv6Message(dhcpv6) {
		t.Fatal("valid DHCPv6 Solicit was rejected")
	}
	if isDHCPv6Message(dhcpv6[:8]) {
		t.Fatal("truncated DHCPv6 option was accepted")
	}
	badDHCP := append([]byte(nil), dhcp...)
	badDHCP[242] = 9
	if isDHCPv4Message(badDHCP) {
		t.Fatal("invalid DHCP message type was accepted")
	}

	ntp := make([]byte, 48)
	ntp[0] = 0x23 // LI=0, VN=4, client mode=3.
	if !isNTPMessage(ntp) {
		t.Fatal("valid NTPv4 client packet was rejected")
	}
	ntp[0] = 0x27 // Reserved mode 7.
	if isNTPMessage(ntp) {
		t.Fatal("reserved NTP mode was accepted")
	}

	coap := []byte{0x41, 0x01, 0x12, 0x34, 0xaa} // v1, CON, one-byte token, GET.
	if !isCoAPMessage(coap) {
		t.Fatal("valid CoAP request was rejected")
	}
	coap[0] = 0x49 // Token length 9 is reserved.
	if isCoAPMessage(coap) {
		t.Fatal("CoAP packet with oversized token length was accepted")
	}
}

func TestNativeDPIMQTTAndRDPStreamValidation(t *testing.T) {
	// MQTT 3.1.1 CONNECT with protocol name MQTT, level 4, zero flags and
	// a two-byte keepalive. The rest of the payload is omitted in this minimal
	// structurally valid packet used for classifier testing.
	mqtt := []byte{0x10, 0x0a, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x00, 0x00, 0x3c}
	if !parseMQTTPacket(mqtt) {
		t.Fatal("valid MQTT CONNECT was rejected")
	}
	badMQTT := append([]byte(nil), mqtt...)
	badMQTT[0] = 0x1f // CONNECT fixed flags must be zero.
	if parseMQTTPacket(badMQTT) {
		t.Fatal("MQTT CONNECT with invalid fixed flags was accepted")
	}
	badMQTT = append([]byte(nil), mqtt...)
	badMQTT[9] = 0x01 // Reserved CONNECT flag.
	if parseMQTTPacket(badMQTT) {
		t.Fatal("MQTT CONNECT reserved flag was accepted")
	}

	// TPKT v3 + X.224 Connection Request (LI=6, code=0xe0).
	rdp := []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00}
	if !parseRDPPacket(rdp) {
		t.Fatal("valid RDP/X.224 connection request was rejected")
	}
	badRDP := append([]byte(nil), rdp...)
	badRDP[5] = 0x70
	if parseRDPPacket(badRDP) {
		t.Fatal("invalid X.224 TPDU code was accepted")
	}
}

func TestNativeDPIOpenVPNCurrentControlOpcodes(t *testing.T) {
	for _, opcode := range []byte{10, 11, 12, 13, 14} {
		payload := append([]byte{opcode << 3}, make([]byte, 13)...)
		if !isOpenVPNUDPMessage(payload) {
			t.Fatalf("current OpenVPN opcode %d was rejected", opcode)
		}
	}
}

func TestNativeDPIReaderPublishesTupleMapAndAggregatorUsesItAsFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "capture.generation"), []byte("7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	r := newNativeDPIReader(dir, "7")
	payload := make([]byte, 148)
	payload[0] = 1 // WireGuard handshake initiation.
	packet := networkPacket{
		src: netip.MustParseAddr("192.168.1.22"), dst: netip.MustParseAddr("203.0.113.9"),
		protocol: ipProtoUDP, srcPort: 50000, dstPort: 51820, payload: payload,
	}
	r.processPacket(packet, now)
	if err := r.flush(now, true); err != nil {
		t.Fatalf("flush native DPI map: %v", err)
	}
	mapPath := filepath.Join(dir, nativeDPIMapFile)
	if data, err := os.ReadFile(mapPath); err != nil || len(data) == 0 {
		t.Fatalf("native DPI map missing/empty: bytes=%d err=%v", len(data), err)
	}
	if _, err := os.Stat(mapPath + ".ver"); err != nil {
		t.Fatalf("native DPI map generation marker missing: %v", err)
	}

	a := NewAggregator(Config{
		Apps: true, OutputDir: dir, Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	a.loadNativeDPIMapAtEpoch(now.Unix())
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=51820 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=51820 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	class, ok := a.classify(flow)
	if !ok {
		t.Fatal("test UDP flow was not classified")
	}
	state := a.resolveLabels(flow, flow.Key(), class, flow.Src.String(), now)
	if state.app != "WireGuard" || state.appSrc != "native-dpi" {
		t.Fatalf("native DPI labels=(%q,%q), want WireGuard/native-dpi", state.app, state.appSrc)
	}
	dpi := a.flowNativeDPIFields(flow.Key())
	if dpi.Protocol != "WIREGUARD" || dpi.ProtocolID != uint16(netifyProtoWireGuard) ||
		dpi.MasterProtocol != "WIREGUARD" || dpi.MasterID != uint16(netifyProtoWireGuard) {
		t.Fatalf("native DPI flow metadata=%#v, want the Netify WireGuard protocol/master pair", dpi)
	}
	// The reader observed client->server. The reverse conntrack original tuple
	// must still find the same protocol label.
	reverse, err := parseConntrackFixture("ipv4 2 udp 17 30 src=203.0.113.9 dst=192.168.1.22 sport=51820 dport=50000 packets=10 bytes=1000 src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=51820 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := a.lookupFlowNativeDPI(reverse, now.Unix()); !ok || got != "WireGuard" {
		t.Fatalf("reverse tuple native DPI lookup=(%q,%v), want WireGuard", got, ok)
	}
}

func TestNativeGTPMapLookupPreservesZeroPortForwardTuple(t *testing.T) {
	client := netip.MustParseAddr("192.0.2.31")
	server := netip.MustParseAddr("198.51.100.41")
	now := int64(1_800_000_000)
	flow := Flow{
		Protocol: "udp", Src: client, Dst: server,
		SrcPort: 2152, DstPort: 0,
	}
	entry := nativeGTPMapEntry{
		Version: gtpV1Version, OuterIPVersion: 4,
		LowerIP: client, UpperIP: server,
		LowerTEID: 0x11223344, UpperTEID: 0x55667788,
		ExpiryUnix: now + 60,
	}
	key := tupleKey("udp", client.String(), server.String(), 2152, 0)
	a := &Aggregator{nativeGTPMap: map[string]nativeGTPMapEntry{key: entry}}
	got, ok := a.lookupFlowNativeGTPEntry(flow, now)
	if !ok || got != entry {
		t.Fatalf("GTP metadata lookup=(%+v,%v), want (%+v,true)", got, ok, entry)
	}

	// GTP metadata historically accepts address-valid tuples with a zero destination port;
	// SNI/TLS/DPI map tuples deliberately require a destination port.
	var tuples [2]sniFlowTuple
	if count := flowForwardTuplesInto(flow, &tuples, false); count != 1 {
		t.Fatalf("GTP forward tuple count=%d, want 1", count)
	}
	if count := flowSNITuplesInto(flow, &tuples); count != 0 {
		t.Fatalf("SNI forward tuple count with zero destination port=%d, want 0", count)
	}
}

func TestNativeDPIMapRejectsMalformedAndExpiredRows(t *testing.T) {
	now := int64(1_800_000_000)
	good := "udp|192.0.2.1|198.51.100.2|51820|40000\tWireGuard\t1800000090"
	if _, _, ok := parseNativeDPIMapLine(good, now); !ok {
		t.Fatal("valid native DPI row was rejected")
	}
	for _, row := range []string{
		"udp|192.0.2.1|198.51.100.2|51820|40000\tWireGuard\t1800000000",
		"udp|not-an-ip|198.51.100.2|51820|40000\tWireGuard\t1800000090",
		"udp|192.0.2.1|198.51.100.2|51820|bad\tWireGuard\t1800000090",
		"udp|192.0.2.1|198.51.100.2|51820|40000\tUnknown\t1800000090",
		"udp|192.0.2.1|198.51.100.2|51820|40000\tWireGuard\tnope",
	} {
		if _, _, ok := parseNativeDPIMapLine(row, now); ok {
			t.Fatalf("malformed native DPI row accepted: %q", row)
		}
	}
}

func TestNativeDPIMapDoesNotOverrideConcreteDomainApp(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=51820 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=51820 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{Apps: true, OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}})
	class, ok := a.classify(flow)
	if !ok {
		t.Fatal("test flow was not classified")
	}
	key := tupleKey("udp", flow.Src.String(), flow.Dst.String(), int(flow.SrcPort), int(flow.DstPort))
	a.nativeDPIMap[key] = nativeDPIMapEntry{
		App: "WireGuard", ProtocolID: uint16(netifyProtoWireGuard),
		MasterID: uint16(netifyProtoWireGuard), ExpiryUnix: now.Add(time.Minute).Unix(),
	}
	a.L().flows[flow.Key()] = &flowState{app: "Trusted Domain App", appSrc: "dns"}
	state := a.resolveLabels(flow, flow.Key(), class, flow.Src.String(), now)
	if state.app != "Trusted Domain App" || state.appSrc != "dns" {
		t.Fatalf("native DPI overrode concrete domain app: %#v", state)
	}
	if state.nativeDPIProtocolID != uint16(netifyProtoWireGuard) || state.nativeDPIMasterProtocolID != uint16(netifyProtoWireGuard) {
		t.Fatalf("native DPI protocol metadata was lost behind the concrete app: protocol=%d master=%d", state.nativeDPIProtocolID, state.nativeDPIMasterProtocolID)
	}
}

func TestNativeDPIReaderUsesConfiguredMapPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "capture.generation"), []byte("9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configured := filepath.Join(dir, "custom", "native-apps.map")
	r := newNativeDPIReaderForCapture(captureConfig{
		Apps: true, OutDir: dir, NativeDPIMap: configured,
	}, 9)
	if r == nil || r.path != configured {
		t.Fatalf("native DPI capture path=%v, want %q", r, configured)
	}
	now := time.Unix(1_800_000_000, 0)
	payload := make([]byte, 148)
	payload[0] = 1
	r.processPacket(networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 50000, dstPort: 51820, payload: payload,
	}, now)
	if err := r.flush(now, true); err != nil {
		t.Fatalf("flush configured DPI map: %v", err)
	}
	if _, err := os.Stat(configured); err != nil {
		t.Fatalf("configured DPI map was not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, nativeDPIMapFile)); !os.IsNotExist(err) {
		t.Fatalf("default DPI map unexpectedly written alongside override: err=%v", err)
	}
	// Since Go383 the reader stays alive without Apps for the GTP sidecar, but it
	// must not own an application DPI map or classify applications.
	if got := newNativeDPIReaderForCapture(captureConfig{Apps: false, OutDir: dir}, 9); got == nil || got.appsEnabled || got.path != "" {
		t.Fatalf("apps-disabled native DPI reader=%+v, want sidecar-only reader without a DPI map path", got)
	}
}

func TestNativeDPIRecognizesMulticastDNSAndLLMNR(t *testing.T) {
	query := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1}
	if !isMulticastDNSMessage(query) || !isLLMNRMessage(query) {
		t.Fatal("structurally valid DNS query was not accepted by mDNS/LLMNR dissectors")
	}
	malformed := append([]byte(nil), query...)
	malformed[5] = 2 // QDCOUNT cannot fit this truncated packet.
	if isMulticastDNSMessage(malformed) || isLLMNRMessage(malformed) {
		t.Fatal("truncated DNS message was accepted by mDNS/LLMNR dissectors")
	}
	now := time.Unix(1_800_000_000, 0)
	reader := newNativeDPIReader("")
	packet := networkPacket{src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("224.0.0.251"), protocol: ipProtoUDP, srcPort: 5353, dstPort: 5353, payload: query}
	if got := reader.detectUDP(packet, now); got != "mDNS" {
		t.Fatalf("mDNS classification=%q", got)
	}
	packet.dst = netip.MustParseAddr("224.0.0.252")
	packet.srcPort = 53000
	packet.dstPort = 5355
	if got := reader.detectUDP(packet, now); got != "LLMNR" {
		t.Fatalf("LLMNR classification=%q", got)
	}
}

func TestNativeDPITFTPSessionAndDynamicPortLimits(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_800_000_100, 0)
	server := netip.MustParseAddr("198.51.100.250")
	for index := 0; index < nativeDPIMaxTFTPSessions; index++ {
		client := netip.AddrFrom4([4]byte{192, 0, 2, byte(index + 1)})
		key := tftpClientSessionKey(client, uint16(30000+index), server)
		reader.rememberTFTPSession(key, nativeTFTPSession{
			expires:    now.Add(nativeDPITFTPStateTTL),
			serverPort: uint16(40000 + index),
		})
	}
	if got := len(reader.tftpSessions); got != nativeDPIMaxTFTPSessions {
		t.Fatalf("TFTP session count=%d, want cap %d", got, nativeDPIMaxTFTPSessions)
	}
	ports := reader.dynamicUDPPorts(now)
	if len(ports) != nativeDPIMaxDynamicUDPPorts {
		t.Fatalf("dynamic TFTP port count=%d, want cap %d", len(ports), nativeDPIMaxDynamicUDPPorts)
	}
	for index := 1; index < len(ports); index++ {
		if ports[index-1] >= ports[index] {
			t.Fatalf("dynamic TFTP ports are not strictly sorted/deduplicated: %v", ports)
		}
	}
	extraClient := netip.MustParseAddr("192.0.2.250")
	reader.rememberTFTPSession(tftpClientSessionKey(extraClient, 32000, server), nativeTFTPSession{
		expires: now.Add(nativeDPITFTPStateTTL / 2), serverPort: 42000,
	})
	if got := len(reader.tftpSessions); got != nativeDPIMaxTFTPSessions {
		t.Fatalf("TFTP session cap was exceeded after insert: %d", got)
	}
	if got := len(reader.dynamicUDPPorts(now)); got > nativeDPIMaxDynamicUDPPorts {
		t.Fatalf("dynamic UDP port cap was exceeded after eviction: %d", got)
	}
}

func TestNativeDPISSdpSipSNMPAndTFTP(t *testing.T) {
	ssdp := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
	if !isSSDPMessage(ssdp) {
		t.Fatal("valid SSDP M-SEARCH was rejected")
	}
	if isSSDPMessage([]byte("M-SEARCH * HTTP/1.1\r\nHOST: example:1900\r\n\r\n")) {
		t.Fatal("SSDP message without a search target was accepted")
	}
	notify := []byte("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" +
		"NT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: uuid:device-1\r\n\r\n")
	if !isSSDPMessage(notify) {
		t.Fatal("valid SSDP NOTIFY was rejected")
	}
	response := []byte("HTTP/1.1 200 OK\r\nHOST: 239.255.255.250:1900\r\n" +
		"ST: upnp:rootdevice\r\nUSN: uuid:device-1\r\n\r\n")
	if !isSSDPMessage(response) {
		t.Fatal("valid SSDP response was rejected")
	}

	sip := []byte("INVITE sip:alice@example.test SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP client.example.test;branch=z9hG4bK-1\r\n" +
		"Max-Forwards: 70\r\nFrom: <sip:bob@example.test>;tag=1\r\n" +
		"To: <sip:alice@example.test>\r\nCall-ID: call-1@example.test\r\n" +
		"CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	if !isSIPMessage(sip) {
		t.Fatal("valid SIP INVITE was rejected")
	}
	compactSIP := []byte(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(string(sip), "Via:", "v:"), "From:", "f:"), "To:", "t:"), "Call-ID:", "i:"), "Content-Length:", "l:"))
	if !isSIPMessage(compactSIP) {
		t.Fatal("valid SIP compact header forms were rejected")
	}
	badSIP := append([]byte(nil), sip...)
	badSIP = []byte(strings.Replace(string(badSIP), "CSeq: 1 INVITE", "CSeq: nope", 1))
	if isSIPMessage(badSIP) {
		t.Fatal("SIP with malformed CSeq was accepted")
	}
	sipResponse := []byte("SIP/2.0 200 OK\r\n" +
		"Via: SIP/2.0/UDP client.example.test;branch=z9hG4bK-1\r\n" +
		"From: <sip:bob@example.test>;tag=1\r\n" +
		"To: <sip:alice@example.test>;tag=2\r\n" +
		"Call-ID: call-1@example.test\r\nCSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n\r\n")
	if !isSIPMessage(sipResponse) {
		t.Fatal("valid SIP response was rejected")
	}

	ber := func(tag byte, value []byte) []byte {
		if len(value) >= 128 {
			panic("test BER helper only supports short lengths")
		}
		return append([]byte{tag, byte(len(value))}, value...)
	}
	varbind := ber(0x30, []byte{})
	varbindList := ber(0x30, varbind)
	pdu := ber(0xa0, append(append(append(ber(0x02, []byte{1}), ber(0x02, []byte{0})...), ber(0x02, []byte{0})...), varbindList...))
	snmp := ber(0x30, append(append(ber(0x02, []byte{1}), ber(0x04, []byte("public"))...), pdu...))
	if !isSNMPMessage(snmp) {
		t.Fatal("valid SNMPv2c GetRequest was rejected")
	}
	snmpV1 := ber(0x30, append(append(ber(0x02, []byte{0}), ber(0x04, []byte("public"))...), pdu...))
	if !isSNMPMessage(snmpV1) {
		t.Fatal("valid SNMPv1 GetRequest was rejected")
	}
	msgID := ber(0x02, []byte{1})
	msgMaxSize := ber(0x02, []byte{0x7f, 0xff})
	msgFlags := ber(0x04, []byte{0})
	msgSecurityModel := ber(0x02, []byte{3})
	headerData := ber(0x30, append(append(append(msgID, msgMaxSize...), msgFlags...), msgSecurityModel...))
	usmParameters := ber(0x30, append(append(append(append(append(
		ber(0x04, []byte{0x80, 0, 0, 1}), ber(0x02, []byte{1})...),
		ber(0x02, []byte{2})...), ber(0x04, []byte("user"))...),
		ber(0x04, []byte{0})...), ber(0x04, []byte{0})...))
	securityParameters := ber(0x04, usmParameters)
	scopedPDU := ber(0x30, append(append(ber(0x04, []byte{0x80, 0, 0, 1}), ber(0x04, nil)...), pdu...))
	snmpV3 := ber(0x30, append(append(append(ber(0x02, []byte{3}), headerData...), securityParameters...), scopedPDU...))
	if !isSNMPMessage(snmpV3) {
		t.Fatal("valid SNMPv3 GetRequest envelope was rejected")
	}
	if isSNMPMessage(append(snmp, 0)) {
		t.Fatal("SNMP with trailing bytes was accepted")
	}
	// A four-byte BER length near MaxInt must be rejected without integer
	// overflow or a slice-bounds panic on 32-bit OpenWrt targets.
	if _, _, _, ok := readBERElement([]byte{0x04, 0x84, 0x7f, 0xff, 0xff, 0xff}, 0); ok {
		t.Fatal("BER element with impossible length was accepted")
	}

	rrq := []byte{0, 1}
	rrq = append(rrq, []byte("boot.img\x00octet\x00blksize\x00512\x00")...)
	if !isTFTPMessage(rrq) {
		t.Fatal("valid TFTP RRQ with RFC 2347 option was rejected")
	}
	// A valid OACK's wire length is not required to be even. This option pair
	// has an odd total message length and must still be parsed correctly.
	oack := []byte{0, 6}
	oack = append(oack, []byte("timeout\x0010\x00")...)
	if len(oack)%2 == 0 || !isTFTPMessage(oack) {
		t.Fatalf("valid odd-length TFTP OACK was rejected: len=%d", len(oack))
	}
	for name, malformed := range map[string][]byte{
		"short DATA":        {0, 3, 0},
		"invalid ERROR":     {0, 5, 0, 9, 'x', 0},
		"unterminated OACK": {0, 6, 'x', 0, '1'},
		"empty OACK value":  {0, 6, 'x', 0, 0},
	} {
		if isTFTPMessage(malformed) {
			t.Errorf("malformed TFTP %s was accepted", name)
		}
	}
	now := time.Unix(1_800_000_000, 0)
	reader := newNativeDPIReader("")
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")
	packet := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51000, dstPort: 69, payload: rrq}
	if got := reader.detectUDP(packet, now); got != "TFTP" {
		t.Fatalf("TFTP RRQ classification=%q", got)
	}
	if got := reader.dynamicUDPPorts(now); len(got) != 1 || got[0] != 51000 {
		t.Fatalf("TFTP initial dynamic ports=%v, want [51000]", got)
	}
	// The server selects a new transfer ID; subsequent DATA is still bound to
	// the original client TID and server address.
	packet = networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 40000, dstPort: 51000, payload: []byte{0, 3, 0, 1, 'o', 'k'}}
	if got := reader.detectUDP(packet, now.Add(time.Second)); got != "TFTP" {
		t.Fatalf("TFTP negotiated DATA classification=%q", got)
	}
	if got := reader.dynamicUDPPorts(now.Add(time.Second)); len(got) != 2 || got[0] != 40000 || got[1] != 51000 {
		t.Fatalf("TFTP negotiated dynamic ports=%v, want [40000 51000]", got)
	}
	// Once the server TID has been learned, other dynamic ports must not be
	// accepted as part of this transfer, even from the same server address.
	wrongServerTID := packet
	wrongServerTID.srcPort = 40001
	if got := reader.detectUDP(wrongServerTID, now.Add(2*time.Second)); got != "" {
		t.Fatalf("TFTP packet from unbound server TID was accepted: %q", got)
	}
	wrongClientTarget := networkPacket{src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 51000, dstPort: 40001, payload: []byte{0, 4, 0, 1}}
	if got := reader.detectUDP(wrongClientTarget, now.Add(2*time.Second)); got != "" {
		t.Fatalf("TFTP packet to unbound server TID was accepted: %q", got)
	}
	clientACK := networkPacket{src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 51000, dstPort: 40000, payload: []byte{0, 4, 0, 1}}
	if got := reader.detectUDP(clientACK, now.Add(2*time.Second)); got != "TFTP" {
		t.Fatalf("TFTP client ACK on negotiated TID classification=%q", got)
	}
	unknown := newNativeDPIReader("")
	if got := unknown.detectUDP(packet, now); got != "" {
		t.Fatalf("untracked TFTP data classification=%q", got)
	}
	if got := reader.dynamicUDPPorts(now.Add(nativeDPITFTPStateTTL + 3*time.Second)); len(got) != 0 {
		t.Fatalf("expired TFTP sessions retained dynamic ports: %v", got)
	}
}

func TestNativeDPIDynamicTFTPPortsDirtyOnlyWhenMembershipChanges(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	reader := newNativeDPIReader("")
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")

	rrq := []byte{0, 1, 'f', 'i', 'l', 'e', 0, 'o', 'c', 't', 'e', 't', 0}
	request := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51000, dstPort: 69, payload: rrq}
	if got := reader.detectUDP(request, now); got != "TFTP" {
		t.Fatalf("TFTP RRQ classification=%q, want TFTP", got)
	}
	if !reader.takeDynamicUDPPortsChanged() {
		t.Fatal("new TFTP client TID did not mark the capture filter dirty")
	}
	if reader.takeDynamicUDPPortsChanged() {
		t.Fatal("dynamic UDP port change flag was not consumed")
	}

	serverData := networkPacket{
		src: server, dst: client, protocol: ipProtoUDP,
		srcPort: 40000, dstPort: 51000, payload: []byte{0, 3, 0, 1, 'x'},
	}
	if got := reader.detectUDP(serverData, now.Add(time.Second)); got != "TFTP" {
		t.Fatalf("TFTP server DATA classification=%q, want TFTP", got)
	}
	if !reader.takeDynamicUDPPortsChanged() {
		t.Fatal("server-selected TFTP transfer ID did not mark the capture filter dirty")
	}

	clientACK := networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 51000, dstPort: 40000, payload: []byte{0, 4, 0, 1},
	}
	if got := reader.detectUDP(clientACK, now.Add(2*time.Second)); got != "TFTP" {
		t.Fatalf("TFTP client ACK classification=%q, want TFTP", got)
	}
	if reader.takeDynamicUDPPortsChanged() {
		t.Fatal("refreshing the TFTP session TTL without changing ports marked the filter dirty")
	}
}

func TestNativeDPIMaxDetectionPacketsIsPerBidirectionalFlow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := newNativeDPIReaderForCapture(captureConfig{Apps: true, NativeDPIMaxPackets: 2}, 1)
	client := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 50000, dstPort: 40001, payload: []byte{0xff},
	}
	server := client
	server.src, server.dst = client.dst, client.src
	server.srcPort, server.dstPort = client.dstPort, client.srcPort

	r.processPacket(client, now)
	key := nativeDPIDetectionFlowKey(client)
	state := r.flowStates[key]
	if state == nil || state.packets != 1 || state.detectionGiveup {
		t.Fatalf("first packet lifecycle state=%#v, want one inspected packet and pending detection", state)
	}
	// The reverse direction consumes the second packet from the same nDPI
	// flow budget and triggers give-up when no dissector has matched.
	r.processPacket(server, now.Add(time.Millisecond))
	state = r.flowStates[key]
	if state == nil || state.packets != 2 || !state.detectionGiveup || state.detectionComplete || state.giveupReason != "max_detection_packets" {
		t.Fatalf("max-packet give-up state=%#v, want terminal unknown after two packets", state)
	}
	validWireGuard := client
	validWireGuard.payload = make([]byte, 148)
	validWireGuard.payload[0] = 1
	r.processPacket(validWireGuard, now.Add(2*time.Millisecond))
	if len(r.entries) != 0 {
		t.Fatalf("flow classified after nDPI packet-budget give-up: %#v", r.entries)
	}
	if state.packets != 2 {
		t.Fatalf("terminal flow continued DPI processing: packet count=%d, want 2", state.packets)
	}
}

func TestNativeDPIDetectionCompletesOnLastBudgetedPacket(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := newNativeDPIReaderForCapture(captureConfig{Apps: true, NativeDPIMaxPackets: 2}, 1)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 50000, dstPort: 51820, payload: []byte{0xff},
	}
	r.processPacket(packet, now)
	packet.payload = make([]byte, 148)
	packet.payload[0] = 1
	r.processPacket(packet, now.Add(time.Millisecond))
	key := nativeDPIDetectionFlowKey(packet)
	state := r.flowStates[key]
	if state == nil || state.packets != 2 || !state.detectionComplete || state.detectionGiveup || state.application != "WireGuard" {
		t.Fatalf("detection on final allowed packet state=%#v, want complete WireGuard detection", state)
	}
	if len(r.entries) != 1 {
		t.Fatalf("valid application was not published on final packet: %#v", r.entries)
	}
}

func TestNativeDPIDetectionFlowStateExpiresAndMalformedBudgetFailsClosed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 53000, dstPort: 53001, payload: []byte{0xff},
	}
	r.processPacket(packet, now)
	if len(r.flowStates) != 1 {
		t.Fatalf("flow lifecycle entries=%d, want 1", len(r.flowStates))
	}
	r.clean(now.Add(nativeDPIStateTTL + time.Second))
	if len(r.flowStates) != 0 {
		t.Fatalf("stale nDPI flow states survived TTL cleanup: %#v", r.flowStates)
	}

	invalid := newNativeDPIReaderForCapture(captureConfig{Apps: true, NativeDPIMaxPackets: -1}, 1)
	if invalid.detectionBudgetErr == "" {
		t.Fatal("invalid max_detection_pkts configuration was not recorded")
	}
	validWireGuard := packet
	validWireGuard.payload = make([]byte, 148)
	validWireGuard.payload[0] = 1
	invalid.processPacket(validWireGuard, now)
	if len(invalid.entries) != 0 {
		t.Fatalf("invalid packet budget did not fail closed: %#v", invalid.entries)
	}
}

func TestNativeDPIIdentifiesNetifyNonTCPUDPProtocolFamily(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	src := netip.MustParseAddr("192.0.2.30")
	dst := netip.MustParseAddr("198.51.100.40")
	tests := []struct {
		name       string
		protocol   uint8
		app        string
		netifyID   uint16
		detectorID uint16
	}{
		{"ESP", ipProtoESP, "IPSEC", 79, 79},
		{"AH", ipProtoAH, "IPSEC", 79, 79},
		{"GRE", ipProtoGRE, "GRE", 80, 80},
		{"ICMP", ipProtoICMP, "ICMP", 81, 81},
		{"IGMP", ipProtoIGMP, "IGMP", 82, 82},
		{"EGP", ipProtoEGP, "EGP", 83, 83},
		{"SCTP", ipProtoSCTP, "SCTP", 84, 84},
		{"OSPF", ipProtoOSPF, "OSPF", 85, 85},
		{"IP-in-IP", ipProtoIPIP, "IPinIP", 86, 86},
		{"ICMPv6", ipProtoICMPv6, "ICMPv6", 102, 102},
		{"PGM", ipProtoPGM, "PGM", 298, 296},
		{"PIM", ipProtoPIM, "PIM", 299, 297},
		{"VRRP", ipProtoVRRP, "VRRP", 73, 73},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newNativeDPIReader("")
			packet := networkPacket{src: src, dst: dst, protocol: tc.protocol, payload: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
			if tc.protocol == ipProtoSCTP {
				packet.srcPort, packet.dstPort = 5000, 5001
			}
			if !r.processPacket(packet, now) {
				t.Fatal("processPacket did not accept IP-protocol detection")
			}
			forward := tupleKey(protocolName(tc.protocol), src.String(), dst.String(), int(packet.srcPort), int(packet.dstPort))
			reverse := tupleKey(protocolName(tc.protocol), dst.String(), src.String(), int(packet.dstPort), int(packet.srcPort))
			for _, key := range []string{forward, reverse} {
				entry, ok := r.entries[key]
				if !ok || entry.App != tc.app || entry.ProtocolID != tc.netifyID || entry.MasterID != tc.netifyID {
					t.Fatalf("dpi.map entry %q=%#v present=%v; want app=%s Netify ID/master=%d", key, entry, ok, tc.app, tc.netifyID)
				}
			}
			if len(r.flowStates) != 0 {
				t.Fatalf("IP-level protocol allocated TCP/UDP flow state: %d states", len(r.flowStates))
			}
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("detector mapping=%#v known=%v; want detector ID %d", info, ok, tc.detectorID)
			}
		})
	}
}
