package traffic

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestNetifyProtocolRegistryCarriesApplicationAndMasterIDs(t *testing.T) {
	cases := []struct {
		app      string
		id       uint16
		masterID uint16
		name     string
		master   string
	}{
		{"HTTP", 7, 7, "HTTP", "HTTP"},
		{"HTTP/2", 326, 326, "HTTP/2", "HTTP/2"},
		{"WebSocket", 286, 7, "WEBSOCKET", "HTTP"},
		{"Sonos", 426, 426, "SONOS", "SONOS"},
		{"DingTalk", 427, 427, "DINGTALK", "DINGTALK"},
		{"Paltalk", 428, 428, "PALTALK", "PALTALK"},
		{"MNDP", 429, 429, "MNDP", "MNDP"},
		{"XMPP", 67, 67, "XMPP", "XMPP"},
		{"RPC", 127, 127, "RPC", "RPC"},
		{"Kerberos", 111, 111, "KERBEROS", "KERBEROS"},
		{"HTTPS", 196, 91, "HTTPS", "TLS"},
		{"DOT", 260, 91, "DOT", "TLS"},
		{"SMTPS", 29, 91, "MAIL_SMTPS", "TLS"},
		{"IMAPS", 51, 91, "MAIL_IMAPS", "TLS"},
		{"MQTTS", 258, 91, "MQTTS", "TLS"},
		{"mDNS", 8, 5, "MDNS", "DNS"},
		{"NETBIOS", 10, 10, "NETBIOS", "NETBIOS"},
		{"SMBV1", 16, 10, "SMBV1", "NETBIOS"},
		{"SMBV23", 41, 10, "SMBV23", "NETBIOS"},
		{"LLMNR", 154, 5, "LLMNR", "DNS"},
		{"Redis", 182, 182, "REDIS", "REDIS"},
		{"RSH", 293, 293, "RSH", "RSH"},
		{"TELNET", 77, 77, "TELNET", "TELNET"},
		{"WireGuard", 206, 206, "WIREGUARD", "WIREGUARD"},
	}
	for _, tc := range cases {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.id || uint16(info.MasterID) != tc.masterID || info.Name != tc.name || info.Master != tc.master {
				t.Fatalf("Netify protocol mapping = %#v, known=%v; want id=%d master=%d name=%q masterName=%q", info, ok, tc.id, tc.masterID, tc.name, tc.master)
			}
		})
	}
	if _, ok := netifyProtocolForApp("not-a-protocol"); ok {
		t.Fatal("unknown application acquired a fabricated Netify protocol ID")
	}
}

func TestNetifyTLSServicePortRemappingRequiresValidatedClientHello(t *testing.T) {
	cases := []struct {
		port uint16
		app  string
	}{
		{53, "DOT"}, {443, "HTTPS"}, {465, "SMTPS"}, {563, "NNTPS"},
		{585, "IMAPS"}, {587, "SMTPS"}, {853, "DOT"}, {989, "FTPS_DATA"},
		{990, "FTPS"}, {993, "IMAPS"}, {995, "POPS"}, {1883, "MQTTS"},
		{5061, "SIPS"}, {6514, "SYSLOGS"}, {6697, "IRCS"}, {8883, "MQTTS"},
	}
	for _, tc := range cases {
		t.Run(tc.app+"-"+strconv.Itoa(int(tc.port)), func(t *testing.T) {
			r := newNativeDPIReader("")
			record, _ := makeFingerprintClientHello(0x0303, []uint16{0x1301}, []testTLSExtension{{typ: 16, value: tlsALPNExtension("h2")}})
			packet := networkPacket{
				src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
				protocol: ipProtoTCP, srcPort: 50000, dstPort: tc.port, seq: 100, payload: record,
			}
			if got := r.detectTCP(packet, time.Unix(1_800_000_000, 0)); got != tc.app {
				t.Fatalf("TLS service on port %d classified as %q, want %q", tc.port, got, tc.app)
			}
		})
	}

	// Netify's nDPI adapter refines TLS after the server-selected ALPN arrives.
	// The selected ALPN has priority over the port fallback; offered ALPNs are
	// not passed to this function during the initial ClientHello detection.
	if got := netifyTLSApplication(443, "dot"); got != "DOH" {
		t.Fatalf("server-selected dot ALPN = %q, want DOH", got)
	}
	if got := netifyTLSApplication(8443, "dot"); got != "DOH" {
		t.Fatalf("server-selected dot ALPN on an unmapped port = %q, want DOH", got)
	}
	if got := netifyTLSApplication(8443, "h2"); got != "HTTPS" {
		t.Fatalf("server-selected h2 ALPN = %q, want HTTPS", got)
	}
	if got := netifyTLSApplication(8443, "unknown-protocol"); got != "TLS" {
		t.Fatalf("unknown ALPN on an unmapped port = %q, want generic TLS", got)
	}
}

func TestNativeDPIReassemblesTLSClientHelloAcrossTCPAndTLSRecords(t *testing.T) {
	r := newNativeDPIReader("")
	record, handshake := makeFingerprintClientHello(0x0303, []uint16{0x1301, 0x1302}, []testTLSExtension{
		{typ: 0, value: tlsSNIExtension("db.example.test")},
		{typ: 16, value: tlsALPNExtension("h2")},
	})
	// Split the ClientHello handshake itself over two TLS records, in addition
	// to splitting the resulting byte stream over two TCP segments.
	cut := 13
	firstHandshake := handshake[:cut]
	secondHandshake := handshake[cut:]
	stream := make([]byte, 5, 5+len(firstHandshake)+5+len(secondHandshake))
	stream[0], stream[1], stream[2] = 22, 3, 1
	binary.BigEndian.PutUint16(stream[3:5], uint16(len(firstHandshake)))
	stream = append(stream, firstHandshake...)
	secondHeader := []byte{22, 3, 1, byte(len(secondHandshake) >> 8), byte(len(secondHandshake))}
	stream = append(stream, secondHeader...)
	stream = append(stream, secondHandshake...)
	if len(record) == 0 || len(stream) <= 5 {
		t.Fatal("test TLS ClientHello fixture was not constructed")
	}
	if _, ok := parseTLSClientHelloStream(stream); !ok {
		t.Fatal("TLS ClientHello fragmented across records was not reconstructed")
	}

	now := time.Unix(1_800_000_000, 0)
	base := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 50000, dstPort: 443, seq: 900,
	}
	first := base
	first.payload = stream[:len(stream)/2]
	if got := r.detectTCP(first, now); got != "" {
		t.Fatalf("incomplete TCP/TLS fragment was classified as %q", got)
	}
	second := base
	second.seq += uint32(len(first.payload))
	second.payload = stream[len(first.payload):]
	if got := r.detectTCP(second, now.Add(time.Millisecond)); got != "HTTPS" {
		t.Fatalf("reassembled ClientHello classified as %q, want HTTPS", got)
	}
	key := tupleKey("tcp", base.src.String(), base.dst.String(), int(base.srcPort), int(base.dstPort))
	r.record(key, "HTTPS", now)
	entry := r.entries[key]
	if entry.ProtocolID != uint16(netifyProtoHTTPS) || entry.MasterID != uint16(netifyProtoTLS) {
		t.Fatalf("Netify nDPI protocol pair = %d/%d, want HTTPS/TLS = %d/%d", entry.ProtocolID, entry.MasterID, netifyProtoHTTPS, netifyProtoTLS)
	}
}

func TestNativeDPIMapPersistsNetifyProtocolPairAndReadsLegacyRows(t *testing.T) {
	now := int64(1_800_000_000)
	row := "tcp|192.0.2.1|198.51.100.2|51000|443\tHTTPS\t196\t91\t1800000090"
	key, entry, ok := parseNativeDPIMapLine(row, now)
	if !ok || key == "" || entry.App != "HTTPS" || entry.ProtocolID != 196 || entry.MasterID != 91 {
		t.Fatalf("extended Netify DPI row parsed as key=%q entry=%#v ok=%v", key, entry, ok)
	}
	legacy := "udp|192.0.2.1|198.51.100.2|50000|51820\tWireGuard\t1800000090"
	if _, entry, ok := parseNativeDPIMapLine(legacy, now); !ok || entry.App != "WireGuard" || entry.ProtocolID != 0 {
		t.Fatalf("legacy three-column DPI row no longer reads: %#v ok=%v", entry, ok)
	}
	for _, malformed := range []string{
		"tcp|192.0.2.1|198.51.100.2|51000|443\tHTTPS\t91\t196\t1800000090", // wrong master
		"tcp|192.0.2.1|198.51.100.2|51000|443\tHTTPS\t196\tnope\t1800000090",
		"tcp|192.0.2.1|198.51.100.2|51000|443\tHTTPS\t196\t91\tbad",
	} {
		if _, _, ok := parseNativeDPIMapLine(malformed, now); ok {
			t.Fatalf("malformed Netify protocol metadata accepted: %q", malformed)
		}
	}

	// The aggregator must retain the app/master pair after reading the map;
	// it is not merely decoration written by the capture process.
	dir := t.TempDir()
	mapPath := filepath.Join(dir, nativeDPIMapFile)
	if err := os.WriteFile(mapPath, []byte(row+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{Apps: true, OutputDir: dir, NativeDPIMap: mapPath, Interval: time.Second})
	a.loadNativeDPIMapAtEpoch(now)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 src=192.0.2.1 dst=198.51.100.2 sport=51000 dport=443 packets=10 bytes=1000 src=198.51.100.2 dst=192.0.2.1 sport=443 dport=51000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	loadedEntry, loadedOK := a.lookupFlowNativeDPIEntry(flow, now)
	if !loadedOK || loadedEntry.App != "HTTPS" || loadedEntry.ProtocolID != 196 || loadedEntry.MasterID != 91 {
		t.Fatalf("aggregator lost Netify app/master IDs: entry=%#v ok=%v", loadedEntry, loadedOK)
	}
}

func TestFlowRowSerializesTrafficChartFieldsOnly(t *testing.T) {
	row := FlowRow{
		Dev: "router", IP: "192.0.2.10", App: "HTTPS", Host: "example.com",
		Dst: "198.51.100.2", DestAlert: 1, Port: "443", Proto: "tcp",
		InBPS: 1200, OutBPS: 300, Bytes: 9000,
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"dev": "router", "ip": "192.0.2.10", "app": "HTTPS", "host": "example.com",
		"dst": "198.51.100.2", "dest_alert": float64(1), "port": "443", "proto": "tcp",
		"in_bps": float64(1200), "out_bps": float64(300), "bytes": float64(9000),
	} {
		if got[key] != want {
			t.Fatalf("FlowRow JSON %s=%v, want %v (%s)", key, got[key], want, encoded)
		}
	}
	for _, key := range []string{
		"category", "dpi_protocol", "dpi_protocol_id", "dpi_master_protocol", "dpi_master_protocol_id",
		"ssh_hassh_client", "kerberos_domain", "fastcgi_url", "munin_hostname", "collectd_hostname", "gtp",
	} {
		if _, ok := got[key]; ok {
			t.Fatalf("TrafficChart FlowRow unexpectedly carries Netify/DPI metadata %q: %s", key, encoded)
		}
	}
}

func TestFlowNativeDPIMetadataIsOnlyPublishedForNativeDPILabels(t *testing.T) {
	a := NewAggregator(Config{Apps: true, Interval: time.Second})
	key := "native-flow"
	a.L().flows[key] = &flowState{
		app: "HTTPS", appSrc: "native-dpi",
		nativeDPIProtocolID:       uint16(netifyProtoHTTPS),
		nativeDPIMasterProtocolID: uint16(netifyProtoTLS),
	}
	dpi := a.flowNativeDPIFields(key)
	if dpi.Protocol != "HTTPS" || dpi.ProtocolID != uint16(netifyProtoHTTPS) ||
		dpi.MasterProtocol != "TLS" || dpi.MasterID != uint16(netifyProtoTLS) {
		t.Fatalf("HTTPS metadata=%#v, want HTTPS/196 with TLS/91 master", dpi)
	}
	a.L().flows[key].appSrc = "netify"
	if got := a.flowNativeDPIFields(key); got.Protocol != "" || got.ProtocolID != 0 || got.MasterProtocol != "" || got.MasterID != 0 {
		t.Fatalf("native DPI metadata leaked into Netify-owned label: %#v", got)
	}
}

func TestNetifyProtocolPolicyMatchesNDPIBitmaskSemantics(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		app  string
		want bool
	}{
		{"default all", "", "Redis", true},
		{"all excluded", "ALL=exclude", "Redis", false},
		{"individual included", "ALL=exclude,HTTP=include", "HTTP", true},
		{"individual excluded", "ALL=include,Redis=exclude", "Redis", false},
		{"TLS detector exclusion blocks HTTPS port remap", "ALL=include,TLS=exclude", "HTTPS", false},
		{"HTTPS is not an independent nDPI detector selector", "ALL=exclude,TLS=exclude,HTTPS=include", "HTTPS", false},
		{"numeric TLS Netify ID selects TLS detector", "ALL=exclude,91=include", "HTTPS", true},
		{"numeric HTTPS child ID has no independent detector bit", "ALL=exclude,196=include", "HTTPS", false},
		{"DNS exclusion does not implicitly exclude mDNS", "ALL=include,DNS=exclude", "mDNS", true},
		{"mDNS detector can be individually enabled", "ALL=exclude,MDNS=include", "mDNS", true},
		{"numeric mDNS Netify ID selects mDNS detector", "ALL=exclude,8=include", "mDNS", true},
		{"LLMNR has its own detector bit", "ALL=include,DNS=exclude", "LLMNR", true},
		{"numeric Redis Netify ID selects Redis detector", "ALL=exclude,182=include", "Redis", true},
		{"RSH selector enables the nDPI RSH detector", "ALL=exclude,RSH=include", "RSH", true},
		{"numeric RSH Netify ID enables the nDPI RSH detector", "ALL=exclude,293=include", "RSH", true},
		{"Telnet selector enables the nDPI Telnet detector", "ALL=exclude,TELNET=include", "TELNET", true},
		{"numeric Telnet Netify ID enables the nDPI Telnet detector", "ALL=exclude,77=include", "TELNET", true},
		{"DOH is an ALPN adapter label without a reverse nDPI detector ID", "ALL=exclude,DOH=include", "DOH", false},
		{"DOQ maps to the shared nDPI DOH_DOT detector bit", "ALL=exclude,DOQ=include", "DOQ", true},
		{"SMB family enables SMBV1 and SMBV23", "ALL=exclude,SMB=include", "SMBV1", true},
		{"SMB family enables SMBV23", "ALL=exclude,SMB=include", "SMBV23", true},
		{"SMBV1 can be excluded separately", "ALL=include,SMBV1=exclude", "SMBV1", false},
		{"SMBV23 is separate from SMBV1", "ALL=include,SMBV1=exclude", "SMBV23", true},
		{"hex selector uses strtoul base zero", "ALL=exclude,0x5=include", "DNS", true},
		{"octal selector uses strtoul base zero", "ALL=exclude,010=include", "mDNS", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := parseNetifyProtocolPolicy(tc.raw)
			if err != nil {
				t.Fatalf("parse policy: %v", err)
			}
			if got := policy.Allows(tc.app); got != tc.want {
				t.Fatalf("policy %q allows %s=%v, want %v", tc.raw, tc.app, got, tc.want)
			}
		})
	}
}

func TestNetifyProtocolPolicyIgnoresUnknownTagsAndRejectsMalformedDirectives(t *testing.T) {
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,NOT_A_NETIFY_PROTOCOL=include,WireGuard=include")
	if err != nil {
		t.Fatalf("unknown protocol tag should be ignored like Netify's adapter: %v", err)
	}
	if !policy.Allows("WireGuard") || policy.Allows("Redis") {
		t.Fatalf("unexpected protocol policy result: wireguard=%v redis=%v", policy.Allows("WireGuard"), policy.Allows("Redis"))
	}
	if policy, err = parseNetifyProtocolPolicy("ALL=include,Instagram=include"); err != nil {
		t.Fatal(err)
	}
	if policy.Allows("Instagram") {
		t.Fatal("an nDPI protocol without a Go dissector must remain unavailable even when ALL=include")
	}
	for _, raw := range []string{"ALL=maybe", "HTTP", "=include", "HTTP="} {
		if _, err := parseNetifyProtocolPolicy(raw); err == nil {
			t.Errorf("malformed policy %q was accepted", raw)
		}
	}
}

func TestNativeDPIReaderAppliesConfiguredNetifyProtocolPolicy(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := newNativeDPIReaderForCapture(captureConfig{
		Apps: true, NativeDPIProtocols: "ALL=exclude,WireGuard=include",
	}, 1)
	payload := make([]byte, 148)
	payload[0] = 1
	wg := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 50000, dstPort: 51820, payload: payload,
	}
	r.processPacket(wg, now)
	if len(r.entries) != 1 {
		t.Fatalf("explicitly included WireGuard entry count=%d, want 1", len(r.entries))
	}

	dns := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("224.0.0.251"),
		protocol: ipProtoUDP, srcPort: 53000, dstPort: 5353,
		payload: testDNSQuery(1, "example.test", 1),
	}
	r.processPacket(dns, now)
	if len(r.entries) != 1 {
		t.Fatalf("excluded DNS entry was written; count=%d", len(r.entries))
	}
}

func TestNativeDPIReaderFailsClosedOnMalformedProtocolPolicy(t *testing.T) {
	r := newNativeDPIReaderForCapture(captureConfig{Apps: true, NativeDPIProtocols: "ALL=perhaps"}, 1)
	if r.protocolPolicyErr == "" {
		t.Fatal("malformed policy error was not retained for logging")
	}
	payload := make([]byte, 148)
	payload[0] = 1
	r.processPacket(networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 50000, dstPort: 51820, payload: payload,
	}, time.Unix(1_800_000_000, 0))
	if len(r.entries) != 0 {
		t.Fatalf("malformed protocol policy did not fail closed: %#v", r.entries)
	}
}

func TestNetifyDOHAndDOQKeepNetifyAndNDPIIDNamespacesSeparate(t *testing.T) {
	doh, ok := netifyProtocolForApp("DOH")
	if !ok || doh.ID != netifyProtoDOH || doh.MasterID != netifyProtoDOH || doh.DetectorID != 0 {
		t.Fatalf("Netify DOH ALPN result has fabricated detector mapping: %#v known=%v", doh, ok)
	}
	doq, ok := netifyProtocolForApp("DOQ")
	if !ok || doq.ID != netifyProtoDOQ || doq.MasterID != netifyProtoDOQ || doq.DetectorID != ndpiProtoDOHDOT {
		t.Fatalf("Netify DOQ result did not map to the shared nDPI DOH_DOT detector: %#v known=%v", doq, ok)
	}
	if got := netifyDetectorByProtocolID[netifyProtoDOQ]; got != ndpiProtoDOHDOT {
		t.Fatalf("Netify DOQ reverse detector ID=%d, want nDPI DOH_DOT=%d", got, ndpiProtoDOHDOT)
	}
	if _, ok := netifyDetectorByProtocolID[netifyProtoDOH]; ok {
		t.Fatal("Netify DOH should not gain a reverse nDPI detector mapping absent from the 4.5.13 adapter")
	}
	if got := netifyDetectorByProtocolID[netifyProtoRSH]; got != ndpiProtoRSH {
		t.Fatalf("Netify RSH reverse detector ID=%d, want nDPI RSH=%d", got, ndpiProtoRSH)
	}
	xmpp, ok := netifyProtocolForApp("XMPP")
	if !ok || xmpp.ID != 67 || xmpp.MasterID != 67 || xmpp.DetectorID != 67 {
		t.Fatalf("Netify XMPP mapping=%#v, known=%v", xmpp, ok)
	}
	rpc, ok := netifyProtocolForApp("RPC")
	if !ok || rpc.ID != 127 || rpc.MasterID != 127 || rpc.DetectorID != 370 {
		t.Fatalf("Netify RPC mapping=%#v, known=%v", rpc, ok)
	}
	if got := netifyDetectorByProtocolID[netifyProtoXMPP]; got != ndpiProtoXMPP {
		t.Fatalf("Netify XMPP reverse detector ID=%d, want nDPI Jabber=%d", got, ndpiProtoXMPP)
	}
	if got := netifyDetectorByProtocolID[netifyProtoRPC]; got != ndpiProtoDCERPC {
		t.Fatalf("Netify RPC reverse detector ID=%d, want nDPI DCERPC=%d", got, ndpiProtoDCERPC)
	}
	http2, ok := netifyProtocolForApp("HTTP/2")
	if !ok || http2.ID != 326 || http2.MasterID != 326 || http2.DetectorID != 349 {
		t.Fatalf("HTTP/2 Netify/nDPI mapping=%#v present=%v; want Netify=326 nDPI=349", http2, ok)
	}
	if got := netifyDetectorByProtocolID[netifyProtoHTTP2]; got != ndpiProtoHTTP2 {
		t.Fatalf("Netify HTTP/2 reverse detector ID=%d, want nDPI HTTP2=%d", got, ndpiProtoHTTP2)
	}
	http2Policy, err := parseNetifyProtocolPolicy("ALL=exclude,HTTP/2=include")
	if err != nil || !http2Policy.Allows("HTTP/2") || http2Policy.Allows("HTTP") {
		t.Fatalf("HTTP/2 selector did not map to its dedicated detector bit: allows H2=%v HTTP=%v err=%v", http2Policy.Allows("HTTP/2"), http2Policy.Allows("HTTP"), err)
	}
	policy, err := parseNetifyProtocolPolicy("XMPP=exclude,RPC=exclude")
	if err != nil {
		t.Fatalf("parse Netify policy for XMPP/RPC: %v", err)
	}
	if policy.Allows("XMPP") || policy.Allows("RPC") {
		t.Fatal("XMPP/RPC selectors were not applied to their nDPI detector IDs")
	}
}

func TestNetifyNonTCPUDPProtocolIDsAndFilterSelectors(t *testing.T) {
	cases := []struct {
		app        string
		id         netifyProtocolID
		detectorID ndpiProtocolID
	}{
		{"IPSEC", 79, 79},
		{"GRE", 80, 80},
		{"ICMP", 81, 81},
		{"IGMP", 82, 82},
		{"EGP", 83, 83},
		{"SCTP", 84, 84},
		{"OSPF", 85, 85},
		{"IPinIP", 86, 86},
		{"ICMPv6", 102, 102},
		{"PGM", 298, 296},
		{"PIM", 299, 297},
		{"VRRP", 73, 73},
	}
	for _, tc := range cases {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || info.ID != tc.id || info.MasterID != tc.id || info.DetectorID != tc.detectorID {
				t.Fatalf("protocol info=%#v known=%v; want Netify ID/master=%d nDPI detector=%d", info, ok, tc.id, tc.detectorID)
			}
			if detector, ok := netifyDetectorByProtocolID[tc.id]; !ok || detector != tc.detectorID {
				t.Fatalf("reverse detector mapping for Netify ID %d = %d known=%v; want %d", tc.id, detector, ok, tc.detectorID)
			}
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + tc.app + "=include")
			if err != nil {
				t.Fatalf("parse filter for %s: %v", tc.app, err)
			}
			if !policy.Allows(tc.app) {
				t.Fatalf("explicit include did not enable %s", tc.app)
			}
			policy, err = parseNetifyProtocolPolicy(tc.app + "=exclude")
			if err != nil {
				t.Fatalf("parse exclusion for %s: %v", tc.app, err)
			}
			if policy.Allows(tc.app) {
				t.Fatalf("explicit exclude did not disable %s", tc.app)
			}
		})
	}
	for _, tc := range []struct {
		selector string
		app      string
	}{
		{"81", "ICMP"},
		{"102", "ICMPv6"},
		{"298", "PGM"},
		{"299", "PIM"},
	} {
		policy, err := parseNetifyProtocolPolicy("ALL=exclude," + tc.selector + "=include")
		if err != nil || !policy.Allows(tc.app) {
			t.Fatalf("numeric selector %s policy=%#v err=%v did not enable %s", tc.selector, policy, err, tc.app)
		}
	}
}

func TestNetifyProtocolSelectorLookupKeepsCatalogAliases(t *testing.T) {
	cases := []struct {
		selector string
		want     netifyProtocolID
	}{
		{"X-WINDOWS DISPLAY", netifyProtoXDMCP},
		{"X-WINDOWS-DISPLAY", netifyProtoXDMCP},
		{"TURN", netifyProtoSTUN},
		{"STUN", netifyProtoSTUN},
		{"HTTP/2", netifyProtoHTTP2},
		{"websocket", netifyProtoWebSocket},
	}
	for _, tc := range cases {
		got, ok := netifyProtocolSelectorID(tc.selector)
		if !ok || got != tc.want {
			t.Errorf("selector %q = %d, known=%t; want %d", tc.selector, got, ok, tc.want)
		}
	}
	if got, ok := netifyProtocolSelectorID("not-a-protocol"); ok {
		t.Fatalf("unknown selector resolved to protocol ID %d", got)
	}
}
