package traffic

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDPIEngineRegistryRunsNativeClassifierAndTLSMetadataIndependently(t *testing.T) {
	dir := t.TempDir()
	native := newNativeDPIReader(dir)
	sni := newSNIReader(dir, time.Hour)
	registry := newDPIEngineRegistry()
	if err := registry.Register(native); err != nil {
		t.Fatal(err)
	}
	metadata := newSNIMetadataEngine(sni, nil, nil)
	if err := registry.Register(metadata); err != nil {
		t.Fatal(err)
	}
	native.quicMetadata = sni
	sni.shareNativeDPI = true
	if got := registry.engines[0].Name(); got != metadata.Name() {
		t.Fatalf("authenticated TLS/QUIC metadata provider must run first = %q, want %q", got, metadata.Name())
	}

	now := time.Unix(1_800_000_000, 0)
	raw := makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 443, 100, makeClientHelloSNI("engine.example.test"))
	packet, ok := parseNetworkPacket(raw)
	if !ok {
		t.Fatal("TLS packet fixture failed to decode")
	}
	if !registry.ProcessPacket(packet, raw, now) {
		t.Fatal("no DPI engine accepted a valid TLS ClientHello")
	}

	flowKey := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	if got := native.entries[flowKey].App; got != "HTTPS" {
		t.Fatalf("native classifier label=%q, want HTTPS", got)
	}
	sniKey := sniKey{client: packet.src.String(), server: packet.dst.String(), sport: packet.srcPort, dport: packet.dstPort}
	if got := sni.entries[sniKey].host; got != "engine.example.test" {
		t.Fatalf("TLS metadata engine SNI=%q, want engine.example.test", got)
	}
	if native.flowStates[nativeDPIDetectionFlowKey(packet)] == nil {
		t.Fatal("native detector flow state was not retained")
	}
	if len(native.tcpStreams) != 0 || len(sni.streams) != 0 {
		t.Fatalf("TLS ClientHello was reassembled twice or retained after dispatch: native=%d sni=%d", len(native.tcpStreams), len(sni.streams))
	}
	if sni.tlsFingerprints[sniKey].Fingerprint.JA3 == "" {
		t.Fatal("TLS metadata engine did not generate JA3 fingerprint")
	}

	if err := registry.Flush(now.Add(3*time.Second), true); err != nil {
		t.Fatalf("flush all engines: %v", err)
	}
	for _, name := range []string{nativeDPIMapFile, "sni.map", "tlsfp.map"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("engine output %s not flushed: %v", name, err)
		}
	}
}

func TestSNIMetadataEnginePublishesFirstDetectedNameImmediately(t *testing.T) {
	dir := t.TempDir()
	reader := newSNIReader(dir, time.Hour)
	engine := newSNIMetadataEngine(reader, nil, nil)
	now := time.Unix(1_800_000_000, 0)
	raw := makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 443, 100, makeClientHelloSNI("first-flow.example.test"))
	packet, ok := parseNetworkPacket(raw)
	if !ok {
		t.Fatal("TLS packet fixture failed to decode")
	}
	if !engine.ProcessPacket(packet, raw, now) {
		t.Fatal("valid TLS ClientHello was not accepted")
	}
	data, err := os.ReadFile(filepath.Join(dir, "sni.map"))
	if err != nil {
		t.Fatalf("first SNI observation was not published immediately: %v", err)
	}
	if !strings.Contains(string(data), "first-flow.example.test") {
		t.Fatalf("first SNI map does not contain detected name: %q", data)
	}
}

func TestCaptureSNIListMatchesNumericTLSPortSet(t *testing.T) {
	listed := make(map[uint16]bool, len(captureSNIList))
	for _, raw := range captureSNIList {
		port, err := strconv.ParseUint(raw, 10, 16)
		if err != nil {
			t.Fatalf("invalid capture SNI port %q: %v", raw, err)
		}
		listed[uint16(port)] = true
		if !captureSNIDestinationPort(uint16(port)) {
			t.Errorf("capture SNI port %d is missing from numeric TLS port set", port)
		}
	}
	for port := range tlsServerPorts {
		if !listed[port] {
			t.Errorf("numeric TLS port %d is absent from capture SNI list", port)
		}
	}
}

func TestSNIMetadataEngineRejectsFragmentedOrUnmatchedResponsePackets(t *testing.T) {
	reader := newSNIReader(t.TempDir(), time.Hour)
	engine := newSNIMetadataEngine(reader, nil, nil)
	now := time.Unix(1_800_000_001, 0)
	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}})
	raw := makeIPv4TCP("198.51.100.20", "192.0.2.10", 443, 52000, 900, serverHello)
	packet, ok := parseNetworkPacket(raw)
	if !ok {
		t.Fatal("ServerHello fixture failed to decode")
	}
	if engine.ProcessPacket(packet, raw, now) {
		t.Fatal("unsolicited ServerHello was accepted without a captured ClientHello")
	}
	if len(reader.serverStreams) != 0 || len(reader.tlsFingerprints) != 0 {
		t.Fatalf("unsolicited response created metadata state: streams=%d fingerprints=%d", len(reader.serverStreams), len(reader.tlsFingerprints))
	}

	// A matching flow is still rejected when the legacy SNI input filter says
	// the raw IP packet is fragmented. DNS and DPI have separate fragment paths.
	clientHello := makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 443, 100, makeClientHelloSNI("fragment.example.test"))
	clientPacket, ok := parseNetworkPacket(clientHello)
	if !ok {
		t.Fatal("ClientHello fixture failed to decode")
	}
	engine.ProcessPacket(clientPacket, clientHello, now)
	fragmented := append([]byte(nil), raw...)
	fragmented[6] = 0x20 // IPv4 MF bit.
	// The raw frame is a fragment; the already decoded packet argument stands
	// in for the transport view the surrounding fragment-reassembly layer may
	// have produced for other consumers.
	if engine.ProcessPacket(packet, fragmented, now.Add(time.Millisecond)) {
		t.Fatal("fragmented ServerHello was accepted by the TLS metadata engine")
	}
}

func TestDPIEngineRegistryFeedsValidatedQUICInitialToNativeClassifier(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	sni := newSNIReader(t.TempDir(), time.Hour)
	native := newNativeDPIReaderForCapture(captureConfig{
		Apps: true, NativeDPIProtocols: "ALL=exclude,QUIC=include",
	}, 1)
	native.quicMetadata = sni
	registry := newDPIEngineRegistry()
	metadata := newSNIMetadataEngine(sni, nil, nil)
	if err := registry.Register(native); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(metadata); err != nil {
		t.Fatal(err)
	}
	if registry.engines[0].Name() != metadata.Name() {
		t.Fatalf("QUIC metadata provider order begins with %q, want %q", registry.engines[0].Name(), metadata.Name())
	}

	client := netip.MustParseAddr("192.0.2.31")
	server := netip.MustParseAddr("198.51.100.31")
	originalDCID := []byte("quic-original-dcid")
	clientSCID := []byte("quic-client-scid")
	clientHello := makeClientHelloSNI("quic-engine.example.test")
	initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, clientHello[5:], false)
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52001, dstPort: 443, payload: initial,
	}
	if !registry.ProcessPacket(packet, nil, now) {
		t.Fatal("no engine accepted the authenticated QUIC Initial")
	}
	if !sni.hasValidatedQUICClientHello(packet, now) {
		t.Fatal("metadata engine did not retain validated QUIC ClientHello state")
	}
	forward := tupleKey("udp", client.String(), server.String(), 52001, 443)
	reverse := tupleKey("udp", server.String(), client.String(), 443, 52001)
	entry, ok := native.entries[forward]
	if !ok || entry.App != "QUIC" || entry.ProtocolID != uint16(netifyProtoQUIC) || entry.MasterID != uint16(netifyProtoQUIC) {
		t.Fatalf("native QUIC classification = %#v present=%v, want QUIC/188", entry, ok)
	}

	// A matching authenticated server Initial retains the bidirectional QUIC
	// label even after the TLS metadata parser releases its Initial buffers.
	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, nil)
	serverInitial := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, []byte("quic-server-scid"), 0, 0, serverHello[5:])
	serverPacket := networkPacket{
		src: server, dst: client, protocol: ipProtoUDP,
		srcPort: 443, dstPort: 52001, payload: serverInitial,
	}
	registry.ProcessPacket(serverPacket, nil, now.Add(time.Millisecond))
	if got := native.entries[reverse].App; got != "QUIC" {
		t.Fatalf("reverse QUIC tuple label=%q, want QUIC", got)
	}
}

func TestDPIEngineRegistryDoesNotClassifyUnauthenticatedQUICInitial(t *testing.T) {
	sni := newSNIReader(t.TempDir(), time.Hour)
	native := newNativeDPIReader("")
	native.quicMetadata = sni
	registry := newDPIEngineRegistry()
	if err := registry.Register(native); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(newSNIMetadataEngine(sni, nil, nil)); err != nil {
		t.Fatal(err)
	}
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.32"), dst: netip.MustParseAddr("198.51.100.32"),
		protocol: ipProtoUDP, srcPort: 53000, dstPort: 443,
		payload: []byte{0xc0, 0, 0, 0, 1, 0, 0},
	}
	now := time.Unix(1_800_000_101, 0)
	registry.ProcessPacket(packet, nil, now)
	if len(native.entries) != 0 {
		t.Fatalf("unauthenticated QUIC-looking UDP packet was classified: %#v", native.entries)
	}
}

func TestDPIEngineRegistryKeepsQUICClassificationWhenSNIProxyFilterSkipsMetadata(t *testing.T) {
	now := time.Unix(1_800_000_102, 0)
	sni := newSNIReader(t.TempDir(), time.Hour)
	native := newNativeDPIReader("")
	native.quicMetadata = sni
	server := netip.MustParseAddr("198.51.100.33")
	metadata := newSNIMetadataEngine(sni, map[string]struct{}{server.String(): {}}, map[uint16]struct{}{443: {}})
	registry := newDPIEngineRegistry()
	if err := registry.Register(native); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(metadata); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("192.0.2.33")
	originalDCID := []byte("quic-proxy-original")
	clientSCID := []byte("quic-proxy-client")
	clientHello := makeClientHelloSNI("proxy-quic.example.test")
	initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, clientHello[5:], false)
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52002, dstPort: 443, payload: initial,
	}
	registry.ProcessPacket(packet, nil, now)
	if !sni.hasValidatedQUICClientHello(packet, now) {
		t.Fatal("DPI-only QUIC parser did not retain authenticated ClientHello")
	}
	if len(sni.entries) != 0 || len(sni.tlsFingerprints) != 0 {
		t.Fatalf("SNI proxy filter did not suppress metadata side effects: entries=%#v fingerprints=%#v", sni.entries, sni.tlsFingerprints)
	}
	key := tupleKey("udp", client.String(), server.String(), 52002, 443)
	if got := native.entries[key].App; got != "QUIC" {
		t.Fatalf("native QUIC classifier was incorrectly coupled to SNI proxy filter: %q", got)
	}
}

func TestDPIEngineRegistryClassifiesQUICDoQFromAuthenticatedClientHelloALPN(t *testing.T) {
	for _, alpn := range []string{"doq", "doq-i00", "doq-i02"} {
		t.Run(alpn, func(t *testing.T) {
			now := time.Unix(1_800_000_200, 0)
			sni := newSNIReader(t.TempDir(), time.Hour)
			native := newNativeDPIReaderForCapture(captureConfig{
				Apps: true, NativeDPIProtocols: "ALL=exclude,DOQ=include",
			}, 1)
			native.quicMetadata = sni
			registry := newDPIEngineRegistry()
			metadata := newSNIMetadataEngine(sni, nil, nil)
			if err := registry.Register(native); err != nil {
				t.Fatal(err)
			}
			if err := registry.Register(metadata); err != nil {
				t.Fatal(err)
			}

			client := netip.MustParseAddr("192.0.2.41")
			server := netip.MustParseAddr("198.51.100.41")
			originalDCID := []byte("quic-doq-original")
			clientSCID := []byte("quic-doq-client")
			_, handshake := makeFingerprintClientHello(0x0303, []uint16{0x1301}, []testTLSExtension{
				{typ: 0, value: tlsSNIExtension("dns.example.test")},
				{typ: 16, value: tlsALPNExtension(alpn)},
			})
			initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, handshake, false)
			clientPacket := networkPacket{
				src: client, dst: server, protocol: ipProtoUDP,
				srcPort: 52041, dstPort: 443, payload: initial,
			}
			if !registry.ProcessPacket(clientPacket, nil, now) {
				t.Fatal("authenticated QUIC Initial was not accepted")
			}

			forward := tupleKey("udp", client.String(), server.String(), 52041, 443)
			entry, ok := native.entries[forward]
			if !ok || entry.App != "DOQ" || entry.ProtocolID != uint16(netifyProtoDOQ) || entry.MasterID != uint16(netifyProtoDOQ) {
				t.Fatalf("QUIC ALPN %q classification = %#v present=%v; want Netify DOQ/261", alpn, entry, ok)
			}
			info, ok := netifyProtocolForApp(entry.App)
			if !ok || info.DetectorID != ndpiProtoDOHDOT {
				t.Fatalf("QUIC DOQ detector mapping = %#v present=%v; want nDPI DOH_DOT/%d", info, ok, ndpiProtoDOHDOT)
			}
			state := native.flowStates[nativeDPIDetectionFlowKey(clientPacket)]
			if state == nil || state.application != "DOQ" || !state.detectionComplete {
				t.Fatalf("QUIC DOQ flow state = %#v; want completed DOQ", state)
			}

			// A matching authenticated server Initial is sent through the same
			// engines. Its reverse tuple must retain the DOQ application label.
			serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, nil)
			serverInitial := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, []byte("quic-doq-server"), 0, 0, serverHello[5:])
			serverPacket := networkPacket{
				src: server, dst: client, protocol: ipProtoUDP,
				srcPort: 443, dstPort: 52041, payload: serverInitial,
			}
			registry.ProcessPacket(serverPacket, nil, now.Add(time.Millisecond))
			reverse := tupleKey("udp", server.String(), client.String(), 443, 52041)
			if got := native.entries[reverse].App; got != "DOQ" {
				t.Fatalf("reverse QUIC DOQ tuple label=%q, want DOQ", got)
			}
		})
	}
}

func TestDPIEngineRegistryDoesNotPromoteNonDoQQUICALPNToDoQ(t *testing.T) {
	now := time.Unix(1_800_000_201, 0)
	sni := newSNIReader(t.TempDir(), time.Hour)
	native := newNativeDPIReaderForCapture(captureConfig{
		Apps: true, NativeDPIProtocols: "ALL=include",
	}, 1)
	native.quicMetadata = sni
	registry := newDPIEngineRegistry()
	if err := registry.Register(native); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(newSNIMetadataEngine(sni, nil, nil)); err != nil {
		t.Fatal(err)
	}

	client := netip.MustParseAddr("192.0.2.42")
	server := netip.MustParseAddr("198.51.100.42")
	_, handshake := makeFingerprintClientHello(0x0303, []uint16{0x1301}, []testTLSExtension{
		{typ: 16, value: tlsALPNExtension("h3")},
	})
	initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, []byte("quic-not-doq"), []byte("quic-not-doq-client"), 0, 0, handshake, false)
	packet := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 52042, dstPort: 443, payload: initial}
	registry.ProcessPacket(packet, nil, now)
	key := tupleKey("udp", client.String(), server.String(), 52042, 443)
	if got := native.entries[key].App; got != "QUIC" {
		t.Fatalf("QUIC with h3 ALPN was labelled %q, want QUIC", got)
	}
}

func TestSNIMetadataEngineSkipsEmptyTCPAndUDPPackets(t *testing.T) {
	reader := newSNIReader(t.TempDir(), time.Hour)
	engine := newSNIMetadataEngine(reader, nil, nil)
	now := time.Unix(1_800_000_200, 0)

	tcpRaw := makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 443, 100, nil)
	tcpPacket, ok := parseNetworkPacket(tcpRaw)
	if !ok {
		t.Fatal("empty TCP ACK fixture did not parse")
	}
	if engine.ProcessPacket(tcpPacket, tcpRaw, now) {
		t.Fatal("empty TCP ACK was accepted by the SNI metadata engine")
	}

	udpPacket := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 52000, dstPort: 443,
	}
	if engine.ProcessPacket(udpPacket, nil, now) {
		t.Fatal("empty UDP datagram was accepted by the SNI metadata engine")
	}
	if len(reader.streams) != 0 || len(reader.serverStreams) != 0 || len(reader.quicInitial) != 0 {
		t.Fatalf("empty transport packets created SNI state: streams=%d serverStreams=%d quic=%d", len(reader.streams), len(reader.serverStreams), len(reader.quicInitial))
	}
}

func TestDPIEngineRegistryDetectsTLSOnNonstandardTCPPort(t *testing.T) {
	now := time.Unix(1_800_000_400, 0)
	dir := t.TempDir()
	sni := newSNIReader(dir, time.Hour)
	sni.allTCPUDP = true
	sni.shareNativeDPI = true
	native := newNativeDPIReaderForCapture(captureConfig{Apps: true, DPIAllPorts: true}, 1)
	native.quicMetadata = sni
	registry := newDPIEngineRegistry()
	if err := registry.Register(native); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(newSNIMetadataEngine(sni, nil, nil)); err != nil {
		t.Fatal(err)
	}

	raw := makeIPv4TCP("192.0.2.50", "198.51.100.50", 52050, 49152, 100, makeClientHelloSNI("alt-tls.example.test"))
	packet, ok := parseNetworkPacket(raw)
	if !ok {
		t.Fatal("nonstandard-port ClientHello fixture failed to decode")
	}
	if !registry.ProcessPacket(packet, raw, now) {
		t.Fatal("no engine accepted TLS ClientHello on nonstandard TCP port")
	}
	flowKey := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	if got := native.entries[flowKey].App; got != "TLS" {
		t.Fatalf("nonstandard-port TLS label=%q, want TLS", got)
	}
	key := sniKey{client: packet.src.String(), server: packet.dst.String(), sport: packet.srcPort, dport: packet.dstPort}
	if got := sni.entries[key].host; got != "alt-tls.example.test" {
		t.Fatalf("nonstandard-port SNI=%q, want alt-tls.example.test", got)
	}
}

func TestDPIEngineRegistryDetectsAuthenticatedQUICOnNonstandardUDPPort(t *testing.T) {
	now := time.Unix(1_800_000_401, 0)
	sni := newSNIReader(t.TempDir(), time.Hour)
	sni.allTCPUDP = true
	native := newNativeDPIReaderForCapture(captureConfig{
		Apps: true, DPIAllPorts: true, NativeDPIProtocols: "ALL=exclude,QUIC=include",
	}, 1)
	native.quicMetadata = sni
	registry := newDPIEngineRegistry()
	if err := registry.Register(native); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(newSNIMetadataEngine(sni, nil, nil)); err != nil {
		t.Fatal(err)
	}

	client := netip.MustParseAddr("192.0.2.51")
	server := netip.MustParseAddr("198.51.100.51")
	originalDCID := []byte("quic-alt-original")
	clientSCID := []byte("quic-alt-client")
	clientHello := makeClientHelloSNI("alt-quic.example.test")
	initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, clientHello[5:], false)
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52051, dstPort: 49152, payload: initial,
	}
	if !registry.ProcessPacket(packet, nil, now) {
		t.Fatal("authenticated QUIC Initial on nonstandard UDP port was not accepted")
	}
	if !sni.hasValidatedQUICClientHello(packet, now) {
		t.Fatal("metadata engine did not validate nonstandard-port QUIC ClientHello")
	}
	forward := tupleKey("udp", client.String(), server.String(), 52051, 49152)
	entry, ok := native.entries[forward]
	if !ok || entry.App != "QUIC" {
		t.Fatalf("nonstandard-port QUIC classification=%#v present=%v; want QUIC", entry, ok)
	}

	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, nil)
	serverInitial := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, []byte("quic-alt-server"), 0, 0, serverHello[5:])
	serverPacket := networkPacket{
		src: server, dst: client, protocol: ipProtoUDP,
		srcPort: 49152, dstPort: 52051, payload: serverInitial,
	}
	registry.ProcessPacket(serverPacket, nil, now.Add(time.Millisecond))
	reverse := tupleKey("udp", server.String(), client.String(), 49152, 52051)
	if got := native.entries[reverse].App; got != "QUIC" {
		t.Fatalf("reverse nonstandard-port QUIC label=%q, want QUIC", got)
	}
}
