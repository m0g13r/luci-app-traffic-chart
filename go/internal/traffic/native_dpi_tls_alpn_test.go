package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func nativeDPITLSFlowPackets(t *testing.T, advertisedALPN string, selectedALPN string) (networkPacket, []byte, time.Time) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	clientHello, _ := makeFingerprintClientHello(0x0303, []uint16{0x1301, 0x1302}, []testTLSExtension{
		{typ: 0, value: tlsSNIExtension("service.example.test")},
		{typ: 16, value: tlsALPNExtension(advertisedALPN)},
	})
	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
		{typ: 16, value: tlsSelectedALPNExtension(selectedALPN)},
	})
	client := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 50000, dstPort: 443, seq: 100, payload: clientHello,
	}
	return client, serverHello, now
}

func nativeDPITLSServerPacket(client networkPacket, payload []byte, seq uint32) networkPacket {
	return networkPacket{
		src: client.dst, dst: client.src,
		protocol: ipProtoTCP, srcPort: client.dstPort, dstPort: client.srcPort,
		seq: seq, payload: payload,
	}
}

func TestNetifyTLSALPNMapMatchesTheHistoricalAdapterTable(t *testing.T) {
	cases := map[string]string{
		"http/0.9": "HTTPS", "http/1.0": "HTTPS", "http/1.1": "HTTPS",
		"spdy/1": "QUIC", "spdy/2": "QUIC", "spdy/3": "QUIC",
		"stun.turn": "STUN", "stun.nat-discovery": "STUN",
		"h2": "HTTPS", "h2c": "HTTPS", "webrtc": "TLS", "c-webrtc": "TLS",
		"ftp": "FTP_DATA", "imap": "IMAPS", "pop3": "POPS", "managesieve": "TLS",
		"coap": "CoAP", "xmpp-client": "TLS", "xmpp-server": "TLS", "acme-tls/1": "TLS",
		"mqtt": "MQTTS", "dot": "DOH", "doq": "DOQ", "ntske/1": "TLS",
		"sunrpc": "TLS", "h3": "QUIC", "smb": "SMBV23", "irc": "IRCS",
	}
	for alpn, want := range cases {
		t.Run(alpn, func(t *testing.T) {
			if got := netifyTLSApplication(8443, alpn); got != want {
				t.Fatalf("Netify ALPN %q = %q, want %q", alpn, got, want)
			}
			if mapped, ok := netifyTLSALPNApplication(alpn); !ok || mapped != want {
				t.Fatalf("ALPN resolver %q = %q, mapped=%v, want %q", alpn, mapped, ok, want)
			}
		})
	}
	if got := netifyTLSApplication(443, "not-advertised-by-netify"); got != "HTTPS" {
		t.Fatalf("unknown server ALPN did not fall back to TLS service-port map: %q", got)
	}
	if got := netifyTLSApplication(8443, "not-advertised-by-netify"); got != "TLS" {
		t.Fatalf("unknown server ALPN on an unmapped port = %q, want TLS", got)
	}
}

func TestNativeDPIRefinesTLSFromServerSelectedALPNAcrossTCPSegments(t *testing.T) {
	client, serverHello, now := nativeDPITLSFlowPackets(t, "h2,dot", "dot")
	r := newNativeDPIReader("")
	if !r.processPacket(client, now) {
		t.Fatal("validated TLS ClientHello did not publish its initial service-port classification")
	}
	flowKey := nativeDPIDetectionFlowKey(client)
	state := r.flowStates[flowKey]
	if state == nil || state.application != "HTTPS" || state.detectionComplete || !state.extraPacketsPending {
		t.Fatalf("initial ClientHello lifecycle = %#v; want HTTPS plus pending extra-packet processing", state)
	}
	forwardKey := tupleKey("tcp", client.src.String(), client.dst.String(), int(client.srcPort), int(client.dstPort))
	if entry := r.entries[forwardKey]; entry.App != "HTTPS" || entry.ProtocolID != uint16(netifyProtoHTTPS) || entry.MasterID != uint16(netifyProtoTLS) {
		t.Fatalf("initial Netify TLS tuple = %#v; want HTTPS/TLS", entry)
	}

	cut := len(serverHello) / 2
	first := nativeDPITLSServerPacket(client, serverHello[:cut], 9000)
	if r.processPacket(first, now.Add(time.Millisecond)) {
		t.Fatal("incomplete ServerHello incorrectly completed the nDPI extra-packet stage")
	}
	state = r.flowStates[flowKey]
	if state == nil || state.detectionComplete || !state.extraPacketsPending {
		t.Fatalf("partial ServerHello changed flow lifecycle: %#v", state)
	}
	second := nativeDPITLSServerPacket(client, serverHello[cut:], 9000+uint32(cut))
	if !r.processPacket(second, now.Add(2*time.Millisecond)) {
		t.Fatal("complete ServerHello did not finish the known TLS flow")
	}
	state = r.flowStates[flowKey]
	if state == nil || !state.detectionComplete || state.extraPacketsPending || state.detectionGiveup || state.application != "DOH" {
		t.Fatalf("server-selected dot ALPN did not refine the flow to DOH: %#v", state)
	}
	if len(r.tlsExtraFlows) != 0 || len(r.tcpStreams) != 0 {
		t.Fatalf("completed TLS extra-packet state retained bounded buffers: extra=%#v streams=%#v", r.tlsExtraFlows, r.tcpStreams)
	}
	reverseKey := tupleKey("tcp", client.dst.String(), client.src.String(), int(client.dstPort), int(client.srcPort))
	for _, key := range []string{forwardKey, reverseKey} {
		entry, ok := r.entries[key]
		if !ok || entry.App != "DOH" || entry.ProtocolID != uint16(netifyProtoDOH) || entry.MasterID != uint16(netifyProtoDOH) {
			t.Fatalf("Netify nDPI ALPN-refined tuple %q = %#v, present=%v; want DOH master/child pair", key, entry, ok)
		}
	}
}

func TestNativeDPIClientOfferedALPNDoesNotRefineBeforeServerSelection(t *testing.T) {
	client, serverHello, now := nativeDPITLSFlowPackets(t, "dot", "h2")
	client.dstPort = 8443 // not in the Netify TLS service-port remapping table
	r := newNativeDPIReader("")
	if !r.processPacket(client, now) {
		t.Fatal("valid ClientHello was not detected")
	}
	flowKey := nativeDPIDetectionFlowKey(client)
	if state := r.flowStates[flowKey]; state == nil || state.application != "TLS" || state.detectionComplete {
		t.Fatalf("client-offered dot was incorrectly used as negotiated ALPN: %#v", state)
	}
	serverHelloPacket := nativeDPITLSServerPacket(client, serverHello, 12000)
	if !r.processPacket(serverHelloPacket, now.Add(time.Millisecond)) {
		t.Fatal("server-selected h2 did not refine TLS")
	}
	if state := r.flowStates[flowKey]; state == nil || state.application != "HTTPS" || !state.detectionComplete {
		t.Fatalf("server-selected h2 ALPN did not refine TLS to HTTPS: %#v", state)
	}
}

func TestNativeDPIUnknownServerALPNKeepsValidatedTLSServiceFallback(t *testing.T) {
	client, serverHello, now := nativeDPITLSFlowPackets(t, "h2", "unknown-netify-alpn")
	r := newNativeDPIReader("")
	if !r.processPacket(client, now) {
		t.Fatal("valid TLS ClientHello was not detected")
	}
	serverPacket := nativeDPITLSServerPacket(client, serverHello, 14000)
	if !r.processPacket(serverPacket, now.Add(time.Millisecond)) {
		t.Fatal("valid ServerHello did not finish the extra-packet stage")
	}
	flowKey := nativeDPIDetectionFlowKey(client)
	state := r.flowStates[flowKey]
	if state == nil || state.application != "HTTPS" || !state.detectionComplete {
		t.Fatalf("unknown server ALPN changed the validated port fallback: %#v", state)
	}
	reverseKey := tupleKey("tcp", client.dst.String(), client.src.String(), int(client.dstPort), int(client.srcPort))
	if entry := r.entries[reverseKey]; entry.App != "HTTPS" {
		t.Fatalf("reverse tuple did not receive fallback app: %#v", entry)
	}
}

func TestNativeDPIExtraPacketStageExpiresWithoutLosingInitialTLSDetection(t *testing.T) {
	client, _, now := nativeDPITLSFlowPackets(t, "h2", "h2")
	r := newNativeDPIReader("")
	if !r.processPacket(client, now) {
		t.Fatal("valid TLS ClientHello was not detected")
	}
	flowKey := nativeDPIDetectionFlowKey(client)
	r.clean(now.Add(nativeDPIExtraPacketTTL + time.Millisecond))
	state := r.flowStates[flowKey]
	if state == nil || !state.detectionComplete || state.extraPacketsPending || state.application != "HTTPS" {
		t.Fatalf("expired extra-packet stage lost or left pending the initial TLS classification: %#v", state)
	}
	if len(r.tlsExtraFlows) != 0 {
		t.Fatalf("expired TLS extra-packet state retained: %#v", r.tlsExtraFlows)
	}
	reverseKey := tupleKey("tcp", client.dst.String(), client.src.String(), int(client.dstPort), int(client.srcPort))
	if entry := r.entries[reverseKey]; entry.App != "HTTPS" {
		t.Fatalf("expired extra-packet stage did not persist reverse tuple fallback: %#v", entry)
	}
}

func TestNativeDPIPacketBudgetClosesTLSExtraPacketStage(t *testing.T) {
	client, _, now := nativeDPITLSFlowPackets(t, "h2", "dot")
	r := newNativeDPIReaderForCapture(captureConfig{Apps: true, NativeDPIMaxPackets: 1}, 1)
	if !r.processPacket(client, now) {
		t.Fatal("valid TLS ClientHello was not detected on the last budgeted packet")
	}
	state := r.flowStates[nativeDPIDetectionFlowKey(client)]
	if state == nil || !state.detectionComplete || state.extraPacketsPending || state.application != "HTTPS" {
		t.Fatalf("max_detection_pkts did not close the nDPI extra-packet stage: %#v", state)
	}
	if len(r.tlsExtraFlows) != 0 {
		t.Fatalf("packet-budget completion retained TLS extra state: %#v", r.tlsExtraFlows)
	}
}

func TestNativeDPIExcludedTLSDetectorCannotBeReintroducedByServerALPN(t *testing.T) {
	for _, policy := range []string{"ALL=exclude", "ALL=include,TLS=exclude"} {
		t.Run(policy, func(t *testing.T) {
			client, serverHello, now := nativeDPITLSFlowPackets(t, "dot", "dot")
			r := newNativeDPIReaderForCapture(captureConfig{
				Apps: true, NativeDPIProtocols: policy,
			}, 1)
			if r.processPacket(client, now) {
				t.Fatal("excluded TLS detector published a ClientHello classification")
			}
			flowKey := nativeDPIDetectionFlowKey(client)
			if len(r.tlsExtraFlows) != 0 {
				t.Fatalf("excluded TLS detector retained extra-packet state: %#v", r.tlsExtraFlows)
			}
			server := nativeDPITLSServerPacket(client, serverHello, 20000)
			if r.processPacket(server, now.Add(time.Millisecond)) {
				t.Fatal("server-selected ALPN bypassed the disabled TLS detector")
			}
			if state := r.flowStates[flowKey]; state == nil || state.application != "" {
				t.Fatalf("excluded TLS flow acquired an application label: %#v", state)
			}
			if len(r.entries) != 0 {
				t.Fatalf("excluded TLS flow wrote dpi.map entries: %#v", r.entries)
			}
		})
	}
}
