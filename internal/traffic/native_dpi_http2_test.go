package traffic

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestNativeDPIHTTP2PriorKnowledgeMatchesNDPI414Signature(t *testing.T) {
	preface := []byte(nativeHTTP2ClientPreface)
	if len(preface) != 24 {
		t.Fatalf("HTTP/2 client preface length=%d, want 24", len(preface))
	}

	withSettings := append(append([]byte(nil), preface...), []byte{0, 0, 0, 4, 0, 0, 0, 0, 0}...)
	for name, payload := range map[string][]byte{
		"exact client preface":             preface,
		"client preface followed by frame": withSettings,
	} {
		t.Run(name, func(t *testing.T) {
			if !isHTTP2PriorKnowledgePreface(payload) {
				t.Fatal("complete nDPI HTTP/2 prior-knowledge signature was not recognized")
			}
			if isHTTPMessage(payload) {
				t.Fatal("HTTP/2 preface was accepted by the HTTP/1.x parser")
			}
		})
	}

	partial := preface[:len(preface)-1]
	if isHTTP2PriorKnowledgePreface(partial) {
		t.Fatal("partial HTTP/2 client preface was accepted")
	}
	nearMiss := append([]byte(nil), preface...)
	nearMiss[0] = 'P' + 1
	if isHTTP2PriorKnowledgePreface(nearMiss) {
		t.Fatal("near-miss HTTP/2 client preface was accepted")
	}
	if looksLikeHTTPPrefix(preface) {
		t.Fatal("HTTP/2 prior-knowledge preface leaked into the HTTP/1 candidate recognizer")
	}
}

func TestNativeDPIClassifiesHTTP2PriorKnowledgeWithoutPortGate(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_801_200_369, 0)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 51000, dstPort: 55443, seq: 100,
		payload: append([]byte(nativeHTTP2ClientPreface), []byte("\x00\x00\x00\x04\x00\x00\x00\x00\x00")...),
	}
	if got := reader.detectTCP(packet, now); got != "HTTP/2" {
		t.Fatalf("HTTP/2 prior-knowledge on an unregistered TCP port classified as %q", got)
	}
	if !reader.processPacket(packet, now) {
		t.Fatal("processPacket did not publish the HTTP/2 classification")
	}
	forward := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverse := tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	for _, key := range []string{forward, reverse} {
		entry, ok := reader.entries[key]
		if !ok || entry.App != "HTTP/2" || entry.ProtocolID != uint16(netifyProtoHTTP2) || entry.MasterID != uint16(netifyProtoHTTP2) {
			t.Fatalf("HTTP/2 dpi.map entry[%q]=%#v present=%v; want Netify ID/master 326", key, entry, ok)
		}
	}
	info, ok := netifyProtocolForApp("HTTP/2")
	if !ok || info.DetectorID != ndpiProtoHTTP2 || info.ID != netifyProtoHTTP2 {
		t.Fatalf("HTTP/2 Netify/nDPI mapping=%#v present=%v", info, ok)
	}
}

func TestNativeDPIHTTP2RejectsPartialOrAlteredPreface(t *testing.T) {
	base := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 51000, dstPort: 55443, seq: 100,
	}
	cases := map[string][]byte{
		"partial":  []byte(nativeHTTP2ClientPreface[:len(nativeHTTP2ClientPreface)-1]),
		"altered":  []byte("PRI * HTTP/2.0\r\n\r\nSX\r\n\r\n"),
		"embedded": append([]byte("x"), []byte(nativeHTTP2ClientPreface)...),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			packet := base
			packet.payload = payload
			if app := reader.detectTCP(packet, time.Unix(1_801_200_370, 0)); app == "HTTP/2" {
				t.Fatalf("invalid prior-knowledge candidate was classified as HTTP/2: %q", payload)
			}
		})
	}
	// A fully identified unrelated application must not be overwritten merely
	// because its payload happens to begin with the HTTP/2 preface.
	reader := newNativeDPIReader("")
	packet := base
	packet.payload = []byte(nativeHTTP2ClientPreface)
	other := &nativeDPIDetectionFlowState{application: "DNS"}
	if app := reader.detectTCP(packet, time.Unix(1_801_200_370, 0), other); app != "" {
		t.Fatalf("HTTP/2 signature overrode an unrelated classified flow with %q", app)
	}
}

func TestNativeDPIHTTP2ReclassifiesAnAlreadyDetectedHTTPFlow(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_801_200_371, 0)
	base := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 51001, dstPort: 80, seq: 900,
	}
	request := base
	request.payload = []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if !reader.processPacket(request, now) {
		t.Fatal("valid HTTP/1 request was not classified")
	}
	flowKey := nativeDPIDetectionFlowKey(request)
	state := reader.flowStates[flowKey]
	if state == nil || state.application != "HTTP" {
		t.Fatalf("initial HTTP flow state=%#v; want HTTP", state)
	}
	// Exercise the post-detection extra-packet path as well as direct packet
	// detection: nDPI keeps the HTTP flow callback active for later payloads.
	state.detectionComplete = true
	h2 := base
	h2.seq += uint32(len(request.payload))
	h2.payload = []byte(nativeHTTP2ClientPreface)
	if !reader.processPacket(h2, now.Add(time.Millisecond)) {
		t.Fatal("HTTP/2 prior-knowledge upgrade/preface did not keep the flow accepted")
	}
	if got := state.application; got != "HTTP/2" {
		t.Fatalf("existing HTTP flow reclassified as %q, want HTTP/2", got)
	}
	forward := tupleKey("tcp", h2.src.String(), h2.dst.String(), int(h2.srcPort), int(h2.dstPort))
	entry := reader.entries[forward]
	if entry.App != "HTTP/2" || entry.ProtocolID != 326 || entry.MasterID != 326 {
		t.Fatalf("reclassified dpi.map entry=%#v, want HTTP/2 Netify 326", entry)
	}
	if !bytes.HasPrefix(h2.payload, []byte(nativeHTTP2ClientPreface)) {
		t.Fatal("test fixture lost HTTP/2 prior-knowledge preface")
	}
}
