package traffic

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func websocketUpgradeRequest() []byte {
	return []byte("GET /chat HTTP/1.1\r\n" +
		"Host: example.test\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n")
}

func TestLooksLikeHTTPPrefixIncludesRequestTarget(t *testing.T) {
	for _, payload := range [][]byte{
		[]byte("GET /chat HTTP/1.1\r\nHost: example.test\r\n"),
		[]byte("POST https://example.test/submit HTTP/1.0\r\n"),
		[]byte("HTTP/1.1 101 Switching Protocols\r\n"),
	} {
		if !looksLikeHTTPPrefix(payload) {
			t.Errorf("valid HTTP start line was not recognized: %q", payload)
		}
	}
	for _, payload := range [][]byte{
		[]byte("GET /chat HTTP/2.0\r\n"),
		[]byte("GET /chat\r\n"),
		[]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
	} {
		if looksLikeHTTPPrefix(payload) {
			t.Errorf("non-HTTP/1 start line was recognized: %q", payload)
		}
	}
}

func TestNDPI414WebSocketHTTPUpgradeHeaderSemantics(t *testing.T) {
	tests := []struct {
		name string
		wire []byte
		want bool
	}{
		{
			name: "upgrade suffix match",
			wire: []byte("GET / HTTP/1.1\r\nHost: example.test\r\nUpgrade: h2c, websocket\r\n\r\n"),
			want: true,
		},
		{
			name: "case insensitive upgrade",
			wire: []byte("GET / HTTP/1.1\r\nHost: example.test\r\nuPgRaDe: WebSocket\r\n\r\n"),
			want: true,
		},
		{
			name: "sec websocket header prefix",
			wire: []byte("GET / HTTP/1.1\r\nHost: example.test\r\nSec-WebSocket-Key: abc\r\n\r\n"),
			want: true,
		},
		{
			name: "sec websocket protocol prefix",
			wire: []byte("GET / HTTP/1.1\r\nHost: example.test\r\nsec-websocket-protocol: chat\r\n\r\n"),
			want: true,
		},
		{
			name: "unrelated header name does not match",
			wire: []byte("GET / HTTP/1.1\r\nHost: example.test\r\nX-Upgrade: websocket\r\n\r\n"),
			want: false,
		},
		{
			name: "upgrade value must end with websocket",
			wire: []byte("GET / HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket, h2c\r\n\r\n"),
			want: false,
		},
		{
			name: "missing header terminator",
			wire: []byte("GET / HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\n"),
			want: false,
		},
		{
			name: "response without websocket headers",
			wire: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isNDPI414WebSocketHTTPUpgrade(tt.wire); got != tt.want {
				t.Fatalf("isNDPI414WebSocketHTTPUpgrade() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNativeDPIClassifiesWebSocketUpgradeAsNetifyHTTPChild(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_800_000_000, 0)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 51000, dstPort: 80, seq: 100,
		payload: websocketUpgradeRequest(),
	}
	if !r.processPacket(packet, now) {
		t.Fatal("valid HTTP WebSocket upgrade was not recognized")
	}

	forward := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverse := tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	for _, key := range []string{forward, reverse} {
		entry, ok := r.entries[key]
		if !ok || entry.App != "WebSocket" {
			t.Fatalf("dpi.map entry %q = %#v, present=%v; want WebSocket", key, entry, ok)
		}
		if entry.ProtocolID != uint16(netifyProtoWebSocket) || entry.MasterID != uint16(netifyProtoHTTP) {
			t.Fatalf("WebSocket Netify pair = %d/%d, want 286/7", entry.ProtocolID, entry.MasterID)
		}
	}

	info, ok := netifyProtocolForApp("WebSocket")
	if !ok || info.DetectorID != ndpiProtoWebSocket || info.ID != netifyProtoWebSocket || info.MasterID != netifyProtoHTTP {
		t.Fatalf("WebSocket protocol registration = %#v, known=%v", info, ok)
	}
	if got := netifyDetectorByProtocolID[netifyProtoWebSocket]; got != ndpiProtoWebSocket {
		t.Fatalf("reverse WebSocket detector mapping = %d, want %d", got, ndpiProtoWebSocket)
	}
}

func TestNativeDPIRefinesExistingHTTPFlowToWebSocket(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_800_000_000, 0)
	firstPayload := []byte("GET /ordinary HTTP/1.1\r\nHost: example.test\r\nUser-Agent: test\r\n\r\n")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.11"), dst: netip.MustParseAddr("198.51.100.21"),
		protocol: ipProtoTCP, srcPort: 51001, dstPort: 80, seq: 500, payload: firstPayload,
	}
	if !r.processPacket(packet, now) {
		t.Fatal("ordinary HTTP request was not recognized")
	}
	forward := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	if got := r.entries[forward].App; got != "HTTP" {
		t.Fatalf("initial HTTP application = %q, want HTTP", got)
	}

	upgrade := packet
	upgrade.seq += uint32(len(firstPayload))
	upgrade.payload = websocketUpgradeRequest()
	if !r.processPacket(upgrade, now.Add(time.Second)) {
		t.Fatal("subsequent WebSocket upgrade did not refine the HTTP flow")
	}
	for _, key := range []string{
		forward,
		tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort)),
	} {
		if got := r.entries[key].App; got != "WebSocket" {
			t.Fatalf("refined application at %q = %q, want WebSocket", key, got)
		}
	}
}

func TestNativeDPIWebSocketProtocolPolicyIsAppliedToChild(t *testing.T) {
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,HTTP=include")
	if err != nil {
		t.Fatal(err)
	}
	r := newNativeDPIReader("")
	r.protocolPolicy = policy
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.12"), dst: netip.MustParseAddr("198.51.100.22"),
		protocol: ipProtoTCP, srcPort: 51002, dstPort: 80, seq: 700,
		payload: websocketUpgradeRequest(),
	}
	if r.processPacket(packet, time.Unix(1_800_000_000, 0)) {
		t.Fatal("WebSocket child was published although its own protocol is excluded")
	}
	if len(r.entries) != 0 {
		t.Fatalf("excluded WebSocket policy wrote dpi.map rows: %#v", r.entries)
	}
}

func TestNativeDPIReassemblesFragmentedWebSocketUpgradeHeaders(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_800_000_000, 0)
	wire := websocketUpgradeRequest()
	cut := bytes.Index(wire, []byte("Sec-WebSocket-Key:"))
	if cut <= 0 || cut >= len(wire) {
		t.Fatal("could not find a safe WebSocket header split point")
	}
	base := networkPacket{
		src: netip.MustParseAddr("192.0.2.13"), dst: netip.MustParseAddr("198.51.100.23"),
		protocol: ipProtoTCP, srcPort: 51003, dstPort: 80, seq: 900,
	}
	first := base
	first.payload = wire[:cut]
	if r.processPacket(first, now) {
		t.Fatal("incomplete WebSocket upgrade header was classified early")
	}
	second := base
	second.seq += uint32(len(first.payload))
	second.payload = wire[cut:]
	if !r.processPacket(second, now.Add(time.Millisecond)) {
		t.Fatal("WebSocket upgrade header split across TCP segments was not reassembled")
	}
	forward := tupleKey("tcp", base.src.String(), base.dst.String(), int(base.srcPort), int(base.dstPort))
	if got := r.entries[forward].App; got != "WebSocket" {
		t.Fatalf("reassembled WebSocket application = %q, want WebSocket", got)
	}
}
