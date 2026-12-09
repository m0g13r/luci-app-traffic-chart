package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestNDPI46IRCWebPOSTDetection(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		want    string
		stage   uint8
	}{
		{
			name:    "request target marker and interface nickname form",
			payload: []byte("POST /chat?server=irc.example.test HTTP/1.1\r\nHost: webchat.example.test\r\nContent-Length: 23\r\n\r\ninterface=x&Nick=alice"),
			want:    "IRC", stage: 1,
		},
		{
			name:    "referer marker and item cmd form",
			payload: []byte("POST /gateway HTTP/1.1\r\nHost: webchat.example.test\r\nReferer: https://irc.example.test/client\r\nContent-Length: 10\r\n\r\nitem=x&cmd=y"),
			want:    "IRC", stage: 1,
		},
		{
			name:    "case-sensitive marker",
			payload: []byte("POST /chat?server=IRC.example.test HTTP/1.1\r\nHost: webchat.example.test\r\n\r\ninterface=x&Nick=alice"),
			want:    "", stage: 0,
		},
		{
			name:    "non-POST does not arm web IRC",
			payload: []byte("GET /chat?server=irc.example.test HTTP/1.1\r\nHost: webchat.example.test\r\n\r\ninterface=x&Nick=alice"),
			want:    "", stage: 0,
		},
		{
			name:    "marker in request line but no login fields",
			payload: []byte("POST /chat?server=irc.example.test HTTP/1.1\r\nHost: webchat.example.test\r\n\r\ninterface=x&user=missing"),
			want:    "", stage: 1,
		},
		{
			name:    "bare marker in request line is followed by HTTP delimiter",
			payload: []byte("POST /chat?name=irc. HTTP/1.1\r\nHost: webchat.example.test\r\n\r\ninterface=x&Nick=alice"),
			want:    "IRC", stage: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := &nativeDPIDetectionFlowState{packets: 1}
			got := ndpi46IRCWebSearch(tt.payload, state)
			if got != tt.want || state.ircStage != tt.stage {
				t.Fatalf("web IRC=(%q, stage=%d), want (%q, stage=%d)", got, state.ircStage, tt.want, tt.stage)
			}
		})
	}
}

func TestNDPI46IRCWebPOSTCanArmAfterRequestLineOnly(t *testing.T) {
	state := &nativeDPIDetectionFlowState{packets: 1}
	requestLine := []byte("POST /chat?server=irc.example.test HTTP/1.1\r\n")
	if got := ndpi46IRCWebSearch(requestLine, state); got != "" || state.ircStage != 1 {
		t.Fatalf("request-line-only POST=(%q, stage=%d), want pending Web-IRC stage 1", got, state.ircStage)
	}
	state.packets = 2
	if got := ndpi46IRCWebSearch([]byte("interface=x&Nick=alice"), state); got != "IRC" {
		t.Fatalf("body after split request headers classified as %q, want IRC", got)
	}
}

func TestNDPI46IRCWebPOSTBodyMayArriveInFollowingPacket(t *testing.T) {
	state := &nativeDPIDetectionFlowState{packets: 1}
	headers := []byte("POST /chat?server=irc.example.test HTTP/1.1\r\nHost: webchat.example.test\r\nContent-Length: 23\r\n\r\n")
	if got := ndpi46IRCWebSearch(headers, state); got != "" || state.ircStage != 1 {
		t.Fatalf("header-only POST=(%q, stage=%d), want pending Web-IRC stage 1", got, state.ircStage)
	}

	// The HTTP dissector may already have classified this bidirectional flow
	// as HTTP. nDPI's IRC dissector still examines the later POST-body packet.
	state.application = "HTTP"
	state.packets = 2
	body := []byte("interface=x&nickname=alice")
	if got := ndpi46IRCWebSearch(body, state); got != "IRC" {
		t.Fatalf("following POST body classified as %q, want IRC", got)
	}
}

func TestNDPI46IRCWebPOSTCommandFormIsCaseSensitive(t *testing.T) {
	state := &nativeDPIDetectionFlowState{packets: 1}
	payload := []byte("POST /chat?server=irc.example HTTP/1.1\r\nHost: webchat.example\r\n\r\nitem=x&CMD=y")
	if got := ndpi46IRCWebSearch(payload, state); got != "" || state.ircStage != 1 {
		t.Fatalf("uppercase CMD form=(%q, stage=%d), want no classification", got, state.ircStage)
	}
}

func TestNDPI46IRCWebPOSTPacketBudget(t *testing.T) {
	state := &nativeDPIDetectionFlowState{packets: 11}
	payload := []byte("POST /chat?server=irc.example HTTP/1.1\r\nHost: webchat.example\r\n\r\ninterface=x&Nick=alice")
	if got := ndpi46IRCWebSearch(payload, state); got != "" || !state.ircExcluded || state.ircStage != 0 {
		t.Fatalf("late Web-IRC packet=(%q, excluded=%v, stage=%d), want excluded/no stage", got, state.ircExcluded, state.ircStage)
	}
}

func TestNativeDPIWebIRCOverridesPriorHTTPGuess(t *testing.T) {
	r := newNativeDPIReader(t.TempDir())
	now := time.Unix(1_800_000_780, 0)
	client := netip.MustParseAddr("192.0.2.78")
	server := netip.MustParseAddr("198.51.100.78")
	state := &nativeDPIDetectionFlowState{packets: 2, application: "HTTP", ircStage: 1}
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52078, dstPort: 8080, seq: 2000,
		payload: []byte("interface=x&Nick=alice"),
	}
	app := r.detectTCP(packet, now, state)
	if app != "IRC" {
		t.Fatalf("HTTP-followup Web-IRC packet=%q, want IRC", app)
	}
}

func TestNativeDPIWebIRCBodyRefinesHTTPFlowAcrossPackets(t *testing.T) {
	r := newNativeDPIReader(t.TempDir())
	now := time.Unix(1_800_000_781, 0)
	client := netip.MustParseAddr("192.0.2.79")
	server := netip.MustParseAddr("198.51.100.79")
	body := []byte("interface=x&nickname=alice")
	headers := []byte("POST /chat?server=irc.example.test HTTP/1.1\r\nHost: webchat.example.test\r\nContent-Length: 26\r\n\r\n")
	first := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52079, dstPort: 8080, seq: 3000,
		payload: headers,
	}
	if !r.processPacket(first, now) {
		t.Fatal("header-only Web-IRC POST was not initially recognized as HTTP")
	}
	flowKey := nativeDPIDetectionFlowKey(first)
	state := r.flowStates[flowKey]
	if state == nil || state.application != "HTTP" || state.ircStage != 1 || !state.detectionComplete {
		t.Fatalf("initial HTTP state=%#v, want HTTP with Web-IRC stage 1", state)
	}

	second := first
	second.seq += uint32(len(headers))
	second.payload = body
	if !r.processPacket(second, now.Add(time.Millisecond)) {
		t.Fatal("follow-up Web-IRC body packet was not processed")
	}
	if state.application != "IRC" || !state.detectionComplete {
		t.Fatalf("follow-up state app=%q complete=%v, want IRC/complete", state.application, state.detectionComplete)
	}
	for _, direction := range []struct {
		src netip.Addr
		dst netip.Addr
		sp  uint16
		dp  uint16
	}{{client, server, 52079, 8080}, {server, client, 8080, 52079}} {
		key := tupleKey("tcp", direction.src.String(), direction.dst.String(), int(direction.sp), int(direction.dp))
		entry, ok := r.entries[key]
		if !ok || entry.App != "IRC" {
			t.Errorf("dpi.map entry %q=%#v present=%v, want IRC", key, entry, ok)
		}
	}
}
