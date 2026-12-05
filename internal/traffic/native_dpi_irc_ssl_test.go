package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func ircSSLPacket(clientToServer bool, length int, responseLength uint16) networkPacket {
	client := netip.MustParseAddr("192.0.2.180")
	server := netip.MustParseAddr("198.51.100.180")
	packet := networkPacket{protocol: ipProtoTCP, src: client, dst: server, srcPort: 52180, dstPort: 6697}
	if !clientToServer {
		packet.src, packet.dst = packet.dst, packet.src
		packet.srcPort, packet.dstPort = packet.dstPort, packet.srcPort
	}
	if length == 4 {
		packet.payload = make([]byte, 4)
		binary.BigEndian.PutUint16(packet.payload[2:], responseLength)
	} else {
		packet.payload = make([]byte, length)
	}
	return packet
}

func TestNDPI46IRCSSLFastDetectSequenceFamilies(t *testing.T) {
	tests := []struct {
		name     string
		lengths  []int
		response uint16
	}{
		{name: "1460 1460 1176 to 4096", lengths: []int{1460, 1460, 1176}, response: 4096},
		{name: "1460 1460 1176 to 8192", lengths: []int{1460, 1460, 1176}, response: 8192},
		{name: "1448 1448 1200 to 4096", lengths: []int{1448, 1448, 1200}, response: 4096},
		{name: "1448 1448 1200 to 8192", lengths: []int{1448, 1448, 1200}, response: 8192},
		{name: "1380 to 1380", lengths: []int{1380}, response: 1380},
		{name: "1380 to 2760", lengths: []int{1380}, response: 2760},
		{name: "1200 to 1200", lengths: []int{1200}, response: 1200},
		{name: "1200 to 2400", lengths: []int{1200}, response: 2400},
		{name: "1024 to 1024", lengths: []int{1024}, response: 1024},
		{name: "1024 to 2048", lengths: []int{1024}, response: 2048},
		{name: "1248 to 1248", lengths: []int{1248}, response: 1248},
		{name: "1248 to 2496", lengths: []int{1248}, response: 2496},
		{name: "five 1448 then 952 to 8192", lengths: []int{1448, 1448, 1448, 1448, 1448, 952}, response: 8192},
		{name: "1024 1448 1448 1200 1448 600 to 7168", lengths: []int{1024, 1448, 1448, 1200, 1448, 600}, response: 7168},
		{name: "1024 1380 to 2404", lengths: []int{1024, 1380}, response: 2404},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := &nativeDPIDetectionFlowState{}
			for i, length := range tt.lengths {
				packet := ircSSLPacket(true, length, 0)
				consumed, detected := ndpi46IRCSSLFastDetect(packet, state)
				if !consumed || detected {
					t.Fatalf("client packet %d (len=%d)=(consumed=%v,detected=%v), want consumed intermediate", i+1, length, consumed, detected)
				}
			}
			response := ircSSLPacket(false, 4, tt.response)
			consumed, detected := ndpi46IRCSSLFastDetect(response, state)
			if !consumed || !detected {
				t.Fatalf("server response %d=(consumed=%v,detected=%v), want final IRC match", tt.response, consumed, detected)
			}
		})
	}
}

func TestNDPI46IRCSSLFastDetectRequiresOppositeDirectionAndExactResponse(t *testing.T) {
	state := &nativeDPIDetectionFlowState{}
	for _, length := range []int{1460, 1460, 1176} {
		if consumed, detected := ndpi46IRCSSLFastDetect(ircSSLPacket(true, length, 0), state); !consumed || detected {
			t.Fatalf("sequence payload len=%d=(%v,%v), want consumed intermediate", length, consumed, detected)
		}
	}
	if consumed, detected := ndpi46IRCSSLFastDetect(ircSSLPacket(true, 4, 4096), state); consumed || detected {
		t.Fatalf("same-direction response=(%v,%v), want no match", consumed, detected)
	}
	if consumed, detected := ndpi46IRCSSLFastDetect(ircSSLPacket(false, 4, 4097), state); consumed || detected {
		t.Fatalf("wrong response length=(%v,%v), want no match", consumed, detected)
	}
	if consumed, detected := ndpi46IRCSSLFastDetect(ircSSLPacket(false, 4, 4096), state); !consumed || !detected {
		t.Fatalf("valid opposite-direction response=(%v,%v), want IRC match", consumed, detected)
	}
}

func TestNDPI46IRCSSLFastDetectRunsBeforePlaintextLineGate(t *testing.T) {
	state := &nativeDPIDetectionFlowState{packets: 1}
	for i, length := range []int{1460, 1460, 1176} {
		packet := ircSSLPacket(true, length, 0)
		app := ndpi46IRCSearch(packet, state)
		if app != "" {
			t.Fatalf("intermediate payload %d=%q, want consumed without classification", i, app)
		}
		state.packets++
	}
	app := ndpi46IRCSearch(ircSSLPacket(false, 4, 4096), state)
	if app != "IRC" {
		t.Fatalf("final IRC SSL response=%q, want IRC", app)
	}
}

func TestNativeDPIIRCSSLSequenceClassifiesBothDirections(t *testing.T) {
	r := newNativeDPIReader(t.TempDir())
	now := time.Unix(1_800_000_880, 0)
	sequence := []networkPacket{
		ircSSLPacket(true, 1460, 0),
		ircSSLPacket(true, 1460, 0),
		ircSSLPacket(true, 1176, 0),
		ircSSLPacket(false, 4, 4096),
	}
	for i, packet := range sequence {
		packet.seq = uint32(1000 + i*2000)
		if got := r.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond)); got != (i == len(sequence)-1) {
			t.Fatalf("packet %d classified=%v, want %v", i+1, got, i == len(sequence)-1)
		}
	}
	flowKey := nativeDPIDetectionFlowKey(sequence[len(sequence)-1])
	state := r.flowStates[flowKey]
	if state == nil || state.application != "IRC" || !state.detectionComplete {
		t.Fatalf("IRC SSL flow state=%#v, want completed IRC flow", state)
	}
	// Protocols without flow-scoped risk metadata are published on the
	// direction whose packet completed identification, matching the existing
	// native DPI record model. The bidirectional flow state itself is shared.
	response := sequence[len(sequence)-1]
	key := tupleKey("tcp", response.src.String(), response.dst.String(), int(response.srcPort), int(response.dstPort))
	entry, ok := r.entries[key]
	if !ok || entry.App != "IRC" {
		t.Fatalf("IRC SSL dpi.map entry %q=%#v present=%v, want IRC", key, entry, ok)
	}
}
