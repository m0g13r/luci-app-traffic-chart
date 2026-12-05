package traffic

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func bitTorrentHandshake() []byte {
	b := []byte{19}
	b = append(b, "BitTorrent protocol"...)
	b = append(b, make([]byte, 8)...)                // reserved
	b = append(b, bytes.Repeat([]byte{0x11}, 20)...) // info_hash
	b = append(b, bytes.Repeat([]byte{0x22}, 20)...) // peer_id
	return b
}

func bitTorrentDHT(kind string) []byte {
	id := bytes.Repeat([]byte{0x33}, 20)
	switch kind {
	case "ping":
		b := []byte("d1:ad2:id20:")
		b = append(b, id...)
		return append(b, "e1:q4:ping1:t2:aa1:y1:qe"...)
	case "response":
		b := []byte("d1:rd2:id20:")
		b = append(b, id...)
		return append(b, "e1:t2:aa1:y1:re"...)
	default: // error
		return []byte("d1:eli201e23:A Generic Error Occurrede1:t2:aa1:y1:ee")
	}
}

func bitTorrentUDPTrackerConnect() []byte {
	b := append([]byte(nil), bitTorrentUDPMagic...)
	b = append(b, 0, 0, 0, 0)
	return append(b, 0xde, 0xad, 0xbe, 0xef)
}

func TestBitTorrentSignatures(t *testing.T) {
	tcp := map[string]struct {
		payload []byte
		want    bool
	}{
		"handshake":           {bitTorrentHandshake(), true},
		"handshake prefix":    {append([]byte{19}, "BitTorrent protocol"...), true},
		"wrong protocol name": {append([]byte{19}, "BitTorrent protocoX"...), false},
		"wrong length byte":   {append([]byte{18}, "BitTorrent protocol"...), false},
		"truncated handshake": {append([]byte{19}, "BitTorrent proto"...), false},
		"announce":            {[]byte("GET /announce?info_hash=%12%34&peer_id=x&port=6881 HTTP/1.1\r\nHost: t\r\n\r\n"), true},
		"scrape":              {[]byte("GET /scrape?info_hash=%12%34 HTTP/1.0\r\n\r\n"), true},
		"tracker path prefix": {[]byte("GET /a/b/announce?info_hash=%12 HTTP/1.1\r\n\r\n"), true},
		"plain GET":           {[]byte("GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n"), false},
		"info_hash only body": {[]byte("GET /x HTTP/1.1\r\nX: info_hash=1\r\n\r\n"), false},
		"announce w/o hash":   {[]byte("GET /announce HTTP/1.1\r\n\r\n"), false},
		"empty":               {nil, false},
	}
	for name, tc := range tcp {
		if got := isBitTorrentTCP(tc.payload); got != tc.want {
			t.Errorf("TCP %s: got %v want %v", name, got, tc.want)
		}
	}
	udp := map[string]struct {
		payload []byte
		want    bool
	}{
		"lsd":                  {[]byte("BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\n\r\n"), true},
		"dht ping":             {bitTorrentDHT("ping"), true},
		"dht response":         {bitTorrentDHT("response"), true},
		"dht error":            {bitTorrentDHT("error"), true},
		"udp tracker connect":  {bitTorrentUDPTrackerConnect(), true},
		"dht query type r":     {append(bitTorrentDHT("ping")[:len(bitTorrentDHT("ping"))-8], "1:y1:re"...), false},
		"dht not terminated":   {append(bitTorrentDHT("ping"), 'x'), false},
		"tracker wrong action": {append(append(append([]byte(nil), bitTorrentUDPMagic...), 0, 0, 0, 1), 1, 2, 3, 4), false},
		"tracker wrong length": {append(bitTorrentUDPTrackerConnect(), 0), false},
		"short dht prefix":     {[]byte("d1:ad2:id20:e"), false},
		"random":               {bytes.Repeat([]byte{0x5a}, 64), false},
	}
	for name, tc := range udp {
		if got := isBitTorrentUDP(tc.payload); got != tc.want {
			t.Errorf("UDP %s: got %v want %v", name, got, tc.want)
		}
	}
}

func TestBitTorrentIsRecordedWithNetifyProtocolID37(t *testing.T) {
	now := time.Unix(1_801_300_000, 0)
	packets := map[string]networkPacket{
		"handshake": extraTCPPacket(50000, 51413, bitTorrentHandshake()),
		"tracker":   extraTCPPacket(50000, 80, []byte("GET /announce?info_hash=%12%34&port=1 HTTP/1.1\r\nHost: t\r\n\r\n")),
		"dht":       extraUDPPacket(6881, 6881, bitTorrentDHT("ping")),
		"lsd":       extraUDPPacket(6771, 6771, []byte("BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\n\r\n")),
		"udptrk":    extraUDPPacket(50000, 6969, bitTorrentUDPTrackerConnect()),
	}
	for name, packet := range packets {
		t.Run(name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			if !reader.processPacket(packet, now) {
				t.Fatal("BitTorrent not accepted")
			}
			key := tupleKey(protocolName(packet.protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
			entry, ok := reader.entries[key]
			if !ok || entry.App != "BitTorrent" || entry.ProtocolID != 37 || entry.MasterID != 37 {
				t.Fatalf("entry=%#v present=%v; want App=BitTorrent with Netify ID 37/37", entry, ok)
			}
		})
	}
}

func TestBitTorrentFollowsPolicyDefault(t *testing.T) {
	now := time.Unix(1_801_300_100, 0)
	packet := extraTCPPacket(50000, 51413, bitTorrentHandshake())

	excluded, err := parseNetifyProtocolPolicy("ALL=exclude")
	if err != nil {
		t.Fatal(err)
	}
	reader := newNativeDPIReader("")
	reader.protocolPolicy = excluded
	reader.processPacket(packet, now)
	for key, entry := range reader.entries {
		if entry.App == "BitTorrent" {
			t.Fatalf("ALL=exclude still recorded BitTorrent at %s", key)
		}
	}

	// A selector for an unrelated protocol must not re-enable it.
	other, err := parseNetifyProtocolPolicy("ALL=exclude,DNS=include")
	if err != nil {
		t.Fatal(err)
	}
	reader = newNativeDPIReader("")
	reader.protocolPolicy = other
	reader.processPacket(packet, now)
	for _, entry := range reader.entries {
		if entry.App == "BitTorrent" {
			t.Fatal("DNS=include re-enabled BitTorrent")
		}
	}

	// A selector for BitTorrent itself, by name and by Netify ID 37, does.
	for _, directive := range []string{"ALL=exclude,BITTORRENT=include", "ALL=exclude,37=include"} {
		policy, err := parseNetifyProtocolPolicy(directive)
		if err != nil {
			t.Fatal(err)
		}
		if !policy.Allows("BitTorrent") {
			t.Fatalf("%q did not enable BitTorrent", directive)
		}
	}

	// An unknown application name is never allowed, regardless of the default.
	if defaultNetifyProtocolPolicy().Allows("NotAProtocol") {
		t.Fatal("unlisted unknown application must stay disallowed")
	}
	if !defaultNetifyProtocolPolicy().Allows("BitTorrent") {
		t.Fatal("default policy must allow BitTorrent")
	}
}

func TestBitTorrentDoesNotShadowOrdinaryHTTPAndUDP(t *testing.T) {
	now := time.Unix(1_801_300_200, 0)
	reader := newNativeDPIReader("")
	get := extraTCPPacket(50000, 80, []byte("GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	reader.processPacket(get, now)
	key := tupleKey("tcp", get.src.String(), get.dst.String(), int(get.srcPort), int(get.dstPort))
	if entry := reader.entries[key]; entry.App != "HTTP" {
		t.Fatalf("plain HTTP GET classified as %q, want HTTP", entry.App)
	}
}

func TestBitTorrentSurvivesDPIMapRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/" + nativeDPIMapFile
	now := time.Unix(1_801_300_300, 0)
	reader := newNativeDPIReader(dir)
	packet := extraTCPPacket(50000, 51413, bitTorrentHandshake())
	if !reader.processPacket(packet, now) {
		t.Fatal("BitTorrent not accepted")
	}
	if err := reader.flush(now, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		_, entry, ok := parseNativeDPIMapLine(line, now.Unix())
		if ok && entry.App == "BitTorrent" {
			found = true
			if entry.ProtocolID != 37 || entry.MasterID != 37 {
				t.Fatalf("round-tripped IDs=%d/%d, want 37/37", entry.ProtocolID, entry.MasterID)
			}
		}
	}
	if !found {
		t.Fatalf("BitTorrent row missing or rejected by the map parser:\n%s", data)
	}
}

func TestBitTorrentDetectorsNeverPanicOnArbitraryInput(t *testing.T) {
	prefixes := [][]byte{
		nil, {19}, append([]byte{19}, "BitTorrent protocol"...), []byte("GET /"), []byte("GET /announce?info_hash="),
		bitTorrentLSDPrefix, bitTorrentUDPMagic, bitTorrentDHTQuery, bitTorrentDHTResponse, bitTorrentDHTError,
	}
	rng := uint32(0x1234abcd)
	next := func() byte {
		rng = rng*1664525 + 1013904223
		return byte(rng >> 24)
	}
	for _, prefix := range prefixes {
		for length := 0; length <= 80; length++ {
			for round := 0; round < 40; round++ {
				payload := append([]byte(nil), prefix...)
				for len(payload) < length {
					payload = append(payload, next())
				}
				payload = payload[:length]
				if round%3 == 0 && length > 0 {
					payload[length-1] = 'e'
				}
				_ = isBitTorrentTCP(payload)
				_ = isBitTorrentUDP(payload)
			}
		}
	}
}
