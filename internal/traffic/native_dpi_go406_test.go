package traffic

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Netify IDs and categories come from the published Netify protocol catalog
// (https://www.netify.ai/documentation/agent/protocols/catalog and /categories);
// nDPI detector IDs from ndpi_protocol_ids.h of nDPI 4.14.
func TestGo406RegistryMatchesPublishedCatalog(t *testing.T) {
	cases := []struct {
		app        string
		netifyID   netifyProtocolID
		detectorID ndpiProtocolID
		category   uint32
	}{
		{"BitTorrent", 37, 37, 5},
		{"Gnutella", 35, 35, 5},
		{"eDonkey", 36, 36, 5},
		{"Syncthing", 312, 313, 5},
		{"XDMCP", 15, 15, 18},
		{"HSRP", 276, 282, 14},
		{"TuyaLAN", 304, 331, 9},
		{"Mumble", 356, 387, 20},
		{"WorldOfWarcraft", 76, 213, 7},
		{"Blizzard", 433, 213, 7},
	}
	seen := map[netifyProtocolID]string{}
	for _, c := range cases {
		info, ok := netifyProtocolForApp(c.app)
		if !ok {
			t.Fatalf("%s is not registered", c.app)
		}
		if info.ID != c.netifyID || info.MasterID != c.netifyID || info.DetectorID != c.detectorID {
			t.Errorf("%s: ID/master/detector = %d/%d/%d, want %d/%d/%d", c.app,
				info.ID, info.MasterID, info.DetectorID, c.netifyID, c.netifyID, c.detectorID)
		}
		if info.ProtocolCategoryID != c.category {
			t.Errorf("%s: category ID = %d, want %d", c.app, info.ProtocolCategoryID, c.category)
		}
		if other, dup := seen[c.netifyID]; dup {
			t.Errorf("Netify ID %d used by both %s and %s", c.netifyID, other, c.app)
		}
		seen[c.netifyID] = c.app
		if got := netifyDetectorByProtocolID[c.netifyID]; got != c.detectorID {
			t.Errorf("%s: reverse mapping = %d, want %d", c.app, got, c.detectorID)
		}
		// Every new protocol is addressable by name and by Netify ID.
		for _, selector := range []string{info.Name, c.app, strconv.Itoa(int(c.netifyID))} {
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + selector + "=include")
			if err != nil {
				t.Fatal(err)
			}
			if !policy.Allows(c.app) {
				t.Errorf("selector %q does not enable %s", selector, c.app)
			}
			other, err := parseNetifyProtocolPolicy("ALL=exclude,DNS=include")
			if err != nil {
				t.Fatal(err)
			}
			if other.Allows(c.app) {
				t.Errorf("DNS=include enabled %s", c.app)
			}
		}
	}
	wantNameOnly := []string{
		"AnyDesk", "Discord", "Free Fire", "Github", "GithubActions", "GithubCopilot", "GithubPackages",
		"Iris", "JSON", "Libp2p", "MessagePack", "Meshtastic", "Nebula", "NetMotion",
		"Proton", "ProtonCalendar", "ProtonDocs", "ProtonDrive", "ProtonLumo", "ProtonMail",
		"ProtonMeet", "ProtonPass", "ProtonVPN", "ProtonWallet", "SBE", "Yggdrasil", "YouTubeKids",
	}
	if len(nativeNameOnlyApplications) != len(wantNameOnly) {
		t.Fatalf("name-only application set = %v, want %v", nativeNameOnlyApplications, wantNameOnly)
	}
	for _, app := range wantNameOnly {
		if !nativeNameOnlyApplications[app] {
			t.Errorf("name-only application %q is not registered", app)
		}
		if _, ok := netifyProtocolForApp(app); ok {
			t.Errorf("name-only application %q unexpectedly has an unverified Netify protocol ID", app)
		}
		if !defaultNetifyProtocolPolicy().Allows(app) {
			t.Errorf("default protocol policy does not allow name-only application %q", app)
		}
		policy, err := parseNetifyProtocolPolicy("ALL=exclude")
		if err != nil {
			t.Fatal(err)
		}
		if policy.Allows(app) {
			t.Errorf("ALL=exclude still allows name-only application %q", app)
		}
	}
	selective, err := parseNetifyProtocolPolicy("ALL=exclude,Meshtastic=include")
	if err != nil {
		t.Fatal(err)
	}
	if !selective.Allows("Meshtastic") || selective.Allows("JSON") {
		t.Errorf("name-only selector override failed: Meshtastic=%t JSON=%t", selective.Allows("Meshtastic"), selective.Allows("JSON"))
	}
	caseInsensitive, err := parseNetifyProtocolPolicy("ALL=exclude,json=include")
	if err != nil {
		t.Fatal(err)
	}
	if !caseInsensitive.Allows("JSON") {
		t.Fatal("name-only selector is not case-insensitive")
	}
}

func go406Detect(t *testing.T, packets ...networkPacket) string {
	t.Helper()
	reader := newNativeDPIReader("")
	now := time.Unix(1_801_400_000, 0)
	var last networkPacket
	for _, packet := range packets {
		reader.processPacket(packet, now)
		last = packet
	}
	for _, packet := range packets {
		key := tupleKey(protocolName(packet.protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
		if entry, ok := reader.entries[key]; ok {
			return entry.App
		}
	}
	_ = last
	return ""
}

func withAddrs(p networkPacket, src, dst string) networkPacket {
	p.src, p.dst = netip.MustParseAddr(src), netip.MustParseAddr(dst)
	return p
}

func reversed(p networkPacket) networkPacket {
	p.src, p.dst = p.dst, p.src
	p.srcPort, p.dstPort = p.dstPort, p.srcPort
	return p
}

func eDonkeyMessage(proto byte, body int) []byte {
	b := make([]byte, 5+body)
	b[0] = proto
	binary.LittleEndian.PutUint32(b[1:5], uint32(body))
	return b
}

func TestGo406EDonkey(t *testing.T) {
	for _, proto := range []byte{0xE3, 0xC5, 0xD4} {
		if got := go406Detect(t, extraTCPPacket(50000, 4662, eDonkeyMessage(proto, 20))); got != "eDonkey" {
			t.Errorf("proto %#x: got %q", proto, got)
		}
	}
	bad := eDonkeyMessage(0xE3, 20)
	bad[1]++ // length field no longer matches
	for name, payload := range map[string][]byte{
		"length mismatch": bad,
		"wrong protocol":  eDonkeyMessage(0xE4, 20),
		"too short":       {0xE3, 0, 0, 0, 0},
	} {
		if got := go406Detect(t, extraTCPPacket(50000, 4662, payload)); got == "eDonkey" {
			t.Errorf("%s was classified as eDonkey", name)
		}
	}
}

func TestGo406EDonkeyFirstPayloadMismatchExcludesFlow(t *testing.T) {
	// nDPI removes the detector after the first eligible non-matching payload.
	noise := extraTCPPacket(50000, 4662, []byte("hello world, not edonkey"))
	noise.seq = 1
	good := extraTCPPacket(50000, 4662, eDonkeyMessage(0xE3, 20))
	good.seq = 2000
	if got := go406Detect(t, noise, good); got == "eDonkey" {
		t.Fatal("eDonkey matched after the detector was excluded by the first payload")
	}
}

func TestGo406EDonkeyRetransmissionIsNotACountedPayload(t *testing.T) {
	// An exact duplicate segment must not be fed to the dissector twice; the
	// detector still sees the first copy and classifies it.
	p := extraTCPPacket(50000, 4662, eDonkeyMessage(0xE3, 20))
	if got := go406Detect(t, p, p); got != "eDonkey" {
		t.Fatalf("got %q", got)
	}
}

func TestGo406XDMCP(t *testing.T) {
	x11 := make([]byte, 48)
	x11[0], x11[1] = 0x6c, 0x00
	binary.BigEndian.PutUint16(x11[6:8], 0x1200)
	binary.BigEndian.PutUint16(x11[8:10], 0x1000)
	for _, port := range []uint16{6000, 6003, 6005} {
		if got := go406Detect(t, extraTCPPacket(50000, port, x11)); got != "XDMCP" {
			t.Errorf("X11 port %d: got %q", port, got)
		}
	}
	if got := go406Detect(t, extraTCPPacket(50000, 6006, x11)); got == "XDMCP" {
		t.Error("port 6006 is outside the X11 range")
	}
	udp := make([]byte, 6+4)
	binary.BigEndian.PutUint16(udp[0:2], 1)
	binary.BigEndian.PutUint16(udp[2:4], 2)
	binary.BigEndian.PutUint16(udp[4:6], 4)
	if got := go406Detect(t, extraUDPPacket(50000, 177, udp)); got != "XDMCP" {
		t.Errorf("XDMCP UDP: got %q", got)
	}
	binary.BigEndian.PutUint16(udp[4:6], 5) // inconsistent length
	if got := go406Detect(t, extraUDPPacket(50000, 177, udp)); got == "XDMCP" {
		t.Error("inconsistent XDMCP length accepted")
	}
}

func TestGo406HSRP(t *testing.T) {
	v0 := make([]byte, 20)
	v2 := make([]byte, 42)
	v2[2], v2[5] = 0x02, 0x04
	v4 := func(dst string, payload []byte) networkPacket {
		return withAddrs(extraUDPPacket(1985, 1985, payload), "192.0.2.1", dst)
	}
	if got := go406Detect(t, v4("224.0.0.2", v0)); got != "HSRP" {
		t.Errorf("v0: got %q", got)
	}
	if got := go406Detect(t, v4("224.0.0.102", v2)); got != "HSRP" {
		t.Errorf("v2: got %q", got)
	}
	if got := go406Detect(t, v4("224.0.0.9", v0)); got == "HSRP" {
		t.Error("wrong multicast group accepted")
	}
	// A v2 message to the wrong group must not match. p[0] != 0 keeps the
	// v0 rule out of play, so only the destination check can reject it.
	v2wrongGroup := append([]byte(nil), v2...)
	v2wrongGroup[0] = 0x01
	if got := go406Detect(t, v4("224.0.0.9", v2wrongGroup)); got == "HSRP" {
		t.Error("HSRPv2 to a foreign multicast group accepted")
	}
	if got := go406Detect(t, v4("224.0.0.2", v2wrongGroup)); got == "HSRP" {
		t.Error("HSRPv2 to the v0 group accepted")
	}
	v0bad := append([]byte(nil), v0...)
	v0bad[7] = 1 // reserved byte must be zero
	if got := go406Detect(t, v4("224.0.0.2", v0bad)); got == "HSRP" {
		t.Error("non-zero reserved byte accepted")
	}
	v6 := withAddrs(extraUDPPacket(2029, 2029, []byte{0x03, 0, 0, 0}), "fe80::1", "ff02::66")
	if got := go406Detect(t, v6); got != "HSRP" {
		t.Errorf("v6: got %q", got)
	}
	v6bad := withAddrs(extraUDPPacket(2029, 2029, []byte{0x05, 0, 0, 0}), "fe80::1", "ff02::66")
	if got := go406Detect(t, v6bad); got == "HSRP" {
		t.Error("message type > 4 accepted")
	}
}

func TestGo406Syncthing(t *testing.T) {
	good := []byte{0x2E, 0xA7, 0xD9, 0x0B, 0x0a, 0x00}
	if got := go406Detect(t, extraUDPPacket(50000, 21027, good)); got != "Syncthing" {
		t.Errorf("got %q", got)
	}
	for name, payload := range map[string][]byte{
		"wrong magic": {0x2E, 0xA7, 0xD9, 0x0C, 0x0a, 0x00},
		"magic only":  {0x2E, 0xA7, 0xD9, 0x0B}, // nDPI requires more than four bytes
	} {
		if got := go406Detect(t, extraUDPPacket(50000, 21027, payload)); got == "Syncthing" {
			t.Errorf("%s accepted", name)
		}
	}
}

func tuyaPacket(total int) []byte {
	b := make([]byte, total)
	binary.BigEndian.PutUint32(b[0:4], 0x000055AA)
	binary.BigEndian.PutUint32(b[4:8], 0x0d)
	copy(b[total-4:], []byte{0x00, 0x00, 0xAA, 0x55})
	return b
}

func TestGo406TuyaLAN(t *testing.T) {
	if got := go406Detect(t, extraUDPPacket(50000, 6667, tuyaPacket(32))); got != "TuyaLAN" {
		t.Errorf("got %q", got)
	}
	noSuffix := tuyaPacket(32)
	noSuffix[31] = 0
	oversized := tuyaPacket(32)
	binary.BigEndian.PutUint32(oversized[4:8], 33) // announces more than was received
	for name, payload := range map[string][]byte{
		"bad suffix":  noSuffix,
		"length>size": oversized,
		"too short":   tuyaPacket(15),
	} {
		if got := go406Detect(t, extraUDPPacket(50000, 6667, payload)); got == "TuyaLAN" {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestGo406MumbleNeedsPingThenEchoedReply(t *testing.T) {
	ping := make([]byte, 12)
	binary.BigEndian.PutUint64(ping[4:12], 0x1122334455667788)
	reply := make([]byte, 24)
	binary.BigEndian.PutUint64(reply[4:12], 0x1122334455667788)

	client := extraUDPPacket(50000, 64738, ping)
	server := reversed(extraUDPPacket(50000, 64738, reply))
	if got := go406Detect(t, client, server); got != "Mumble" {
		t.Fatalf("ping+reply: got %q", got)
	}
	// A ping alone is not enough.
	if got := go406Detect(t, client); got == "Mumble" {
		t.Fatal("ping alone classified as Mumble")
	}
	// A reply with a different ident is rejected.
	other := make([]byte, 24)
	binary.BigEndian.PutUint64(other[4:12], 1)
	if got := go406Detect(t, client, reversed(extraUDPPacket(50000, 64738, other))); got == "Mumble" {
		t.Fatal("reply with a different ident accepted")
	}
	// A 12-byte packet from the server side is not a client ping.
	if got := go406Detect(t, reversed(extraUDPPacket(50000, 64738, ping))); got == "Mumble" {
		t.Fatal("server-side 12-byte packet treated as ping")
	}
}

func TestGo406Gnutella(t *testing.T) {
	tcp := map[string][]byte{
		"handshake":     []byte("GNUTELLA/0.6 200 OK\r\n"),
		"connect":       []byte("GNUTELLA CONNECT/0.6\r\nUser-Agent: X\r\n\r\n"),
		"push-proxy":    []byte("HEAD /gnutella/push-proxy?ServerID=abcdefghij HTTP/1.1\r\n\r\n"),
		"push guid":     append([]byte("PUSH guid:"), bytes.Repeat([]byte{'a'}, 36)...),
		"get x-gnut":    []byte("GET /get/1/file HTTP/1.1\r\nHost: a\r\nX-Gnutella-Content-URN: urn\r\nX-Queue: 1\r\n\r\n"),
		"get urn:sha1":  []byte("GET /uri-res/N2R?urn:sha1:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567 HTTP/1.1\r\n"),
		"bearshare":     []byte("GET / HTTP/1.1\r\nUser-Agent: BearShare Lite 1.0 build\r\nHost: example.test\r\n\r\n"),
		"tigertree get": append([]byte("GET /gnutella/tigertree/v3?urn:tree:tiger/:ABCDEFG HTTP/1.1\r\n"), bytes.Repeat([]byte("X"), 260)...),
	}
	for name, payload := range tcp {
		if got := go406Detect(t, extraTCPPacket(50000, 6346, payload)); got != "Gnutella" {
			t.Errorf("tcp %s: got %q", name, got)
		}
	}
	// Plain browsing is not Gnutella.
	plain := []byte("GET /index.html HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
	if got := go406Detect(t, extraTCPPacket(50000, 80, plain)); got != "HTTP" {
		t.Errorf("plain HTTP: got %q", got)
	}

	gtkg := make([]byte, 40)
	copy(gtkg[24:28], "GTKG")
	binary.LittleEndian.PutUint32(gtkg[19:23], uint32(len(gtkg)-23))
	gnd := append([]byte("GND"), make([]byte, 5)...)
	gnd[6], gnd[7] = 0x01, 0x00
	udp := map[string][]byte{
		"mojito gtkg": gtkg,
		"GND ping":    gnd,
		"GND\\x10":    {'G', 'N', 'D', 0x10, 0, 0},
		"sha1 73":     append(make([]byte, 32), append([]byte("urn:sha1:"), make([]byte, 32)...)...),
	}
	for name, payload := range udp {
		if got := go406Detect(t, extraUDPPacket(50000, 6346, payload)); got != "Gnutella" {
			t.Errorf("udp %s: got %q", name, got)
		}
	}
	badGTKG := append([]byte(nil), gtkg...)
	binary.LittleEndian.PutUint32(badGTKG[19:23], 1)
	if got := go406Detect(t, extraUDPPacket(50000, 6346, badGTKG)); got == "Gnutella" {
		t.Error("GTKG with an inconsistent length accepted")
	}
}

func TestGo406GnutellaFirstPayloadMismatchExcludesFlow(t *testing.T) {
	// nDPI excludes the Gnutella detector on the first eligible payload that
	// matches none of its signatures (the Neonet staging is not ported), so a
	// later genuine handshake on the same flow must not revive it.
	noise := extraTCPPacket(50000, 6346, []byte("this is not a gnutella packet at all"))
	handshake := extraTCPPacket(50000, 6346, []byte("GNUTELLA/0.6 200 OK\r\n"))
	handshake.seq = 5000
	if got := go406Detect(t, noise, handshake); got == "Gnutella" {
		t.Fatal("Gnutella matched after its detector was excluded by the first payload")
	}
	// A one-byte payload is not eligible and must not exclude anything.
	tiny := extraTCPPacket(50000, 6346, []byte{0x00})
	if got := go406Detect(t, tiny, handshake); got != "Gnutella" {
		t.Fatalf("a payload shorter than two bytes excluded the detector: got %q", got)
	}
}

func TestGo406GnutellaGIVKeepsDetectorAlive(t *testing.T) {
	giv := append([]byte("GIV 0:0123456789ABCDEF0123456789ABCDEF/file\n"), '\n')
	first := extraTCPPacket(50000, 6346, giv)
	second := extraTCPPacket(50000, 6346, []byte("GNUTELLA/0.6 200 OK\r\n"))
	second.seq = 5000
	if got := go406Detect(t, first, second); got != "Gnutella" {
		t.Fatalf("GIV followed by a handshake: got %q, want Gnutella", got)
	}
}

func TestGo406NewProtocolsFollowPolicyDefault(t *testing.T) {
	excluded, err := parseNetifyProtocolPolicy("ALL=exclude")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_801_400_100, 0)
	for name, packet := range map[string]networkPacket{
		"edonkey":   extraTCPPacket(50000, 4662, eDonkeyMessage(0xE3, 20)),
		"syncthing": extraUDPPacket(50000, 21027, []byte{0x2E, 0xA7, 0xD9, 0x0B, 1, 2}),
		"tuya":      extraUDPPacket(50000, 6667, tuyaPacket(32)),
	} {
		reader := newNativeDPIReader("")
		reader.protocolPolicy = excluded
		reader.processPacket(packet, now)
		for _, entry := range reader.entries {
			switch entry.App {
			case "eDonkey", "Syncthing", "TuyaLAN":
				t.Errorf("%s recorded despite ALL=exclude", name)
			}
		}
	}
}

func TestGo406BitTorrentAdditions(t *testing.T) {
	hash20 := "%12%34%56%78%9a%bc%de%f0%11%22%33%44%55%66%77%88%99%aa%bb%cc"
	tcp := map[string][]byte{
		"webseed":      []byte("GET /webseed?info_hash=" + hash20 + " HTTP/1.1\r\n\r\n"),
		"azureus ua":   []byte("GET /files/x.bin HTTP/1.1\r\nHost: cdn.example.test\r\nUser-Agent: Azureus 5.7.6.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
		"btwebclient":  []byte("GET /files/x.bin HTTP/1.1\r\nHost: cdn.example.test\r\nUser-Agent: BTWebClient/3000\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
		"tracker 90+":  []byte("GET /tracker?x=1&info_hash=" + hash20 + "&peer_id=abcdefghij HTTP/1.1\r\nHost: t\r\n\r\n"),
		"ip2p":         []byte("GET /x HTTP/1.1\r\nHost: ip2p.com:80\r\nAccept: */*\r\nUser-Agent: a\r\n\r\n"),
		"data fid":     append(append([]byte("GET /data?fid="), bytes.Repeat([]byte("a"), 40)...), []byte("&size=12345 HTTP/1.1\r\n\r\n")...),
		"warez 80 pkt": append(append(append([]byte(nil), btUDPWarezPattern...), make([]byte, 32)...), append(btWarezPattern12, make([]byte, 16)...)...),
	}
	for name, payload := range tcp {
		if got := go406Detect(t, extraTCPPacket(50000, 80, payload)); got != "BitTorrent" {
			t.Errorf("tcp %s: got %q", name, got)
		}
	}
	// Ordinary browsers and invalid hashes stay HTTP.
	for name, payload := range map[string][]byte{
		"browser": []byte("GET /files/x.bin HTTP/1.1\r\nHost: cdn.example.test\r\nUser-Agent: Mozilla/5.0 (X11; Linux)\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
		// Longer than 90 bytes so the info_hash scan really runs; only two
		// hash units precede the CR, far fewer than the required twenty.
		"short hash":   []byte("GET /tracker?x=1&info_hash=%12%34 HTTP/1.1\r\nHost: tracker.example.test\r\nUser-Agent: curl/8\r\nAccept: */*\r\nX-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n"),
		"bad escape":   []byte("GET /tracker?info_hash=%zz%12%34%56%78%9a%bc%de%f0%11%22%33%44%55%66%77%88%99%aa%bb HTTP/1.1\r\nHost: t\r\nUser-Agent: curl/8\r\n\r\n"),
		"non-printing": []byte("GET /tracker?info_hash=\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14 HTTP/1.1\r\nHost: t\r\nUser-Agent: curl/8\r\n\r\n"),
	} {
		if got := go406Detect(t, extraTCPPacket(50000, 80, payload)); got == "BitTorrent" {
			t.Errorf("tcp %s misclassified as BitTorrent", name)
		}
	}
}

func utpV1(typ byte, connID uint16, extra []byte) []byte {
	b := make([]byte, 20)
	b[0] = typ<<4 | 1 // type in the high nibble, version 1 in the low nibble
	binary.BigEndian.PutUint16(b[2:4], connID)
	binary.BigEndian.PutUint32(b[4:8], 1_000_000)  // ts_usec
	binary.BigEndian.PutUint32(b[12:16], 0x100000) // window size
	return append(b, extra...)
}

func TestGo406UTPv1(t *testing.T) {
	if got := go406Detect(t, extraUDPPacket(40000, 41000, utpV1(4, 0x1234, nil))); got != "BitTorrent" { // ST_SYN
		t.Errorf("uTP SYN: got %q", got)
	}
	if got := go406Detect(t, extraUDPPacket(40000, 41000, utpV1(2, 0x1234, nil))); got != "BitTorrent" { // ST_STATE
		t.Errorf("uTP STATE: got %q", got)
	}
	// DATA alone is weak evidence: unconfirmed on the first packet ...
	data := utpV1(0, 0x1234, []byte("payload"))
	if got := go406Detect(t, extraUDPPacket(40000, 41000, data)); got == "BitTorrent" {
		t.Error("a single uTP DATA packet was accepted without confirmation")
	}
	// ... but accepted when it carries the BitTorrent handshake string.
	hs := utpV1(0, 0x1234, append([]byte{19}, btProtoString...))
	if got := go406Detect(t, extraUDPPacket(40000, 41000, hs)); got != "BitTorrent" {
		t.Errorf("uTP DATA with handshake: got %q", got)
	}
	for name, payload := range map[string][]byte{
		"conn id 0":     utpV1(4, 0, nil),
		"bad version":   append([]byte{4<<4 | 2}, utpV1(4, 1, nil)[1:]...),
		"bad type":      append([]byte{5<<4 | 1}, utpV1(4, 1, nil)[1:]...),
		"SYN with data": utpV1(4, 1, []byte{1, 2}),
	} {
		if got := go406Detect(t, extraUDPPacket(40000, 41000, payload)); got == "BitTorrent" {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestGo406BitTorrentUDPExclusions(t *testing.T) {
	syn := utpV1(4, 0x1234, nil)
	for name, packet := range map[string]networkPacket{
		"low port":         extraUDPPacket(40000, 443, syn),
		"teredo":           extraUDPPacket(40000, 3544, syn),
		"capwap":           extraUDPPacket(5246, 41000, syn),
		"broadcast dest":   withAddrs(extraUDPPacket(40000, 41000, syn), "192.0.2.10", "255.255.255.255"),
		"broadcast source": withAddrs(extraUDPPacket(40000, 41000, syn), "255.255.255.255", "192.0.2.10"),
	} {
		if got := go406Detect(t, packet); got == "BitTorrent" {
			t.Errorf("%s was classified as BitTorrent", name)
		}
	}
}

func TestGo406BitTorrentDoesNotShadowSpecificUDPProtocols(t *testing.T) {
	// WireGuard handshake initiation on a high port must stay WireGuard even
	// though its first byte looks like a uTP version.
	wg := make([]byte, 148)
	wg[0] = 1
	if got := go406Detect(t, extraUDPPacket(51820, 51820, wg)); got == "BitTorrent" {
		t.Fatal("WireGuard handshake classified as BitTorrent")
	}
}

func TestGo406PacketLineParserMatchesNDPISemantics(t *testing.T) {
	lines := ndpiParsePacketLines([]byte("GET / HTTP/1.1\r\nhost:   example.test  \r\nUSER-AGENT:Foo/1\r\nAccept: \r\n\r\nbody"))
	if string(lines.host) != "example.test" {
		t.Errorf("host = %q (prefix is case-insensitive and spaces are stripped)", lines.host)
	}
	if string(lines.userAgent) != "Foo/1" {
		t.Errorf("user agent = %q", lines.userAgent)
	}
	if lines.accept != nil {
		t.Errorf("an empty header value must read as absent, got %q", lines.accept)
	}
	// Without any CRLF nDPI parses no lines at all.
	if got := ndpiParsePacketLines([]byte("GET / HTTP/1.1")); len(got.lines) != 0 {
		t.Errorf("payload without CRLF produced %d lines", len(got.lines))
	}
	// The first line is never a header unless it contains a colon.
	if got := ndpiParsePacketLines([]byte("Host\r\nHost: x\r\n")); string(got.host) != "x" {
		t.Errorf("host = %q", got.host)
	}
	// Bounded at 64 lines.
	long := []byte(strings.Repeat("a: b\r\n", 200))
	if got := ndpiParsePacketLines(long); len(got.lines) > ndpiMaxParseLines {
		t.Errorf("parsed %d lines, limit is %d", len(got.lines), ndpiMaxParseLines)
	}
}

func TestGo406DetectorsNeverPanicOnArbitraryInput(t *testing.T) {
	prefixes := [][]byte{
		nil, {0xE3}, {0xE3, 1, 0, 0, 0}, {0x2E, 0xA7, 0xD9, 0x0B}, {0, 0, 0x55, 0xAA},
		[]byte("GNUTELLA"), []byte("GNUTELLA CONNECT/"), []byte("GET /get/"), []byte("GET /gnutella/"),
		[]byte("GND"), []byte("GND\x10"), []byte("GET "), []byte("POST "), []byte("GET /webseed?info_hash="),
		[]byte("GET /data?fid="), {0x14, 0, 0, 1}, utpV1(4, 1, nil), {0x6c, 0},
	}
	rng := uint32(0x9e3779b9)
	next := func() byte {
		rng = rng*1664525 + 1013904223
		return byte(rng >> 24)
	}
	state := &nativeDPIDetectionFlowState{}
	now := time.Unix(1_801_400_200, 0)
	for i := 0; i < 4000; i++ {
		payload := append([]byte(nil), prefixes[i%len(prefixes)]...)
		for n := int(next()) % 400; n > 0; n-- {
			payload = append(payload, next())
		}
		for _, packet := range []networkPacket{
			extraTCPPacket(uint16(next())<<8|uint16(next()), 6000+uint16(next()%8), payload),
			extraUDPPacket(uint16(next())<<8|uint16(next()), []uint16{177, 1985, 2029, 6346, 21027, 64738}[next()%6], payload),
			withAddrs(extraUDPPacket(2029, 2029, payload), "fe80::1", "ff02::66"),
		} {
			go406NoteClientDirection(packet, state)
			isEDonkeyMessage(packet, &nativeDPIDetectionFlowState{})
			isXDMCPMessage(packet, &nativeDPIDetectionFlowState{})
			isHSRPMessage(packet, &nativeDPIDetectionFlowState{})
			isSyncthingMessage(packet, &nativeDPIDetectionFlowState{})
			isTuyaLANMessage(packet, &nativeDPIDetectionFlowState{})
			isMumbleMessage(packet, state)
			isGnutellaMessage(packet, &nativeDPIDetectionFlowState{})
			isBitTorrentTCPnDPI(packet.payload)
			isBitTorrentUDPnDPI(packet, now, &nativeDPIDetectionFlowState{})
		}
	}
}
