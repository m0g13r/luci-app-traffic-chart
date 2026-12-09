package traffic

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"time"
)

// Go406 ports further packet dissectors from nDPI 4.14 (src/lib/protocols):
// eDonkey, XDMCP, HSRP, Syncthing, Tuya LAN, Mumble and Gnutella, and adds the
// deterministic BitTorrent rules of bittorrent.c on top of the BEP-derived
// signatures of Go405. Netify protocol IDs and categories were taken from the
// published Netify protocol catalog; nDPI detector IDs from
// ndpi_protocol_ids.h of the same nDPI release.
//
// Every dissector below follows nDPI's per-flow exclusion semantics: the first
// eligible payload packet that does not match removes the detector from the
// flow (NDPI_EXCLUDE_PROTO). The exclusion bits live in the flow state.

const (
	go406ExcludeEDonkey uint16 = 1 << iota
	go406ExcludeXDMCP
	go406ExcludeHSRP
	go406ExcludeSyncthing
	go406ExcludeTuya
	go406ExcludeMumble
	go406ExcludeGnutella
)

func (s *nativeDPIDetectionFlowState) go406IsExcluded(bit uint16) bool {
	return s.go406Excluded&bit != 0
}

func (s *nativeDPIDetectionFlowState) go406Exclude(bit uint16) {
	s.go406Excluded |= bit
}

// go406NoteClientDirection records the direction of the first packet of the
// flow, which nDPI treats as client-to-server (current_pkt_from_client_to_server).
func go406NoteClientDirection(packet networkPacket, state *nativeDPIDetectionFlowState) {
	if state == nil || state.go406ClientDirSet {
		return
	}
	state.go406ClientDir = nativeDPITCPDirection(packet)
	state.go406ClientDirSet = true
}

// isEDonkeyMessage mirrors ndpi_search_edonkey: a TCP payload longer than five
// bytes that starts with 0xE3 (eDonkey), 0xC5 (eMule extension) or 0xD4 (eMule
// compressed) and whose little-endian length field equals the remaining bytes.
func isEDonkeyMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoTCP || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeEDonkey) {
		return false
	}
	p := packet.payload
	if len(p) > 5 {
		switch p[0] {
		case 0xE3, 0xC5, 0xD4:
			if uint32(len(p)-5) == binary.LittleEndian.Uint32(p[1:5]) {
				return true
			}
		}
	}
	state.go406Exclude(go406ExcludeEDonkey)
	return false
}

// isXDMCPMessage mirrors ndpi_search_xdmcp: an X11 connection setup of exactly
// 48 bytes to TCP ports 6000-6005 or an XDMCP datagram to UDP/177 whose length
// field is consistent with the packet.
func isXDMCPMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || len(packet.payload) == 0 || state.go406IsExcluded(go406ExcludeXDMCP) {
		return false
	}
	p := packet.payload
	switch packet.protocol {
	case ipProtoTCP:
		if packet.dstPort >= 6000 && packet.dstPort <= 6005 && len(p) == 48 &&
			p[0] == 0x6c && p[1] == 0x00 &&
			binary.BigEndian.Uint16(p[6:8]) == 0x1200 && binary.BigEndian.Uint16(p[8:10]) == 0x1000 {
			return true
		}
	case ipProtoUDP:
		if packet.dstPort == 177 && len(p) >= 6 && len(p) == 6+int(binary.BigEndian.Uint16(p[4:6])) &&
			binary.BigEndian.Uint16(p[0:2]) == 0x0001 && binary.BigEndian.Uint16(p[2:4]) == 0x0002 {
			return true
		}
	default:
		return false
	}
	state.go406Exclude(go406ExcludeXDMCP)
	return false
}

var (
	hsrpV6Group  = netip.MustParseAddr("ff02::66")
	hsrpV4Group0 = netip.MustParseAddr("224.0.0.2")
	hsrpV4Group2 = netip.MustParseAddr("224.0.0.102")
)

// isHSRPMessage mirrors ndpi_search_hsrp: HSRPv0/v2 over IPv4 on UDP/1985 to
// 224.0.0.2 or 224.0.0.102, and HSRPv2 over IPv6 on UDP/2029 to ff02::66.
func isHSRPMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeHSRP) {
		return false
	}
	p := packet.payload
	switch {
	case packet.dst.Is6():
		if packet.srcPort == 2029 && packet.dstPort == 2029 && p[0] <= 0x04 && packet.dst == hsrpV6Group {
			return true
		}
	case packet.dst.Is4():
		if packet.srcPort == 1985 && packet.dstPort == 1985 {
			if packet.dst == hsrpV4Group0 && len(p) >= 20 && p[0] == 0x00 && p[7] == 0x00 {
				return true
			}
			if len(p) >= 42 && p[2] == 0x02 && p[5] == 0x04 && packet.dst == hsrpV4Group2 {
				return true
			}
		}
	}
	state.go406Exclude(go406ExcludeHSRP)
	return false
}

// isSyncthingMessage mirrors ndpi_search_syncthing: UDP local-discovery
// announcements start with the magic 0x2EA7D90B.
func isSyncthingMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeSyncthing) {
		return false
	}
	p := packet.payload
	if len(p) > 4 && binary.BigEndian.Uint32(p[0:4]) == 0x2EA7D90B {
		return true
	}
	state.go406Exclude(go406ExcludeSyncthing)
	return false
}

// isTuyaLANMessage mirrors ndpi_search_tuya_lp: prefix 0x000055AA, a length
// field that does not exceed the datagram and the suffix 0x0000AA55.
func isTuyaLANMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeTuya) {
		return false
	}
	p := packet.payload
	if len(p) >= 16 && binary.BigEndian.Uint32(p[0:4]) == 0x000055AA &&
		uint32(len(p)) >= binary.BigEndian.Uint32(p[4:8]) &&
		p[len(p)-4] == 0x00 && p[len(p)-3] == 0x00 && p[len(p)-2] == 0xAA && p[len(p)-1] == 0x55 {
		return true
	}
	state.go406Exclude(go406ExcludeTuya)
	return false
}

// isMumbleMessage mirrors ndpi_search_mumble: a 12-byte client ping whose
// first four bytes are zero, answered by a 24-byte datagram that echoes the
// 64-bit ident from bytes 4-11. Any other packet excludes the detector.
func isMumbleMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeMumble) {
		return false
	}
	p := packet.payload
	fromClient := state.go406ClientDirSet && nativeDPITCPDirection(packet) == state.go406ClientDir
	if fromClient && len(p) == 12 {
		if p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0 {
			state.mumbleStage = 1
			state.mumbleIdent = binary.BigEndian.Uint64(p[4:12])
			return false
		}
	} else if state.mumbleStage == 1 && len(p) == 24 {
		if binary.BigEndian.Uint64(p[4:12]) == state.mumbleIdent {
			return true
		}
	}
	state.go406Exclude(go406ExcludeMumble)
	return false
}

// ndpiPacketLines reproduces the subset of ndpi_parse_packet_line_info that
// the BitTorrent and Gnutella dissectors rely on: CRLF-separated lines (at
// most 64), and the last non-empty User-Agent, Accept and Host header values
// with the prefix matched case-insensitively and surrounding spaces removed.
// A payload without any CRLF yields no lines, exactly as in nDPI.
type ndpiPacketLines struct {
	lines     [][]byte
	userAgent []byte
	accept    []byte
	host      []byte
}

const ndpiMaxParseLines = 64

func ndpiParsePacketLines(payload []byte) ndpiPacketLines {
	var out ndpiPacketLines
	if len(payload) < 3 {
		return out
	}
	start := 0
	for a := 0; a+1 < len(payload) && len(out.lines) < ndpiMaxParseLines; a++ {
		if payload[a] == '\r' && payload[a+1] == '\n' {
			out.lines = append(out.lines, payload[start:a])
			out.noteHeader(len(out.lines) - 1)
			start = a + 2
			a++
		}
	}
	if len(out.lines) >= 1 && len(out.lines) < ndpiMaxParseLines {
		out.lines = append(out.lines, payload[start:])
		out.noteHeader(len(out.lines) - 1)
	}
	return out
}

func ndpiHasPrefixFold(line []byte, prefix string) bool {
	if len(line) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		a, b := line[i], prefix[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func (l *ndpiPacketLines) noteHeader(index int) {
	line := l.lines[index]
	if len(line) == 0 {
		return
	}
	if index == 0 {
		// An HTTP status line is not a header; neither is a request line
		// without a colon.
		if len(line) >= 13 && ndpiHasPrefixFold(line, "HTTP/1.") && line[8] > '0' && line[8] < '6' {
			return
		}
		if bytes.IndexByte(line, ':') < 0 {
			return
		}
	}
	for _, header := range []struct {
		name string
		dst  *[]byte
	}{{"User-agent:", &l.userAgent}, {"Accept:", &l.accept}, {"Host:", &l.host}} {
		if len(line) > len(header.name) && ndpiHasPrefixFold(line, header.name) {
			value := line[len(header.name):]
			for len(value) > 0 && value[0] == ' ' {
				value = value[1:]
			}
			for len(value) > 0 && value[len(value)-1] == ' ' {
				value = value[:len(value)-1]
			}
			if len(value) == 0 {
				value = nil
			}
			*header.dst = value
			return
		}
	}
}

func (l ndpiPacketLines) line(index int) []byte {
	if index < len(l.lines) {
		return l.lines[index]
	}
	return nil
}

// lineHas reports whether line index exists, is longer than minLen and starts
// with prefix, the shape of the C checks `line[i].ptr != NULL && line[i].len >
// minLen && memcmp(line[i].ptr, prefix, n) == 0`.
func (l ndpiPacketLines) lineHas(index, longerThan int, prefix string) bool {
	line := l.line(index)
	return line != nil && len(line) > longerThan && bytes.HasPrefix(line, []byte(prefix))
}

// isGnutellaMessage ports ndpi_search_gnutella for the signatures that are
// recognizable from one packet: the TCP handshakes, HTTP-like transfer and
// push requests, the SSL-hello fingerprints and every UDP/GND/Mojito shape.
// The Neonet two-packet heuristic (TCP between ports >= 1024, packet counter
// stages) is not ported; nDPI's own source comments it as never observed in a
// trace. Gnutella keeps a prior master protocol in nDPI; this port reports the
// application only.
func isGnutellaMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || len(packet.payload) < 2 || state.go406IsExcluded(go406ExcludeGnutella) {
		// nDPI returns without excluding for packets shorter than two bytes.
		return false
	}
	p := packet.payload
	n := len(p)
	switch packet.protocol {
	case ipProtoTCP:
		if n > 10 && bytes.HasPrefix(p, []byte("GNUTELLA/")) {
			return true
		}
		if n > 17 && bytes.HasPrefix(p, []byte("GNUTELLA CONNECT/")) {
			return true
		}
		getTransfer := bytes.HasPrefix(p, []byte("GET /get/")) || bytes.HasPrefix(p, []byte("GET /uri-res/"))
		if n > 50 && getTransfer {
			lines := ndpiParsePacketLines(p)
			for _, line := range lines.lines {
				if (len(line) > 19 && bytes.HasPrefix(line, []byte("User-Agent: Gnutella"))) ||
					(len(line) > 10 && bytes.HasPrefix(line, []byte("X-Gnutella-"))) ||
					(len(line) > 7 && bytes.HasPrefix(line, []byte("X-Queue:"))) ||
					(len(line) > 36 && bytes.HasPrefix(line, []byte("Content-Type: application/x-gnutella-"))) {
					return true
				}
			}
		}
		if n > 50 && bytes.HasPrefix(p, []byte("GET / HTTP")) {
			lines := ndpiParsePacketLines(p)
			if (len(lines.userAgent) > 15 && bytes.HasPrefix(lines.userAgent, []byte("BearShare Lite "))) ||
				(len(lines.accept) > 24 && bytes.HasPrefix(lines.accept, []byte("application n/x-gnutella"))) {
				return true
			}
		}
		if n > 50 && getTransfer {
			c := 8
			for c < n-9 {
				if p[c] == '?' {
					c++
					break
				}
				c++
			}
			if c < n-9 && bytes.HasPrefix(p[c:], []byte("urn:sha1:")) {
				return true
			}
		}
		if n > 30 && bytes.HasPrefix(p, []byte("HEAD /gnutella/push-proxy?")) {
			return true
		}
		if n == 46 && bytes.HasPrefix(p, []byte("PUSH guid:")) {
			return true
		}
		if n > 250 && bytes.HasPrefix(p, []byte("GET /gnutella/")) {
			end := n - 3
			for c := 13; c < end; c++ {
				if bytes.HasPrefix(p[14:], []byte("tigertree/")) ||
					(end-c > 18 && bytes.HasPrefix(p[c:], []byte("\r\nUser-Agent: Foxy"))) ||
					(end-c > 44 && bytes.HasPrefix(p[c:], []byte("\r\nAccept: application/tigertree-breadthfirst"))) ||
					(end-c > 10 && bytes.HasPrefix(p[c:], []byte("\r\nX-Queue:"))) ||
					(end-c > 13 && bytes.HasPrefix(p[c:], []byte("\r\nX-Features:"))) {
					return true
				}
			}
		}
		if n > 3 && p[n-1] == 0x0a && p[n-2] == 0x0a && bytes.HasPrefix(p, []byte("GIV")) {
			// nDPI waits for the next packet instead of excluding the flow.
			return false
		}
		if n == 46 && binary.BigEndian.Uint32(p[0:4]) == 0x802c0103 &&
			binary.BigEndian.Uint32(p[4:8]) == 0x01000300 &&
			binary.BigEndian.Uint32(p[8:12]) == 0x00002000 &&
			binary.BigEndian.Uint16(p[12:14]) == 0x0034 {
			return true
		}
		if n == 49 && bytes.HasPrefix(p, []byte("\x80\x2f\x01\x03\x01\x00\x06\x00\x00\x00\x20\x00\x00\x34\x00\x00\xff\x4d\x6c")) {
			return true
		}
		if n == 89 && bytes.HasPrefix(p[43:], []byte("\x20\x4d\x6c")) &&
			bytes.HasPrefix(p, []byte("\x16\x03\x01\x00\x54\x01\x00\x00\x50\x03\x01\x4d\x6c")) &&
			bytes.HasPrefix(p[76:], []byte("\x00\x02\x00\x34\x01\x00\x00\x05")) {
			return true
		} else if n == 82 && binary.BigEndian.Uint32(p[0:4]) == 0x16030100 &&
			binary.BigEndian.Uint32(p[4:8]) == 0x4d010000 &&
			binary.BigEndian.Uint16(p[8:10]) == 0x4903 &&
			binary.BigEndian.Uint16(p[76:78]) == 0x0002 &&
			binary.BigEndian.Uint32(p[78:82]) == 0x00340100 {
			return true
		}
	case ipProtoUDP:
		if isGnutellaUDP(p) {
			return true
		}
	default:
		return false
	}
	state.go406Exclude(go406ExcludeGnutella)
	return false
}

func isGnutellaUDP(p []byte) bool {
	n := len(p)
	// Mojito-DHT encapsulated Gnutella (gtk-gnutella): "GTKG" at offset 24.
	if n >= 28 && binary.BigEndian.Uint32(p[24:28]) == 0x47544b47 &&
		binary.LittleEndian.Uint32(p[19:23]) == uint32(n-23) {
		return true
	}
	if n == 23 && p[15] == 0x00 && p[16] == 0x41 && p[17] == 0x01 &&
		p[18] == 0x00 && p[19] == 0x00 && p[20] == 0x00 && p[21] == 0x00 && p[22] == 0x00 {
		return true
	}
	if n == 35 && bytes.Equal(p[25:33], []byte{0x49, 0x50, 0x40, 0x83, 0x53, 0x43, 0x50, 0x41}) {
		return true
	}
	if n == 32 && bytes.Equal(p[16:27], []byte("\x31\x01\x00\x09\x00\x00\x00\x4c\x49\x4d\x45")) {
		return true
	}
	if n == 34 && bytes.Equal(p[25:29], []byte("SCP@")) && bytes.Equal(p[30:34], []byte("DNA@")) {
		return true
	}
	if (n == 73 || n == 96) && bytes.Equal(p[32:41], []byte("urn:sha1:")) {
		return true
	}
	if n >= 3 && bytes.HasPrefix(p, []byte("GND")) {
		switch {
		case n == 8 && p[6] == 0x01 && p[7] == 0x00,
			n == 11 && bytes.Equal(p[6:11], []byte("\x01\x01\x08\x50\x49")),
			n == 17 && bytes.Equal(p[6:11], []byte("\x01\x01\x4c\x05\x50")),
			n == 28 && bytes.Equal(p[6:16], []byte("\x01\x01\x54\x0f\x51\x4b\x52\x50\x06\x52")),
			n == 41 && bytes.Equal(p[6:16], []byte("\x01\x01\x5c\x1b\x50\x55\x53\x48\x48\x10")),
			n > 200 && n < 300 && p[3] == 0x03,
			n > 300 && (p[3] == 0x01 || p[3] == 0x03):
			return true
		}
	}
	if n >= 4 && bytes.HasPrefix(p, []byte("GND\x10")) {
		return true
	}
	if n == 32 && bytes.Equal(p[16:23], []byte("\x31\x01\x00\x09\x00\x00\x00")) {
		return true
	}
	if n == 23 && bytes.Equal(p[16:23], []byte("\x00\x01\x00\x00\x00\x00\x00")) {
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// BitTorrent: rules of nDPI 4.14 bittorrent.c that are decidable without its
// LRU peer cache. They extend the BEP-derived signatures of Go405.
// ---------------------------------------------------------------------------

var (
	btProtoString     = []byte("BitTorrent protocol")
	btDHTQueryPrefix  = []byte("d1:ad2:id20:")
	btUDPWarezPattern = []byte{0x4c, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00}
	btWarezPattern12  = []byte{0x28, 0x23, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00}
)

const btMozillaMSIE = "Mozilla/4.0 (compatible; MSIE 6.0;"

// isBitTorrentTCPnDPI ports ndpi_int_search_bittorrent_tcp_zero (without the
// hash extraction and without the packet-counter-2 mid-stream handshake arm,
// which needs the exact nDPI packet counter).
func isBitTorrentTCPnDPI(payload []byte) bool {
	n := len(payload)
	if n == 1 && payload[0] == 0x13 {
		return false
	}
	if n > 23 && bytes.HasPrefix(payload, []byte("GET /webseed?info_hash=")) {
		return true
	}
	if n > 60 && bytes.HasPrefix(payload, []byte("GET /data?fid=")) && bytes.Equal(payload[54:60], []byte("&size=")) {
		return true
	}
	if n > 90 && (bytes.HasPrefix(payload, []byte("GET ")) || bytes.HasPrefix(payload, []byte("POST "))) {
		lines := ndpiParsePacketLines(payload)
		ua := lines.userAgent
		if ua != nil &&
			((len(ua) > 8 && bytes.HasPrefix(ua, []byte("Azureus "))) ||
				(len(ua) >= 10 && bytes.HasPrefix(ua, []byte("BitTorrent"))) ||
				(len(ua) >= 11 && bytes.HasPrefix(ua, []byte("BTWebClient")))) {
			return true
		}
		if ua != nil && len(ua) >= 9 && bytes.HasPrefix(ua, []byte("Shareaza ")) &&
			len(lines.lines) > 8 && len(lines.line(8)) >= 9 && bytes.HasPrefix(lines.line(8), []byte("X-Queue: ")) {
			return true
		}
		// Self-built client that cannot be caught asymmetrically.
		if (len(lines.lines) == 10 || (len(lines.lines) == 11 && len(lines.line(10)) == 0)) &&
			ua != nil && len(ua) > 12 && bytes.HasPrefix(ua, []byte("Mozilla/4.0 ")) &&
			lines.host != nil && len(lines.host) >= 7 &&
			lines.lineHas(2, 14, "Keep-Alive: 300") &&
			lines.lineHas(3, 21, "Connection: Keep-alive") &&
			(lines.lineHas(4, 10, "Accpet: */*") || lines.lineHas(4, 10, "Accept: */*")) &&
			lines.lineHas(5, 12, "Range: bytes=") &&
			lines.lineHas(7, 15, "Pragma: no-cache") &&
			lines.lineHas(8, 22, "Cache-Control: no-cache") {
			return true
		}
		// FlashGet patterns.
		flashGetBase := ua != nil && len(ua) > len(btMozillaMSIE) && bytes.HasPrefix(ua, []byte(btMozillaMSIE)) &&
			lines.host != nil && len(lines.host) >= 7 &&
			len(lines.line(2)) == 11 && bytes.Equal(lines.line(2), []byte("Accept: */*")) &&
			len(lines.line(3)) >= len("Referer: ") && bytes.HasPrefix(lines.line(3), []byte("Referer: "))
		if flashGetBase && len(lines.lines) == 8 &&
			lines.lineHas(5, 13, "Range: bytes=") && lines.lineHas(6, 21, "Connection: Keep-Alive") {
			return true
		}
		if flashGetBase && len(lines.lines) == 7 && lines.lineHas(5, 21, "Connection: Keep-Alive") {
			return true
		}
		if btTrackerInfoHash(payload) {
			return true
		}
	}
	if n == 80 {
		if bytes.Equal(payload[:20], btUDPWarezPattern) && bytes.Equal(payload[52:64], btWarezPattern12) {
			return true
		}
	} else if n > 50 && bytes.HasPrefix(payload, []byte("GET")) {
		lines := ndpiParsePacketLines(payload)
		if len(lines.host) >= 9 && bytes.HasPrefix(lines.host, []byte("ip2p.com:")) {
			return true
		}
	}
	return false
}

// btTrackerInfoHash reproduces the tracker request check: find "info_hash="
// in the request line area (stopping at the first CR or when fewer than 50
// bytes remain) and require twenty percent-escaped or printable hash bytes.
func btTrackerInfoHash(payload []byte) bool {
	ptr := payload[4:]
	for {
		if len(ptr) < 50 || ptr[0] == 0x0d {
			return false
		}
		if bytes.HasPrefix(ptr, []byte("info_hash=")) {
			break
		}
		ptr = ptr[1:]
	}
	ptr = ptr[10:]
	hex := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	}
	for a := 0; a < 20; a++ {
		if len(ptr) < 3 {
			return false
		}
		switch {
		case ptr[0] == '%':
			if !hex(ptr[1]) || !hex(ptr[2]) {
				return false
			}
			ptr = ptr[3:]
		case ptr[0] >= 32 && ptr[0] < 127:
			ptr = ptr[1:]
		default:
			return false
		}
	}
	return true
}

// btUTPv1Length ports get_utpv1_length; -1 means an invalid extension chain.
func btUTPv1Length(p []byte) int {
	extType := p[1]
	off := 20
	numExt := 0
	for extType != 0 && off+1 < len(p) {
		extType = p[off]
		if extType > 2 {
			return -1
		}
		numExt++
		if numExt > 4 {
			return -1
		}
		off += 2 + int(p[off+1])
	}
	if extType == 0 {
		return off
	}
	return -1
}

// btUTPv1Packet ports is_utpv1_pkt: 0 = not uTP v1, 1 = control packet,
// 2 = DATA packet (weak evidence).
func btUTPv1Packet(p []byte) int {
	if len(p) < 20 {
		return 0
	}
	hlen := btUTPv1Length(p)
	if hlen == -1 {
		return 0
	}
	version, typ := p[0]&0x0f, p[0]>>4
	nextExt := p[1]
	connID := binary.BigEndian.Uint16(p[2:4])
	ts := binary.BigEndian.Uint32(p[4:8])
	tdiff := binary.BigEndian.Uint32(p[8:12])
	window := binary.BigEndian.Uint32(p[12:16])
	n := len(p)
	switch {
	case version != 1, typ > 4, nextExt > 2:
		return 0
	case typ == 4 && (tdiff != 0 || n != hlen):
		return 0
	case typ == 2 && n != hlen:
		return 0
	case typ == 0 && n == hlen:
		return 0
	case connID == 0, ts == 0:
		return 0
	case window == 0 && n != hlen:
		return 0
	}
	if typ == 0 {
		return 2
	}
	return 1
}

// isBitTorrentUDPnDPI ports the UDP branch of ndpi_search_bittorrent. The
// nDPI peer cache (LRU keyed by host/port) is not reproduced, so a flow that
// nDPI would only label through that cache stays unclassified here.
func isBitTorrentUDPnDPI(packet networkPacket, now time.Time, state *nativeDPIDetectionFlowState) bool {
	if packet.protocol != ipProtoUDP || state == nil {
		return false
	}
	if packet.src == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
		packet.dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	for _, port := range []uint16{3544, 5246, 5247} { // Teredo, CAPWAP
		if packet.srcPort == port || packet.dstPort == port {
			return false
		}
	}
	if packet.srcPort < 1024 || packet.dstPort < 1024 { // high ports only
		return false
	}
	p := packet.payload
	n := len(p)
	if (n > 22 && bytes.HasPrefix(p, bitTorrentLSDPrefix)) || (n > 12 && bytes.HasPrefix(p, btDHTQueryPrefix)) {
		return true
	}
	if n >= 20 {
		if rc := btUTPv1Packet(p); rc > 0 {
			// The DATA check is weak: wait for confirmation unless the
			// handshake string is present or the flow has several packets.
			return rc == 1 || bytes.Contains(p[20:], btProtoString) || (rc == 2 && state.packets > 2)
		} else if p[0] == 0x60 && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[4] == 0 {
			return true
		} else if p[18] < 6 && p[17] < 3 {
			ts := binary.BigEndian.Uint32(p[4:8])
			nowSec := uint32(now.Unix())
			if ts < nowSec+86400 && ts > nowSec-86400 {
				return true
			}
		} else if bytes.Contains(p[20:], btProtoString) {
			return true
		}
	}
	state.btStage++
	if state.btStage < 5 && n > 19 {
		for _, marker := range [][]byte{
			[]byte(":target20:"), []byte(":find_node1:"), btDHTQueryPrefix, []byte(":info_hash20:"),
			[]byte(":filter64"), []byte("d1:rd2:id20:"), btProtoString,
		} {
			if bytes.Contains(p, marker) {
				return true
			}
		}
	}
	return false
}
