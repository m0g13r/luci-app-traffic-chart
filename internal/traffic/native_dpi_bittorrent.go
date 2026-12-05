package traffic

import "bytes"

// BitTorrent is Netify protocol 37 (file-sharing) and nDPI detector 37, both
// verified against the published Netify protocol catalog and nDPI 4.14's
// ndpi_protocol_ids.h. Go405 recorded it by name only because those IDs were
// not at hand; Go406 replaces that with the real IDs.
//
// These BEP-derived signatures are complemented by the nDPI 4.14 rules in
// native_dpi_go406.go (webseed, hash-validated trackers, uTP v1, known client
// fingerprints). The signatures here are the publicly specified wire formats:
//   - BEP 3 peer-wire handshake: 0x13 followed by "BitTorrent protocol";
//   - BEP 3/23 HTTP tracker requests to /announce or /scrape carrying info_hash;
//   - BEP 14 Local Service Discovery "BT-SEARCH * HTTP/1.1";
//   - BEP 5 DHT (KRPC) bencoded queries/responses/errors;
//   - BEP 15 UDP tracker connect request (protocol magic 0x41727101980).
//
// uTP is matched only through nDPI's strict v1 header validation (version,
// type, extension chain, connection ID, timestamp, window); see
// btUTPv1Packet. It runs as the last UDP detector so that it cannot shadow a
// more specific protocol.
const nativeBitTorrentApplication = "BitTorrent"

var (
	bitTorrentHandshakeName = []byte("BitTorrent protocol")
	bitTorrentLSDPrefix     = []byte("BT-SEARCH * HTTP/1.1\r\n")
	bitTorrentGETPrefix     = []byte("GET /")
	bitTorrentInfoHash      = []byte("info_hash=")
	bitTorrentUDPMagic      = []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}
	bitTorrentDHTQuery      = []byte("d1:ad2:id20:")
	bitTorrentDHTResponse   = []byte("d1:rd2:id20:")
	bitTorrentDHTError      = []byte("d1:eli")
)

func isBitTorrentTCP(payload []byte) bool {
	if len(payload) >= 20 && payload[0] == 19 && bytes.Equal(payload[1:20], bitTorrentHandshakeName) {
		return true
	}
	if !bytes.HasPrefix(payload, bitTorrentGETPrefix) {
		return false
	}
	line := payload
	if end := bytes.Index(line, []byte("\r\n")); end >= 0 {
		line = line[:end]
	} else if len(line) > 512 {
		line = line[:512]
	}
	if !bytes.Contains(line, bitTorrentInfoHash) {
		return false
	}
	return bytes.HasPrefix(line, []byte("GET /announce")) || bytes.HasPrefix(line, []byte("GET /scrape")) ||
		bytes.Contains(line, []byte("/announce?")) || bytes.Contains(line, []byte("/scrape?"))
}

func isBitTorrentUDP(payload []byte) bool {
	if bytes.HasPrefix(payload, bitTorrentLSDPrefix) {
		return true
	}
	// BEP 15 connect request: protocol_id, action 0, transaction_id (16 bytes).
	if len(payload) == 16 && bytes.Equal(payload[:8], bitTorrentUDPMagic) &&
		payload[8] == 0 && payload[9] == 0 && payload[10] == 0 && payload[11] == 0 {
		return true
	}
	// BEP 5 KRPC message: one bencoded dictionary that ends with 'e' and names
	// its message type ("y") as query, response or error.
	if len(payload) < 32 || payload[len(payload)-1] != 'e' {
		return false
	}
	switch {
	case bytes.HasPrefix(payload, bitTorrentDHTQuery):
		return bytes.Contains(payload, []byte("1:y1:q"))
	case bytes.HasPrefix(payload, bitTorrentDHTResponse):
		return bytes.Contains(payload, []byte("1:y1:r"))
	case bytes.HasPrefix(payload, bitTorrentDHTError):
		return bytes.Contains(payload, []byte("1:y1:e"))
	}
	return false
}
