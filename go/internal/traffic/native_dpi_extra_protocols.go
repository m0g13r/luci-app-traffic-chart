package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

const nativeDPITCPRetransmissionWindow = 8

type nativeDPITCPPayloadFingerprint struct {
	seq    uint32
	length uint32
	digest [32]byte
	valid  bool
}

// nativeDPITCPPayloadIsRetransmission mirrors the packet-selection constraint
// used by nDPI's TCP_WITH_PAYLOAD_WITHOUT_RETRANSMISSION registrations. It is
// deliberately bounded per direction and compares sequence number, length,
// and a SHA-256 digest so an identical segment is not fed to the dissector a
// second time. This is an exact-segment filter, not TCP stream reassembly.
func nativeDPITCPPayloadIsRetransmission(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoTCP || len(packet.payload) == 0 {
		return false
	}
	direction := nativeDPITCPDirection(packet)
	digest := sha256.Sum256(packet.payload)
	for _, seen := range state.tcpPayloadFingerprints[direction] {
		if seen.valid && seen.seq == packet.seq && seen.length == uint32(len(packet.payload)) && seen.digest == digest {
			return true
		}
	}
	index := state.tcpPayloadFingerprintNext[direction] % nativeDPITCPRetransmissionWindow
	state.tcpPayloadFingerprints[direction][index] = nativeDPITCPPayloadFingerprint{
		seq: packet.seq, length: uint32(len(packet.payload)), digest: digest, valid: true,
	}
	state.tcpPayloadFingerprintNext[direction] = (index + 1) % nativeDPITCPRetransmissionWindow
	return false
}

// isSonosMessage mirrors nDPI 4.14's IPv4/UDP Sonos packet rules. The Go
// runtime classifies private/loopback/link-local destinations as non-public;
// it intentionally does not approximate nDPI's full public-address table.
func isSonosMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || state.sonosExcluded {
		return false
	}
	defer func() { state.sonosExcluded = true }() // nDPI excludes Sonos after this packet.
	if !packet.dst.Is4() {
		return false
	}
	dst := packet.dst.As4()
	if dst[0]&0xf0 == 0xe0 { // IPv4 multicast 224.0.0.0/4
		return false
	}
	nonPublicDestination := packet.dst.IsPrivate() || packet.dst.IsLoopback() || packet.dst.IsLinkLocalUnicast() ||
		packet.dst.IsUnspecified() || dst == [4]byte{255, 255, 255, 255}
	if !nonPublicDestination {
		return false
	}
	if len(packet.payload) == 48 {
		return packet.srcPort == 12301 || packet.dstPort == 12301
	}
	return packet.dstPort == 7080 && (len(packet.payload) < 200 || (len(packet.payload) > 1000 && len(packet.payload) < 1100))
}

// isDingTalkMessage ports the exact nDPI 4.14 TCP payload signature. The
// registered detector excludes the protocol after its first failed candidate.
func isDingTalkMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoTCP || state.dingTalkExcluded {
		return false
	}
	p := packet.payload
	if len(p) > 90 && p[0] == 0x10 &&
		binary.BigEndian.Uint32(p[2:6]) == 0x87800100 &&
		binary.BigEndian.Uint32(p[6:10]) == 0x01000200 &&
		binary.BigEndian.Uint32(p[10:14]) == 0x02646b03 &&
		binary.BigEndian.Uint16(p[14:16]) == 0x0020 {
		return true
	}
	state.dingTalkExcluded = true
	return false
}

// isPaltalkMessage ports both fixed-length TCP signatures from nDPI 4.14.
func isPaltalkMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoTCP || state.paltalkExcluded {
		return false
	}
	p := packet.payload
	if len(p) == 20 && binary.BigEndian.Uint32(p[8:12]) == 0x00020001 && binary.BigEndian.Uint32(p[16:20]) == 0x5afdffff {
		return true
	}
	if len(p) == 22 && binary.BigEndian.Uint32(p[2:6]) == 0x24c2e80b && binary.BigEndian.Uint32(p[17:21]) == 0x5b732b00 {
		return true
	}
	state.paltalkExcluded = true
	return false
}

// isMikroTikMNDPMessage implements the nDPI 4.14 MNDP broadcast/UDP/5678
// recognizer. The original dissector classifies a packet once the destination,
// port and minimum payload length match; its TLV loop extracts device fields
// but does not gate classification on their contents.
func isMikroTikMNDPMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoUDP || state.mikroTikExcluded {
		return false
	}
	broadcast := false
	if packet.dst.Is4() {
		broadcast = packet.dst.As4() == [4]byte{255, 255, 255, 255}
	} else if packet.dst.Is6() {
		dst := packet.dst.As16()
		broadcast = dst[0] == 0xff && dst[1] == 0x02 && dst[2] == 0 && dst[3] == 0
	}
	if !broadcast {
		state.mikroTikExcluded = true
		return false
	}
	if packet.dstPort != 5678 {
		// The nDPI implementation does not exclude this broadcast flow when
		// the destination port differs; a later 5678 datagram can still match.
		return false
	}
	if len(packet.payload) < 8 {
		state.mikroTikExcluded = true
		return false
	}

	// Parse bounded TLV framing with the same strict end inequality as C.
	// The values are not currently exported as Netify application metadata.
	for offset := 4; offset+4 < len(packet.payload); {
		length := int(binary.BigEndian.Uint16(packet.payload[offset+2 : offset+4]))
		if offset+4+length >= len(packet.payload) {
			break
		}
		offset += 4 + length
	}
	return true
}

// The predicates in this file implement the packet-level nDPI 4.14
// signatures for the corresponding Netify protocol detectors. They are kept
// separate from the older service-port recognizers so the ported dissectors
// can be called from the generic TCP/UDP dispatch path.

// isLagoFastMessage mirrors nDPI 4.14's UDP LagoFast dissector. The marker is
// followed by a network-byte-order payload length; the packet must contain
// exactly the advertised number of bytes.
func isLagoFastMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoUDP || len(p) < 6 || binary.BigEndian.Uint32(p[:4]) != 0x006e5d03 {
		return false
	}
	return int(binary.BigEndian.Uint16(p[4:6])) == len(p)-6
}

// isGearUPBoosterMessage mirrors nDPI 4.14's UDP/9999 detector. nDPI only
// accepts the first payload packet when it is client-to-server (destination
// port 9999), and validates either the 4-byte mobile or 8-byte desktop form.
func isGearUPBoosterMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	// The nDPI registration bitmask is UDP-with-payload, so packets from any
	// other transport are outside this detector and must not exclude the flow.
	if packet.protocol != ipProtoUDP || state == nil || state.gearUPBoosterExcluded {
		return false
	}
	exclude := func() bool {
		state.gearUPBoosterExcluded = true
		return false
	}
	p := packet.payload
	if packet.srcPort != 9999 && packet.dstPort != 9999 {
		return exclude()
	}
	if state.packets == 1 && packet.dstPort != 9999 {
		return exclude()
	}
	switch len(p) {
	case 4:
		if binary.BigEndian.Uint32(p[:4]) != 0 {
			return true
		}
	case 8:
		if binary.BigEndian.Uint32(p[:4]) != 0 && p[5] == 0 && p[6] == 0 && p[7] == 0 {
			return true
		}
	}
	return exclude()
}

func isBGPMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || (packet.srcPort != 179 && packet.dstPort != 179) || len(p) <= 18 || p[18] >= 5 {
		return false
	}
	for _, b := range p[:16] {
		if b != 0xff {
			return false
		}
	}
	return binary.BigEndian.Uint16(p[16:18]) <= uint16(len(p))
}

func isBFDMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoUDP {
		return false
	}
	if packet.dstPort == 3785 && len(p) == 12 && binary.BigEndian.Uint64(p[:8]) == 1 && binary.BigEndian.Uint16(p[10:12]) == 0 {
		return true
	}
	return packet.dstPort == 3784 && len(p) > 23 && len(p) <= 100 && ((p[0]&0xe0)>>5) < 2 && int(p[3]) == len(p)
}

func isPTPv2Message(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoUDP || len(p) <= 34 {
		return false
	}
	portsMatch := (packet.srcPort == 319 && packet.dstPort == 319) || (packet.srcPort == 320 && packet.dstPort == 320)
	return portsMatch && (p[0]&0x0f) < 0x0f && p[1] == 0x02
}

func isRTPSMessage(packet networkPacket) bool {
	p := packet.payload
	return packet.protocol == ipProtoUDP && len(p) >= 16 &&
		(bytes.HasPrefix(p, []byte("RTPS")) || bytes.HasPrefix(p, []byte("RTPX"))) &&
		p[4] == 2 && p[5] <= 5
}

func isDICOMMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || !packet.src.Is4() || len(p) <= 9 || p[0] != 0x01 || p[1] != 0 {
		return false
	}
	pduLength := binary.BigEndian.Uint32(p[2:6])
	return uint64(len(p)) <= uint64(pduLength)+6 && p[6] == 0 && p[7] == 1 && p[8] == 0 && p[9] == 0
}

func isOPCUAMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoTCP || len(packet.payload) < 16 {
		return false
	}
	switch string(packet.payload[:4]) {
	case "HELF", "ACKF", "RHEF", "OPNF", "MSGF", "ERRF", "CLOF":
		return true
	default:
		return false
	}
}

func isOpenFlowMessage(packet networkPacket) bool {
	p := packet.payload
	return packet.protocol == ipProtoTCP && len(p) >= 8 && p[0] == 0x06 && p[1] < 36 && int(binary.BigEndian.Uint16(p[2:4])) == len(p)
}

func isKafkaMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || len(p) < 8 || uint64(binary.BigEndian.Uint32(p[:4])) != uint64(len(p)-4) {
		return false
	}
	if binary.BigEndian.Uint16(p[4:6]) >= 75 || binary.BigEndian.Uint16(p[6:8]) >= 16 || len(p) < 14 {
		return false
	}
	clientIDLength := int(binary.BigEndian.Uint16(p[12:14]))
	if clientIDLength+14 > len(p) {
		return false
	}
	for _, b := range p[14 : 14+clientIDLength] {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func isSTOMPClientRequest(payload []byte) bool {
	return len(payload) > 26 && bytes.HasPrefix(payload, []byte("STOMP"))
}

func isSTOMPServerResponse(payload []byte) bool {
	return len(payload) > 100 && bytes.HasPrefix(payload, []byte("CONNECTED"))
}

func isPFCPMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoUDP || len(p) <= 12 || (packet.srcPort != 8805 && packet.dstPort != 8805) || p[0]&0x0f != 1 {
		return false
	}
	messageType := p[1]
	validMessageType := messageType <= 17 || (messageType >= 50 && messageType <= 57)
	return validMessageType && int(binary.BigEndian.Uint16(p[2:4])) == len(p)-4
}

func isDLEPUDPMessage(packet networkPacket) bool {
	return packet.protocol == ipProtoUDP && len(packet.payload) > 27 && bytes.HasPrefix(packet.payload, []byte("DLEP"))
}

func isDLEPTCPMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || (packet.srcPort != 854 && packet.dstPort != 854) || len(p) <= 8 {
		return false
	}
	return binary.BigEndian.Uint16(p[:2]) < 0x11 && int(binary.BigEndian.Uint16(p[2:4])) == len(p)-4
}

func s7CommApplication(packet networkPacket) string {
	p := packet.payload
	if packet.protocol != ipProtoTCP || (packet.srcPort != 102 && packet.dstPort != 102) || len(p) <= 17 {
		return ""
	}
	// nDPI's tpkt_verify_hdr requires version 3, reserved byte 0, and a
	// TPKT packet-length field equal to the current TCP payload length.
	if p[0] != 3 || p[1] != 0 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		return ""
	}
	if p[7] == 0x72 && p[len(p)-4] == 0x72 {
		return "S7commPlus"
	}
	if p[7] == 0x32 && (p[8] <= 0x03 || p[8] == 0x07) && binary.BigEndian.Uint16(p[9:11]) == 0 {
		return "S7comm"
	}
	return ""
}

func isC1222Message(packet networkPacket) bool {
	p := packet.payload
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(p) < 50 || p[0] != 0x60 || byte(len(p)-2) != p[1] {
		return false
	}
	return p[2] == 0xa2 && p[4] == 0x06
}

func isGearmanMessage(packet networkPacket) bool {
	p := packet.payload
	return packet.protocol == ipProtoTCP && len(p) > 12 && p[0] == 0 &&
		(bytes.Equal(p[1:4], []byte("REQ")) || bytes.Equal(p[1:4], []byte("RES")))
}

func isCephMessage(packet networkPacket) bool {
	return packet.protocol == ipProtoTCP && len(packet.payload) > len("ceph v") &&
		bytes.HasPrefix(packet.payload, []byte("ceph v"))
}

func isRaftMessage(payload []byte, packetCounter uint32) bool {
	if len(payload) < 16 {
		return false
	}
	messageType := binary.LittleEndian.Uint64(payload[:8])
	if messageType < 1 || messageType > 6 {
		return false
	}
	messageLength := binary.LittleEndian.Uint64(payload[8:16])
	if messageLength == uint64(len(payload)-16) {
		return true
	}
	return packetCounter >= 3
}

func isKCPMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoUDP || len(p) < 24 {
		return false
	}
	switch p[4] {
	case 81, 82, 83, 84:
		return binary.LittleEndian.Uint32(p[20:24]) == uint32(len(p)-24)
	default:
		return false
	}
}

var roughtimeKnownTags = [...]uint32{
	0x00444150, 0x00474953, 0x00524556, 0x31545544, 0x434e4f4e,
	0x454c4544, 0x48544150, 0x49415444, 0x49444152, 0x4b425550,
	0x5041454c, 0x5044494d, 0x50455253, 0x544e494d, 0x544f4f52,
	0x54524543, 0x5458414d, 0x58444e49, 0xFF444150, 0xFF474953,
	0xFF524556, 0x7a7a7a7a,
}

func isRoughtimeMessage(packet networkPacket) bool {
	p := packet.payload
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(p) < 8 {
		return false
	}
	count := binary.LittleEndian.Uint32(p[:4])
	if count == 0 || count > uint32(len(roughtimeKnownTags)) {
		return false
	}
	tagTableStart := 4 + int(count-1)*4
	if len(p) < tagTableStart+int(count)*4 {
		return false
	}
	if count > 1 {
		tagOffset := binary.LittleEndian.Uint32(p[4+(int(count)-2)*4 : 4+(int(count)-1)*4])
		if uint64(len(p)) < uint64(tagTableStart)+uint64(tagOffset) {
			return false
		}
	}
	for i := 0; i < int(count); i++ {
		tag := binary.LittleEndian.Uint32(p[tagTableStart+i*4 : tagTableStart+(i+1)*4])
		known := false
		for _, candidate := range roughtimeKnownTags {
			if tag == candidate {
				known = true
				break
			}
		}
		if !known {
			return false
		}
	}
	return true
}

func isRadminMessage(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || state == nil || len(p) < 10 {
		return false
	}
	direction := uint8(nativeDPITCPDirection(packet))
	if !state.radminClientDirectionSet {
		state.radminClientDirection = direction
		state.radminClientDirectionSet = true
	}
	if direction == state.radminClientDirection {
		if len(p) == 10 && binary.BigEndian.Uint32(p[:4]) == 0x01000000 &&
			p[4] == 1 && binary.BigEndian.Uint16(p[8:10]) == 0x0808 {
			state.radminStage = 1
			return false
		}
		if len(p) == 14 && binary.BigEndian.Uint32(p[:4]) == 0x01000000 &&
			p[4] == 5 && binary.BigEndian.Uint16(p[8:10]) == 0x2727 {
			state.radminStage = 2
			return false
		}
		return false
	}
	if state.radminStage == 1 && len(p) == 46 &&
		binary.BigEndian.Uint32(p[:4]) == 0x01000000 && p[4] == 0x25 &&
		binary.BigEndian.Uint32(p[7:11]) == 0x02120802 && p[13] == 0x0a {
		state.radminStage = 3
		return true
	}
	if state.radminStage == 2 && len(p) == 14 &&
		binary.BigEndian.Uint32(p[:4]) == 0x01000000 && p[4] == 5 &&
		binary.BigEndian.Uint16(p[8:10]) == 0x2727 {
		state.radminStage = 3
		return true
	}
	return false
}

// The following recognizers cover additional nDPI 4.14 protocols using
// independent Go parsing of their public wire formats.

func isNFSMessage(packet networkPacket) bool {
	if (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) || len(packet.payload) == 0 {
		return false
	}
	p := packet.payload
	offset := 0
	if packet.protocol == ipProtoTCP {
		offset = 4 // ONC RPC record-marking header.
		if len(p) < 44 || binary.BigEndian.Uint32(p[:4]) != (0x80000000|uint32(len(p)-4)) {
			return false
		}
	} else if len(p) < 40 {
		return false
	}
	if len(p) < offset+20 || binary.BigEndian.Uint32(p[offset+4:offset+8]) != 0 ||
		binary.BigEndian.Uint32(p[offset+8:offset+12]) != 2 {
		return false
	}
	program := binary.BigEndian.Uint32(p[offset+12 : offset+16])
	if program != 100005 && program != 100003 && program != 100000 {
		return false
	}
	return binary.BigEndian.Uint32(p[offset+16:offset+20]) <= 4
}

func isSyslogMessage(payload []byte) bool {
	if len(payload) <= 20 || payload[0] != '<' {
		return false
	}
	i := 1
	digits := 0
	for i < len(payload) && digits < 3 && payload[i] >= '0' && payload[i] <= '9' {
		i++
		digits++
	}
	if digits == 0 || i >= len(payload) || payload[i] != '>' {
		return false
	}
	i++
	if i < len(payload) && payload[i] == ' ' {
		i++
	}
	for i < len(payload)-1 {
		c := payload[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			i++
			continue
		}
		switch c {
		case ' ', ':', '=', '[', '-':
			if c == ':' {
				i++
				return i < len(payload) && payload[i] == ' '
			}
			return true
		default:
			return false
		}
	}
	return true
}

var memcachedTextPrefixes = [][]byte{
	[]byte("set "), []byte("add "), []byte("replace "), []byte("append "),
	[]byte("prepend "), []byte("cas "), []byte("get "), []byte("gets "),
	[]byte("delete "), []byte("incr "), []byte("decr "), []byte("touch "),
	[]byte("gat "), []byte("gats "), []byte("stats"),
	[]byte("ERROR\r\n"), []byte("CLIENT_ERROR "), []byte("SERVER_ERROR "),
	[]byte("STORED\r\n"), []byte("NOT_STORED\r\n"), []byte("EXISTS\r\n"),
	[]byte("NOT_FOUND\r\n"), []byte("END\r\n"), []byte("DELETED\r\n"),
	[]byte("TOUCHED\r\n"), []byte("STAT "),
}

func isMemcachedTextMessage(payload []byte) bool {
	for _, prefix := range memcachedTextPrefixes {
		if len(payload) >= len(prefix) && bytes.HasPrefix(payload, prefix) {
			return true
		}
	}
	return false
}

func isModbusTCPMessage(packet networkPacket) bool {
	p := packet.payload
	if packet.protocol != ipProtoTCP || !nativeTCPPort(packet.srcPort, packet.dstPort, 502) || len(p) < 8 {
		return false
	}
	return binary.BigEndian.Uint16(p[2:4]) == 0 &&
		int(binary.BigEndian.Uint16(p[4:6])) == len(p)-6
}

func isMongoDBMessage(payload []byte) bool {
	if len(payload) <= 16 {
		return false
	}
	messageLength := binary.LittleEndian.Uint32(payload[:4])
	if messageLength < 4 || messageLength > 1_000_000 {
		return false
	}
	opcode := binary.LittleEndian.Uint32(payload[12:16])
	switch opcode {
	case 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2013:
		return true
	case 1: // OP_REPLY: response flags must not contain reserved bits.
		return len(payload) > 36 && binary.LittleEndian.Uint32(payload[16:20])&0xfffffff0 == 0
	default:
		return false
	}
}

func isRTSPMessage(packet networkPacket) bool {
	if packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP {
		return false
	}
	p := packet.payload
	if len(p) < 12 {
		return false
	}
	lineEnd := bytes.IndexByte(p, '\n')
	if lineEnd < 0 {
		lineEnd = len(p)
	}
	firstLine := strings.TrimSpace(string(p[:lineEnd]))
	if strings.HasPrefix(firstLine, "RTSP/1.0 ") {
		return true
	}
	if strings.HasSuffix(firstLine, " RTSP/1.0") {
		return true
	}
	lower := bytes.ToLower(p)
	return bytes.Contains(lower, []byte("accept: application/x-rtsp-tunnelled")) ||
		bytes.Contains(lower, []byte("content-type: application/x-rtsp-tunnelled"))
}

// observeMemcached mirrors nDPI 4.14's text-prefix detector and UDP header
// checks; the reference dissector does not decode the binary protocol.
func (r *nativeDPIReader) observeMemcached(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || state.memcachedExcluded || state.packets > 6 {
		return ""
	}
	payload := packet.payload
	if packet.protocol == ipProtoUDP {
		if len(payload) < 13 || (payload[4] == 0 && payload[5] == 0) || payload[6] != 0 || payload[7] != 0 {
			state.memcachedExcluded = true
			return ""
		}
		payload = payload[8:]
		if isMemcachedTextMessage(payload) {
			state.memcachedUDPMatches++
		}
		if state.memcachedUDPMatches >= 2 {
			return "Memcached"
		}
		if state.packets > 5 {
			state.memcachedExcluded = true
		}
		return ""
	}
	if packet.protocol == ipProtoTCP {
		if len(payload) < 5 {
			state.memcachedExcluded = true
			return ""
		}
		if isMemcachedTextMessage(payload) {
			state.memcachedTCPMatches++
		}
	}
	if state.memcachedTCPMatches >= 2 {
		return "Memcached"
	}
	if state.packets > 5 {
		state.memcachedExcluded = true
	}
	return ""
}

func observeRTSPHandshake(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) {
		return false
	}
	direction := uint8(nativeDPITCPDirection(packet))
	if state.rtspStage == 0 {
		state.rtspStage = 1 + direction
		return false
	}
	if state.packets < 3 && state.rtspStage == 1+direction {
		return false
	}
	if len(packet.payload) <= 20 || state.rtspStage != 2-direction {
		return false
	}
	p := packet.payload
	if bytes.HasPrefix(p, []byte("RTSP/1.0 ")) || bytes.Contains(p, []byte("rtsp://")) {
		return true
	}
	return false
}

// isNATSMessage mirrors the packet-level command matcher in nDPI 4.14's
// nats.c. It deliberately keeps the reference's prefix comparison behavior:
// the command comparison is bounded to min(command length, payload length),
// and a CRLF must occur somewhere in the same payload.
func isNATSMessage(payload []byte) bool {
	if len(payload) <= 4 || !bytes.Contains(payload, []byte("\r\n")) {
		return false
	}
	commands := [...]string{
		"INFO {", "CONNECT {", "PUB ", "SUB ", "UNSUB ", "MSG ", "PING", "PONG",
	}
	for _, command := range commands {
		compareLength := len(command)
		if len(payload) < compareLength {
			compareLength = len(payload)
		}
		if bytes.Equal(payload[:compareLength], []byte(command[:compareLength])) {
			return true
		}
	}
	return false
}

// isNATSMessageForDetection keeps generic NATS command signatures from
// stealing byte-identical commands from existing protocol paths: IRC PING
// carries an argument, and a bare PING on TCP/6379 is ambiguous with the
// project's existing Redis candidate-port probe. Those payloads remain
// unclassified here unless a more specific NATS command is observed.
func isNATSMessageForDetection(packet networkPacket) bool {
	if !isNATSMessage(packet.payload) {
		return false
	}
	line := packet.payload
	if end := bytes.Index(line, []byte("\r\n")); end >= 0 {
		line = line[:end]
	}
	if bytes.HasPrefix(line, []byte("PING ")) || bytes.HasPrefix(line, []byte("PONG ")) {
		return false
	}
	if nativeTCPPort(packet.srcPort, packet.dstPort, 6379) &&
		(bytes.Equal(line, []byte("PING")) || bytes.Equal(line, []byte("PONG"))) {
		return false
	}
	return true
}

// isAMQPMessage ports nDPI 4.14's packed AMQP frame-header checks. The
// dissector examines TCP payloads without requiring the conventional port.
func isAMQPMessage(payload []byte) bool {
	// ptype(1), channel(2), frame length(4), class id(2), method id(2).
	if len(payload) <= 11 || payload[0] > 3 {
		return false
	}
	frameLength := binary.BigEndian.Uint32(payload[3:7])
	if frameLength >= 32768 || uint64(frameLength)+8 < uint64(len(payload)) {
		return false
	}
	classID := binary.BigEndian.Uint16(payload[7:9])
	methodID := binary.BigEndian.Uint16(payload[9:11])
	return classID >= 10 && classID <= 110 && methodID <= 120
}

// observeCassandra mirrors nDPI 4.14's Cassandra CQL and internode checks,
// including the eight-packet and per-direction limits. The upstream C source
// negates validators that return 1/-1, so that boolean subexpression does not
// actually reject opcode bytes; retain that observable behavior here rather
// than silently changing the reference semantics during a port.
func (r *nativeDPIReader) observeCassandra(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if state == nil || packet.protocol != ipProtoTCP || state.cassandraExcluded {
		return false
	}
	payload := packet.payload
	// nDPI checks the fixed-size internode marker before applying the CQL
	// packet-counter and direction limits; preserve that ordering.
	if len(payload) == 19 && binary.BigEndian.Uint32(payload[:4]) == 0xCA552DFA {
		return true
	}
	if state.packets >= 8 {
		state.cassandraExcluded = true
		return false
	}
	direction := nativeDPITCPDirection(packet)
	if direction < 0 || direction >= len(state.cassandraDirectionPackets) || state.cassandraDirectionPackets[direction] > 2 {
		state.cassandraExcluded = true
		return false
	}
	return len(payload) > 60 && bytes.Equal(payload[len(payload)-20:len(payload)-9], []byte("CQL_VERSION"))
}

// isKerberosMessage follows the bounded nDPI 4.14 packet signature for
// Kerberos on TCP/UDP port 88. TCP frames carry a four-byte big-endian length;
// the caller supplies the bounded, reassembled stream for TCP and the single
// datagram payload for UDP. The reference detector classifies selected
// ASN.1 message-type markers rather than fully decoding the Kerberos ASN.1
// schema, so this predicate intentionally preserves that packet-level rule.
func kerberosMessageType(packet networkPacket, payload []byte) (byte, int, bool) {
	if packet.srcPort != 88 && packet.dstPort != 88 {
		return 0, 0, false
	}
	if len(payload) < 4 || len(payload) <= 64 {
		return 0, 0, false
	}
	baseOffset := 0
	var kerberosLength, expectedLength int
	switch packet.protocol {
	case ipProtoTCP:
		kerberosLength = int(binary.BigEndian.Uint32(payload[:4]))
		expectedLength = len(payload) - 4
		baseOffset = 4
	case ipProtoUDP:
		kerberosLength = len(payload)
		expectedLength = len(payload)
	default:
		return 0, 0, false
	}
	if kerberosLength >= 12000 || kerberosLength != expectedLength {
		return 0, 0, false
	}
	i := 8
	for ; i < 16; i++ {
		offset := baseOffset + i
		if offset+3 >= len(payload) {
			return 0, 0, false
		}
		if payload[offset] == 0x03 && payload[offset+1] == 0x02 && payload[offset+2] == 0x01 && payload[offset+3] != 0x05 {
			break
		}
	}
	// The reference loop skips the specific 0x05 value while looking for
	// its marker, then checks the message type at the resulting offset.
	typeOffset := baseOffset + i + 3
	if typeOffset >= len(payload) {
		return 0, 0, false
	}
	messageType := payload[typeOffset]
	switch messageType {
	case 0x0a, 0x0c, 0x1e, 0x0d, 0x0e:
		return messageType, typeOffset, true
	default:
		return 0, 0, false
	}
}

func isKerberosMessage(packet networkPacket, payload []byte) bool {
	_, _, ok := kerberosMessageType(packet, payload)
	return ok
}

// looksLikeKerberosPrefix is used only to restart a bounded TCP candidate
// stream after a sequence gap; a complete Kerberos frame still has to pass
// isKerberosMessage before classification.
func looksLikeKerberosPrefix(payload []byte) bool {
	if len(payload) < 4 {
		return false
	}
	length := binary.BigEndian.Uint32(payload[:4])
	return length > 0 && length < 12000
}
