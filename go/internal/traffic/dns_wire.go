package traffic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type dnsWireQuestion struct {
	name     string
	typeName string
}

type dnsWireResult struct {
	id       uint16
	response bool
	question dnsWireQuestion
	answers  []dnsAnswer
}

func decodeDNSMessage(message []byte) (dnsWireResult, error) {
	var result dnsWireResult
	if len(message) < 12 {
		return result, fmt.Errorf("DNS message shorter than header")
	}
	result.id = binary.BigEndian.Uint16(message[0:2])
	flags := binary.BigEndian.Uint16(message[2:4])
	result.response = flags&0x8000 != 0
	qd := int(binary.BigEndian.Uint16(message[4:6]))
	an := int(binary.BigEndian.Uint16(message[6:8]))
	ns := int(binary.BigEndian.Uint16(message[8:10]))
	ar := int(binary.BigEndian.Uint16(message[10:12]))
	rrCount := an + ns + ar
	// Do not impose arbitrary QDCOUNT/RR-count ceilings here: the original
	// trafficchart-dns path consumes the complete tcpdump summary, and DNS
	// section counts are 16-bit fields. Bound the work by the actual message
	// length instead. The smallest question is a root name plus QTYPE/QCLASS
	// (5 bytes); the smallest RR is a root owner plus the fixed RR header
	// (11 bytes). This rejects impossible counts before iterating while still
	// accepting every structurally possible message that fits in the packet.
	if qd*5+rrCount*11 > len(message)-12 {
		return result, fmt.Errorf("DNS section counts cannot fit in message")
	}
	pos := 12
	questionSelected := false
	for i := 0; i < qd; i++ {
		name, next, err := decodeDNSQuestionName(message, pos)
		if err != nil || next+4 > len(message) {
			return result, fmt.Errorf("invalid DNS question")
		}
		qtype := binary.BigEndian.Uint16(message[next : next+2])
		pos = next + 4
		// trafficchart-dns scans the whole tcpdump question summary and
		// selects the first supported token (A?, AAAA?, HTTPS?, SVCB?). It
		// does not assume QDCOUNT==1 or stop at an earlier unsupported type.
		// Preserve that behavior when a DNS message carries multiple questions.
		if !questionSelected {
			if typeName := dnsTypeName(qtype); typeName != "" {
				result.question = dnsWireQuestion{name: cleanDNSName(name), typeName: typeName}
				questionSelected = true
			}
		}
	}
	for sectionRecord := 0; sectionRecord < an+ns+ar; sectionRecord++ {
		owner, next, err := decodeDNSName(message, pos)
		if err != nil || next+10 > len(message) {
			return result, fmt.Errorf("invalid DNS resource record header")
		}
		typ := binary.BigEndian.Uint16(message[next : next+2])
		class := binary.BigEndian.Uint16(message[next+2 : next+4])
		ttl := int64(binary.BigEndian.Uint32(message[next+4 : next+8]))
		rdlength := int(binary.BigEndian.Uint16(message[next+8 : next+10]))
		rdata := next + 10
		end := rdata + rdlength
		if end > len(message) {
			return result, fmt.Errorf("truncated DNS resource record")
		}
		if class == 1 {
			result.answers = append(result.answers, decodeDNSResource(message, owner, typ, ttl, rdata, end)...)
		} else {
			// Preserve a tcpdump/AWK parsing quirk for non-IN records. The
			// shipped trafficchart-dns rr_owner() sees the class mnemonic
			// immediately before the RR type (for example "CH A") and treats
			// that token as the owner. rrttl() does not recognize a non-IN
			// class, so it falls back to 60 seconds. This is intentionally not
			// the semantic DNS owner; it is the legacy text-parser contract.
			legacyOwner := dnsLegacyClassToken(class)
			result.answers = append(result.answers, decodeDNSResource(message, legacyOwner, typ, 60, rdata, end)...)
		}
		pos = end
	}
	return result, nil
}

func dnsLegacyClassToken(class uint16) string {
	switch class {
	case 2: // CSNET
		return "cs"
	case 3: // CHAOS
		return "ch"
	case 4: // Hesiod
		return "hs"
	case 254:
		return "none"
	case 255:
		return "any"
	default:
		// tcpdump renders unrecognized classes as CLASS<number>; cleanname()
		// lowercases that token before the legacy rr_owner() path stores it.
		return fmt.Sprintf("class%d", class)
	}
}

func dnsTypeName(value uint16) string {
	switch value {
	case 1:
		return "A"
	case 28:
		return "AAAA"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	default:
		return ""
	}
}

// decodeDNSQuestionName normalizes DNS label bytes outside [A-Za-z0-9_-]
// to '_' when printable and '?' when non-printable. Compressed question names
// are decoded by the general DNS name parser.
func decodeDNSQuestionName(message []byte, start int) (string, int, error) {
	if start < 0 || start >= len(message) {
		return "", start, fmt.Errorf("DNS question name offset out of range")
	}
	if message[start]&0xc0 == 0xc0 {
		name, next, err := decodeDNSName(message, start)
		return name, next, err
	}
	labels := make([]string, 0, 8)
	pos := start
	wireLength := 0
	for steps := 0; steps < 128; steps++ {
		if pos >= len(message) {
			return "", start, fmt.Errorf("truncated DNS question name")
		}
		length := int(message[pos])
		pos++
		if length == 0 {
			if wireLength+1 > 255 {
				return "", start, fmt.Errorf("DNS question name exceeds wire limit")
			}
			return strings.Join(labels, "."), pos, nil
		}
		if length&0xc0 != 0 || length > len(message)-pos {
			return "", start, fmt.Errorf("invalid DNS question label length")
		}
		wireLength += length + 1
		if wireLength+1 > 255 {
			return "", start, fmt.Errorf("DNS question name exceeds wire limit")
		}
		label := make([]byte, length)
		for i, c := range message[pos : pos+length] {
			switch {
			case c >= 'A' && c <= 'Z':
				label[i] = c + ('a' - 'A')
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
				label[i] = c
			case c >= 0x20 && c <= 0x7e:
				label[i] = '_'
			default:
				label[i] = '?'
			}
		}
		labels = append(labels, string(label))
		pos += length
	}
	return "", start, fmt.Errorf("DNS question name has too many labels")
}

func decodeDNSName(message []byte, start int) (string, int, error) {
	if start < 0 || start >= len(message) {
		return "", start, fmt.Errorf("DNS name offset out of range")
	}
	labels := make([]string, 0, 8)
	pos := start
	next := -1
	visited := make(map[int]struct{}, 8)
	wireLength := 0
	for steps := 0; steps < 128; steps++ {
		if pos >= len(message) {
			return "", start, fmt.Errorf("truncated DNS label")
		}
		length := int(message[pos])
		if length&0xc0 == 0xc0 {
			if pos+1 >= len(message) {
				return "", start, fmt.Errorf("truncated DNS compression pointer")
			}
			pointer := ((length & 0x3f) << 8) | int(message[pos+1])
			// RFC 1035 compression pointers refer to a prior occurrence in
			// the message. Reject forward pointers as malformed instead of
			// accepting arbitrary bytes (or creating parser differentials).
			if pointer >= pos {
				return "", start, fmt.Errorf("DNS compression pointer is not backward")
			}
			if _, exists := visited[pointer]; exists {
				return "", start, fmt.Errorf("DNS compression pointer loop")
			}
			visited[pointer] = struct{}{}
			if next < 0 {
				next = pos + 2
			}
			pos = pointer
			continue
		}
		if length&0xc0 != 0 {
			return "", start, fmt.Errorf("invalid DNS label type")
		}
		pos++
		if length == 0 {
			if next < 0 {
				next = pos
			}
			if len(labels) == 0 {
				return ".", next, nil
			}
			return strings.Join(labels, "."), next, nil
		}
		if length > 63 || pos+length > len(message) {
			return "", start, fmt.Errorf("invalid DNS label length")
		}
		wireLength += length + 1
		// Include the terminating root label in the 255-octet wire limit.
		if wireLength+1 > 255 {
			return "", start, fmt.Errorf("DNS name exceeds wire limit")
		}
		label := string(message[pos : pos+length])
		for i := 0; i < len(label); i++ {
			if label[i] < 33 || label[i] > 126 || label[i] == '.' {
				return "", start, fmt.Errorf("invalid DNS label byte")
			}
		}
		labels = append(labels, label)
		pos += length
	}
	return "", start, fmt.Errorf("DNS name has too many compression steps")
}

func decodeDNSResource(message []byte, owner string, typ uint16, ttl int64, start, end int) []dnsAnswer {
	if start < 0 || end > len(message) || start > end {
		return nil
	}
	owner = cleanDNSName(owner)
	ttl = max64(ttl, 0)
	switch typ {
	case 1:
		if end-start != 4 {
			return nil
		}
		var raw [4]byte
		copy(raw[:], message[start:end])
		return []dnsAnswer{{Owner: owner, Type: "A", Value: netip.AddrFrom4(raw).String(), TTL: ttl}}
	case 28:
		if end-start != 16 {
			return nil
		}
		var raw [16]byte
		copy(raw[:], message[start:end])
		return []dnsAnswer{{Owner: owner, Type: "AAAA", Value: canonicalDNSIP(netip.AddrFrom16(raw).String()), TTL: ttl}}
	case 5:
		// CNAME RDATA is exactly one encoded domain name. decodeDNSName may
		// follow compression pointers elsewhere in the DNS message, but the
		// bytes consumed at the original RDATA position must still fit inside
		// this RR's RDLENGTH. Without this check a short/malformed RDLENGTH
		// could borrow the next RR's owner bytes as part of the alias target.
		target, next, err := decodeDNSName(message, start)
		// cleanname() lower-cases before validname() in the shipped reader.
		if err == nil && next == end && target != "." && validDNSName(cleanDNSName(target)) {
			return []dnsAnswer{{Owner: owner, Type: "CNAME", Value: cleanDNSName(target), TTL: ttl}}
		}
	case 64, 65:
		if start+2 > end {
			return nil
		}
		priority := binary.BigEndian.Uint16(message[start : start+2])
		target, next, err := decodeDNSName(message, start+2)
		if err != nil || next > end {
			return nil
		}
		typeName := "SVCB"
		if typ == 65 {
			typeName = "HTTPS"
		}
		// Validate the complete SvcParam sequence before exposing any alias or
		// address hint. A malformed later parameter must not leave earlier
		// hints partially applied; each value must remain within this RDATA.
		type hintValue struct {
			key   uint16
			value []byte
		}
		var hints []hintValue
		pos := next
		// Do not enforce the RFC's ascending SvcParam-key order here: the
		// original trafficchart-dns parser accepts every hint token tcpdump
		// emits, regardless of its position in the wire parameter list.
		for pos < end {
			if pos+4 > end {
				return nil
			}
			key := binary.BigEndian.Uint16(message[pos : pos+2])
			length := int(binary.BigEndian.Uint16(message[pos+2 : pos+4]))
			pos += 4
			if length > end-pos {
				return nil
			}
			value := message[pos : pos+length]
			if key == 4 && len(value)%4 != 0 || key == 6 && len(value)%16 != 0 {
				return nil
			}
			if key == 4 || key == 6 {
				hints = append(hints, hintValue{key: key, value: value})
			}
			pos += length
		}
		if pos != end {
			return nil
		}
		// trafficchart-dns consumes tcpdump's textual SVCB/HTTPS summary and
		// accepts ipv4hint/ipv6hint wherever those tokens occur. It does not
		// enforce RFC 9460's increasing SvcParam-key order, nor does it suppress
		// hints on AliasMode records. Preserve that legacy behavior rather than
		// rejecting otherwise length-decodable records that the shell parser
		// would use.
		var out []dnsAnswer
		if priority == 0 && target != "." && validDNSName(cleanDNSName(target)) {
			out = append(out, dnsAnswer{Owner: owner, Type: typeName + "-ALIAS", Value: cleanDNSName(target), TTL: ttl})
		}
		for _, hint := range hints {
			switch hint.key {
			case 4: // ipv4hint
				for at := 0; at < len(hint.value); at += 4 {
					var raw [4]byte
					copy(raw[:], hint.value[at:at+4])
					out = append(out, dnsAnswer{Owner: owner, Type: typeName, Value: netip.AddrFrom4(raw).String(), TTL: ttl})
				}
			case 6: // ipv6hint
				for at := 0; at < len(hint.value); at += 16 {
					var raw [16]byte
					copy(raw[:], hint.value[at:at+16])
					out = append(out, dnsAnswer{Owner: owner, Type: typeName, Value: canonicalDNSIP(netip.AddrFrom16(raw).String()), TTL: ttl})
				}
			}
		}
		return out
	}
	return nil
}

func (o *dnsObserver) processDNSMessage(src, dst string, srcPort, dstPort uint16, transport string, message []byte, at time.Time) {
	decoded, err := decodeDNSMessage(message)
	if err != nil {
		return
	}
	o.processDNSMessageDecoded(src, dst, srcPort, dstPort, transport, len(message), decoded, at)
}

// processDNSMessageDecoded preserves the historical unscoped API for callers
// that do not have packet auxiliary metadata.
func (o *dnsObserver) processDNSMessageDecoded(src, dst string, srcPort, dstPort uint16, transport string, messageLength int, decoded dnsWireResult, at time.Time) {
	o.processDNSMessageDecodedWithVLAN(src, dst, srcPort, dstPort, transport, messageLength, decoded, 0, false, false, at)
}

// processDNSMessageDecodedWithVLAN keeps the layer-2 scope from the captured
// DNS request/response through the DNS answer map. The on-disk dns.map format
// remains unchanged; the integrated capture snapshot carries VLANIDs in
// memory so conntrack flows on other VLANs cannot inherit this answer.
func (o *dnsObserver) processDNSMessageDecodedWithVLAN(src, dst string, srcPort, dstPort uint16, transport string, messageLength int, decoded dnsWireResult, vlanID uint16, vlanKnown, vlanAmbiguous bool, at time.Time) {
	if vlanAmbiguous {
		return
	}
	_ = messageLength // retained in the signature for symmetry with DPI's size checks
	timestamp := at.Unix()
	o.lastNow = timestamp
	o.refreshRules(timestamp)
	if !decoded.response && dstPort == 53 {
		if decoded.question.name == "" || decoded.question.typeName == "" {
			return
		}
		name := cleanDNSName(decoded.question.name)
		if !validDNSName(name) {
			return
		}
		clientIP := canonicalDNSIP(src)
		key := dnsPendingVLANKey(transport, clientIP, srcPort, decoded.id, vlanID, vlanKnown)
		walkKey := dnsAWKPendingKey(transport, src, srcPort, decoded.id)
		if vlanKnown {
			walkKey += awkSubsep + "vlan=" + strconv.FormatUint(uint64(vlanID), 10)
		}
		_, existed := o.pending[key]
		if !existed && len(o.pending) >= dnsMaxPending {
			o.expirePending(timestamp)
			if len(o.pending) >= dnsMaxPending {
				o.ensurePendingOrder()
				oldestKey := ""
				oldestAt := int64(0)
				// The original request cache evicts the first minimum Created
				// value in a BusyBox awk req_time hash walk when timestamps tie.
				for _, candidateWalkKey := range o.pendingOrder.Keys() {
					candidate := o.pendingOrderKeys[candidateWalkKey]
					queued, ok := o.pending[candidate]
					if ok && (oldestAt == 0 || queued.Created < oldestAt) {
						oldestKey, oldestAt = candidate, queued.Created
					}
				}
				if oldestKey != "" {
					delete(o.pending, oldestKey)
					o.forgetPendingOrder(oldestKey)
				}
			}
		}
		pending := dnsPending{Name: name, Client: clientIP, QType: decoded.question.typeName, Created: timestamp, Transport: transport, VLANID: vlanID, VLANKnown: vlanKnown}
		o.pending[key] = pending
		if !existed {
			o.rememberPendingOrder(key, walkKey)
		}
		return
	}
	if decoded.response && srcPort == 53 {
		client := canonicalDNSIP(dst)
		query, pendingKey, ok, conflictingVLAN := o.findPendingDNSResponse(transport, client, dstPort, decoded.id, vlanID, vlanKnown)
		if !ok && conflictingVLAN {
			return
		}
		queryName, queryType := "", ""
		answerVLANID, answerVLANKnown := vlanID, vlanKnown
		if ok {
			delete(o.pending, pendingKey)
			o.forgetPendingOrder(pendingKey)
			queryName, queryType = query.Name, query.QType
			client = query.Client
			if query.VLANKnown {
				if answerVLANKnown && answerVLANID != query.VLANID {
					// A response observed on a different VLAN cannot safely complete
					// this request. Do not turn it into a cross-VLAN DNS mapping.
					return
				}
				answerVLANID, answerVLANKnown = query.VLANID, true
			}
		}
		if len(decoded.answers) == 0 {
			return
		}
		// An unmatched response retains the AWK alias fallback, but its own
		// observed VLAN still constrains any mapping it teaches.
		o.processAnswersWithVLAN(client, queryName, queryType, decoded.answers, timestamp, answerVLANID, answerVLANKnown)
	}
}

// findPendingDNSResponse first matches the exact VLAN-scoped request. If one
// side lacked auxiliary VLAN data, a unique compatible pending request may be
// used; more than one candidate is deliberately left unmatched rather than
// pairing two isolated networks by client IP/port/DNS ID alone.
func (o *dnsObserver) findPendingDNSResponse(transport, client string, port, id, vlanID uint16, vlanKnown bool) (dnsPending, string, bool, bool) {
	base := dnsPendingKey(transport, client, port, id)
	if vlanKnown {
		scoped := dnsPendingVLANKey(transport, client, port, id, vlanID, true)
		if pending, ok := o.pending[scoped]; ok {
			// An exact VLAN match is authoritative even when another VLAN happens
			// to reuse the same client/port/ID tuple.
			return pending, scoped, true, false
		}
	}

	// When there is no exact scoped match, a legacy/unscoped query may be used
	// only if it is the sole outstanding request for this DNS tuple. Otherwise
	// the response could be paired with the wrong isolated network.
	matchedKey := ""
	var matched dnsPending
	for key, pending := range o.pending {
		if key != base && !strings.HasPrefix(key, base+"|vlan=") {
			continue
		}
		if vlanKnown && pending.VLANKnown {
			// A query from another known VLAN cannot be completed by this packet.
			return dnsPending{}, "", false, true
		}
		if matchedKey != "" {
			return dnsPending{}, "", false, true
		}
		matchedKey, matched = key, pending
	}
	if matchedKey == "" {
		return dnsPending{}, "", false, false
	}
	return matched, matchedKey, true, false
}

const (
	dnsTCPMaxStreams       = 256
	dnsTCPMaxStreamBytes   = 128 * 1024
	dnsTCPMaxReorderBytes  = 128 * 1024
	dnsTCPMaxReorderPieces = 32
	dnsTCPMaxReorderWindow = 64 * 1024
)

type dnsTCPBufferedSegment struct {
	seq  uint32
	data []byte
}

type dnsTCPStream struct {
	next          uint32
	synSeq        uint32
	synSeen       bool
	closed        bool
	data          []byte
	buffered      []dnsTCPBufferedSegment
	bufferedBytes int
	last          time.Time
	vlanID        uint16
	vlanKnown     bool
}

type dnsTCPWireMessage struct {
	decoded       dnsWireResult
	length        int
	vlanID        uint16
	vlanKnown     bool
	vlanAmbiguous bool
}

type dnsTCPAssembler struct{ streams map[string]*dnsTCPStream }

func newDNSTCPAssembler() *dnsTCPAssembler {
	return &dnsTCPAssembler{streams: make(map[string]*dnsTCPStream)}
}

func dnsTCPStreamBaseKey(packet networkPacket) string {
	return strings.Join([]string{packet.src.String(), strconv.Itoa(int(packet.srcPort)), packet.dst.String(), strconv.Itoa(int(packet.dstPort))}, "|")
}

func dnsTCPStreamVLANKey(base string, vlanID uint16) string {
	return base + "|vlan=" + strconv.Itoa(int(vlanID))
}

// streamKeyForPacket keeps reassembly state separate when the same TCP tuple
// exists on multiple known VLANs. GTP tunnel collisions are not separately
// keyed because their inner tuples are suppressed once the tunnel tracker
// marks them ambiguous. Packets without VLAN ancillary information may
// continue a single unambiguous scoped stream; they are never guessed when
// multiple VLAN-scoped candidates exist. A previously unscoped mid-capture
// stream is migrated when the first unambiguous VLAN identity becomes known.
func (a *dnsTCPAssembler) streamKeyForPacket(packet networkPacket) (string, uint16, bool, bool) {
	base := dnsTCPStreamBaseKey(packet)
	if packet.vlanAmbiguous || packet.gtpAmbiguous {
		a.purgeTupleStreams(packet)
		return "", 0, false, false
	}
	if packet.vlanKnown {
		key := dnsTCPStreamVLANKey(base, packet.vlanID)
		if a.streams[key] == nil {
			if unscoped := a.streams[base]; unscoped != nil && !unscoped.vlanKnown {
				delete(a.streams, base)
				unscoped.vlanID, unscoped.vlanKnown = packet.vlanID, true
				a.streams[key] = unscoped
			}
		}
		return key, packet.vlanID, true, true
	}
	if stream := a.streams[base]; stream != nil {
		return base, stream.vlanID, stream.vlanKnown, true
	}
	prefix := base + "|vlan="
	candidate := ""
	for key := range a.streams {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		if candidate != "" {
			return "", 0, false, false
		}
		candidate = key
	}
	if candidate != "" {
		stream := a.streams[candidate]
		if stream == nil {
			return "", 0, false, false
		}
		return candidate, stream.vlanID, stream.vlanKnown, true
	}
	return base, 0, false, true
}

// purgeTupleStreams removes both directions and all VLAN-scoped variants of
// a tuple once capture has proved that its layer-2 identity is ambiguous.
func (a *dnsTCPAssembler) purgeTupleStreams(packet networkPacket) {
	if a == nil || len(a.streams) == 0 {
		return
	}
	forward := dnsTCPStreamBaseKey(packet)
	reverse := strings.Join([]string{packet.dst.String(), strconv.Itoa(int(packet.dstPort)), packet.src.String(), strconv.Itoa(int(packet.srcPort))}, "|")
	for key := range a.streams {
		if key == forward || key == reverse || strings.HasPrefix(key, forward+"|vlan=") || strings.HasPrefix(key, reverse+"|vlan=") {
			delete(a.streams, key)
		}
	}
}

// push reassembles DNS-over-TCP independently for each direction and VLAN.
// Sequence offsets use TCP's signed 32-bit serial arithmetic, so wraparound is
// safe. Out-of-order pieces are held in a small bounded queue rather than
// destroying the whole DNS stream at the first capture/reordering gap.
func (a *dnsTCPAssembler) push(packet networkPacket, now time.Time) [][]byte {
	frames, _, _, _ := a.pushScoped(packet, now)
	return frames
}

func (a *dnsTCPAssembler) pushScoped(packet networkPacket, now time.Time) ([][]byte, uint16, bool, bool) {
	key, vlanID, vlanKnown, keyOK := a.streamKeyForPacket(packet)
	if !keyOK {
		return nil, 0, false, packet.vlanAmbiguous || packet.gtpAmbiguous
	}
	stream := a.streams[key]
	if packet.tcpFlags&0x04 != 0 { // RST terminates this direction only when it belongs to the active incarnation.
		// A FIN-closed entry is a short-lived tombstone. Do not let a delayed
		// RST erase it: a retransmitted FIN+payload could otherwise recreate a
		// mid-capture stream and emit the same DNS message twice.
		if stream != nil && stream.closed {
			return nil, vlanID, vlanKnown, false
		}
		// Once a SYN established the receive sequence, an old RST from a prior
		// reuse of the same 5-tuple must not tear down the new DNS stream. For
		// SYN-seen streams, accept only an exact next-sequence RST. Mid-capture
		// streams retain the legacy behavior because no reliable receive
		// sequence baseline is available.
		if stream != nil && stream.synSeen && packet.seq != stream.next {
			return nil, vlanID, vlanKnown, false
		}
		delete(a.streams, key)
		return nil, vlanID, vlanKnown, false
	}
	if packet.tcpFlags&0x02 != 0 {
		if stream != nil && stream.closed && stream.synSeen && stream.synSeq == packet.seq {
			// A retransmitted SYN from the just-closed incarnation must not
			// reopen it. A different ISN below starts a fresh incarnation.
			return nil, vlanID, vlanKnown, false
		}
		if stream != nil && stream.synSeen && stream.synSeq == packet.seq {
			// A retransmitted SYN with the same initial sequence number belongs
			// to the existing connection. Keep its partial/reordered bytes.
		} else {
			// A SYN with a different initial sequence number starts a new
			// incarnation of this directional TCP tuple.
			if a.streams == nil {
				a.streams = make(map[string]*dnsTCPStream)
			}
			if stream == nil && len(a.streams) >= dnsTCPMaxStreams {
				a.evictOldest()
			}
			stream = &dnsTCPStream{next: packet.seq + 1, synSeq: packet.seq, synSeen: true, last: now, vlanID: vlanID, vlanKnown: vlanKnown}
			a.streams[key] = stream
		}
	} else if stream != nil && stream.closed {
		// Ignore data/FIN retransmissions from a direction that has already
		// closed. A new SYN with a different ISN is the reliable signal for
		// tuple reuse; otherwise retain this tombstone until the normal idle
		// cleanup so a FIN+payload retransmission cannot be parsed twice.
		return nil, vlanID, vlanKnown, false
	} else if stream == nil {
		if len(packet.payload) == 0 {
			return nil, vlanID, vlanKnown, false
		}
		if a.streams == nil {
			a.streams = make(map[string]*dnsTCPStream)
		}
		if len(a.streams) >= dnsTCPMaxStreams {
			a.evictOldest()
		}
		// Captures often start after the TCP handshake. The first observed
		// payload is therefore a valid initial sequence point for this reader.
		stream = &dnsTCPStream{next: packet.seq, last: now, vlanID: vlanID, vlanKnown: vlanKnown}
		a.streams[key] = stream
	}
	if stream == nil {
		return nil, vlanID, vlanKnown, false
	}
	stream.last = now
	// The stream's scope is authoritative when a later segment lacks ancillary
	// VLAN data but was routed to the unique existing scoped stream.
	vlanID, vlanKnown = stream.vlanID, stream.vlanKnown

	var messages [][]byte
	if len(packet.payload) > 0 {
		if !queueDNSTCPPayload(stream, packet.seq+tcpSYNSequenceOffset(packet.tcpFlags), packet.payload) {
			delete(a.streams, key)
			return nil, vlanID, vlanKnown, false
		}
		var valid bool
		messages, valid = extractDNSTCPMessages(stream)
		if !valid {
			delete(a.streams, key)
			return messages, vlanID, vlanKnown, false
		}
	}
	if packet.tcpFlags&0x01 != 0 { // FIN consumes one sequence number after its payload.
		if !stream.synSeen {
			// Preserve the legacy mid-capture close decision: without an observed
			// SYN there is no reliable connection-incarnation sequence baseline.
			// Keep a tombstone so a FIN+payload retransmission is not re-parsed.
			closeDNSTCPStream(stream, now)
			return messages, vlanID, vlanKnown, false
		}
		finSeq := packet.seq + tcpSYNSequenceOffset(packet.tcpFlags) + uint32(len(packet.payload))
		if finSeq == stream.next {
			// A SYN-established stream is closed only by a FIN immediately after
			// all contiguous bytes. A delayed FIN from an older tuple incarnation
			// or an out-of-order FIN is otherwise indistinguishable by tuple alone;
			// ignoring it is safer than truncating a live DNS message. Keep the
			// closed entry briefly to suppress retransmitted FIN+payload packets.
			closeDNSTCPStream(stream, now)
		}
	}
	return messages, vlanID, vlanKnown, false
}

// pushDecoded reassembles and validates DNS/TCP once. The returned immutable
// results are attached to networkPacket and consumed by both Native DPI and
// the DNS observer, avoiding two directional stream tables and repeated DNS
// wire parsing in the integrated capture path.
func (a *dnsTCPAssembler) pushDecoded(packet networkPacket, now time.Time) []dnsTCPWireMessage {
	frames, vlanID, vlanKnown, vlanAmbiguous := a.pushScoped(packet, now)
	if len(frames) == 0 {
		return nil
	}
	messages := make([]dnsTCPWireMessage, 0, len(frames))
	for _, frame := range frames {
		decoded, err := decodeDNSMessage(frame)
		if err != nil {
			continue
		}
		messages = append(messages, dnsTCPWireMessage{decoded: decoded, length: len(frame), vlanID: vlanID, vlanKnown: vlanKnown, vlanAmbiguous: vlanAmbiguous})
	}
	return messages
}

func closeDNSTCPStream(stream *dnsTCPStream, now time.Time) {
	stream.closed = true
	stream.data = nil
	stream.buffered = nil
	stream.bufferedBytes = 0
	stream.last = now
}

func tcpSYNSequenceOffset(flags uint8) uint32 {
	if flags&0x02 != 0 {
		return 1
	}
	return 0
}

func queueDNSTCPPayload(stream *dnsTCPStream, seq uint32, payload []byte) bool {
	if len(payload) == 0 {
		return true
	}
	offset := int64(int32(seq - stream.next))
	if offset < 0 {
		trim := -offset
		if trim >= int64(len(payload)) {
			return drainDNSTCPBuffered(stream)
		}
		payload = payload[trim:]
		seq = stream.next
		offset = 0
	}
	if offset > dnsTCPMaxReorderWindow || offset+int64(len(payload)) > dnsTCPMaxReorderWindow {
		return true // Ignore an implausibly distant segment without losing the stream.
	}
	if offset == 0 {
		if len(stream.data)+stream.bufferedBytes+len(payload) > dnsTCPMaxStreamBytes {
			return false
		}
		// A newly contiguous segment may overlap bytes that were previously
		// buffered beyond a gap. Check those bytes before advancing the receive
		// cursor; otherwise drainDNSTCPBuffered would silently prefer the new
		// segment on a conflicting overlap.
		if !dnsTCPBufferedOverlapMatches(stream, payload) {
			return false
		}
		stream.data = append(stream.data, payload...)
		stream.next += uint32(len(payload))
		return drainDNSTCPBuffered(stream)
	}
	return mergeDNSTCPBuffered(stream, seq, payload)
}

func dnsTCPBufferedOverlapMatches(stream *dnsTCPStream, payload []byte) bool {
	incomingStart, incomingEnd := int64(0), int64(len(payload))
	for _, segment := range stream.buffered {
		segmentStart := int64(int32(segment.seq - stream.next))
		segmentEnd := segmentStart + int64(len(segment.data))
		overlapStart := incomingStart
		if segmentStart > overlapStart {
			overlapStart = segmentStart
		}
		overlapEnd := incomingEnd
		if segmentEnd < overlapEnd {
			overlapEnd = segmentEnd
		}
		for pos := overlapStart; pos < overlapEnd; pos++ {
			if payload[int(pos)] != segment.data[int(pos-segmentStart)] {
				return false
			}
		}
	}
	return true
}

func mergeDNSTCPBuffered(stream *dnsTCPStream, seq uint32, payload []byte) bool {
	start := int64(int32(seq - stream.next))
	end := start + int64(len(payload))
	if start < 0 || end > dnsTCPMaxReorderWindow {
		return true
	}
	selected := make([]bool, len(stream.buffered))
	changed := true
	for changed {
		changed = false
		for i, segment := range stream.buffered {
			if selected[i] {
				continue
			}
			oldStart := int64(int32(segment.seq - stream.next))
			oldEnd := oldStart + int64(len(segment.data))
			if oldStart <= end && oldEnd >= start { // Merge overlaps and adjacent pieces.
				selected[i] = true
				if oldStart < start {
					start = oldStart
				}
				if oldEnd > end {
					end = oldEnd
				}
				changed = true
			}
		}
	}
	mergedLen := int(end - start)
	removedBytes, removedPieces := 0, 0
	for i, segment := range stream.buffered {
		if selected[i] {
			removedBytes += len(segment.data)
			removedPieces++
		}
	}
	newBytes := stream.bufferedBytes - removedBytes + mergedLen
	newPieces := len(stream.buffered) - removedPieces + 1
	if newBytes+len(stream.data) > dnsTCPMaxReorderBytes || newPieces > dnsTCPMaxReorderPieces {
		return false
	}
	merged := make([]byte, mergedLen)
	present := make([]bool, mergedLen)
	// Existing bytes win on overlap (TCP retransmissions must be identical); new
	// bytes fill gaps. A conflict is treated as stream corruption.
	for i, segment := range stream.buffered {
		if !selected[i] {
			continue
		}
		off := int(int64(int32(segment.seq-stream.next)) - start)
		for j, value := range segment.data {
			index := off + j
			if present[index] && merged[index] != value {
				return false
			}
			merged[index] = value
			present[index] = true
		}
	}
	newOff := int(int64(int32(seq-stream.next)) - start)
	for j, value := range payload {
		index := newOff + j
		if present[index] && merged[index] != value {
			return false
		}
		merged[index] = value
		present[index] = true
	}
	remaining := stream.buffered[:0]
	for i, segment := range stream.buffered {
		if !selected[i] {
			remaining = append(remaining, segment)
		}
	}
	stream.buffered = append(remaining, dnsTCPBufferedSegment{seq: stream.next + uint32(start), data: merged})
	stream.bufferedBytes = newBytes
	return true
}

func drainDNSTCPBuffered(stream *dnsTCPStream) bool {
	for {
		chosen := -1
		var chosenEnd int64
		for i, segment := range stream.buffered {
			off := int64(int32(segment.seq - stream.next))
			end := off + int64(len(segment.data))
			if end <= 0 {
				stream.bufferedBytes -= len(segment.data)
				stream.buffered = append(stream.buffered[:i], stream.buffered[i+1:]...)
				return drainDNSTCPBuffered(stream)
			}
			if off <= 0 && end > 0 && (chosen < 0 || end > chosenEnd) {
				chosen, chosenEnd = i, end
			}
		}
		if chosen < 0 {
			return true
		}
		segment := stream.buffered[chosen]
		off := int64(int32(segment.seq - stream.next))
		trim := int(-off)
		part := segment.data[trim:]
		remainingBuffered := stream.bufferedBytes - len(segment.data)
		if len(stream.data)+remainingBuffered+len(part) > dnsTCPMaxStreamBytes {
			return false
		}
		stream.data = append(stream.data, part...)
		stream.next += uint32(len(part))
		stream.bufferedBytes -= len(segment.data)
		stream.buffered = append(stream.buffered[:chosen], stream.buffered[chosen+1:]...)
	}
}

func extractDNSTCPMessages(stream *dnsTCPStream) ([][]byte, bool) {
	if len(stream.data) > dnsTCPMaxStreamBytes {
		return nil, false
	}
	var messages [][]byte
	for len(stream.data) >= 2 {
		length := int(binary.BigEndian.Uint16(stream.data[:2]))
		if length < 12 {
			return messages, false
		}
		if len(stream.data) < length+2 {
			break
		}
		messages = append(messages, append([]byte(nil), stream.data[2:length+2]...))
		stream.data = stream.data[length+2:]
	}
	return messages, true
}

func (a *dnsTCPAssembler) clean(now time.Time) {
	for key, stream := range a.streams {
		if now.Sub(stream.last) > 30*time.Second {
			delete(a.streams, key)
		}
	}
}

func (a *dnsTCPAssembler) evictOldest() {
	// Closed FIN tombstones carry no DNS payload or reorder state. Prefer to
	// evict the oldest tombstone before sacrificing an active stream: under
	// connection churn, recently closed directions must not crowd out useful
	// in-progress DNS reassembly. If no tombstone exists, retain the previous
	// least-recently-used policy across active streams.
	var tombstoneVictim, activeVictim string
	var oldestTombstone, oldestActive time.Time
	for key, stream := range a.streams {
		if stream.closed {
			if oldestTombstone.IsZero() || stream.last.Before(oldestTombstone) {
				tombstoneVictim, oldestTombstone = key, stream.last
			}
			continue
		}
		if oldestActive.IsZero() || stream.last.Before(oldestActive) {
			activeVictim, oldestActive = key, stream.last
		}
	}
	victim := tombstoneVictim
	if victim == "" {
		victim = activeVictim
	}
	if victim != "" {
		delete(a.streams, victim)
	}
}
