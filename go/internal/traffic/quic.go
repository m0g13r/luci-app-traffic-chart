package traffic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	quicVersion1 uint32 = 0x00000001
	quicVersion2 uint32 = 0x6b3343cf

	quicInitialMaxStates = 64
	quicInitialMaxCrypto = 32 << 10
	quicInitialMaxMemory = 2 << 20
	quicInitialStateTTL  = 30 * time.Second
)

var (
	quicV1InitialSalt = quicMustHex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	quicV2InitialSalt = quicMustHex("0dede3def700a6db819381be6e269dcbf9bd2ed9")
)

type quicInitialKeys struct {
	key []byte
	iv  []byte
	hp  []byte
}

type quicInitialFlowKey struct {
	tuple   sniKey
	version uint32
	dcid    string
}

// quicPacketTupleKey is the native-address form of a QUIC 5-tuple. Reverse
// server packets use the same client/server orientation, so lookups avoid
// formatting and expanding both IP addresses on every UDP/443 packet.
type quicPacketTupleKey struct {
	client netip.Addr
	server netip.Addr
	sport  uint16
	dport  uint16
}

type quicClientFlowIndexEntry struct {
	detectedAt time.Time
	alpn       string
}

func quicClientTuple(packet networkPacket) quicPacketTupleKey {
	return quicPacketTupleKey{client: packet.src, server: packet.dst, sport: packet.srcPort, dport: packet.dstPort}
}

func quicServerTuple(packet networkPacket) quicPacketTupleKey {
	return quicPacketTupleKey{client: packet.dst, server: packet.src, sport: packet.dstPort, dport: packet.srcPort}
}

func quicTupleFromSNIKey(key sniKey) (quicPacketTupleKey, bool) {
	client, errClient := netip.ParseAddr(key.client)
	server, errServer := netip.ParseAddr(key.server)
	if errClient != nil || errServer != nil || !client.IsValid() || !server.IsValid() {
		return quicPacketTupleKey{}, false
	}
	return quicPacketTupleKey{client: client, server: server, sport: key.sport, dport: key.dport}, true
}

type quicInitialState struct {
	// originalDCID identifies the first client Initial and authenticates a
	// possible Retry integrity tag. initialKeyDCID is the DCID used to derive
	// Initial secrets: it changes to the Retry SCID after one valid Retry, but
	// does not change when the client later adopts the server SCID.
	originalDCID      []byte
	initialKeyDCID    []byte
	initialKeyDCIDSet bool
	clientInitialSeen bool
	clientSCID        []byte
	clientSCIDSet     bool
	retryAccepted     bool
	retrySCID         []byte
	retryTokenHash    [sha256.Size]byte
	retryTokenLength  uint64
	serverInitialSeen bool
	serverSCID        []byte
	serverSCIDSet     bool
	clientHelloDone   bool
	serverHelloDone   bool

	largestPN uint64
	hasPN     bool
	crypto    []byte
	present   []bool
	received  int

	serverLargestPN uint64
	serverHasPN     bool
	serverCrypto    []byte
	serverPresent   []bool
	serverReceived  int
	last            time.Time
}

type quicLongHeader struct {
	version       uint32
	dcid          []byte
	scid          []byte
	pnOffset      int
	end           int
	tokenLength   uint64
	tokenStart    int
	retryTagStart int
	initial       bool
	retry         bool
	terminal      bool
}

// processQUICPacket observes both client and server QUIC Initial packets.
// Initial protection uses the first client Destination Connection ID, or the
// Retry Source Connection ID after a validated Retry. Later handshake CID
// changes do not change those Initial keys. ClientHello and ServerHello CRYPTO
// are therefore visible without endpoint secrets; Handshake/0-RTT/1-RTT remain
// encrypted and deliberately unclassified.
func (r *sniReader) processQUICPacket(packet networkPacket, now time.Time) {
	r.processQUICPacketWithMetadata(packet, now, true)
}

// processQUICPacketForDPI shares the authenticated QUIC Initial parser with
// the native protocol engine while suppressing SNI/JA3/JA4 side effects for
// proxy/local tuples excluded by the historical metadata filter.
func (r *sniReader) processQUICPacketForDPI(packet networkPacket, now time.Time) {
	r.processQUICPacketWithMetadata(packet, now, false)
}

func (r *sniReader) processQUICPacketWithMetadata(packet networkPacket, now time.Time, learnMetadata bool) {
	if r == nil || packet.protocol != ipProtoUDP || len(packet.payload) == 0 {
		return
	}
	clientInitial := !isQUICServicePort(packet.srcPort) &&
		(isQUICServicePort(packet.dstPort) || r.allTCPUDP && isQUICInitialCandidate(packet.payload))
	serverInitial := r.hasQUICClientFlowForServerPacketAt(packet, now)
	if !clientInitial && !serverInitial {
		return
	}
	if r.quicInitial == nil {
		r.quicInitial = make(map[quicInitialFlowKey]*quicInitialState)
	}

	for offset := 0; offset < len(packet.payload); {
		header, ok := parseQUICLongHeader(packet.payload[offset:])
		if !ok || header.end <= 0 || header.end > len(packet.payload)-offset {
			return
		}
		if header.retry {
			if serverInitial {
				r.processQUICRetry(packet, packet.payload[offset:offset+header.end], header, now)
			}
			return // Retry consumes the remainder of the UDP datagram.
		}
		if header.terminal {
			return
		}
		if !header.initial {
			offset += header.end
			continue
		}
		protected := packet.payload[offset : offset+header.end]
		if clientInitial {
			r.processQUICClientInitial(packet, protected, header, now, learnMetadata)
		} else {
			r.processQUICServerInitial(packet, protected, header, now, learnMetadata)
		}
		offset += header.end
	}
}

func isQUICServicePort(port uint16) bool {
	return port == 443 || port == 8443
}

// isQUICInitialCandidate is only a cheap long-header shape check. A candidate
// is never classified as QUIC until the Initial packet authenticates and its
// CRYPTO stream yields a valid TLS ClientHello.
func isQUICInitialCandidate(payload []byte) bool {
	header, ok := parseQUICLongHeader(payload)
	return ok && header.initial && header.end > 0 && header.end <= len(payload)
}

func (r *sniReader) processQUICClientInitial(packet networkPacket, protected []byte, header quicLongHeader, now time.Time, learnMetadata bool) {
	tuple := sniKey{
		client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst),
		sport: packet.srcPort, dport: packet.dstPort,
	}
	flowKey, state, found := r.findQUICClientStateForClientPacket(packet, header)
	if !found {
		packetTuple := quicClientTuple(packet)
		// A Retry permanently invalidates the client's original destination
		// CID for subsequent Initial packets. Do not interpret a late packet
		// carrying that stale ODCID as a second connection on the same tuple;
		// it is an invalid retransmission and must not tear down the valid Retry
		// state (or its tuple-only metadata).
		if r.isRejectedQUICRetryODCID(packetTuple, header) {
			return
		}
		// A fresh authenticated DCID on a tuple that already has an active
		// Initial state or validated ClientHello is a second QUIC connection
		// sharing tuple-only compatibility keys. Purge old metadata and keep
		// the tuple suppressed until the Initial idle window has elapsed.
		activeCandidate := len(r.quicInitialByTuple[packetTuple]) > 0
		activeValidated := false
		// Initial/flow state has a deliberately shorter idle lifetime than the
		// tuple-only SNI/TLS compatibility maps. A still-live QUIC fingerprint
		// therefore also proves that this tuple was recently occupied by QUIC;
		// otherwise a replacement Initial without SNI could inherit the old
		// hostname after quicInitialStateTTL elapsed.
		activeFingerprint := r.hasLiveQUICFingerprint(tuple, now)
		if detectedAt, exists := r.quicClientFlows[tuple]; exists {
			if now.Sub(detectedAt) <= quicInitialStateTTL {
				activeValidated = true
			} else {
				r.deleteQUICClientFlow(tuple)
			}
		}
		if activeCandidate || activeValidated || activeFingerprint {
			r.markQUICTupleAmbiguous(packet, now)
		} else if r.quicTupleIsAmbiguous(tuple, now) {
			// Keep the suppression window alive when another DCID appears while
			// the tuple is already known to be ambiguous.
			r.touchQUICTupleAmbiguity(tuple, now)
		}
		flowKey = quicInitialFlowKey{tuple: tuple, version: header.version, dcid: string(header.dcid)}
		// Do not fall back to an existing map-key entry when CID-aware lookup
		// rejected this packet. After Retry, the map key intentionally remains
		// the ODCID, which is no longer an accepted packet DCID. Reusing that
		// entry here would bypass the Retry/server-SCID transition checks.
		if r.quicInitial[flowKey] != nil {
			return
		}
		if len(r.quicInitial) >= quicInitialMaxStates {
			r.evictOldestQUICInitial()
		}
		state = &quicInitialState{}
		r.quicInitial[flowKey] = state
		r.indexQUICInitial(flowKey, quicClientTuple(packet))
		state.originalDCID = append([]byte(nil), header.dcid...)
		state.initialKeyDCID = append(make([]byte, 0, len(header.dcid)), header.dcid...)
		state.initialKeyDCIDSet = true
	}
	if state == nil {
		return
	}
	if !state.initialKeyDCIDSet {
		state.initialKeyDCID = append(make([]byte, 0, len(flowKey.dcid)), []byte(flowKey.dcid)...)
		state.initialKeyDCIDSet = true
	}
	// After Retry, every subsequent client Initial carries the Retry token.
	// After the first server Initial, the client can switch its packet DCID to
	// the server SCID, but Initial packet keys remain based on initialKeyDCID.
	if state.retryAccepted {
		if header.tokenLength == 0 || header.tokenStart < 0 || header.tokenStart > len(protected) ||
			header.tokenLength > uint64(len(protected)-header.tokenStart) || header.tokenLength != state.retryTokenLength {
			return
		}
		tokenHash := sha256.Sum256(protected[header.tokenStart : header.tokenStart+int(header.tokenLength)])
		if !hmac.Equal(tokenHash[:], state.retryTokenHash[:]) {
			return
		}
	}
	keys, err := deriveQUICInitialKeysForRole(header.version, state.initialKeyDCID, false)
	if err != nil {
		return
	}
	plain, packetNumber, err := decryptQUICInitialWithKeys(protected, header, keys, state.largestPN, state.hasPN)
	if err != nil {
		return
	}
	if state.clientSCIDSet && string(state.clientSCID) != string(header.scid) {
		r.dropQUICInitial(flowKey)
		return
	}
	if !state.clientSCIDSet {
		state.clientSCID = append([]byte(nil), header.scid...)
		state.clientSCIDSet = true
	}
	state.clientInitialSeen = true
	state.last = now
	if r.quicTupleIsAmbiguous(tuple, now) {
		r.touchQUICTupleAmbiguity(tuple, now)
	}
	if !state.hasPN || packetNumber > state.largestPN {
		state.largestPN, state.hasPN = packetNumber, true
	}
	if state.clientHelloDone {
		return
	}
	framesOK := parseQUICInitialFrames(plain, func(cryptoOffset uint64, data []byte) bool {
		return r.addQUICCrypto(state, cryptoOffset, data)
	})
	if !framesOK {
		r.dropQUICInitial(flowKey)
		return
	}
	if hello, complete := completeQUICClientHello(state); complete {
		if fingerprint, parsed := parseTLSClientHelloHandshake(hello, 'q'); parsed {
			metadataSafe := !r.quicTupleIsAmbiguous(tuple, now)
			if learnMetadata && metadataSafe {
				r.learnTLSFingerprint(tuple, fingerprint, now)
				if fingerprint.Host != "" {
					r.learn(tuple, fingerprint.Host, now)
				}
			}
			state.clientHelloDone = true
			if !metadataSafe {
				// Keep the authenticated Initial state for CID-aware packet
				// matching, but do not publish tuple-only client metadata.
				r.clearQUICCrypto(state, false)
				return
			}
			if r.quicClientFlows == nil {
				r.quicClientFlows = make(map[sniKey]time.Time)
			}
			if r.quicClientALPN == nil {
				r.quicClientALPN = make(map[sniKey]string)
			}
			if r.quicClientFlowIndex == nil {
				r.quicClientFlowIndex = make(map[quicPacketTupleKey]quicClientFlowIndexEntry)
			}
			if _, exists := r.quicClientFlows[tuple]; !exists && len(r.quicClientFlows) >= quicInitialMaxStates {
				var victim sniKey
				var oldest time.Time
				for candidate, detectedAt := range r.quicClientFlows {
					if oldest.IsZero() || detectedAt.Before(oldest) {
						victim, oldest = candidate, detectedAt
					}
				}
				if !oldest.IsZero() {
					r.deleteQUICClientFlow(victim)
				}
			}
			r.quicClientFlows[tuple] = now
			r.quicClientALPN[tuple] = fingerprint.ALPN
			r.quicClientFlowIndex[quicClientTuple(packet)] = quicClientFlowIndexEntry{detectedAt: now, alpn: fingerprint.ALPN}
			r.clearQUICCrypto(state, false)
			return
		}
		// A complete but malformed/unsupported ClientHello cannot gain more
		// useful bytes from a retransmission of the same CRYPTO stream.
		r.dropQUICInitial(flowKey)
	}
}

// findQUICClientStateForClientPacket resolves the original flow state when a
// client changes its Initial DCID in response to Retry or to the first server
// Initial. The original DCID remains the map key; packet-protection keys are
// separately stored in state.initialKeyDCID.
func (r *sniReader) findQUICClientStateForClientPacket(packet networkPacket, header quicLongHeader) (quicInitialFlowKey, *quicInitialState, bool) {
	if r == nil || r.quicInitial == nil {
		return quicInitialFlowKey{}, nil, false
	}
	r.ensureQUICInitialIndex()
	tuple := quicClientTuple(packet)
	candidates := r.quicInitialByTuple[tuple]
	var foundKey quicInitialFlowKey
	var foundState *quicInitialState
	for _, key := range candidates {
		state := r.quicInitial[key]
		if key.version != header.version || state == nil {
			continue
		}
		expectedDCID := state.originalDCID
		if state.retryAccepted {
			expectedDCID = state.retrySCID
		}
		if !state.clientInitialSeen {
			expectedDCID = []byte(key.dcid)
		}
		if state.serverInitialSeen && state.serverSCIDSet {
			// The client switches its outgoing DCID after receiving the first
			// server Initial. A client Initial already sent on the previous DCID
			// can still be observed later by a passive capture, so accept either
			// the new server SCID or the immediately previous handshake DCID.
			// Packet AEAD and the stable client SCID still authenticate the flow.
			if string(header.dcid) != string(state.serverSCID) && string(header.dcid) != string(expectedDCID) {
				continue
			}
		} else if string(expectedDCID) != string(header.dcid) {
			continue
		}
		if foundState != nil {
			return quicInitialFlowKey{}, nil, false // ambiguous UDP socket multiplexing
		}
		foundKey, foundState = key, state
	}
	return foundKey, foundState, foundState != nil
}

// processQUICRetry validates and records at most one Retry for a previously
// authenticated client Initial. Retry is never trusted based on tuple/CID
// alone: its integrity tag is checked against the original destination CID.
func (r *sniReader) processQUICRetry(packet networkPacket, retryPacket []byte, header quicLongHeader, now time.Time) {
	if r == nil || !header.retry || (!r.allTCPUDP && !isQUICServicePort(packet.srcPort)) || isQUICServicePort(packet.dstPort) {
		return
	}
	r.ensureQUICInitialIndex()
	var foundKey quicInitialFlowKey
	var foundState *quicInitialState
	for _, key := range r.quicInitialByTuple[quicServerTuple(packet)] {
		state := r.quicInitial[key]
		if key.version != header.version {
			continue
		}
		if state == nil || !state.clientInitialSeen || !state.clientSCIDSet || state.retryAccepted || state.serverInitialSeen || string(state.clientSCID) != string(header.dcid) || now.Sub(state.last) > quicInitialStateTTL {
			continue
		}
		if foundState != nil {
			return // never attach a Retry to an ambiguous 5-tuple/CID candidate
		}
		foundKey, foundState = key, state
	}
	if foundState == nil || string(header.scid) == foundKey.dcid || !verifyQUICRetryIntegrity(retryPacket, header, foundState.originalDCID) {
		return
	}
	token := retryPacket[header.tokenStart:header.retryTagStart]
	foundState.retryAccepted = true
	foundState.retrySCID = append(make([]byte, 0, len(header.scid)), header.scid...)
	foundState.initialKeyDCID = append(make([]byte, 0, len(header.scid)), header.scid...)
	foundState.initialKeyDCIDSet = true
	// RFC 9000 Section 17.2.5.3 changes Initial protection keys after Retry,
	// but explicitly forbids resetting any packet-number space.
	foundState.retryTokenHash = sha256.Sum256(token)
	foundState.retryTokenLength = uint64(len(token))
	foundState.last = now
}

func (r *sniReader) processQUICServerInitial(packet networkPacket, protected []byte, header quicLongHeader, now time.Time, learnMetadata bool) {
	flowKey, state, ok := r.findQUICClientStateForServerPacket(packet, header, now)
	if !ok || state.serverHelloDone {
		return
	}
	if state.serverSCIDSet && string(state.serverSCID) != string(header.scid) {
		return // later server Initial packets cannot silently change the server SCID
	}
	keys, err := deriveQUICInitialKeysForRole(flowKey.version, state.initialKeyDCID, true)
	if err != nil {
		return
	}
	plain, packetNumber, err := decryptQUICInitialWithKeys(protected, header, keys, state.serverLargestPN, state.serverHasPN)
	if err != nil {
		return
	}
	if !state.serverHasPN || packetNumber > state.serverLargestPN {
		state.serverLargestPN, state.serverHasPN = packetNumber, true
	}
	state.last = now
	if r.quicTupleIsAmbiguous(flowKey.tuple, now) {
		r.touchQUICTupleAmbiguity(flowKey.tuple, now)
	}
	state.serverInitialSeen = true
	if !state.serverSCIDSet {
		state.serverSCID = append([]byte(nil), header.scid...)
		state.serverSCIDSet = true
	}
	framesOK := parseQUICInitialFrames(plain, func(cryptoOffset uint64, data []byte) bool {
		return r.addQUICServerCrypto(state, cryptoOffset, data)
	})
	if !framesOK {
		r.dropQUICInitial(flowKey)
		return
	}
	if hello, complete := completeQUICServerHello(state); complete {
		if fingerprints, parsed := parseTLSServerHelloHandshake(hello, 'q'); parsed {
			if learnMetadata && !r.quicTupleIsAmbiguous(flowKey.tuple, now) {
				r.learnTLSServerHello(flowKey.tuple, fingerprints, 'q', now)
			}
			state.serverHelloDone = true
			r.dropQUICInitial(flowKey)
			return
		}
		// A complete malformed ServerHello is terminal for this Initial CRYPTO
		// stream. Retain no state that could later be attached to another flow.
		r.dropQUICInitial(flowKey)
	}
}

func (r *sniReader) findQUICClientStateForServerPacket(packet networkPacket, header quicLongHeader, now time.Time) (quicInitialFlowKey, *quicInitialState, bool) {
	if r == nil || !header.initial || (!r.allTCPUDP && !isQUICServicePort(packet.srcPort)) || isQUICServicePort(packet.dstPort) {
		return quicInitialFlowKey{}, nil, false
	}
	r.ensureQUICInitialIndex()
	var foundKey quicInitialFlowKey
	var foundState *quicInitialState
	for _, key := range r.quicInitialByTuple[quicServerTuple(packet)] {
		state := r.quicInitial[key]
		if key.version != header.version {
			continue
		}
		if state == nil || !state.clientInitialSeen || !state.clientSCIDSet || string(state.clientSCID) != string(header.dcid) || now.Sub(state.last) > quicInitialStateTTL || (state.serverSCIDSet && string(state.serverSCID) != string(header.scid)) {
			continue
		}
		if foundState != nil {
			// Ambiguous tuple/CID state: fail closed rather than attaching a
			// server fingerprint to an arbitrary original DCID.
			return quicInitialFlowKey{}, nil, false
		}
		foundKey, foundState = key, state
	}
	return foundKey, foundState, foundState != nil
}

// hasQUICClientFlowForServerPacketAt gates reverse-direction UDP capture to
// tuples for which at least one client Initial was authenticated. Retry can
// arrive before the full ClientHello has been reassembled.
func (r *sniReader) hasQUICClientFlowForServerPacketAt(packet networkPacket, now time.Time) bool {
	if r == nil || packet.protocol != ipProtoUDP || (!r.allTCPUDP && !isQUICServicePort(packet.srcPort)) || isQUICServicePort(packet.dstPort) {
		return false
	}
	r.ensureQUICInitialIndex()
	for _, key := range r.quicInitialByTuple[quicServerTuple(packet)] {
		state := r.quicInitial[key]
		if state != nil && state.clientInitialSeen && state.clientSCIDSet && now.Sub(state.last) <= quicInitialStateTTL {
			return true
		}
	}
	return r.hasValidatedQUICClientHello(packet, now)
}

// indexQUICInitial adds one active Initial state to the tuple index. A tuple
// can legitimately have more than one candidate during UDP socket reuse; the
// callers retain the existing ambiguity checks while avoiding a global scan.
func (r *sniReader) indexQUICInitial(key quicInitialFlowKey, tuple quicPacketTupleKey) {
	if r == nil {
		return
	}
	if r.quicInitialByTuple == nil {
		r.quicInitialByTuple = make(map[quicPacketTupleKey][]quicInitialFlowKey)
	}
	keys := r.quicInitialByTuple[tuple]
	for _, existing := range keys {
		if existing == key {
			return
		}
	}
	r.quicInitialByTuple[tuple] = append(keys, key)
}

func (r *sniReader) unindexQUICInitial(key quicInitialFlowKey) {
	if r == nil || r.quicInitialByTuple == nil {
		return
	}
	tuple, ok := quicTupleFromSNIKey(key.tuple)
	if !ok {
		return
	}
	keys := r.quicInitialByTuple[tuple]
	for i, candidate := range keys {
		if candidate == key {
			copy(keys[i:], keys[i+1:])
			keys = keys[:len(keys)-1]
			if len(keys) == 0 {
				delete(r.quicInitialByTuple, tuple)
			} else {
				r.quicInitialByTuple[tuple] = keys
			}
			return
		}
	}
}

// ensureQUICInitialIndex is a compatibility guard for tests and restored
// in-memory states that populate quicInitial directly. Normal packet capture
// indexes each state at insertion and never scans the full map here.
func (r *sniReader) ensureQUICInitialIndex() {
	if r == nil || len(r.quicInitial) == 0 || len(r.quicInitialByTuple) != 0 {
		return
	}
	if r.quicInitialByTuple == nil {
		r.quicInitialByTuple = make(map[quicPacketTupleKey][]quicInitialFlowKey)
	}
	for key := range r.quicInitial {
		if tuple, ok := quicTupleFromSNIKey(key.tuple); ok {
			r.indexQUICInitial(key, tuple)
		}
	}
}

// deleteQUICClientFlow keeps the compatibility map and the packet-path index
// in sync when flows expire, are evicted, or are invalidated.
func (r *sniReader) deleteQUICClientFlow(key sniKey) {
	if r == nil {
		return
	}
	delete(r.quicClientFlows, key)
	delete(r.quicClientALPN, key)
	if tuple, ok := quicTupleFromSNIKey(key); ok && r.quicClientFlowIndex != nil {
		delete(r.quicClientFlowIndex, tuple)
	}
}

// isRejectedQUICRetryODCID reports whether an unmatched client Initial uses
// the original destination CID after a Retry has already moved the flow to
// the Retry SCID. Such a packet is stale, not evidence of tuple reuse.
func (r *sniReader) isRejectedQUICRetryODCID(tuple quicPacketTupleKey, header quicLongHeader) bool {
	if r == nil || !header.initial {
		return false
	}
	r.ensureQUICInitialIndex()
	for _, key := range r.quicInitialByTuple[tuple] {
		state := r.quicInitial[key]
		if state == nil || key.version != header.version || !state.retryAccepted || !state.clientInitialSeen {
			continue
		}
		if string(header.dcid) == string(state.originalDCID) {
			return true
		}
	}
	return false
}

// hasLiveQUICFingerprint reports whether the tuple-only TLS map still has
// an unexpired QUIC fingerprint for this tuple. QUIC Initial tracking expires
// sooner than the compatibility maps, so this is needed to detect tuple reuse
// after the Initial idle window without confusing a TCP fingerprint for QUIC.
func (r *sniReader) hasLiveQUICFingerprint(tuple sniKey, now time.Time) bool {
	if r == nil || r.tlsFingerprints == nil {
		return false
	}
	entry, ok := r.tlsFingerprints[tuple]
	if !ok || entry.Fingerprint.Transport != 'q' {
		return false
	}
	expiryUnix := entry.ExpiryUnix
	if expiryUnix == 0 && !entry.Expiry.IsZero() {
		expiryUnix = float64(entry.Expiry.UnixNano()) / 1e9
	}
	return expiryUnix > float64(now.UnixNano())/1e9
}

// quicTupleIsAmbiguous reports whether tuple-only metadata is unsafe after
// multiple QUIC Initial connection IDs have shared the same UDP 5-tuple.
func (r *sniReader) quicTupleIsAmbiguous(tuple sniKey, now time.Time) bool {
	if r == nil || r.quicTupleAmbiguousUntil == nil {
		return false
	}
	until, ok := r.quicTupleAmbiguousUntil[tuple]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(r.quicTupleAmbiguousUntil, tuple)
		return false
	}
	return true
}

func (r *sniReader) touchQUICTupleAmbiguity(tuple sniKey, now time.Time) {
	if r == nil {
		return
	}
	if r.quicTupleAmbiguousUntil == nil {
		r.quicTupleAmbiguousUntil = make(map[sniKey]time.Time)
	}
	r.quicTupleAmbiguousUntil[tuple] = now.Add(quicInitialStateTTL)
}

func (r *sniReader) markQUICTupleAmbiguous(packet networkPacket, now time.Time) {
	if r == nil || packet.protocol != ipProtoUDP {
		return
	}
	tuple := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	r.touchQUICTupleAmbiguity(tuple, now)
	r.resetAmbiguousUDPFlow(packet)
}

func (r *sniReader) ensureQUICClientFlowIndex() {
	if r == nil || len(r.quicClientFlows) == 0 || len(r.quicClientFlowIndex) != 0 {
		return
	}
	if r.quicClientFlowIndex == nil {
		r.quicClientFlowIndex = make(map[quicPacketTupleKey]quicClientFlowIndexEntry)
	}
	for key, detectedAt := range r.quicClientFlows {
		if tuple, ok := quicTupleFromSNIKey(key); ok {
			r.quicClientFlowIndex[tuple] = quicClientFlowIndexEntry{detectedAt: detectedAt, alpn: r.quicClientALPN[key]}
		}
	}
}

func (r *sniReader) addQUICCrypto(state *quicInitialState, offset uint64, chunk []byte) bool {
	return r.addQUICCryptoStream(state, offset, chunk, false)
}

func (r *sniReader) addQUICServerCrypto(state *quicInitialState, offset uint64, chunk []byte) bool {
	return r.addQUICCryptoStream(state, offset, chunk, true)
}

func (r *sniReader) addQUICCryptoStream(state *quicInitialState, offset uint64, chunk []byte, server bool) bool {
	if state == nil || len(chunk) == 0 {
		return state != nil
	}
	if offset > quicInitialMaxCrypto || uint64(len(chunk)) > quicInitialMaxCrypto-offset {
		return false
	}
	cryptoBuf, presentBuf, received := &state.crypto, &state.present, &state.received
	if server {
		cryptoBuf, presentBuf, received = &state.serverCrypto, &state.serverPresent, &state.serverReceived
	}
	end := int(offset) + len(chunk)
	if end > len(*cryptoBuf) {
		delta := end - len(*cryptoBuf)
		if r.quicInitialMemory+2*delta > quicInitialMaxMemory {
			return false
		}
		// Allocate exactly the advertised CRYPTO extent. Go's append growth
		// strategy may reserve substantially more capacity than len, which
		// would otherwise let sparse offsets bypass the explicit memory budget.
		newCrypto := make([]byte, end)
		newPresent := make([]bool, end)
		copy(newCrypto, *cryptoBuf)
		copy(newPresent, *presentBuf)
		*cryptoBuf, *presentBuf = newCrypto, newPresent
		r.quicInitialMemory += 2 * delta
	}
	start := int(offset)
	for i, value := range chunk {
		at := start + i
		if (*presentBuf)[at] {
			if (*cryptoBuf)[at] != value {
				return false // conflicting authenticated CRYPTO data invalidates the stream
			}
			continue
		}
		(*cryptoBuf)[at] = value
		(*presentBuf)[at] = true
		*received++
	}
	return true
}

func (r *sniReader) clearQUICCrypto(state *quicInitialState, server bool) {
	if state == nil {
		return
	}
	cryptoBuf, presentBuf, received := &state.crypto, &state.present, &state.received
	if server {
		cryptoBuf, presentBuf, received = &state.serverCrypto, &state.serverPresent, &state.serverReceived
	}
	r.quicInitialMemory -= 2 * len(*cryptoBuf)
	if r.quicInitialMemory < 0 {
		r.quicInitialMemory = 0
	}
	*cryptoBuf, *presentBuf, *received = nil, nil, 0
}

func completeQUICClientHello(state *quicInitialState) ([]byte, bool) {
	return completeQUICHandshake(state, false, 1)
}

func completeQUICServerHello(state *quicInitialState) ([]byte, bool) {
	return completeQUICHandshake(state, true, 2)
}

func completeQUICHandshake(state *quicInitialState, server bool, messageType byte) ([]byte, bool) {
	if state == nil {
		return nil, false
	}
	cryptoBuf, presentBuf, received := state.crypto, state.present, state.received
	if server {
		cryptoBuf, presentBuf, received = state.serverCrypto, state.serverPresent, state.serverReceived
	}
	if len(cryptoBuf) < 4 || len(presentBuf) < 4 || !presentBuf[0] || !presentBuf[1] || !presentBuf[2] || !presentBuf[3] || cryptoBuf[0] != messageType {
		return nil, false
	}
	helloLen := int(cryptoBuf[1])<<16 | int(cryptoBuf[2])<<8 | int(cryptoBuf[3])
	total := 4 + helloLen
	if helloLen < 38 || total > quicInitialMaxCrypto || len(cryptoBuf) < total || received < total {
		return nil, false
	}
	for i := 0; i < total; i++ {
		if !presentBuf[i] {
			return nil, false
		}
	}
	return cryptoBuf[:total], true
}

func (r *sniReader) evictOldestQUICInitial() {
	var victim quicInitialFlowKey
	var oldest time.Time
	for key, state := range r.quicInitial {
		if state != nil && (oldest.IsZero() || state.last.Before(oldest)) {
			victim, oldest = key, state.last
		}
	}
	if !oldest.IsZero() {
		r.dropQUICInitial(victim)
	}
}

func (r *sniReader) dropQUICInitial(key quicInitialFlowKey) {
	if r == nil || r.quicInitial == nil {
		return
	}
	if state, exists := r.quicInitial[key]; exists {
		r.unindexQUICInitial(key)
		if state != nil {
			r.quicInitialMemory -= 2 * (len(state.crypto) + len(state.serverCrypto))
			if r.quicInitialMemory < 0 {
				r.quicInitialMemory = 0
			}
		}
		delete(r.quicInitial, key)
	}
}

func (r *sniReader) cleanQUICInitial(now time.Time) {
	if r == nil {
		return
	}
	for key, state := range r.quicInitial {
		if state == nil || now.Sub(state.last) > quicInitialStateTTL {
			r.dropQUICInitial(key)
		}
	}
}

func parseQUICLongHeader(packet []byte) (quicLongHeader, bool) {
	var header quicLongHeader
	if len(packet) < 7 || packet[0]&0x80 == 0 || packet[0]&0x40 == 0 {
		return header, false
	}
	header.version = binary.BigEndian.Uint32(packet[1:5])
	pos := 5
	dcidLen := int(packet[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen+1 > len(packet) {
		return header, false
	}
	header.dcid = append([]byte(nil), packet[pos:pos+dcidLen]...)
	pos += dcidLen
	scidLen := int(packet[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(packet) {
		return quicLongHeader{}, false
	}
	header.scid = append([]byte(nil), packet[pos:pos+scidLen]...)
	pos += scidLen
	if header.version == 0 {
		header.end, header.terminal = len(packet), true // Version Negotiation
		return header, true
	}
	if header.version != quicVersion1 && header.version != quicVersion2 {
		return quicLongHeader{}, false
	}
	packetType := (packet[0] >> 4) & 0x03
	isRetry := header.version == quicVersion1 && packetType == 3 || header.version == quicVersion2 && packetType == 0
	if isRetry {
		// Retry has no Length or Packet Number field. The datagram remainder is
		// token followed by the mandatory 16-byte integrity tag.
		if len(packet)-pos <= 16 {
			return quicLongHeader{}, false // empty token or truncated tag
		}
		header.retry = true
		header.tokenStart = pos
		header.retryTagStart = len(packet) - 16
		header.end, header.terminal = len(packet), true
		return header, true
	}
	header.initial = header.version == quicVersion1 && packetType == 0 || header.version == quicVersion2 && packetType == 1
	if header.initial {
		tokenLen, n, ok := readQUICVarint(packet[pos:])
		if !ok || tokenLen > uint64(len(packet)-pos-n) {
			return quicLongHeader{}, false
		}
		header.tokenLength = tokenLen
		header.tokenStart = pos + n
		pos += n + int(tokenLen)
	}
	length, n, ok := readQUICVarint(packet[pos:])
	if !ok {
		return quicLongHeader{}, false
	}
	pos += n
	if length > uint64(len(packet)-pos) {
		return quicLongHeader{}, false
	}
	header.pnOffset = pos
	header.end = pos + int(length)
	if header.initial && (length < 1+16 || pos+4+aes.BlockSize > header.end) {
		return quicLongHeader{}, false
	}
	return header, true
}

func verifyQUICRetryIntegrity(packet []byte, header quicLongHeader, originalDCID []byte) bool {
	if !header.retry || header.version != quicVersion1 && header.version != quicVersion2 ||
		header.retryTagStart < 0 || header.retryTagStart+16 != len(packet) ||
		header.tokenStart < 0 || header.tokenStart >= header.retryTagStart || len(originalDCID) > 20 {
		return false
	}
	var keyHex, nonceHex string
	switch header.version {
	case quicVersion1:
		keyHex = "be0c690b9f66575a1d766b54e368c84e"
		nonceHex = "461599d35d632bf2239825bb"
	case quicVersion2:
		keyHex = "8fb4b01b56ac48e260fbcbcead7ccc92"
		nonceHex = "d86969bc2d7c6d9990efb04a"
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return false
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		return false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	// Retry Pseudo-Packet = ODCID length || ODCID || Retry without tag.
	aad := make([]byte, 0, 1+len(originalDCID)+header.retryTagStart)
	aad = append(aad, byte(len(originalDCID)))
	aad = append(aad, originalDCID...)
	aad = append(aad, packet[:header.retryTagStart]...)
	_, err = aead.Open(nil, nonce, packet[header.retryTagStart:], aad)
	return err == nil
}

func decryptQUICInitialWithKeys(packet []byte, header quicLongHeader, keys quicInitialKeys, largestPN uint64, hasPN bool) ([]byte, uint64, error) {
	if !header.initial || header.end > len(packet) || header.pnOffset < 0 || header.pnOffset+4+aes.BlockSize > header.end {
		return nil, 0, errors.New("not a complete QUIC Initial packet")
	}
	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return nil, 0, err
	}
	var mask [aes.BlockSize]byte
	hpBlock.Encrypt(mask[:], packet[header.pnOffset+4:header.pnOffset+4+aes.BlockSize])
	first := packet[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&0x03) + 1
	if header.pnOffset+pnLen > header.end {
		return nil, 0, errors.New("truncated QUIC packet number")
	}
	aad := append([]byte(nil), packet[:header.pnOffset+pnLen]...)
	aad[0] = first
	var truncated uint64
	for i := 0; i < pnLen; i++ {
		aad[header.pnOffset+i] = packet[header.pnOffset+i] ^ mask[i+1]
		truncated = truncated<<8 | uint64(aad[header.pnOffset+i])
	}
	packetNumber := decodeQUICPacketNumberWithLargest(truncated, pnLen, largestPN, hasPN)
	nonce := append([]byte(nil), keys.iv...)
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:], packetNumber)
	for i := 0; i < len(pnBytes); i++ {
		nonce[len(nonce)-len(pnBytes)+i] ^= pnBytes[i]
	}
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, 0, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, err
	}
	ciphertext := packet[header.pnOffset+pnLen : header.end]
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, 0, fmt.Errorf("QUIC Initial authentication failed: %w", err)
	}
	return plain, packetNumber, nil
}

func decodeQUICPacketNumberWithLargest(truncated uint64, pnLen int, largest uint64, hasLargest bool) uint64 {
	var expected uint64
	if hasLargest {
		expected = largest + 1
	}
	window := uint64(1) << uint(pnLen*8)
	halfWindow := window / 2
	mask := window - 1
	candidate := (expected & ^mask) | truncated
	if candidate+halfWindow <= expected && candidate < (uint64(1)<<62)-window {
		candidate += window
	} else if candidate > expected+halfWindow && candidate >= window {
		candidate -= window
	}
	return candidate
}

func deriveQUICInitialKeys(version uint32, dcid []byte) (quicInitialKeys, error) {
	return deriveQUICInitialKeysForRole(version, dcid, false)
}

func deriveQUICInitialKeysForRole(version uint32, dcid []byte, server bool) (quicInitialKeys, error) {
	var result quicInitialKeys
	var salt []byte
	labels := []string{"quic key", "quic iv", "quic hp"}
	switch version {
	case quicVersion1:
		salt = quicV1InitialSalt
	case quicVersion2:
		salt = quicV2InitialSalt
		labels = []string{"quicv2 key", "quicv2 iv", "quicv2 hp"}
	default:
		return result, fmt.Errorf("unsupported QUIC version 0x%08x", version)
	}
	initialSecret := hkdfExtractSHA256(salt, dcid)
	role := "client in"
	if server {
		role = "server in"
	}
	trafficSecret, err := hkdfExpandLabelSHA256(initialSecret, role, 32)
	if err != nil {
		return result, err
	}
	result.key, err = hkdfExpandLabelSHA256(trafficSecret, labels[0], 16)
	if err != nil {
		return quicInitialKeys{}, err
	}
	result.iv, err = hkdfExpandLabelSHA256(trafficSecret, labels[1], 12)
	if err != nil {
		return quicInitialKeys{}, err
	}
	result.hp, err = hkdfExpandLabelSHA256(trafficSecret, labels[2], 16)
	if err != nil {
		return quicInitialKeys{}, err
	}
	return result, nil
}

func hkdfExtractSHA256(salt, inputKeyMaterial []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write(inputKeyMaterial)
	return mac.Sum(nil)
}

func hkdfExpandLabelSHA256(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	if length < 0 || length > 255*sha256.Size || len(fullLabel) > 255 {
		return nil, errors.New("invalid HKDF label length")
	}
	info := make([]byte, 0, 4+len(fullLabel))
	info = append(info, byte(length>>8), byte(length), byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty Context
	return hkdfExpandSHA256(secret, info, length), nil
}

func hkdfExpandSHA256(secret, info []byte, length int) []byte {
	var output []byte
	var previous []byte
	for counter := byte(1); len(output) < length; counter++ {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(previous)
		_, _ = mac.Write(info)
		_, _ = mac.Write([]byte{counter})
		previous = mac.Sum(nil)
		output = append(output, previous...)
	}
	return output[:length]
}

func parseQUICInitialFrames(payload []byte, crypto func(offset uint64, data []byte) bool) bool {
	for pos := 0; pos < len(payload); {
		frameType, n, ok := readQUICVarint(payload[pos:])
		if !ok {
			return false
		}
		pos += n
		switch frameType {
		case 0: // PADDING: consecutive zero bytes are separate frames.
			continue
		case 1: // PING
			continue
		case 2, 3: // ACK / ACK_ECN
			consumed, valid := parseQUICAckFrame(payload[pos:])
			if !valid {
				return false
			}
			pos += consumed
			if frameType == 3 {
				for i := 0; i < 3; i++ { // ECT(0), ECT(1), CE counters
					_, n, ok = readQUICVarint(payload[pos:])
					if !ok {
						return false
					}
					pos += n
				}
			}
		case 6: // CRYPTO
			offset, n, ok := readQUICVarint(payload[pos:])
			if !ok {
				return false
			}
			pos += n
			length, n, ok := readQUICVarint(payload[pos:])
			if !ok || length > uint64(len(payload)-pos-n) {
				return false
			}
			pos += n
			if !crypto(offset, payload[pos:pos+int(length)]) {
				return false
			}
			pos += int(length)
		case 0x1c: // CONNECTION_CLOSE (transport)
			if _, n, ok = readQUICVarint(payload[pos:]); !ok {
				return false
			}
			pos += n
			if _, n, ok = readQUICVarint(payload[pos:]); !ok {
				return false
			}
			pos += n
			reasonLen, n, ok := readQUICVarint(payload[pos:])
			if !ok || reasonLen > uint64(len(payload)-pos-n) {
				return false
			}
			pos += n + int(reasonLen)
			return true
		case 0x1d: // CONNECTION_CLOSE (application)
			if _, n, ok = readQUICVarint(payload[pos:]); !ok {
				return false
			}
			pos += n
			reasonLen, n, ok := readQUICVarint(payload[pos:])
			if !ok || reasonLen > uint64(len(payload)-pos-n) {
				return false
			}
			pos += n + int(reasonLen)
			return true
		default:
			// Initial packets permit only a small frame set. An unknown frame
			// makes subsequent boundaries ambiguous, so fail closed.
			return false
		}
	}
	return true
}

func parseQUICAckFrame(payload []byte) (int, bool) {
	pos := 0
	var values [4]uint64
	for i := range values {
		value, n, ok := readQUICVarint(payload[pos:])
		if !ok {
			return 0, false
		}
		values[i] = value
		pos += n
	}
	rangeCount := values[2]
	// Every ACK range requires at least one encoded Gap and one encoded
	// ACK Range value. Bound the loop by the actual packet bytes rather than
	// an arbitrary protocol limit: QUIC does not cap ACK ranges at 256.
	if rangeCount > uint64((len(payload)-pos)/2) {
		return 0, false
	}
	for i := uint64(0); i < rangeCount; i++ {
		for j := 0; j < 2; j++ {
			_, n, ok := readQUICVarint(payload[pos:])
			if !ok {
				return 0, false
			}
			pos += n
		}
	}
	return pos, true
}

func quicMustHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}

func readQUICVarint(data []byte) (uint64, int, bool) {
	if len(data) == 0 {
		return 0, 0, false
	}
	length := 1 << (data[0] >> 6)
	if len(data) < length {
		return 0, 0, false
	}
	value := uint64(data[0] & 0x3f)
	for i := 1; i < length; i++ {
		value = value<<8 | uint64(data[i])
	}
	return value, length, true
}
