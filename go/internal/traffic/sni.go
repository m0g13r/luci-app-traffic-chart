package traffic

import (
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var tlsServerPorts = map[uint16]bool{
	443: true, 8443: true, 9443: true, 4443: true, 7443: true, 2053: true,
	2083: true, 2087: true, 2096: true, 465: true, 587: true, 993: true,
	995: true, 143: true, 6697: true, 8883: true,
}

const (
	sniMaxMaps    = 4096
	sniMaxStreams = 128
	// The AWK reader stores packet payload as hexadecimal text and caps that
	// buffer at 65,536 characters, which is 32 KiB of TCP payload.
	sniMaxPayload = 32 * 1024
)

type sniKey struct {
	client   string
	server   string
	sport    uint16
	dport    uint16
	rawSport string // non-canonical map text; never matches a packet tuple
	rawDport string // non-canonical map text; never matches a packet tuple
}

func (k sniKey) sportText() string {
	if k.rawSport != "" {
		return k.rawSport
	}
	return strconv.Itoa(int(k.sport))
}

func (k sniKey) dportText() string {
	if k.rawDport != "" {
		return k.rawDport
	}
	return strconv.Itoa(int(k.dport))
}

func (k sniKey) String() string {
	return fmt.Sprintf("%s\t%s\t%s\t%s", k.client, k.server, k.sportText(), k.dportText())
}

func (k sniKey) StringKey() string {
	return k.client + "|" + k.server + "|" + k.sportText() + "|" + k.dportText()
}

// sniPacketTupleKey is the numeric, allocation-free form of a canonical SNI
// tuple. The persisted sni.map format remains string-based; this index is only
// an in-memory fast path for packets that revisit an existing tuple.
type sniPacketTupleKey struct {
	client netip.Addr
	server netip.Addr
	sport  uint16
	dport  uint16
}

func sniTupleFromPacket(packet networkPacket) sniPacketTupleKey {
	return sniPacketTupleKey{client: packet.src, server: packet.dst, sport: packet.srcPort, dport: packet.dstPort}
}

func sniReverseTupleFromPacket(packet networkPacket) sniPacketTupleKey {
	return sniPacketTupleKey{client: packet.dst, server: packet.src, sport: packet.dstPort, dport: packet.srcPort}
}

func sniTupleFromKey(key sniKey) (sniPacketTupleKey, bool) {
	if key.rawSport != "" || key.rawDport != "" {
		return sniPacketTupleKey{}, false
	}
	client, err := netip.ParseAddr(key.client)
	if err != nil || !client.IsValid() || sniPacketAddress(client) != key.client {
		return sniPacketTupleKey{}, false
	}
	server, err := netip.ParseAddr(key.server)
	if err != nil || !server.IsValid() || sniPacketAddress(server) != key.server {
		return sniPacketTupleKey{}, false
	}
	return sniPacketTupleKey{client: client, server: server, sport: key.sport, dport: key.dport}, true
}

func (r *sniReader) ensureEntryTupleIndex() {
	if r.entryTupleIndex != nil && r.entryTupleIndexRows == len(r.entries) {
		return
	}
	index := make(map[sniPacketTupleKey]sniKey, len(r.entries))
	for key := range r.entries {
		if tuple, ok := sniTupleFromKey(key); ok {
			index[tuple] = key
		}
	}
	r.entryTupleIndex = index
	r.entryTupleIndexRows = len(r.entries)
}

func (r *sniReader) indexEntryTuple(key sniKey) {
	if r.entryTupleIndex == nil {
		return
	}
	if tuple, ok := sniTupleFromKey(key); ok {
		r.entryTupleIndex[tuple] = key
	}
	r.entryTupleIndexRows = len(r.entries)
}

func (r *sniReader) unindexEntryTuple(key sniKey) {
	if tuple, ok := sniTupleFromKey(key); ok && r.entryTupleIndex != nil {
		if indexed, exists := r.entryTupleIndex[tuple]; exists && indexed == key {
			delete(r.entryTupleIndex, tuple)
		}
	}
	r.entryTupleIndexRows = len(r.entries)
}

func (r *sniReader) ensureTLSFingerprintTupleIndex() {
	if r.tlsFingerprintIndex != nil && r.tlsFingerprintRows == len(r.tlsFingerprints) {
		return
	}
	index := make(map[sniPacketTupleKey]sniKey, len(r.tlsFingerprints))
	for key := range r.tlsFingerprints {
		if tuple, ok := sniTupleFromKey(key); ok {
			index[tuple] = key
		}
	}
	r.tlsFingerprintIndex = index
	r.tlsFingerprintRows = len(r.tlsFingerprints)
}

func (r *sniReader) indexTLSFingerprintTuple(key sniKey) {
	if r.tlsFingerprintIndex == nil {
		return
	}
	if tuple, ok := sniTupleFromKey(key); ok {
		r.tlsFingerprintIndex[tuple] = key
	}
	r.tlsFingerprintRows = len(r.tlsFingerprints)
}

func (r *sniReader) unindexTLSFingerprintTuple(key sniKey) {
	if tuple, ok := sniTupleFromKey(key); ok && r.tlsFingerprintIndex != nil {
		if indexed, exists := r.tlsFingerprintIndex[tuple]; exists && indexed == key {
			delete(r.tlsFingerprintIndex, tuple)
		}
	}
	r.tlsFingerprintRows = len(r.tlsFingerprints)
}

type sniEntry struct {
	key        sniKey
	host       string
	expiry     time.Time
	expiryUnix float64 // legacy AWK numeric value; preserves fractional and non-finite expiry semantics
	learnedAt  int64   // Unix nanoseconds; distinguishes a fresh handshake from a stale tuple cache row.
}

func sniEntryExpiry(entry sniEntry) float64 {
	if entry.expiryUnix != 0 || entry.expiry.IsZero() {
		return entry.expiryUnix
	}
	return float64(entry.expiry.Unix())
}

// formatAWKMapExpiry mirrors printf "%.0f" in BusyBox awk, including its
// non-finite spellings. Go's float-to-int conversion would turn +Inf into an
// unrelated negative integer and corrupt a still-live map row.
func formatAWKMapExpiry(value float64) string {
	return strings.TrimPrefix(strings.ToLower(fmt.Sprintf("%.0f", value)), "+")
}

func cleanStoredSNIName(raw string) string {
	// The original valid_name() does not normalize a map row. It accepts only
	// already-lowercase labels; parse_sni() lowercases a ClientHello before it
	// calls the same validator, but the startup map loader does not.
	if raw != strings.ToLower(raw) {
		return ""
	}
	return cleanSNIName(raw)
}

// sniTCPStream is the same bounded stream object consumed by Native DPI.
// This makes SNI the single owner of TCP/TLS reassembly for TLS candidate
// flows; the application dissector borrows the stream and parsed handshake.
type sniTCPStream = nativeDPITCPStream

type sniTCPIncarnationState struct {
	packets  uint32
	lastSeen time.Time
	synSeen  [2]bool
	synSeq   [2]uint32
}

type sniReader struct {
	outDir              string
	mapPath             string
	verPath             string
	ttl                 time.Duration
	captureGeneration   string
	entries             map[sniKey]sniEntry
	entryTupleIndex     map[sniPacketTupleKey]sniKey
	entryTupleIndexRows int
	tlsFingerprintIndex map[sniPacketTupleKey]sniKey
	tlsFingerprintRows  int
	shareNativeDPI      bool // one TCP/TLS reassembly owner when Apps DPI is enabled
	allTCPUDP           bool // allow validated TLS handshakes on non-standard TCP ports
	loaded              bool // persisted SNI/TLS state was loaded successfully for this generation
	mapCount            int  // AWK nmap counts accepted rows, including duplicate keys
	entryOrder          *busyboxAWKArray
	entryOrderKeys      map[string]sniKey
	streams             map[sniKey]*sniTCPStream
	tcpIncarnations     map[nativeDPIFlowKey]*sniTCPIncarnationState
	serverStreams       map[sniKey]*sniTCPStream
	quicInitial         map[quicInitialFlowKey]*quicInitialState
	quicInitialByTuple  map[quicPacketTupleKey][]quicInitialFlowKey
	quicInitialMemory   int
	// quicTupleAmbiguousUntil suppresses tuple-only SNI/TLS metadata while
	// multiple QUIC connection IDs have reused the same UDP 5-tuple. The
	// compatibility maps cannot represent a CID, so attribution is unsafe
	// until the Initial-state idle window has elapsed.
	quicTupleAmbiguousUntil map[sniKey]time.Time
	quicClientFlows         map[sniKey]time.Time
	quicClientFlowIndex     map[quicPacketTupleKey]quicClientFlowIndexEntry
	quicClientALPN          map[sniKey]string
	tlsFingerprints         map[sniKey]tlsFingerprintMapEntry
	tlsFingerprintDirty     bool
	tlsFingerprintVersion   uint64
	streamOrder             *busyboxAWKArray
	streamOrderKeys         map[string]sniKey
	dirty                   bool
	version                 uint64
	lastFlush               time.Time
	lastInvalidationCheck   time.Time
	invalidationVersion     uint64
}

func newSNIReader(outDir string, ttl time.Duration) *sniReader {
	return &sniReader{
		outDir: outDir, mapPath: filepath.Join(outDir, "sni.map"), verPath: filepath.Join(outDir, "sni.map.ver"),
		ttl: ttl, entries: map[sniKey]sniEntry{}, entryOrder: newBusyBoxAWKArray(),
		entryOrderKeys: map[string]sniKey{}, streams: map[sniKey]*sniTCPStream{}, tcpIncarnations: map[nativeDPIFlowKey]*sniTCPIncarnationState{}, serverStreams: map[sniKey]*sniTCPStream{},
		quicInitial: map[quicInitialFlowKey]*quicInitialState{}, quicInitialByTuple: map[quicPacketTupleKey][]quicInitialFlowKey{}, quicTupleAmbiguousUntil: map[sniKey]time.Time{},
		quicClientFlows: map[sniKey]time.Time{}, quicClientFlowIndex: map[quicPacketTupleKey]quicClientFlowIndexEntry{},
		quicClientALPN: map[sniKey]string{}, tlsFingerprints: map[sniKey]tlsFingerprintMapEntry{},
	}
}

func (r *sniReader) load(now time.Time) error {
	f, err := os.Open(r.mapPath)
	if os.IsNotExist(err) {
		if err := r.loadTLSFingerprintMap(now); err != nil {
			return err
		}
		if err := r.applyInvalidations(now, true); err != nil {
			return err
		}
		r.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	r.mapCount = 0
	readErr := forEachAWKLine(f, func(line string) {
		fields := strings.Split(line, "\t")
		if len(fields) < 6 {
			return
		}
		// trafficchart-sni's startup AWK loader preserves the literal address
		// and source-port fields as associative-array key components. It checks
		// only that both addresses are non-empty, both ports are decimal digits,
		// and the numerically converted destination port is in TLS_PORTS. The
		// all-port mode removes that legacy port gate because this reader only
		// writes SNI after validating a TLS ClientHello/ServerHello. Do not
		// canonicalize these values: e.g. "00080" must not become packet port 80
		// until the AWK flush path prints it with %d (the in-memory key stays raw).
		client, server := fields[0], fields[1]
		sportRaw, dportRaw := fields[2], fields[3]
		exp := busyBoxAWKNumericValue(fields[5])
		host := cleanStoredSNIName(fields[4])
		if client == "" || server == "" || !asciiDecimalDigits(sportRaw) || !asciiDecimalDigits(dportRaw) || (!r.allTCPUDP && !sniMapTLSPort(dportRaw)) || host == "" || !(exp > float64(now.Unix())) {
			return
		}
		var sport, dport uint16
		if n, parseErr := strconv.ParseUint(sportRaw, 10, 16); parseErr == nil {
			sport = uint16(n)
		} // A parse failure leaves sport=0; rawSport below keeps the exact key.
		if n, parseErr := strconv.ParseUint(dportRaw, 10, 16); parseErr == nil {
			dport = uint16(n)
		} else {
			return // TLS_PORTS contains only 16-bit decimal destination ports.
		}
		key := sniKey{client: client, server: server, sport: sport, dport: dport}
		if strconv.FormatUint(uint64(sport), 10) != sportRaw {
			key.rawSport = sportRaw
		}
		if strconv.FormatUint(uint64(dport), 10) != dportRaw {
			key.rawDport = dportRaw
		}
		var learnedAt int64
		if len(fields) >= 7 {
			learnedAt, _ = strconv.ParseInt(fields[6], 10, 64)
		}
		// AWK's composite associative-array key concatenates the four tuple
		// fields with SUBSEP. A literal SUBSEP inside a malformed-but-accepted
		// address can therefore make two different Go structs collide in the
		// original map. Preserve AWK's last-row-wins behavior while keeping the
		// raw component text for flushes and packet-key non-matches.
		r.ensureEntryOrder()
		orderedKey := sniAWKArrayKey(key)
		if previousKey, exists := r.entryOrderKeys[orderedKey]; exists && previousKey != key {
			delete(r.entries, previousKey)
			r.unindexEntryTuple(previousKey)
			// Assignment to an existing AWK array element does not unlink and
			// prepend its hash node. Retarget the Go side index in place so the
			// BusyBox bucket/chain traversal order remains unchanged.
			r.entryOrderKeys[orderedKey] = key
		}
		r.entries[key] = sniEntry{key: key, host: host, expiry: timeFromAWKNumericSeconds(exp), expiryUnix: exp, learnedAt: learnedAt}
		r.indexEntryTuple(key)
		r.rememberEntryOrder(key)
		r.mapCount++ // trafficchart-sni increments nmap for every accepted input row
	})
	if readErr != nil {
		return readErr
	}
	if err := r.loadTLSFingerprintMap(now); err != nil {
		return err
	}
	if err := r.applyInvalidations(now, true); err != nil {
		return err
	}
	r.loaded = true
	return nil
}

func (r *sniReader) learn(key sniKey, host string, now time.Time) {
	host = cleanNetifyHost(host)
	if host == "" {
		return
	}
	old, exists := r.entries[key]
	if !exists && r.mapCount >= sniMaxMaps {
		var victim sniKey
		oldest := 0.0
		r.ensureEntryOrder()
		// The original loops over mexp in BusyBox awk hash-walk order and
		// uses a strict comparison. Equal expiries therefore keep the first
		// key in that walk as the eviction victim.
		for _, orderedKey := range r.entryOrder.Keys() {
			k, ok := r.entryOrderKeys[orderedKey]
			if !ok {
				continue
			}
			entry, ok := r.entries[k]
			if ok && (oldest == 0 || sniEntryExpiry(entry) < oldest) {
				victim, oldest = k, sniEntryExpiry(entry)
			}
		}
		if oldest != 0 {
			delete(r.entries, victim)
			r.unindexEntryTuple(victim)
			r.forgetEntryOrder(victim)
			r.mapCount-- // deleting one unique AWK mexp key decrements nmap once
		}
	}
	if !exists {
		r.rememberEntryOrder(key)
		r.mapCount++
	}
	expiry := now.Add(r.ttl)
	expiryUnix := float64(expiry.UnixNano()) / 1e9
	if !exists || old.host != host || sniEntryExpiry(old) < expiryUnix-10 {
		r.dirty = true
	}
	r.entries[key] = sniEntry{key: key, host: host, expiry: expiry, expiryUnix: expiryUnix, learnedAt: now.UnixNano()}
	r.indexEntryTuple(key)
}

// hasValidatedQUICClientHello reports only an authenticated, fully reassembled
// QUIC ClientHello. The result survives release of Initial CRYPTO buffers so
// the independent nDPI-compatible protocol engine can classify the same
// bidirectional UDP flow after the metadata engine has processed the packet.
func (r *sniReader) hasValidatedQUICClientHello(packet networkPacket, now time.Time) bool {
	if r == nil || packet.protocol != ipProtoUDP || len(r.quicClientFlows) == 0 && len(r.quicClientFlowIndex) == 0 {
		return false
	}
	r.ensureQUICClientFlowIndex()
	forward := quicClientTuple(packet)
	reverse := quicServerTuple(packet)
	for _, key := range [2]quicPacketTupleKey{forward, reverse} {
		entry, ok := r.quicClientFlowIndex[key]
		if !ok {
			continue
		}
		if now.Sub(entry.detectedAt) > quicInitialStateTTL {
			flowKey := sniKey{client: sniPacketAddress(key.client), server: sniPacketAddress(key.server), sport: key.sport, dport: key.dport}
			r.deleteQUICClientFlow(flowKey)
			continue
		}
		return true
	}
	return false
}

// validatedQUICApplication returns the ALPN-derived application for a tuple
// only after an authenticated, fully reassembled QUIC ClientHello.
func (r *sniReader) validatedQUICApplication(packet networkPacket, now time.Time) (string, bool) {
	if !r.hasValidatedQUICClientHello(packet, now) {
		return "", false
	}
	for _, key := range [2]quicPacketTupleKey{quicClientTuple(packet), quicServerTuple(packet)} {
		entry, ok := r.quicClientFlowIndex[key]
		if !ok || now.Sub(entry.detectedAt) > quicInitialStateTTL {
			continue
		}
		alpn := entry.alpn
		if len(alpn) >= 3 && alpn[:3] == "doq" {
			return "DOQ", true
		}
		return "QUIC", true
	}
	return "", false
}

func (r *sniReader) processNetworkPacket(packet networkPacket, now time.Time) {
	if packet.protocol == ipProtoUDP {
		r.processQUICPacket(packet, now)
		return
	}
	if packet.protocol != ipProtoTCP {
		return
	}
	if !tlsServerPorts[packet.dstPort] {
		if r.hasTLSClientFlowForServerPacketAt(packet, now) {
			r.processTLSServerHelloPacket(packet, now)
			return
		}
		// Non-standard ports are admitted only for a TLS handshake record. The
		// full record, ClientHello structure, and extensions are validated below.
		if !r.allTCPUDP || !looksLikeTLSRecordPrefix(packet.payload) {
			return
		}
	}
	tuple := sniTupleFromPacket(packet)
	r.ensureEntryTupleIndex()
	key, indexed := r.entryTupleIndex[tuple]
	if indexed {
		if entry, exists := r.entries[key]; exists && sniEntryExpiry(entry) < float64(now.UnixNano())/1e9+r.ttl.Seconds()-10 {
			entry.expiry = now.Add(r.ttl)
			entry.expiryUnix = float64(entry.expiry.UnixNano()) / 1e9
			r.entries[key] = entry
			r.dirty = true
		}
	}
	// ACK-only packets need only refresh an already-known SNI row. Do not
	// allocate expanded IPv6 strings for new/unclassified tuples that have no
	// payload and therefore cannot create or advance a TLS stream.
	if len(packet.payload) == 0 {
		return
	}
	if !indexed {
		key = sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	}

	stream := r.streams[key]
	if stream == nil {
		if !looksLikeTLSRecordPrefix(packet.payload) {
			return
		}
		if len(r.streams) >= sniMaxStreams {
			var victim sniKey
			oldest := time.Time{}
			r.ensureStreamOrder()
			// trafficchart-sni walks stream_time in BusyBox awk hash order and
			// replaces the victim only on a strictly older timestamp. Preserve
			// that first-in-walk tie-break instead of ranging over a Go map.
			for _, orderedKey := range r.streamOrder.Keys() {
				k, ok := r.streamOrderKeys[orderedKey]
				if !ok {
					continue
				}
				candidate, ok := r.streams[k]
				if ok && (oldest.IsZero() || candidate.last.Before(oldest)) {
					victim, oldest = k, candidate.last
				}
			}
			if !oldest.IsZero() {
				r.dropStream(victim)
			}
		}
		seq := uint64(packet.seq)
		stream = &sniTCPStream{next: seq + uint64(len(packet.payload)), data: append([]byte(nil), packet.payload...), last: now}
		r.streams[key] = stream
		r.rememberStreamOrder(key)
	} else {
		seq := uint64(packet.seq)
		end := seq + uint64(len(packet.payload))
		switch {
		case seq == stream.next:
			stream.data = append(stream.data, packet.payload...)
			stream.next = end
			stream.last = now
		case seq < stream.next && end > stream.next:
			trim := int(stream.next - seq)
			stream.data = append(stream.data, packet.payload[trim:]...)
			stream.next = end
			stream.last = now
		case seq > stream.next:
			if startsTLSHandshake(packet.payload) {
				stream.data = append(stream.data[:0], packet.payload...)
				stream.next = end
				stream.last = now
			} else {
				return
			}
		default:
			return
		}
	}
	if len(stream.data) > sniMaxPayload {
		r.dropStream(key)
		return
	}
	// Keep the shipped SNI extractor's tolerant semantics byte-for-byte; the
	// strict Native DPI parser is a separate verdict because its acceptance
	// rules intentionally differ. The important shared resource is the bounded
	// TCP reassembly buffer: both engines consume the same stream, and Native
	// DPI receives its already-parsed strict handshake instead of reassembling
	// and parsing a second copy of the TCP flow.
	var host string
	var hello tlsClientHelloFingerprint
	var ok bool
	if r.shareNativeDPI {
		hello, ok = parseTLSClientHelloStream(stream.data)
		if ok {
			stream.nativeTLSClientHello = &hello
			// For the common single-record ClientHello, the strict parser has
			// already validated every field used by the legacy extractor and
			// returns the identical normalized host. Avoid a second full walk.
			if hello.Host != "" && legacySNICompatibleClientHelloRecord(stream.data) {
				host = hello.Host
			} else {
				// Multi-record handshakes and legacy-tolerated record headers keep
				// the exact shell-compatible SNI acceptance behavior.
				host = shippedClientHelloSNI(stream.data)
			}
		} else {
			// Preserve the historical SNI parser for records that it accepts but
			// the native stream parser intentionally does not classify.
			host = shippedClientHelloSNI(stream.data)
			hello, ok = parseTLSClientHelloRecord(stream.data, 't')
		}
	} else {
		host = shippedClientHelloSNI(stream.data)
		hello, ok = parseTLSClientHelloRecord(stream.data, 't')
	}
	if ok {
		r.learnTLSFingerprint(key, hello, now)
	}
	if host != "" {
		r.learn(key, host, now)
	}
	// A complete native-compatible ClientHello stays in the shared table until
	// Native DPI consumes it later in this same packet dispatch. Oversized or
	// SNI-only records keep the historical release behavior.
	if (ok || host != "") && (!r.shareNativeDPI || stream.nativeTLSClientHello == nil || len(stream.data) > nativeDPIMaxTCPBytes) {
		r.dropStream(key)
	}
}

// processTLSServerHelloPacket associates a server response with a forward
// tuple whose ClientHello was already captured. It uses the same bounded,
// sequence-aware TCP stream assembly policy as the client-side SNI parser.
func (r *sniReader) processTLSServerHelloPacket(packet networkPacket, now time.Time) {
	if !r.hasTLSClientFlowForServerPacketAt(packet, now) || len(packet.payload) == 0 {
		return
	}
	key := sniKey{client: sniPacketAddress(packet.dst), server: sniPacketAddress(packet.src), sport: packet.dstPort, dport: packet.srcPort}
	stream := r.serverStreams[key]
	if stream == nil {
		if !looksLikeTLSRecordPrefix(packet.payload) {
			return
		}
		if len(r.serverStreams) >= sniMaxStreams {
			var victim sniKey
			oldest := time.Time{}
			for candidate, candidateStream := range r.serverStreams {
				if candidateStream != nil && (oldest.IsZero() || candidateStream.last.Before(oldest)) {
					victim, oldest = candidate, candidateStream.last
				}
			}
			if !oldest.IsZero() {
				delete(r.serverStreams, victim)
			}
		}
		seq := uint64(packet.seq)
		stream = &sniTCPStream{next: seq + uint64(len(packet.payload)), data: append([]byte(nil), packet.payload...), last: now}
		r.serverStreams[key] = stream
	} else {
		seq := uint64(packet.seq)
		end := seq + uint64(len(packet.payload))
		switch {
		case seq == stream.next:
			stream.data = append(stream.data, packet.payload...)
			stream.next = end
			stream.last = now
		case seq < stream.next && end > stream.next:
			trim := int(stream.next - seq)
			stream.data = append(stream.data, packet.payload[trim:]...)
			stream.next = end
			stream.last = now
		case seq > stream.next:
			if startsTLSHandshake(packet.payload) {
				stream.data = append(stream.data[:0], packet.payload...)
				stream.next = end
				stream.last = now
			} else {
				return
			}
		default:
			return
		}
	}
	if len(stream.data) > sniMaxPayload {
		delete(r.serverStreams, key)
		return
	}
	var fingerprints tlsServerHelloFingerprints
	var parsed bool
	if r.shareNativeDPI {
		fingerprints, parsed = parseTLSServerHelloStream(stream.data)
		if parsed {
			stream.nativeTLSServerHello = &fingerprints
		} else {
			fingerprints, parsed = parseTLSServerHelloFingerprints(stream.data, 't')
		}
	} else {
		fingerprints, parsed = parseTLSServerHelloFingerprints(stream.data, 't')
	}
	if parsed {
		r.learnTLSServerHello(key, fingerprints, 't', now)
		if !r.shareNativeDPI || stream.nativeTLSServerHello == nil || len(stream.data) > nativeDPIMaxTCPBytes {
			delete(r.serverStreams, key)
		}
	}
}

func (r *sniReader) hasTLSClientFlowForServerPacketAt(packet networkPacket, now time.Time) bool {
	if r == nil || packet.protocol != ipProtoTCP || (!r.allTCPUDP && !tlsServerPorts[packet.srcPort]) {
		return false
	}
	r.ensureTLSFingerprintTupleIndex()
	key, ok := r.tlsFingerprintIndex[sniReverseTupleFromPacket(packet)]
	if !ok {
		return false
	}
	entry, ok := r.tlsFingerprints[key]
	return ok && entry.Fingerprint.Transport == 't' && entry.ExpiryUnix > float64(now.UnixNano())/1e9
}

// sharedNativeTLSStream returns the already-reassembled TLS candidate stream
// for this packet direction. SNI runs first in the DPI registry, so this is
// the same stream that it has just updated and parsed. A stream larger than
// Native DPI's established limit is not shared: Native DPI retains its own
// historical 4 KiB ceiling and classification behavior for that edge case.
func (r *sniReader) sharedNativeTLSStream(packet networkPacket) (*nativeDPITCPStream, bool) {
	if r == nil || !r.shareNativeDPI || packet.protocol != ipProtoTCP {
		return nil, false
	}
	if tlsServerPorts[packet.dstPort] || r.allTCPUDP {
		key := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
		stream := r.streams[key]
		if stream != nil && len(stream.data) <= nativeDPIMaxTCPBytes {
			return stream, true
		}
	}
	if tlsServerPorts[packet.srcPort] || r.allTCPUDP {
		key := sniKey{client: sniPacketAddress(packet.dst), server: sniPacketAddress(packet.src), sport: packet.dstPort, dport: packet.srcPort}
		stream := r.serverStreams[key]
		if stream != nil && len(stream.data) <= nativeDPIMaxTCPBytes {
			return stream, true
		}
	}
	return nil, false
}

// releaseSharedNativeTLSStream releases the SNI-owned TCP stream after Native
// DPI has consumed a validated handshake. Metadata rows and fingerprints are
// retained independently; only temporary reassembly memory is released.
func (r *sniReader) releaseSharedNativeTLSStream(packet networkPacket) {
	if r == nil || !r.shareNativeDPI || packet.protocol != ipProtoTCP {
		return
	}
	if tlsServerPorts[packet.dstPort] {
		key := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
		r.dropStream(key)
	}
	if tlsServerPorts[packet.srcPort] || r.allTCPUDP {
		key := sniKey{client: sniPacketAddress(packet.dst), server: sniPacketAddress(packet.src), sport: packet.dstPort, dport: packet.srcPort}
		delete(r.serverStreams, key)
	}
}

// observeTCPIncarnation tracks enough TCP lifecycle information to invalidate
// tuple-keyed SNI/TLS metadata when a 5-tuple is reused. Native DPI has its own
// dissector state, but SNI is also enabled when application DPI is disabled and
// its persisted metadata must obey the same connection boundary.
func (r *sniReader) observeTCPIncarnation(packet networkPacket, now time.Time) {
	if r == nil || packet.protocol != ipProtoTCP || !packet.src.IsValid() || !packet.dst.IsValid() {
		return
	}
	key := nativeDPIDetectionFlowKey(packet)
	if key == (nativeDPIFlowKey{}) {
		return
	}
	if r.tcpIncarnations == nil {
		r.tcpIncarnations = make(map[nativeDPIFlowKey]*sniTCPIncarnationState)
	}
	state := r.tcpIncarnations[key]
	if state != nil && (state.lastSeen.IsZero() || now.Sub(state.lastSeen) > nativeDPIStateTTL) {
		delete(r.tcpIncarnations, key)
		state = nil
	}
	if state == nil {
		if len(r.tcpIncarnations) >= nativeDPIMaxFlowStates {
			var victim nativeDPIFlowKey
			oldest := time.Time{}
			haveVictim := false
			for candidate, candidateState := range r.tcpIncarnations {
				if candidateState == nil || !haveVictim || candidateState.lastSeen.Before(oldest) {
					victim, haveVictim = candidate, true
					if candidateState == nil {
						oldest = time.Time{}
					} else {
						oldest = candidateState.lastSeen
					}
				}
			}
			if haveVictim {
				delete(r.tcpIncarnations, victim)
			}
		}
		state = &sniTCPIncarnationState{lastSeen: now}
		r.tcpIncarnations[key] = state
	}
	if packet.tcpFlags&0x02 != 0 {
		direction := nativeDPITCPDirection(packet)
		noSYNObserved := !state.synSeen[0] && !state.synSeen[1]
		newIncarnation := state.synSeen[direction] && state.synSeq[direction] != packet.seq
		newIncarnation = newIncarnation || (state.packets > 0 && noSYNObserved)
		if newIncarnation {
			r.resetTCPFlowIncarnation(packet)
			state = &sniTCPIncarnationState{lastSeen: now}
			r.tcpIncarnations[key] = state
		}
		state.synSeen[direction] = true
		state.synSeq[direction] = packet.seq
	}
	state.lastSeen = now
	if len(packet.payload) > 0 && state.packets < ^uint32(0) {
		state.packets++
	}
}

// resetTCPFlowIncarnation removes all tuple-scoped TLS metadata and temporary
// reassembly state for both directions. The external map formats remain
// unchanged; dirty flags ensure the stale rows are removed on the next flush.
func (r *sniReader) removeTupleTLSMetadata(forward, reverse sniKey) {
	if r == nil {
		return
	}
	for _, key := range [2]sniKey{forward, reverse} {
		if _, exists := r.entries[key]; exists {
			delete(r.entries, key)
			r.unindexEntryTuple(key)
			r.forgetEntryOrder(key)
			if r.mapCount > 0 {
				r.mapCount--
			}
			r.dirty = true
		}
		if _, exists := r.tlsFingerprints[key]; exists {
			delete(r.tlsFingerprints, key)
			r.unindexTLSFingerprintTuple(key)
			r.tlsFingerprintDirty = true
		}
		r.dropStream(key)
		delete(r.serverStreams, key)
	}
}

func (r *sniReader) resetTCPFlowIncarnation(packet networkPacket) {
	if r == nil || packet.protocol != ipProtoTCP {
		return
	}
	forward := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	reverse := sniKey{client: sniPacketAddress(packet.dst), server: sniPacketAddress(packet.src), sport: packet.dstPort, dport: packet.srcPort}
	r.removeTupleTLSMetadata(forward, reverse)
}

// resetAmbiguousUDPFlow removes QUIC/TLS metadata keyed only by a UDP tuple.
// A VLAN- or GTP-ambiguous tuple can represent different tunnels/zones, so
// publishing one shared QUIC ClientHello for both would misattribute metadata.
func (r *sniReader) resetAmbiguousUDPFlow(packet networkPacket) {
	if r == nil || packet.protocol != ipProtoUDP {
		return
	}
	forward := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	reverse := sniKey{client: sniPacketAddress(packet.dst), server: sniPacketAddress(packet.src), sport: packet.dstPort, dport: packet.srcPort}
	r.removeTupleTLSMetadata(forward, reverse)
	for _, key := range [2]sniKey{forward, reverse} {
		r.deleteQUICClientFlow(key)
	}
	for key := range r.quicInitial {
		if key.tuple == forward || key.tuple == reverse {
			r.dropQUICInitial(key)
		}
	}
}

func (r *sniReader) clean(now time.Time) {
	for key, state := range r.tcpIncarnations {
		if state == nil || state.lastSeen.IsZero() || now.Sub(state.lastSeen) > nativeDPIStateTTL {
			delete(r.tcpIncarnations, key)
		}
	}
	for key, until := range r.quicTupleAmbiguousUntil {
		if !now.Before(until) {
			delete(r.quicTupleAmbiguousUntil, key)
		}
	}
	r.cleanQUICInitial(now)
	for key, detectedAt := range r.quicClientFlows {
		if now.Sub(detectedAt) > quicInitialStateTTL {
			r.deleteQUICClientFlow(key)
		}
	}
	r.cleanTLSFingerprints(now)
	for key, stream := range r.serverStreams {
		if stream == nil || now.Sub(stream.last) > time.Minute {
			delete(r.serverStreams, key)
		}
	}
	for key, stream := range r.streams {
		if now.Sub(stream.last) > time.Minute {
			r.dropStream(key)
		}
	}
	nowUnix := float64(now.UnixNano()) / 1e9
	for key, entry := range r.entries {
		if !(sniEntryExpiry(entry) > nowUnix) {
			delete(r.entries, key)
			r.unindexEntryTuple(key)
			r.forgetEntryOrder(key)
			if r.mapCount > 0 {
				r.mapCount--
			}
			r.dirty = true
		}
	}
}

// applyInvalidations consumes the aggregator's atomic sni.invalidate snapshot.
// Each invalidation is timestamped; a later ClientHello for the same tuple is
// retained because its learnedAt value is newer than the invalidated identity.
func (r *sniReader) applyInvalidations(now time.Time, force bool) error {
	if !force && !r.lastInvalidationCheck.IsZero() && now.Sub(r.lastInvalidationCheck) < 200*time.Millisecond {
		return nil
	}
	r.lastInvalidationCheck = now
	state, err := readSNIInvalidationState(filepath.Join(r.outDir, "sni.invalidate"))
	if err != nil {
		// Fail closed on an unreadable invalidation snapshot. Keeping an old
		// tuple mapping here could mislabel a replacement connection.
		if len(r.entries) > 0 || len(r.streams) > 0 || len(r.serverStreams) > 0 || len(r.quicInitial) > 0 || len(r.quicClientFlows) > 0 || len(r.tlsFingerprints) > 0 || r.mapCount > 0 {
			r.entries = make(map[sniKey]sniEntry)
			r.entryTupleIndex = make(map[sniPacketTupleKey]sniKey)
			r.entryTupleIndexRows = 0
			r.mapCount = 0
			r.streams = make(map[sniKey]*sniTCPStream)
			r.serverStreams = make(map[sniKey]*sniTCPStream)
			r.quicInitial = make(map[quicInitialFlowKey]*quicInitialState)
			r.quicInitialByTuple = make(map[quicPacketTupleKey][]quicInitialFlowKey)
			r.quicInitialMemory = 0
			r.quicClientFlows = make(map[sniKey]time.Time)
			r.quicClientFlowIndex = make(map[quicPacketTupleKey]quicClientFlowIndexEntry)
			r.quicClientALPN = make(map[sniKey]string)
			r.tlsFingerprints = make(map[sniKey]tlsFingerprintMapEntry)
			r.tlsFingerprintIndex = make(map[sniPacketTupleKey]sniKey)
			r.tlsFingerprintRows = 0
			r.tlsFingerprintDirty = true
			r.streamOrder = newBusyBoxAWKArray()
			r.streamOrderKeys = make(map[string]sniKey)
			r.dirty = true
		}
		return nil
	}
	if state.Version == 0 || state.Version == r.invalidationVersion {
		return nil
	}
	r.invalidationVersion = state.Version
	for key, entry := range r.entries {
		cutoff := state.AllBefore
		if perKey := state.Keys[key.StringKey()]; perKey > cutoff {
			cutoff = perKey
		}
		if cutoff > 0 && entry.learnedAt <= cutoff {
			delete(r.entries, key)
			r.unindexEntryTuple(key)
			r.forgetEntryOrder(key)
			if r.mapCount > 0 {
				r.mapCount--
			}
			r.dirty = true
		}
	}
	for key, stream := range r.serverStreams {
		cutoff := state.AllBefore
		if perKey := state.Keys[key.StringKey()]; perKey > cutoff {
			cutoff = perKey
		}
		if cutoff > 0 && stream.last.UnixNano() <= cutoff {
			delete(r.serverStreams, key)
		}
	}
	for key, stream := range r.streams {
		cutoff := state.AllBefore
		if perKey := state.Keys[key.StringKey()]; perKey > cutoff {
			cutoff = perKey
		}
		if cutoff > 0 && stream.last.UnixNano() <= cutoff {
			delete(r.streams, key)
		}
	}
	for key, stream := range r.quicInitial {
		cutoff := state.AllBefore
		if perKey := state.Keys[key.tuple.StringKey()]; perKey > cutoff {
			cutoff = perKey
		}
		if cutoff > 0 && stream.last.UnixNano() <= cutoff {
			r.dropQUICInitial(key)
		}
	}
	for key, detectedAt := range r.quicClientFlows {
		cutoff := state.AllBefore
		if perKey := state.Keys[key.StringKey()]; perKey > cutoff {
			cutoff = perKey
		}
		if cutoff > 0 && detectedAt.UnixNano() <= cutoff {
			r.deleteQUICClientFlow(key)
		}
	}
	for key, entry := range r.tlsFingerprints {
		cutoff := state.AllBefore
		if perKey := state.Keys[key.StringKey()]; perKey > cutoff {
			cutoff = perKey
		}
		if cutoff > 0 && entry.LearnedAt <= cutoff {
			delete(r.tlsFingerprints, key)
			r.unindexTLSFingerprintTuple(key)
			r.tlsFingerprintDirty = true
		}
	}
	return nil
}

func (r *sniReader) flush(now time.Time, force bool) error {
	if err := r.applyInvalidations(now, false); err != nil {
		return err
	}
	if !captureGenerationCurrent(r.outDir, r.captureGeneration) {
		// A previous capture process must never publish after the supervisor has
		// advanced the capture generation. Its map snapshots are discarded.
		return nil
	}
	r.clean(now)
	if !r.dirty && !r.tlsFingerprintDirty && !force {
		return nil
	}
	if r.dirty || force {
		r.ensureEntryOrder()
		var b strings.Builder
		for _, orderedKey := range r.entryOrder.Keys() {
			key, ok := r.entryOrderKeys[orderedKey]
			if !ok {
				continue
			}
			entry, ok := r.entries[key]
			if !ok {
				continue
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", key.client, key.server, formatAWKMapPort(key.sportText()), formatAWKMapPort(key.dportText()), entry.host, formatAWKMapExpiry(sniEntryExpiry(entry)), entry.learnedAt)
		}
		if err := atomicWrite(r.mapPath, []byte(b.String()), 0600); err != nil {
			r.dirty = true
			return err
		}
		r.version++
		if err := atomicWrite(r.verPath, []byte(formatCaptureMapVersion(r.captureGeneration, now.Unix(), r.version)), 0600); err != nil {
			r.dirty = true
			return err
		}
		r.dirty = false
	}
	if r.tlsFingerprintDirty || force {
		if err := r.flushTLSFingerprintMap(now); err != nil {
			r.tlsFingerprintDirty = true
			return err
		}
	}
	r.lastFlush = now
	return nil
}

func sniAWKArrayKey(key sniKey) string {
	return key.client + awkSubsep + key.server + awkSubsep + key.sportText() + awkSubsep + key.dportText()
}

func asciiDecimalDigits(raw string) bool {
	if raw == "" {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	return true
}

func sniMapTLSPort(raw string) bool {
	value := busyBoxAWKNumericValue(raw)
	for port := range tlsServerPorts {
		if value == float64(port) {
			return true
		}
	}
	return false
}

func sniPacketAddress(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	if addr.Is6() {
		return expandIPv6(addr)
	}
	return addr.String()
}

// trafficchart-sni flushes map port fields using printf "%d". For decimal-only
// input, parsing base ten strips leading zeroes without imposing a 16-bit range.
func formatAWKMapPort(raw string) string {
	// BusyBox's printf %d converts the AWK double to a C signed int, not an
	// unbounded decimal integer. On the shipped OpenWrt 32-bit targets values
	// outside int32 are rendered as INT_MIN rather than wrapped.
	value := busyBoxAWKNumericValue(raw)
	if math.IsNaN(value) || math.IsInf(value, 0) || value < math.MinInt32 || value >= float64(math.MaxInt32)+1 {
		return strconv.FormatInt(math.MinInt32, 10)
	}
	return strconv.FormatInt(int64(math.Trunc(value)), 10)
}

func (r *sniReader) ensureEntryOrder() {
	if r.entryOrder == nil {
		r.entryOrder = newBusyBoxAWKArray()
	}
	if r.entryOrderKeys == nil {
		r.entryOrderKeys = make(map[string]sniKey, len(r.entries))
	}
	// Remove stale order nodes first (for example after a fail-closed cache
	// reset), then repair callers that seeded entries directly.
	for _, orderedKey := range r.entryOrder.Keys() {
		key, ok := r.entryOrderKeys[orderedKey]
		if !ok {
			r.entryOrder.Delete(orderedKey)
			delete(r.entryOrderKeys, orderedKey)
			continue
		}
		if _, exists := r.entries[key]; !exists {
			r.entryOrder.Delete(orderedKey)
			delete(r.entryOrderKeys, orderedKey)
		}
	}
	for key := range r.entries {
		orderedKey := sniAWKArrayKey(key)
		if !r.entryOrder.Contains(orderedKey) {
			r.entryOrder.Insert(orderedKey)
			r.entryOrderKeys[orderedKey] = key
		}
	}
}

func (r *sniReader) ensureStreamOrder() {
	if r.streamOrder == nil {
		r.streamOrder = newBusyBoxAWKArray()
	}
	if r.streamOrderKeys == nil {
		r.streamOrderKeys = make(map[string]sniKey, len(r.streams))
	}
	for _, orderedKey := range r.streamOrder.Keys() {
		key, ok := r.streamOrderKeys[orderedKey]
		if !ok {
			r.streamOrder.Delete(orderedKey)
			delete(r.streamOrderKeys, orderedKey)
			continue
		}
		if _, exists := r.streams[key]; !exists {
			r.streamOrder.Delete(orderedKey)
			delete(r.streamOrderKeys, orderedKey)
		}
	}
	for key := range r.streams {
		orderedKey := sniAWKArrayKey(key)
		if !r.streamOrder.Contains(orderedKey) {
			r.streamOrder.Insert(orderedKey)
			r.streamOrderKeys[orderedKey] = key
		}
	}
}

func (r *sniReader) rememberStreamOrder(key sniKey) {
	r.ensureStreamOrder()
	orderedKey := sniAWKArrayKey(key)
	r.streamOrder.Insert(orderedKey)
	r.streamOrderKeys[orderedKey] = key
}

func (r *sniReader) dropStream(key sniKey) {
	delete(r.streams, key)
	if r.streamOrder != nil {
		orderedKey := sniAWKArrayKey(key)
		if r.streamOrderKeys != nil {
			delete(r.streamOrderKeys, orderedKey)
		}
		r.streamOrder.Delete(orderedKey)
	}
}

func (r *sniReader) rememberEntryOrder(key sniKey) {
	r.ensureEntryOrder()
	orderedKey := sniAWKArrayKey(key)
	r.entryOrder.Insert(orderedKey)
	r.entryOrderKeys[orderedKey] = key
}

func (r *sniReader) forgetEntryOrder(key sniKey) {
	if r.entryOrder == nil || r.entryOrderKeys == nil {
		return
	}
	orderedKey := sniAWKArrayKey(key)
	r.entryOrder.Delete(orderedKey)
	delete(r.entryOrderKeys, orderedKey)
}

func startsTLSHandshake(payload []byte) bool {
	return len(payload) >= 2 && payload[0] == 0x16 && payload[1] == 0x03
}

func parseTLSClientHelloSNI(data []byte) string {
	return shippedClientHelloSNI(data)
}

// legacySNICompatibleClientHelloRecord reports whether the first TLS record
// contains the complete ClientHello in the exact record shape accepted by the
// original shell extractor. When true, the strict parser's Host field is
// equivalent to shippedClientHelloSNI and the expensive second walk is safe to
// skip. When false, the compatibility parser remains authoritative.
func legacySNICompatibleClientHelloRecord(data []byte) bool {
	if len(data) < 9 || data[0] != 22 || data[1] != 3 {
		return false
	}
	recordLength := int(data[3])<<8 | int(data[4])
	handshakeLength := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	return recordLength >= 4 && recordLength+5 <= len(data) &&
		handshakeLength >= 38 && handshakeLength+4 <= recordLength
}

// shippedClientHelloSNI is parse_sni() of trafficchart-sni, translated
// literally. It is deliberately tolerant: lengths are checked against the
// buffer, not the record; the record's minor version is ignored; reads past the
// end give 0 (awk substr); the first host_name entry of the first SNI extension
// that holds one decides, and a bad name ends the scan with no host.
func shippedClientHelloSNI(h []byte) string {
	z := len(h)
	b := func(p int) int {
		if p < 0 || p >= z {
			return 0
		}
		return int(h[p])
	}
	u16 := func(p int) int { return b(p)*256 + b(p+1) }
	u24 := func(p int) int { return b(p)*65536 + b(p+1)*256 + b(p+2) }
	if z < 9 || b(0) != 22 || b(1) != 3 {
		return ""
	}
	rec := u16(3)
	if rec < 4 || rec+5 > z {
		return ""
	}
	hs := 5
	if b(hs) != 1 {
		return ""
	}
	hslen := u24(hs + 1)
	if hslen+4 > rec || hslen < 38 {
		return ""
	}
	p := hs + 4 + 2 + 32
	sid := b(p)
	p += 1 + sid
	if p+2 > z {
		return ""
	}
	cs := u16(p)
	p += 2 + cs
	if p+1 > z {
		return ""
	}
	comp := b(p)
	p += 1 + comp
	if p+2 > z {
		return ""
	}
	exlen := u16(p)
	p += 2
	end := p + exlen
	if end > hs+4+hslen || end > z {
		return ""
	}
	for p+4 <= end {
		typ, elen := u16(p), u16(p+2)
		q := p + 4
		if q+elen > end {
			return ""
		}
		if typ == 0 && elen >= 5 {
			listlen := u16(q)
			q += 2
			if q+listlen > p+4+elen {
				return ""
			}
			for q+3 <= p+4+elen {
				if b(q) == 0 {
					nlen := u16(q + 1)
					q += 3
					if nlen < 1 || q+nlen > p+4+elen {
						return ""
					}
					name := make([]byte, 0, nlen)
					for i := 0; i < nlen; i++ {
						c := b(q + i)
						if c < 33 || c > 126 {
							return ""
						}
						if c >= 'A' && c <= 'Z' {
							c += 'a' - 'A'
						}
						name = append(name, byte(c))
					}
					if shippedSNIValidName(string(name)) {
						return string(name)
					}
					return ""
				}
				nlen := u16(q + 1)
				q += 3 + nlen
			}
		}
		p += 4 + elen
	}
	return ""
}

// shippedSNIValidName is valid_name() of trafficchart-sni for an already
// lower-cased name.
func shippedSNIValidName(n string) bool {
	if len(n) < 1 || len(n) > 253 || strings.Contains(n, "..") || n[0] == '.' || n[len(n)-1] == '.' {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	for _, label := range strings.Split(n, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

// cleanSNIName mirrors trafficchart-sni's valid_name(): unlike general host
// normalization, it rejects leading/trailing dots rather than trimming them.
func cleanSNIName(raw string) string {
	if len(raw) < 1 || len(raw) > 253 {
		return ""
	}
	name := strings.ToLower(raw)
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return ""
		}
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
	}
	return name
}

func configuredSNITTL(uci map[string]string, envLookup func(string) (string, bool)) time.Duration {
	raw := typedSetting("SNI_TTL", "sni_ttl", "14400", "pint", envLookup, uci)
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n < 60 {
		return 4 * time.Hour
	}
	maxSeconds := int64(^uint64(0)>>1) / int64(time.Second)
	if n > maxSeconds {
		return 4 * time.Hour
	}
	return time.Duration(n) * time.Second
}
