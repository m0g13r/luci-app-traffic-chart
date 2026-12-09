package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	nativeVLANMapFile = "vlan.map"
	nativeVLANMapTTL  = 90 * time.Second
	nativeVLANMaxRows = 8192
)

type nativeVLANMapEntry struct {
	VLANID     uint16
	ExpiryUnix int64
}

type nativeVLANFlowState struct {
	vlanID       uint16
	expires      time.Time
	ambiguous    bool
	unscopedOnly bool
}

// nativeVLANFlowKey keeps capture-side tuples in their native comparable form.
// Formatting the legacy text key for every packet was a significant hot-path
// allocation, especially for IPv6. The string representation is created only
// when a snapshot is published or flushed to the compatibility map.
type nativeVLANFlowKey struct {
	protocol uint8
	src      netip.Addr
	dst      netip.Addr
	srcPort  uint16
	dstPort  uint16
}

func (k nativeVLANFlowKey) stringKey() string {
	if !k.src.IsValid() || !k.dst.IsValid() {
		return ""
	}
	proto := protocolName(k.protocol)
	if !nativeVLANHasTransportTuple(proto) {
		return ""
	}
	return tupleKey(proto, k.src.String(), k.dst.String(), int(k.srcPort), int(k.dstPort))
}

// nativeVLANTracker records capture-observed VLAN identity next to the IP
// five-tuple. Conntrack does not carry the ingress 802.1Q tag, so this bounded
// sidecar joins the AF_PACKET observation back to the corresponding flow.
// A tuple seen on multiple VLANs is deliberately marked ambiguous: exporting
// one VLAN for two indistinguishable conntrack tuples would be incorrect.
type nativeVLANTracker struct {
	outDir            string
	path              string
	captureGeneration string
	flows             map[nativeVLANFlowKey]*nativeVLANFlowState
	sequence          uint64
	dirty             bool
}

func newNativeVLANTracker(outDir, generation string) *nativeVLANTracker {
	if strings.TrimSpace(outDir) == "" {
		return nil
	}
	return &nativeVLANTracker{
		outDir: outDir, path: filepath.Join(outDir, nativeVLANMapFile),
		captureGeneration: generation, flows: make(map[nativeVLANFlowKey]*nativeVLANFlowState), dirty: true,
	}
}

func (t *nativeVLANTracker) observe(packet networkPacket, now time.Time) {
	if t == nil || !packet.src.IsValid() || !packet.dst.IsValid() {
		return
	}
	if !nativeVLANHasTransportProtocol(packet.protocol) || (packet.vlanKnown && packet.vlanID > 4095) {
		return
	}
	forward := nativeVLANFlowKey{protocol: packet.protocol, src: packet.src, dst: packet.dst, srcPort: packet.srcPort, dstPort: packet.dstPort}
	reverse := nativeVLANFlowKey{protocol: packet.protocol, src: packet.dst, dst: packet.src, srcPort: packet.dstPort, dstPort: packet.srcPort}
	expires := now.Add(nativeVLANMapTTL)
	t.observeKeyScoped(forward, packet.vlanID, packet.vlanKnown, expires)
	if reverse != forward {
		t.observeKeyScoped(reverse, packet.vlanID, packet.vlanKnown, expires)
	}
}

// ambiguous reports whether a recently observed transport tuple is known to
// span multiple VLANs. The returned state is authoritative for the current
// capture generation; tuple-only metadata cannot safely be attached to either
// conntrack zone while this flag is set.
func (t *nativeVLANTracker) ambiguous(packet networkPacket, now time.Time) bool {
	if t == nil || !packet.src.IsValid() || !packet.dst.IsValid() || !nativeVLANHasTransportProtocol(packet.protocol) {
		return false
	}
	key := nativeVLANFlowKey{protocol: packet.protocol, src: packet.src, dst: packet.dst, srcPort: packet.srcPort, dstPort: packet.dstPort}
	state := t.flows[key]
	return state != nil && state.ambiguous && state.expires.After(now)
}

func nativeVLANHasTransportProtocol(protocol uint8) bool {
	switch protocol {
	case ipProtoTCP, ipProtoUDP, ipProtoUDPLite, ipProtoSCTP:
		return true
	default:
		return false
	}
}

// observeKey preserves the known-VLAN helper used by legacy map producers and
// tests. Packet capture uses observeKeyScoped so missing ancillary metadata is
// retained as an explicit unscoped observation.
func (t *nativeVLANTracker) observeKey(key nativeVLANFlowKey, vlanID uint16, expires time.Time) {
	t.observeKeyScoped(key, vlanID, true, expires)
}

func (t *nativeVLANTracker) observeKeyScoped(key nativeVLANFlowKey, vlanID uint16, vlanKnown bool, expires time.Time) {
	state := t.flows[key]
	if state == nil {
		if len(t.flows) >= nativeVLANMaxRows {
			t.evictOldest()
		}
		state = &nativeVLANFlowState{vlanID: vlanID, expires: expires, unscopedOnly: !vlanKnown}
		t.flows[key] = state
		t.dirty = true
		return
	}
	if !vlanKnown {
		// An unscoped packet cannot be assigned to an existing VLAN mapping.
		// Retain the observation so a later known packet cannot silently
		// migrate an unscoped DNS/TCP stream into that VLAN.
		if !state.unscopedOnly && !state.ambiguous {
			state.ambiguous = true
			t.dirty = true
		}
	} else if state.unscopedOnly {
		// The tuple was first observed without VLAN metadata. A later scoped
		// packet does not prove that earlier stream bytes belonged to this VLAN.
		state.ambiguous = true
		state.unscopedOnly = false
		t.dirty = true
	} else if state.vlanID != vlanID && !state.ambiguous {
		state.ambiguous = true
		t.dirty = true
	}
	// The TTL is a last-observed-packet window, including after ambiguity.
	// Refreshing only packets from the first VLAN lets an active tuple seen on
	// the second VLAN expire early; a later packet could then recreate it as a
	// falsely unambiguous mapping.
	if expires.After(state.expires) {
		if expires.Sub(state.expires) >= nativeVLANMapTTL/2 {
			t.dirty = true
		}
		state.expires = expires
	}
}

func (t *nativeVLANTracker) evictOldest() {
	var victim nativeVLANFlowKey
	var haveVictim bool
	var oldest time.Time
	for key, state := range t.flows {
		if !haveVictim || state.expires.Before(oldest) {
			victim, oldest, haveVictim = key, state.expires, true
		}
	}
	if haveVictim {
		delete(t.flows, victim)
		t.dirty = true
	}
}

func (t *nativeVLANTracker) flush(now time.Time, force bool) error {
	if t == nil || t.path == "" {
		return nil
	}
	if !captureGenerationCurrent(t.outDir, t.captureGeneration) {
		return nil
	}
	for key, state := range t.flows {
		if state == nil || !state.expires.After(now) {
			delete(t.flows, key)
			t.dirty = true
		}
	}
	if !t.dirty && !force {
		return nil
	}
	type flushRow struct {
		key   string
		state *nativeVLANFlowState
	}
	rows := make([]flushRow, 0, len(t.flows))
	for key, state := range t.flows {
		if state == nil || state.ambiguous || state.unscopedOnly || !state.expires.After(now) {
			continue
		}
		if textKey := key.stringKey(); textKey != "" {
			rows = append(rows, flushRow{key: textKey, state: state})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].key < rows[j].key })
	var b strings.Builder
	for _, row := range rows {
		fmt.Fprintf(&b, "%s\t%d\t%d\n", row.key, row.state.vlanID, row.state.expires.Unix())
	}
	if err := atomicWrite(t.path, []byte(b.String()), 0600); err != nil {
		t.dirty = true
		return err
	}
	t.sequence++
	version := formatCaptureMapVersion(t.captureGeneration, now.Unix(), t.sequence)
	if err := atomicWrite(t.path+".ver", []byte(version), 0600); err != nil {
		t.dirty = true
		return err
	}
	t.dirty = false
	return nil
}

func nativeVLANHasTransportTuple(proto string) bool {
	switch proto {
	case "tcp", "udp", "udplite", "sctp":
		return true
	default:
		return false
	}
}

func parseNativeVLANMapLine(line string, now int64) (string, nativeVLANMapEntry, bool) {
	fields := strings.Split(line, "\t")
	if len(fields) != 3 || fields[0] == "" {
		return "", nativeVLANMapEntry{}, false
	}
	parts := strings.Split(fields[0], "|")
	if len(parts) != 5 || !nativeVLANHasTransportTuple(parts[0]) {
		return "", nativeVLANMapEntry{}, false
	}
	src, err := netip.ParseAddr(parts[1])
	if err != nil {
		return "", nativeVLANMapEntry{}, false
	}
	dst, err := netip.ParseAddr(parts[2])
	if err != nil {
		return "", nativeVLANMapEntry{}, false
	}
	sport, err1 := strconv.ParseUint(parts[3], 10, 16)
	dport, err2 := strconv.ParseUint(parts[4], 10, 16)
	vlanID, err3 := strconv.ParseUint(fields[1], 10, 12)
	expiry, err4 := strconv.ParseInt(fields[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || expiry <= now {
		return "", nativeVLANMapEntry{}, false
	}
	key := tupleKey(parts[0], src.String(), dst.String(), int(sport), int(dport))
	if key == "" {
		return "", nativeVLANMapEntry{}, false
	}
	return key, nativeVLANMapEntry{VLANID: uint16(vlanID), ExpiryUnix: expiry}, true
}

func (a *Aggregator) loadNativeVLANMapAtEpoch(epochNow int64) {
	if a == nil {
		return
	}
	if snapshot := a.captureMetadataForPoll(); snapshot != nil && snapshot.NativeVLANPublished {
		if snapshot.NativeVLANVersion != a.nativeVLANMapVersion {
			a.nativeVLANMap = snapshot.NativeVLAN
			a.nativeVLANMapVersion = snapshot.NativeVLANVersion
		}
		return
	}
	path := ""
	if a.cfg.OutputDir != "" {
		path = filepath.Join(a.cfg.OutputDir, nativeVLANMapFile)
	}
	if path == "" {
		a.nativeVLANMap = make(map[string]nativeVLANMapEntry)
		a.nativeVLANMapVersion = ""
		return
	}
	version, present := readAWKMapVersion(path + ".ver")
	if present && version != "" && version == a.nativeVLANMapVersion {
		return
	}
	rows := make(map[string]nativeVLANMapEntry)
	conflicted := make(map[string]struct{})
	if f, err := os.Open(path); err == nil {
		_ = forEachAWKLine(f, func(line string) {
			key, entry, ok := parseNativeVLANMapLine(line, epochNow)
			if !ok {
				return
			}
			if _, invalid := conflicted[key]; invalid {
				return
			}
			if old, exists := rows[key]; exists && old.VLANID != entry.VLANID {
				// Be conservative if a partially written or externally modified
				// map contains conflicting VLAN IDs for one tuple.
				delete(rows, key)
				conflicted[key] = struct{}{}
				return
			}
			if old, exists := rows[key]; !exists || entry.ExpiryUnix > old.ExpiryUnix {
				rows[key] = entry
			}
			if len(rows) > nativeVLANMaxRows {
				delete(rows, key)
				conflicted[key] = struct{}{}
			}
		})
		_ = f.Close()
	}
	a.nativeVLANMap = rows
	if present && version != "" {
		a.nativeVLANMapVersion = version
	} else {
		a.nativeVLANMapVersion = ""
	}
}

func flowNativeVLANTuples(f Flow) []string {
	if !nativeVLANHasTransportTuple(f.Protocol) || !f.Src.IsValid() || !f.Dst.IsValid() {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	keys := make([]string, 0, 4)
	add := func(src, dst netip.Addr, sport, dport uint16) {
		if !src.IsValid() || !dst.IsValid() {
			return
		}
		key := tupleKey(f.Protocol, appTupleAddrKey(src), appTupleAddrKey(dst), int(sport), int(dport))
		if key == "" {
			return
		}
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
	}
	add(f.Src, f.Dst, f.SrcPort, f.DstPort)
	add(f.Dst, f.Src, f.DstPort, f.SrcPort)
	add(f.ReplySrc, f.ReplyDst, f.ReplySPort, f.ReplyDPort)
	add(f.ReplyDst, f.ReplySrc, f.ReplyDPort, f.ReplySPort)
	return keys
}

func (a *Aggregator) lookupFlowNativeVLANID(f Flow, now int64) (uint16, bool) {
	if a == nil || len(a.nativeVLANMap) == 0 {
		return 0, false
	}
	var found uint16
	foundSet := false
	for _, key := range flowNativeVLANTuples(f) {
		entry, ok := a.nativeVLANMap[key]
		if !ok || entry.ExpiryUnix <= now {
			continue
		}
		if foundSet && found != entry.VLANID {
			return 0, false
		}
		found, foundSet = entry.VLANID, true
	}
	return found, foundSet
}
