package traffic

import (
	"fmt"
	"sync"
	"time"
)

// CaptureMetadataStore is the in-process handoff between the capture/DPI
// worker and the conntrack aggregator. Published snapshots are immutable: the
// producer builds a new value and swaps one pointer under a short lock; the
// aggregator never parses its own compatibility map files again.
type CaptureMetadataStore struct {
	mu        sync.RWMutex
	snapshot  *captureMetadataSnapshot
	signature string
}

type captureMetadataSnapshot struct {
	Generation uint64

	DNSLivePublished bool
	DNSLiveVersion   string
	DNSLiveRows      []dnsMapEntry
	DNSOldPublished  bool
	DNSOldVersion    string
	DNSOldRows       []dnsMapEntry

	SNIPublished  bool
	SNIMapVersion string
	SNIRows       []sniMapRow

	TLSFingerprintPublished bool
	TLSFingerprintVersion   string
	TLSFingerprints         map[string]tlsFingerprintMapEntry

	NativeDPIPublished bool
	NativeDPIVersion   string
	NativeDPI          map[string]nativeDPIMapEntry

	NativeGTPPublished bool
	NativeGTPVersion   string
	NativeGTP          map[string]nativeGTPMapEntry

	NativeVLANPublished bool
	NativeVLANVersion   string
	NativeVLAN          map[string]nativeVLANMapEntry

	CaptureMACPublished          bool
	CaptureMACVersion            uint64
	CaptureMACGeneration         uint64
	CaptureMACNextExpiryUnixNano int64
	CaptureMACs                  map[string]string
}

// NewCaptureMetadataStore creates the shared, typed producer/consumer state.
func NewCaptureMetadataStore() *CaptureMetadataStore {
	return &CaptureMetadataStore{}
}

func (s *CaptureMetadataStore) current() *captureMetadataSnapshot {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	snapshot := s.snapshot
	s.mu.RUnlock()
	return snapshot
}

// publishFrom snapshots only after one of the source generations changes.
// Compatibility files are still emitted by the capture engines, but they are
// no longer read by this process to hand metadata to its own aggregator.
func (s *CaptureMetadataStore) publishFrom(now time.Time, dns *dnsObserver, sni *sniReader, dpi *nativeDPIReader, vlan *nativeVLANTracker, macs *captureMACTracker) {
	if s == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	var captureGen string
	if dns != nil {
		captureGen = dns.captureGeneration
	} else if sni != nil {
		captureGen = sni.captureGeneration
	} else if dpi != nil {
		captureGen = dpi.captureGeneration
	} else if vlan != nil {
		captureGen = vlan.captureGeneration
	}

	s.mu.RLock()
	previous := s.snapshot
	previousSignature := s.signature
	s.mu.RUnlock()

	// The single signature is only a fast unchanged check. Each source below
	// has its own version token so a DNS update cannot trigger a deep copy of
	// unchanged SNI, TLS, DPI, VLAN, GTP and MAC tables. A dirty source is also
	// published from memory even when its compatibility-file flush failed; the
	// pending token is scoped to this snapshot generation so repeated failed
	// flushes cannot leave the in-process aggregator pinned to stale rows.
	publicationGeneration := uint64(1)
	if previous != nil {
		publicationGeneration = previous.Generation + 1
	}
	withPending := func(version string, dirty bool) string {
		if version == "" || !dirty {
			return version
		}
		return fmt.Sprintf("%s:pending:%d", version, publicationGeneration)
	}
	dnsLiveVersion, dnsOldVersion := "", ""
	sniVersion, tlsFingerprintVersion := "", ""
	nativeDPIVersion, nativeGTPVersion := "", ""
	nativeVLANVersion := ""
	var macVersion uint64
	if dns != nil {
		// VLAN scope is not represented in the legacy dns.map/dns.old bytes.
		// Include the in-memory scope generation so metadata-only changes are
		// published to the integrated aggregator even when the map version is stable.
		if dns.liveVersion != "" || dns.scopeGeneration != 0 {
			dnsLiveVersion = fmt.Sprintf("%s|scope:%d", dns.liveVersion, dns.scopeGeneration)
		}
		if dns.oldVersion != "" || dns.scopeGeneration != 0 {
			dnsOldVersion = fmt.Sprintf("%s|scope:%d", dns.oldVersion, dns.scopeGeneration)
		}
	}
	if sni != nil {
		// A successfully loaded empty map is a real snapshot too. Publish it
		// immediately so the integrated aggregator never falls back to polling
		// the legacy files while waiting for the first new TLS handshake.
		if sni.loaded || sni.version > 0 || sni.dirty {
			sniVersion = withPending(fmt.Sprintf("memory:%s:%d", sni.captureGeneration, sni.version), sni.dirty)
		}
		if sni.loaded || sni.tlsFingerprintVersion > 0 || sni.tlsFingerprintDirty {
			tlsFingerprintVersion = withPending(fmt.Sprintf("memory:%s:%d", sni.captureGeneration, sni.tlsFingerprintVersion), sni.tlsFingerprintDirty)
		}
	}
	if dpi != nil {
		if dpi.path != "" && (dpi.sequence > 0 || dpi.dirty) {
			nativeDPIVersion = withPending(fmt.Sprintf("memory:%s:%d", dpi.captureGeneration, dpi.sequence), dpi.dirty)
		}
		if dpi.gtpPath != "" && (dpi.gtpSequence > 0 || dpi.gtpDirty) {
			nativeGTPVersion = withPending(fmt.Sprintf("memory:%s:%d", dpi.captureGeneration, dpi.gtpSequence), dpi.gtpDirty)
		}
	}
	if vlan != nil && (vlan.sequence > 0 || vlan.dirty) {
		nativeVLANVersion = withPending(fmt.Sprintf("memory:%s:%d", vlan.captureGeneration, vlan.sequence), vlan.dirty)
	}
	macVersionSignature := "none"
	macDirty := macs != nil && macs.dirty
	if macs != nil {
		macVersion = macs.version
		macVersionSignature = withPending(fmt.Sprintf("%d", macVersion), macDirty)
	}
	signature := fmt.Sprintf("%s|dns:%s:%s|sni:%s|tls:%s|dpi:%s|gtp:%s|vlan:%s|mac:%s", captureGen, dnsLiveVersion, dnsOldVersion, sniVersion, tlsFingerprintVersion, nativeDPIVersion, nativeGTPVersion, nativeVLANVersion, macVersionSignature)
	macExpiryReached := previous != nil && previous.CaptureMACNextExpiryUnixNano != 0 && now.UnixNano() >= previous.CaptureMACNextExpiryUnixNano
	if previous != nil && previousSignature == signature && !macExpiryReached {
		return
	}

	next := &captureMetadataSnapshot{}
	if previous != nil {
		// Snapshots are immutable after publication. A shallow clone safely
		// reuses every unchanged slice/map and only replaces changed sources.
		*next = *previous
		next.Generation = previous.Generation + 1
	} else {
		next.Generation = 1
	}

	if dns == nil {
		next.DNSLivePublished, next.DNSLiveVersion, next.DNSLiveRows = false, "", nil
		next.DNSOldPublished, next.DNSOldVersion, next.DNSOldRows = false, "", nil
	} else {
		if dnsLiveVersion == "" {
			next.DNSLivePublished, next.DNSLiveVersion, next.DNSLiveRows = false, "", nil
		} else if previous == nil || !previous.DNSLivePublished || previous.DNSLiveVersion != dnsLiveVersion {
			next.DNSLivePublished = true
			next.DNSLiveVersion = dnsLiveVersion
			dns.ensureEntryOrder()
			next.DNSLiveRows = make([]dnsMapEntry, 0, len(dns.entries))
			for _, orderedKey := range dns.entryOrder.Keys() {
				key := dns.entryOrderKeys[orderedKey]
				entry, ok := dns.entries[key]
				if ok {
					entry.VLANIDs = append([]uint16(nil), entry.VLANIDs...)
					next.DNSLiveRows = append(next.DNSLiveRows, entry)
				}
			}
		}
		if dnsOldVersion == "" {
			next.DNSOldPublished, next.DNSOldVersion, next.DNSOldRows = false, "", nil
		} else if previous == nil || !previous.DNSOldPublished || previous.DNSOldVersion != dnsOldVersion {
			next.DNSOldPublished = true
			next.DNSOldVersion = dnsOldVersion
			next.DNSOldRows = dns.retainedEntries(now.Unix())
			for i := range next.DNSOldRows {
				next.DNSOldRows[i].VLANIDs = append([]uint16(nil), next.DNSOldRows[i].VLANIDs...)
			}
		}
	}

	if sni == nil {
		next.SNIPublished, next.SNIMapVersion, next.SNIRows = false, "", nil
		next.TLSFingerprintPublished, next.TLSFingerprintVersion, next.TLSFingerprints = false, "", nil
	} else {
		if sniVersion == "" {
			next.SNIPublished, next.SNIMapVersion, next.SNIRows = false, "", nil
		} else if previous == nil || !previous.SNIPublished || previous.SNIMapVersion != sniVersion {
			next.SNIPublished = true
			next.SNIMapVersion = sniVersion
			sni.ensureEntryOrder()
			next.SNIRows = make([]sniMapRow, 0, len(sni.entries))
			for _, orderedKey := range sni.entryOrder.Keys() {
				key, ok := sni.entryOrderKeys[orderedKey]
				if !ok {
					continue
				}
				entry, ok := sni.entries[key]
				if !ok {
					continue
				}
				client := legacyAggregatorV6Full(key.client)
				server := legacyAggregatorV6Full(key.server)
				sport, okSport := busyBoxAWKDigitNumberKey(key.sportText())
				dport, okDport := parseAWKMapDestinationPort(key.dportText())
				host := cleanAggregatorAWKHost(entry.host)
				expiry := sniEntryExpiry(entry)
				if client == "" || server == "" || !okSport || !okDport || host == "" {
					continue
				}
				mapKey := fmt.Sprintf("%s|%s|%s|%d", client, server, sport, dport)
				next.SNIRows = append(next.SNIRows, sniMapRow{
					Key: mapKey, Client: client, Server: server, Host: host,
					Expiry: timeFromAWKNumericSeconds(expiry), ExpiryUnix: expiry, UpdatedAt: entry.learnedAt,
				})
			}
		}
		if tlsFingerprintVersion == "" {
			next.TLSFingerprintPublished, next.TLSFingerprintVersion, next.TLSFingerprints = false, "", nil
		} else if previous == nil || !previous.TLSFingerprintPublished || previous.TLSFingerprintVersion != tlsFingerprintVersion {
			next.TLSFingerprintPublished = true
			next.TLSFingerprintVersion = tlsFingerprintVersion
			next.TLSFingerprints = make(map[string]tlsFingerprintMapEntry, len(sni.tlsFingerprints))
			for _, entry := range sni.tlsFingerprints {
				if entry.ExpiryUnix <= float64(now.UnixNano())/1e9 {
					continue
				}
				client := legacyAggregatorV6Full(entry.Key.client)
				server := legacyAggregatorV6Full(entry.Key.server)
				if client == "" || server == "" {
					continue
				}
				entry.Key.client, entry.Key.server = client, server
				mapKey := fmt.Sprintf("%s|%s|%d|%d", client, server, entry.Key.sport, entry.Key.dport)
				next.TLSFingerprints[mapKey] = entry
			}
		}
	}

	if dpi == nil {
		next.NativeDPIPublished, next.NativeDPIVersion, next.NativeDPI = false, "", nil
		next.NativeGTPPublished, next.NativeGTPVersion, next.NativeGTP = false, "", nil
	} else {
		if nativeDPIVersion == "" {
			next.NativeDPIPublished, next.NativeDPIVersion, next.NativeDPI = false, "", nil
		} else if previous == nil || !previous.NativeDPIPublished || previous.NativeDPIVersion != nativeDPIVersion {
			next.NativeDPIPublished = true
			next.NativeDPIVersion = nativeDPIVersion
			next.NativeDPI = make(map[string]nativeDPIMapEntry, len(dpi.entries))
			for key, entry := range dpi.entries {
				if entry.App == "" || entry.ExpiryUnix <= now.Unix() || len(next.NativeDPI) >= nativeDPIMaxEntries {
					continue
				}
				next.NativeDPI[key] = entry
			}
		}
		if nativeGTPVersion == "" {
			next.NativeGTPPublished, next.NativeGTPVersion, next.NativeGTP = false, "", nil
		} else if previous == nil || !previous.NativeGTPPublished || previous.NativeGTPVersion != nativeGTPVersion {
			next.NativeGTPPublished = true
			next.NativeGTPVersion = nativeGTPVersion
			next.NativeGTP = nativeGTPRowsFromReader(dpi, now)
		}
	}

	if vlan == nil {
		next.NativeVLANPublished, next.NativeVLANVersion, next.NativeVLAN = false, "", nil
	} else if nativeVLANVersion == "" {
		next.NativeVLANPublished, next.NativeVLANVersion, next.NativeVLAN = false, "", nil
	} else if previous == nil || !previous.NativeVLANPublished || previous.NativeVLANVersion != nativeVLANVersion {
		next.NativeVLANPublished = true
		next.NativeVLANVersion = nativeVLANVersion
		next.NativeVLAN = make(map[string]nativeVLANMapEntry, len(vlan.flows))
		for key, state := range vlan.flows {
			if state == nil || state.ambiguous || state.unscopedOnly || !state.expires.After(now) || len(next.NativeVLAN) >= nativeVLANMaxRows {
				continue
			}
			if textKey := key.stringKey(); textKey != "" {
				next.NativeVLAN[textKey] = nativeVLANMapEntry{VLANID: state.vlanID, ExpiryUnix: state.expires.Unix()}
			}
		}
	}

	if macs == nil {
		// Nil means no in-process capture producer is attached (standalone/legacy
		// mode), so the aggregator may use the compatibility file. A present
		// tracker with version 0 is different: it is a new capture generation
		// that has not observed any packets yet. Publish that empty generation
		// authoritatively so an old capture_mac.map cannot leak stale IP->MAC
		// associations across a worker restart.
		if next.CaptureMACPublished || next.CaptureMACVersion != 0 || len(next.CaptureMACs) != 0 {
			next.CaptureMACGeneration++
		}
		next.CaptureMACPublished, next.CaptureMACVersion, next.CaptureMACNextExpiryUnixNano, next.CaptureMACs = false, 0, 0, nil
	} else if previous == nil || !previous.CaptureMACPublished || previous.CaptureMACVersion != macVersion || macExpiryReached || macDirty {
		next.CaptureMACPublished = true
		next.CaptureMACVersion = macVersion
		next.CaptureMACGeneration++
		next.CaptureMACNextExpiryUnixNano = 0
		next.CaptureMACs = make(map[string]string, len(macs.entries))
		for key, entry := range macs.entries {
			if !entry.expires.After(now) {
				continue
			}
			textKey := captureMACMapKey(key.ip, key.vlanID, key.vlanKnown)
			if textKey == "" {
				continue
			}
			next.CaptureMACs[textKey] = captureMACString(entry.macBytes)
			expires := entry.expires.UnixNano()
			if next.CaptureMACNextExpiryUnixNano == 0 || expires < next.CaptureMACNextExpiryUnixNano {
				next.CaptureMACNextExpiryUnixNano = expires
			}
		}
	}

	s.mu.Lock()
	// Another publisher can only be the same capture worker today, but keep
	// the signature check here so future publishers cannot overwrite newer data.
	if s.snapshot == previous && (s.snapshot == nil || s.signature != signature || macExpiryReached) {
		s.snapshot = next
		s.signature = signature
	}
	s.mu.Unlock()
}

func nativeGTPRowsFromReader(r *nativeDPIReader, now time.Time) map[string]nativeGTPMapEntry {
	rows := make(map[string]nativeGTPMapEntry, len(r.gtpFlows)*2)
	for flowKey, state := range r.gtpFlows {
		if state == nil || state.ambiguous || now.Sub(state.lastSeen) > nativeDPIStateTTL || state.meta.Version == 0 || !state.meta.LowerIP.IsValid() || !state.meta.UpperIP.IsValid() {
			continue
		}
		proto := protocolName(flowKey.protocol)
		if !validNativeGTPProtocol(proto) {
			continue
		}
		leftAddr, rightAddr := flowKey.leftAddr.String(), flowKey.rightAddr.String()
		forward := tupleKey(proto, leftAddr, rightAddr, int(flowKey.leftPort), int(flowKey.rightPort))
		reverse := tupleKey(proto, rightAddr, leftAddr, int(flowKey.rightPort), int(flowKey.leftPort))
		entry := state.meta
		entry.ExpiryUnix = state.lastSeen.Add(nativeDPIStateTTL).Unix()
		if forward != "" {
			rows[forward] = entry
		}
		if reverse != "" {
			rows[reverse] = entry
		}
	}
	return rows
}

// normalizeCaptureDNSRows applies the same validation/canonicalization as the
// legacy file reader, without serializing and parsing the same trusted rows.
func normalizeCaptureDNSRows(rows []dnsMapEntry, oldMap bool) []dnsMapEntry {
	out := make([]dnsMapEntry, 0, len(rows))
	for _, entry := range rows {
		entry.VLANIDs = append([]uint16(nil), entry.VLANIDs...)
		if len(entry.VLANIDs) > 1 {
			seen := make(map[uint16]bool, len(entry.VLANIDs))
			unique := entry.VLANIDs[:0]
			for _, vlanID := range entry.VLANIDs {
				if !seen[vlanID] {
					seen[vlanID] = true
					unique = append(unique, vlanID)
				}
			}
			entry.VLANIDs = unique
		}
		client, ip, host := canonicalDNSIP(entry.Client), canonicalDNSIP(entry.IP), cleanDNSName(entry.Host)
		if client == "" || ip == "" || !validDNSName(host) {
			continue
		}
		entry.Client, entry.IP, entry.Host = client, ip, host
		if !oldMap && busyBoxAWKLessThan(dnsMapKeepValue(entry), dnsMapExpiryValue(entry)) {
			entry.KeepAWK, entry.Keep = dnsMapExpiryValue(entry), int64ViewOfAWKNumber(dnsMapExpiryValue(entry))
		}
		out = append(out, entry)
	}
	return out
}
