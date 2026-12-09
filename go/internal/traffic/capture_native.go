package traffic

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	captureMACMapFile = "capture_mac.map"
	captureMACMaxRows = 2048
	captureMACTTL     = 10 * time.Minute
)

type captureMACKey struct {
	ip        netip.Addr
	vlanID    uint16
	vlanKnown bool
}

type captureMACTracker struct {
	path string
	// The comparable tuple is the map key. Keeping a second string-key cache
	// and repeating IP/VLAN fields in each value duplicated the same identity.
	entries map[captureMACKey]captureMACEntry
	dirty   bool
	version uint64
}

type captureMACEntry struct {
	// Keep the MAC in its wire-sized representation. The formatted 17-byte
	// string is created only when publishing a compatibility/snapshot row.
	macBytes [6]byte
	expires  time.Time
}

func captureMACString(mac [6]byte) string {
	return net.HardwareAddr(mac[:]).String()
}

func newCaptureMACTracker(outDir string) *captureMACTracker {
	if outDir == "" {
		return nil
	}
	return &captureMACTracker{
		path:    filepath.Join(outDir, captureMACMapFile),
		entries: make(map[captureMACKey]captureMACEntry),
	}
}

func (t *captureMACTracker) observe(packet networkPacket, srcMAC [6]byte, hasSrcMAC bool, now time.Time) {
	if t == nil || !hasSrcMAC || !packet.src.IsValid() {
		return
	}
	key := newCaptureMACKey(packet.src, packet.vlanID, packet.vlanKnown)
	expires := now.Add(captureMACTTL)
	if old, ok := t.entries[key]; ok && old.macBytes == srcMAC && old.expires.After(now.Add(captureMACTTL/2)) {
		return
	}
	if len(t.entries) >= captureMACMaxRows {
		var victim captureMACKey
		var oldest time.Time
		victimSet := false
		for k, v := range t.entries {
			if !victimSet || v.expires.Before(oldest) {
				victim, oldest, victimSet = k, v.expires, true
			}
		}
		if victimSet {
			delete(t.entries, victim)
		}
	}
	t.entries[key] = captureMACEntry{macBytes: srcMAC, expires: expires}
	t.dirty = true
	// version tracks the in-memory source generation consumed by the
	// co-hosted aggregator, not just successful compatibility-file writes.
	// Otherwise a transient disk error could leave the aggregator pinned
	// to an older MAC while capture has already observed the replacement.
	t.version++
}

func (t *captureMACTracker) flush(now time.Time, force bool) error {
	if t == nil || t.path == "" {
		return nil
	}
	removedExpired := false
	for k, v := range t.entries {
		if !v.expires.After(now) {
			delete(t.entries, k)
			t.dirty = true
			removedExpired = true
		}
	}
	if removedExpired {
		// Expiry changes the in-memory map even if the following disk flush
		// fails, so publish a new source generation immediately.
		t.version++
	}
	if !t.dirty && !force {
		return nil
	}
	type outputRow struct {
		sortKey string
		key     captureMACKey
		entry   captureMACEntry
	}
	rows := make([]outputRow, 0, len(t.entries))
	for key, entry := range t.entries {
		rows = append(rows, outputRow{
			sortKey: captureMACMapKey(key.ip, key.vlanID, key.vlanKnown),
			key:     key, entry: entry,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].sortKey < rows[j].sortKey })
	var b strings.Builder
	for _, row := range rows {
		if !row.key.ip.IsValid() {
			continue
		}
		b.WriteString(row.key.ip.String())
		b.WriteByte('\t')
		b.WriteString(captureMACString(row.entry.macBytes))
		if row.key.vlanKnown {
			b.WriteByte('\t')
			b.WriteString(strconv.Itoa(int(row.key.vlanID)))
		}
		b.WriteByte('\n')
	}
	if err := atomicWrite(t.path, []byte(b.String()), 0600); err != nil {
		return err
	}
	t.dirty = false
	return nil
}

func runNativeCaptureGeneration(parent context.Context, cfg captureConfig, fingerprint string, memoryGuard *MemoryGuard, generation int64, metadataStore *CaptureMetadataStore) (reason string, status int) {
	capture, err := openNativePacketCapture(cfg.DNSIfaces, cfg.Apps && cfg.DPIAllPorts)
	if err != nil {
		log.Printf("trafficchartd capture: open native packet sockets: %v", err)
		return "packet-open", 1
	}
	// Always release packet sockets, including on an unexpected panic during
	// generation setup before the normal finalizer below has been installed.
	defer capture.Close()

	var dns *dnsObserver
	var dnsTCP *dnsTCPAssembler
	if cfg.DNSNames {
		dnsGroups := strings.FieldsFunc(cfg.AlertGroups, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
		dns = newDNSObserver(cfg.OutDir, cfg.RulesFile, dnsKeepSeconds(cfg.DNSKeepHours), dnsGroups)
		dns.captureGeneration = strconv.FormatInt(generation, 10)
		dnsTCP = newDNSTCPAssembler()
	}

	uci := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	sni := newSNIReader(cfg.OutDir, configuredSNITTL(uci, osEnvLookup))
	sni.captureGeneration = strconv.FormatInt(generation, 10)
	nativeDPI := newNativeDPIReaderForCapture(cfg, generation)
	// When native application DPI is enabled, SNI owns TLS TCP reassembly and
	// exposes the parsed handshake to Native DPI later in the same dispatch.
	// With Apps disabled, SNI keeps its original standalone behavior.
	sni.shareNativeDPI = cfg.Apps && nativeDPI != nil
	// In all-port mode the metadata engine only opens a candidate stream when
	// the TCP payload begins with a TLS handshake record; parsed handshakes
	// still have to pass the strict ClientHello/ServerHello validators.
	sni.allTCPUDP = cfg.Apps && cfg.DPIAllPorts
	if nativeDPI != nil {
		// nDPI's QUIC recognition consumes an authenticated Initial/ClientHello.
		// Reuse the TLS metadata engine's validated QUIC parser rather than
		// duplicating Initial cryptography or trusting UDP ports alone.
		nativeDPI.quicMetadata = sni
	}
	if nativeDPI != nil && nativeDPI.protocolPolicyErr != "" {
		log.Printf("trafficchartd capture: invalid native DPI protocol policy; all native protocol labels disabled: %s", nativeDPI.protocolPolicyErr)
	}
	if nativeDPI != nil && nativeDPI.detectionBudgetErr != "" {
		log.Printf("trafficchartd capture: invalid native DPI detection packet budget; all native protocol labels disabled: %s", nativeDPI.detectionBudgetErr)
	}
	if err := sni.load(time.Now()); err != nil {
		log.Printf("trafficchartd capture: load SNI map: %v", err)
	}

	ipFragments := newIPFragmentReassembler()
	captureMACs := newCaptureMACTracker(cfg.OutDir)
	captureVLANs := newNativeVLANTracker(cfg.OutDir, strconv.FormatInt(generation, 10))
	localAddresses := make(map[string]struct{})
	for _, address := range captureInterfaceAddresses(cfg, cfg.DNSIfaces) {
		localAddresses[address] = struct{}{}
	}
	proxyPorts := make(map[uint16]struct{})
	for _, raw := range captureProxyPorts(cfg.AttrPorts) {
		if n, err := strconv.ParseUint(raw, 10, 16); err == nil {
			proxyPorts[uint16(n)] = struct{}{}
		}
	}

	// Netify's DPI engines are independent consumers of each decoded packet.
	// The protocol classifier and TLS metadata extractor are both registered
	// even when application labels are disabled, because SNI/JA3/JA4 maps are
	// consumed by separate aggregation paths.
	dpiEngines := newDPIEngineRegistry()
	if nativeDPI != nil {
		if err := dpiEngines.Register(nativeDPI); err != nil {
			log.Printf("trafficchartd capture: register native DPI engine: %v", err)
		}
	}
	if err := dpiEngines.Register(newSNIMetadataEngine(sni, localAddresses, proxyPorts)); err != nil {
		log.Printf("trafficchartd capture: register TLS metadata engine: %v", err)
	}

	reason, status = "shutdown", 0
	defer func() {
		if recovered := recover(); recovered != nil {
			// A panic in packet decoding/DPI ends this generation, not the whole
			// backend. Close sockets and publish the final bounded state before
			// the outer supervisor starts a fresh generation.
			log.Printf("trafficchartd capture: generation panic: %v\n%s", recovered, debug.Stack())
			reason, status = "generation-panic", 1
		}
		capture.Close()
		finalNow := time.Now()
		if dns != nil {
			if err := dns.flush(finalNow.Unix(), true); err != nil {
				log.Printf("trafficchartd capture: final DNS map flush: %v", err)
			}
		}
		if err := dpiEngines.Flush(finalNow, true); err != nil {
			log.Printf("trafficchartd capture: final DPI engine flush: %v", err)
		}
		if err := captureMACs.flush(finalNow, true); err != nil {
			log.Printf("trafficchartd capture: final capture MAC map flush: %v", err)
		}
		if err := captureVLANs.flush(finalNow, true); err != nil {
			log.Printf("trafficchartd capture: final VLAN map flush: %v", err)
		}
		metadataStore.publishFrom(finalNow, dns, sni, nativeDPI, captureVLANs, captureMACs)
	}()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	nextFingerprintCheck := time.Now().Add(captureFingerprintCheckInterval)
	installedDynamicUDPPorts := []uint16(nil)
	lastDynamicFilterError := ""
	refreshDynamicUDPFilter := func(now time.Time) {
		if dpiEngines == nil {
			return
		}
		wanted := dpiEngines.DynamicUDPPorts(now)
		if equalUDPPorts(installedDynamicUDPPorts, wanted) {
			return
		}
		if err := capture.UpdateDynamicUDPPorts(wanted); err != nil {
			if err.Error() != lastDynamicFilterError {
				log.Printf("trafficchartd capture: update dynamic TFTP UDP filter: %v", err)
				lastDynamicFilterError = err.Error()
			}
			return
		}
		installedDynamicUDPPorts = append(installedDynamicUDPPorts[:0], wanted...)
		lastDynamicFilterError = ""
	}
	running := true
	for running {
		select {
		case <-parent.Done():
			reason, status, running = "shutdown", 0, false
		case packet := <-capture.Packets():
			if capture.identityInvalidated.Load() {
				releaseNativePacketBuffer(packet.data)
				reason, status, running = "interface-identity-change", 0, false
				continue
			}
			// The receive buffer remains owned by this synchronous processing path
			// and is returned on every normal exit. Downstream stream/reassembly
			// state copies any bytes it needs to retain beyond this packet.
			// The legacy trafficchart-sni parser rejects IP fragments before
			// transport parsing (including IPv6 atomic Fragment headers). DNS
			// keeps the native reassembly path, but reassembled packets must not
			// become new SNI observations.
			// The caller below applies the legacy fragment/filter rules only to
			// TCP SNI. Reassembled UDP QUIC Initial packets have their own bounds.
			allowSNI := true
			decoded, ok := ipFragments.processVLAN(packet.iface, packet.data, packet.at, packet.vlanID, packet.vlanKnown)
			if !ok {
				releaseNativePacketBuffer(packet.data)
				continue
			}
			// Netify Agent dissects GTPv1-U before handing the packet to its
			// flow/DPI path. Preserve the outer tunnel tuple as metadata while
			// presenting a G-PDU's inner IP datagram as the packet being observed.
			enginePacket, engineRaw := decoded, packet.data
			if inner, innerRaw, recognized, valid := decapsulateGTPv1(decoded); recognized {
				if !valid {
					releaseNativePacketBuffer(packet.data)
					continue
				}
				enginePacket = inner
				if len(innerRaw) != 0 {
					engineRaw = innerRaw
				}
			}
			// Decode a DNS/UDP message once for all consumers. The typed result is
			// immutable for this packet and is reused by Native DPI protocol parsing
			// and the DNS-to-host observer below.
			if enginePacket.protocol == ipProtoUDP && (enginePacket.srcPort == 53 || enginePacket.dstPort == 53) {
				enginePacket.dnsDecodeDone = true
				if dnsResult, dnsErr := decodeDNSMessage(enginePacket.payload); dnsErr == nil {
					enginePacket.dnsDecoded = &dnsResult
					enginePacket.dnsDecodeValid = true
				}
			}
			// The Ethernet source MAC belongs to the captured outer packet. For
			// GTP-U, do not associate that tunnel-endpoint MAC with an inner
			// subscriber IP address after decapsulation.
			captureMACs.observe(decoded, packet.srcMAC, packet.hasSrcMAC, packet.at)
			captureVLANs.observe(enginePacket, packet.at)
			enginePacket.vlanAmbiguous = captureVLANs.ambiguous(enginePacket, packet.at)
			// GTP tunnel identity must be resolved before DNS/TCP reassembly and
			// the SNI metadata engine see the inner tuple. A collision is retained
			// by the GTP tracker for its full idle window and suppresses all
			// tuple-only consumers, not only gtp.map publication.
			if !enginePacket.vlanAmbiguous && enginePacket.gtp != nil {
				nativeDPI.observeGTPFlow(&enginePacket, packet.at)
			}
			// DNS/TCP reassembly is stateful and must see the final VLAN and GTP
			// tunnel identity. Running it before either ambiguity check allowed a
			// packet already known to be ambiguous to enter a tuple-only TCP stream
			// and then the DNS map.
			// Attach the completed messages before DPI dispatch so both consumers
			// share the exact same reassembled frames and VLAN scope.
			if dns != nil && dnsTCP != nil && enginePacket.protocol == ipProtoTCP &&
				(enginePacket.srcPort == 53 || enginePacket.dstPort == 53) {
				enginePacket.dnsTCPDecodeDone = true
				enginePacket.dnsTCPMessages = dnsTCP.pushDecoded(enginePacket, packet.at)
			}
			dpiEngines.ProcessPacket(enginePacket, engineRaw, packet.at)
			// Only a TFTP session creation or server-TID negotiation changes the
			// dynamic UDP port set. Avoid rebuilding/sorting it at packet rate;
			// the DPI reader marks membership changes and the one-second tick
			// continues to remove expired sessions.
			if nativeDPI != nil && nativeDPI.takeDynamicUDPPortsChanged() {
				refreshDynamicUDPFilter(packet.at)
			}
			// DNS is an independent observer, not a DPI engine. TLS/SNI/QUIC
			// metadata is now consumed by the registered metadata engine above.
			processNativeCapturePacket(dns, nil, dnsTCP, enginePacket, packet.at, localAddresses, proxyPorts, allowSNI)
			releaseNativePacketBuffer(packet.data)
		case readErr := <-capture.Errors():
			log.Printf("trafficchartd capture: packet socket stopped: %v", readErr)
			reason, status, running = "packet-read", 1, false
		case now := <-ticker.C:
			if dns != nil {
				dns.refreshRules(now.Unix())
				if err := dns.flush(now.Unix(), false); err != nil {
					log.Printf("trafficchartd capture: flush DNS map: %v", err)
				}
			}
			if dnsTCP != nil {
				dnsTCP.clean(now)
			}
			if err := dpiEngines.Flush(now, false); err != nil {
				log.Printf("trafficchartd capture: flush DPI engines: %v", err)
			}
			if err := captureMACs.flush(now, false); err != nil {
				log.Printf("trafficchartd capture: flush capture MAC map: %v", err)
			}
			if err := captureVLANs.flush(now, false); err != nil {
				log.Printf("trafficchartd capture: flush VLAN map: %v", err)
			}
			metadataStore.publishFrom(now, dns, sni, nativeDPI, captureVLANs, captureMACs)
			// Expired TFTP sessions release their ephemeral filter ports.
			refreshDynamicUDPFilter(now)
			ipFragments.clean(now)
			// In integrated mode the parent daemon owns the single process-wide
			// memory guard. A nil guard here is intentional; never dereference it
			// or create a second capture-only RSS baseline for the same process.
			if memoryGuard != nil {
				if restart, rss, baseline := memoryGuard.ShouldRestart(os.Getpid(), now); restart {
					log.Printf("trafficchartd capture: RSS grew from %d kB to %d kB (limit %d kB above baseline); exiting for procd restart", baseline, rss, memoryGuard.LimitKB)
					reason, status, running = "memory-limit", 75, false
					continue
				}
			}
			// captureStateFingerprint reads routes and interface addresses via
			// NETLINK_ROUTE. Running it on every one-second housekeeping tick
			// generated repeated netlink dumps and allocations even though link
			// topology rarely changes. Poll at a bounded interval instead.
			if !now.Before(nextFingerprintCheck) {
				nextFingerprintCheck = now.Add(captureFingerprintCheckInterval)
				if current := captureStateFingerprint(cfg); current != fingerprint {
					reason, status, running = "interface-state-change", 0, false
				}
			}
		}
	}
	return reason, status
}

// processNativeCapturedPacket applies the tcpdump FILTER_FULL policy from
// trafficchart-capture before handing a TCP flow to the SNI reader. DNS remains
// independent: both source and destination port 53 are always processed. The
// shell filter is intentionally asymmetric for TLS (destination ports only)
// and admits a packet when its TLS record starts with 16 03 or its IP length
// falls within the legacy 600-byte window.
func processNativeCapturedPacket(dns *dnsObserver, sni *sniReader, dnsTCP *dnsTCPAssembler, raw []byte, packet networkPacket, at time.Time, localAddresses map[string]struct{}, proxyPorts map[uint16]struct{}, allowSNI bool) {
	if allowSNI && packet.protocol == ipProtoTCP {
		allowSNI = !legacySNIRejectsIPFragment(raw) && legacyCaptureFullSNIFilterMatch(raw, packet)
		if !allowSNI && sni != nil && sni.hasTLSClientFlowForServerPacketAt(packet, at) {
			allowSNI = !legacySNIRejectsIPFragment(raw) && legacyCaptureFullSNIResponseFilterMatch(raw, packet)
		}
	}
	processNativeCapturePacket(dns, sni, dnsTCP, packet, at, localAddresses, proxyPorts, allowSNI)
}

// legacyCaptureFullSNIFilterMatch reproduces FILTER_FULL in
// trafficchart-capture byte-for-byte at the packet-field level. The original
// expressions are:
//
//	IPv4: TLS record at IHL + TCP data offset, or
//	      ip.total_length > tcp_header_length && <= tcp_header_length + 600
//	IPv6: TLS record at 40 + (ip6[52] data offset), or
//	      ip6.payload_length > data_offset && <= data_offset + 600
//
// In particular, the IPv6 expression uses fixed offsets even when extension
// headers are present; don't replace it with a more sensible transport offset.
func legacyCaptureFullSNIFilterMatch(raw []byte, packet networkPacket) bool {
	return legacyCaptureFullSNIPortFilterMatch(raw, packet, packet.dstPort)
}

// The response-side filter is a new bounded JA3S observation path. Unlike the
// legacy client-side SNI rule, it accepts source TLS ports only after a matching
// ClientHello tuple has already been learned.
func legacyCaptureFullSNIResponseFilterMatch(raw []byte, packet networkPacket) bool {
	return legacyCaptureFullSNIPortFilterMatch(raw, packet, packet.srcPort)
}

func legacyCaptureFullSNIPortFilterMatch(raw []byte, packet networkPacket, tlsPort uint16) bool {
	if packet.protocol != ipProtoTCP || !captureSNIDestinationPort(tlsPort) || len(raw) == 0 {
		return false
	}
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 20 || raw[9] != ipProtoTCP {
			return false
		}
		ipHeaderLen := int(raw[0]&0x0f) * 4
		if ipHeaderLen < 20 || ipHeaderLen+13 > len(raw) {
			return false
		}
		tcpHeaderLen := int(raw[ipHeaderLen+12]&0xf0) >> 2
		if tcpHeaderLen < 20 {
			return false
		}
		totalLength := int(binary.BigEndian.Uint16(raw[2:4]))
		handshakeOffset := ipHeaderLen + tcpHeaderLen
		handshake := handshakeOffset+1 < len(raw) && raw[handshakeOffset] == 0x16 && raw[handshakeOffset+1] == 0x03
		return handshake || (totalLength > tcpHeaderLen && totalLength <= tcpHeaderLen+600)
	case 6:
		if len(raw) < 54 {
			return false
		}
		// Keep the shell expression's fixed ip6[52] read. With extension
		// headers this byte is not necessarily TCP's data-offset field and can
		// be smaller than 20; tcpdump still evaluates the original arithmetic.
		tcpHeaderLen := int(raw[52]&0xf0) >> 2
		payloadLength := int(binary.BigEndian.Uint16(raw[4:6]))
		handshakeOffset := 40 + tcpHeaderLen
		handshake := handshakeOffset+1 < len(raw) && raw[handshakeOffset] == 0x16 && raw[handshakeOffset+1] == 0x03
		return handshake || (payloadLength > tcpHeaderLen && payloadLength <= tcpHeaderLen+600)
	default:
		return false
	}
}

func captureSNIDestinationPort(port uint16) bool {
	// This is the same 16-port set as captureSNIList, represented as numeric
	// keys for the packet hot path (no per-packet strconv/string scan).
	return tlsServerPorts[port]
}

func processNativeCapturePacket(dns *dnsObserver, sni *sniReader, dnsTCP *dnsTCPAssembler, packet networkPacket, at time.Time, localAddresses map[string]struct{}, proxyPorts map[uint16]struct{}, allowSNI bool) {
	if packet.gtpAmbiguous {
		// The inner tuple has collided across outer GTP tunnels. Keep the GTP
		// tombstone in nativeDPI, but do not let this packet complete DNS or TLS
		// state that may have started in another tunnel.
		if dns != nil {
			dns.invalidateAmbiguousGTPDNSFlow(packet)
			if err := dns.flushOldOnCapturePacket(at.Unix()); err != nil {
				log.Printf("trafficchartd capture: flush retained DNS map after GTP ambiguity: %v", err)
			}
		}
		if dnsTCP != nil && packet.protocol == ipProtoTCP {
			dnsTCP.purgeTupleStreams(packet)
		}
		if sni != nil {
			if packet.protocol == ipProtoTCP {
				sni.resetTCPFlowIncarnation(packet)
			} else if packet.protocol == ipProtoUDP {
				sni.resetAmbiguousUDPFlow(packet)
			}
		}
		return
	}
	if packet.protocol == ipProtoUDP {
		if dns != nil && (packet.srcPort == 53 || packet.dstPort == 53) {
			if packet.dnsDecodeDone {
				if packet.dnsDecodeValid && packet.dnsDecoded != nil {
					dns.processDNSMessageDecodedWithVLAN(packet.src.String(), packet.dst.String(), packet.srcPort, packet.dstPort, "udp", len(packet.payload), *packet.dnsDecoded, packet.vlanID, packet.vlanKnown, packet.vlanAmbiguous, at)
				}
			} else {
				if decoded, err := decodeDNSMessage(packet.payload); err == nil {
					dns.processDNSMessageDecodedWithVLAN(packet.src.String(), packet.dst.String(), packet.srcPort, packet.dstPort, "udp", len(packet.payload), decoded, packet.vlanID, packet.vlanKnown, packet.vlanAmbiguous, at)
				}
			}
			if err := dns.flushOldOnCapturePacket(at.Unix()); err != nil {
				log.Printf("trafficchartd capture: flush retained DNS map: %v", err)
			}
		}
		if sni != nil {
			clientInitial := !isQUICServicePort(packet.srcPort) &&
				(isQUICServicePort(packet.dstPort) || sni.allTCPUDP && isQUICInitialCandidate(packet.payload)) &&
				!shouldSkipSNIProxy(packet.dst.String(), packet.dstPort, localAddresses, proxyPorts)
			serverInitial := sni.hasQUICClientFlowForServerPacketAt(packet, at) &&
				!shouldSkipSNIProxy(packet.src.String(), packet.srcPort, localAddresses, proxyPorts)
			if clientInitial || serverInitial {
				_ = sni.applyInvalidations(at, false)
				sni.processNetworkPacket(packet, at)
			}
		}
		return
	}
	if packet.protocol != ipProtoTCP {
		return
	}
	if dns != nil && dnsTCP != nil && (packet.srcPort == 53 || packet.dstPort == 53) {
		messages := packet.dnsTCPMessages
		if !packet.dnsTCPDecodeDone {
			messages = dnsTCP.pushDecoded(packet, at)
		}
		for _, message := range messages {
			if packet.vlanAmbiguous || message.vlanAmbiguous {
				continue
			}
			dns.processDNSMessageDecodedWithVLAN(packet.src.String(), packet.dst.String(), packet.srcPort, packet.dstPort, "tcp", message.length, message.decoded, message.vlanID, message.vlanKnown, false, at)
		}
		if err := dns.flushOldOnCapturePacket(at.Unix()); err != nil {
			log.Printf("trafficchartd capture: flush retained DNS map: %v", err)
		}
	}
	if !allowSNI || sni == nil {
		return
	}
	if tlsServerPorts[packet.dstPort] {
		if shouldSkipSNIProxy(packet.dst.String(), packet.dstPort, localAddresses, proxyPorts) {
			return
		}
	} else if tlsServerPorts[packet.srcPort] && sni.hasTLSClientFlowForServerPacketAt(packet, at) {
		if shouldSkipSNIProxy(packet.src.String(), packet.srcPort, localAddresses, proxyPorts) {
			return
		}
	} else {
		return
	}
	_ = sni.applyInvalidations(at, false)
	sni.processNetworkPacket(packet, at)
}

func shouldSkipSNIProxy(destination string, port uint16, localAddresses map[string]struct{}, proxyPorts map[uint16]struct{}) bool {
	_, local := localAddresses[destination]
	_, proxy := proxyPorts[port]
	return local && proxy
}

// legacySNIRejectsIPFragment mirrors trafficchart-sni's process_packet()
// guards. IPv4 packets with MF or a non-zero fragment offset are rejected;
// IPv6 packets containing a Fragment extension header are rejected even
// when the header describes an atomic fragment. The DNS observer continues
// to use the separate IP reassembly path.
func legacySNIRejectsIPFragment(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 20 {
			return true
		}
		fragment := uint16(raw[6])<<8 | uint16(raw[7])
		return fragment&0x3fff != 0 // MF bit or non-zero fragment offset.
	case 6:
		if len(raw) < 40 {
			return true
		}
		payloadLen := int(raw[4])<<8 | int(raw[5])
		end := 40 + payloadLen
		if payloadLen == 0 || end > len(raw) {
			return true
		}
		protocol, offset := raw[6], 40
		for extensions := 0; extensions < 8; extensions++ {
			switch protocol {
			case 0, 43, 60, 135: // Hop-by-Hop, Routing, Destination, Mobility.
				if offset+2 > end {
					return true
				}
				next := raw[offset]
				extLen := (int(raw[offset+1]) + 1) * 8
				if extLen < 8 || offset+extLen > end {
					return true
				}
				protocol, offset = next, offset+extLen
			case 51: // Authentication Header.
				if offset+2 > end {
					return true
				}
				next := raw[offset]
				extLen := (int(raw[offset+1]) + 2) * 4
				if extLen < 8 || offset+extLen > end {
					return true
				}
				protocol, offset = next, offset+extLen
			case 44: // Fragment, including atomic Fragment headers.
				return true
			default:
				return false
			}
		}
		return protocol == 44
	default:
		return true
	}
}
