package traffic

import (
	"log"
	"time"
)

// sniMetadataEngine ports the Netify TLS metadata side of DPI independently
// from application-protocol classification. It observes validated TCP TLS
// handshakes and QUIC Initial packets, while nativeDPIReader classifies the
// application protocol. Both engines may consume the same packet.
type sniMetadataEngine struct {
	reader         *sniReader
	localAddresses map[string]struct{}
	proxyPorts     map[uint16]struct{}
}

func newSNIMetadataEngine(reader *sniReader, localAddresses map[string]struct{}, proxyPorts map[uint16]struct{}) *sniMetadataEngine {
	return &sniMetadataEngine{
		reader: reader, localAddresses: localAddresses, proxyPorts: proxyPorts,
	}
}

func (e *sniMetadataEngine) Name() string { return "netify-tls-metadata" }

// The metadata engine runs first so authenticated QUIC Initial ClientHello
// state is available to the protocol classifier during the same packet pass.
func (e *sniMetadataEngine) Priority() int { return 110 }

func (e *sniMetadataEngine) ProcessPacket(packet networkPacket, raw []byte, now time.Time) bool {
	if e == nil || e.reader == nil {
		return false
	}
	if packet.vlanAmbiguous || packet.gtpAmbiguous {
		if packet.protocol == ipProtoTCP {
			e.reader.resetTCPFlowIncarnation(packet)
			delete(e.reader.tcpIncarnations, nativeDPIDetectionFlowKey(packet))
		} else if packet.protocol == ipProtoUDP {
			e.reader.resetAmbiguousUDPFlow(packet)
		}
		return false
	}
	// Observe TCP lifecycle packets before the payload/handshake filters below.
	// SYN packets have no payload, but a changed SYN sequence identifies a new
	// incarnation of a tuple-keyed SNI/TLS cache entry.
	if packet.protocol == ipProtoTCP {
		e.reader.observeTCPIncarnation(packet, now)
	}
	if packet.protocol == ipProtoUDP {
		// Empty UDP datagrams cannot contain a QUIC Initial. Avoid tuple/index
		// lookups for the common empty keepalive/control case.
		if len(packet.payload) == 0 {
			return false
		}
		clientInitialCandidate := !isQUICServicePort(packet.srcPort) &&
			(isQUICServicePort(packet.dstPort) || e.reader.allTCPUDP && isQUICInitialCandidate(packet.payload))
		serverInitialCandidate := e.reader.hasQUICClientFlowForServerPacketAt(packet, now)
		if !clientInitialCandidate && !serverInitialCandidate {
			return false
		}
		_ = e.reader.applyInvalidations(now, false)
		metadataAllowed := false
		if clientInitialCandidate {
			metadataAllowed = !shouldSkipSNIProxy(packet.dst.String(), packet.dstPort, e.localAddresses, e.proxyPorts)
		} else if serverInitialCandidate {
			metadataAllowed = !shouldSkipSNIProxy(packet.src.String(), packet.srcPort, e.localAddresses, e.proxyPorts)
		}
		if metadataAllowed {
			e.reader.processNetworkPacket(packet, now)
			e.flushFirstObservation(now)
		} else {
			// Netify's application DPI still sees proxy/local traffic even when
			// the legacy SNI writer suppresses metadata for that tuple.
			e.reader.processQUICPacketForDPI(packet, now)
		}
		return true
	}
	if packet.protocol != ipProtoTCP || len(packet.payload) == 0 {
		// ACK-only TCP packets cannot carry a ClientHello or ServerHello. In
		// particular, do this before reverse-flow lookups and raw-header parsing
		// for the many ACKs in established HTTPS connections.
		return false
	}
	// Most TCP packets admitted for native application DPI are unrelated to
	// TLS/SNI. Check the service-port tuple before reparsing the raw IP/TCP
	// headers for the legacy tcpdump payload/handshake expression.
	clientCandidate := tlsServerPorts[packet.dstPort] || (e.reader.allTCPUDP && looksLikeTLSRecordPrefix(packet.payload))
	serverCandidate := e.reader.hasTLSClientFlowForServerPacketAt(packet, now)
	if !clientCandidate && !serverCandidate {
		return false
	}
	if legacySNIRejectsIPFragment(raw) {
		return false
	}
	allow := false
	if e.reader.allTCPUDP {
		// The historical capture filter is intentionally restricted to a port
		// list. In all-port mode the TLS record signature is the candidate gate;
		// the SNI reader then performs strict reassembly and TLS parsing.
		allow = !legacySNIRejectsIPFragment(raw) && ((clientCandidate && looksLikeTLSRecordPrefix(packet.payload)) || serverCandidate)
	} else {
		allow = clientCandidate && legacyCaptureFullSNIFilterMatch(raw, packet)
		if !allow && serverCandidate {
			allow = legacyCaptureFullSNIResponseFilterMatch(raw, packet)
		}
	}
	if !allow {
		return false
	}
	if clientCandidate {
		if shouldSkipSNIProxy(packet.dst.String(), packet.dstPort, e.localAddresses, e.proxyPorts) {
			return false
		}
	} else if serverCandidate {
		if shouldSkipSNIProxy(packet.src.String(), packet.srcPort, e.localAddresses, e.proxyPorts) {
			return false
		}
	} else {
		return false
	}
	_ = e.reader.applyInvalidations(now, false)
	e.reader.processNetworkPacket(packet, now)
	e.flushFirstObservation(now)
	return true
}

func (e *sniMetadataEngine) flushFirstObservation(now time.Time) {
	if !e.reader.dirty && !e.reader.tlsFingerprintDirty {
		return
	}
	if !e.reader.lastFlush.IsZero() && now.Sub(e.reader.lastFlush) < 2*time.Second {
		return
	}
	if err := e.reader.flush(now, false); err != nil {
		log.Printf("trafficchartd capture: flush first SNI observation: %v", err)
	}
}

func (e *sniMetadataEngine) DynamicUDPPorts(time.Time) []uint16 { return nil }

func (e *sniMetadataEngine) Flush(now time.Time, force bool) error {
	if e == nil || e.reader == nil {
		return nil
	}
	// The legacy SNI writer refreshes invalidations and expires in-memory state
	// on every capture tick, but writes snapshots at most every two seconds.
	if err := e.reader.applyInvalidations(now, false); err != nil {
		return err
	}
	e.reader.clean(now)
	if !force && !e.reader.dirty && !e.reader.tlsFingerprintDirty {
		return nil
	}
	if !force && !e.reader.lastFlush.IsZero() && now.Sub(e.reader.lastFlush) < 2*time.Second {
		return nil
	}
	if err := e.reader.flush(now, force); err != nil {
		return err
	}
	return nil
}
