package traffic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const (
	gtpUDPPortV1 = 2152
	gtpV1Version = 1
	gtpV1GPDU    = 0xff
)

const (
	nativeGTPMapFile = "gtp.map"
)

// nativeGTPMapEntry is the Agent-compatible tunnel metadata carried beside
// the inner flow tuple. GTP-U outer UDP ports intentionally are not exported:
// Netify Agent snapshots the outer addresses before its UDP parser writes the
// ports, so its serialized GTP local_port/other_port values are zero.
type nativeGTPMapEntry struct {
	Version        uint8
	OuterIPVersion uint8
	LowerIP        netip.Addr
	UpperIP        netip.Addr
	LowerTEID      uint32
	UpperTEID      uint32
	ExpiryUnix     int64
}

type nativeDPIGTPFlowState struct {
	meta            nativeGTPMapEntry
	firstSource     netip.Addr
	firstSourcePort uint16
	originLower     bool
	lastSeen        time.Time
	packets         uint32
	ambiguous       bool
	lowerTEIDSeen   bool
	upperTEIDSeen   bool
	tcpSYNSSeen     [2]bool
	tcpSYNSeq       [2]uint32
}

// decapsulateGTPv1 mirrors Netify Agent 4.5.13's _ND_DISSECT_GTP path. It
// returns the outer packet unchanged for GTPv1 control messages, and returns
// the parsed inner IP packet for G-PDUs. GTPv2 and unrelated UDP packets are
// deliberately left to the ordinary packet path.
//
// For G-PDUs, innerRaw is the IP datagram slice that produced inner. Keeping
// this alongside the decoded packet lets downstream packet engines apply the
// same packet-level parsers and wire-length guards to the inner packet.
func decapsulateGTPv1(outer networkPacket) (inner networkPacket, innerRaw []byte, recognized bool, ok bool) {
	if outer.protocol != ipProtoUDP || (outer.srcPort != gtpUDPPortV1 && outer.dstPort != gtpUDPPortV1) {
		return outer, nil, false, true
	}
	payload := outer.payload
	if len(payload) < 8 {
		// A UDP/2152 payload too short to contain the mandatory GTP header is
		// still an observable outer UDP packet. Netify's capture path does not
		// discard it merely because the GTP header cannot be decoded.
		return outer, nil, false, true
	}
	flags := payload[0]
	version := (flags >> 5) & 0x07
	if version != gtpV1Version {
		return outer, nil, false, true
	}
	messageLength := int(binary.BigEndian.Uint16(payload[2:4]))
	gtpEnd := 8 + messageLength
	if gtpEnd > len(payload) {
		return outer, nil, false, true
	}
	metadata := &gtpPacketMetadata{
		Version:        version,
		OuterIPVersion: outer.ipVersion,
		OuterSrc:       outer.src,
		OuterDst:       outer.dst,
		OuterSrcPort:   outer.srcPort,
		OuterDstPort:   outer.dstPort,
		TEID:           binary.BigEndian.Uint32(payload[4:8]),
	}
	if metadata.OuterIPVersion != 4 && metadata.OuterIPVersion != 6 {
		if outer.src.Is6() || outer.dst.Is6() {
			metadata.OuterIPVersion = 6
		} else {
			metadata.OuterIPVersion = 4
		}
	}
	if payload[1] != gtpV1GPDU {
		outer.gtp = metadata
		return outer, nil, true, true
	}

	innerOffset := 8
	// E, S, and PN share the four-octet optional part. The final octet is the
	// next-extension-header type; it is followed by a chain only when E is set.
	if flags&0x07 != 0 {
		if gtpEnd-innerOffset < 4 {
			return outer, nil, false, true
		}
		nextExtensionType := payload[innerOffset+3]
		innerOffset += 4
		if flags&0x04 != 0 {
			for nextExtensionType != 0 {
				if innerOffset >= gtpEnd {
					return outer, nil, false, true
				}
				extensionLength := int(payload[innerOffset]) * 4
				if extensionLength < 4 || extensionLength > gtpEnd-innerOffset {
					return outer, nil, false, true
				}
				nextExtensionType = payload[innerOffset+extensionLength-1]
				innerOffset += extensionLength
			}
		}
	}
	if innerOffset >= gtpEnd {
		return outer, nil, false, true
	}
	innerRaw = append([]byte(nil), payload[innerOffset:gtpEnd]...)
	parsed, parsedOK := parseNetworkPacket(innerRaw)
	if !parsedOK {
		return outer, nil, false, true
	}
	parsed.gtp = metadata
	parsed.vlanID, parsed.vlanKnown = outer.vlanID, outer.vlanKnown
	return parsed, innerRaw, true, true
}

// nativeDPIFlowOriginLower ports nd-capture.cpp's first-packet origin choice:
// TCP SYN/SYN-ACK direction takes precedence; otherwise the lower endpoint's
// port is assumed to be the service port, with address order as the tie-break.
func nativeDPIFlowOriginLower(packet networkPacket) bool {
	addressOrder := packet.src.Compare(packet.dst)
	if packet.protocol == ipProtoTCP && packet.tcpFlags&0x02 != 0 {
		// nd-capture.cpp uses the IP-address comparison (not the port-aware
		// lower-side comparison) for SYN/SYN-ACK origin refinement.
		if addressOrder < 0 {
			return packet.tcpFlags&0x10 == 0
		}
		return packet.tcpFlags&0x10 != 0
	}
	// The Agent initializes origin from the IP-only addr_cmp result (equal
	// addresses take ORIGIN_UPPER), then refines it by the sorted endpoint
	// ports for TCP/SCTP/UDP/UDPLITE. Equal ports retain the initial origin.
	originLower := addressOrder < 0
	if packet.protocol == ipProtoTCP || packet.protocol == ipProtoUDP || packet.protocol == ipProtoUDPLite || packet.protocol == ipProtoSCTP {
		var lowerPort, upperPort uint16
		switch {
		case addressOrder < 0:
			lowerPort, upperPort = packet.srcPort, packet.dstPort
		case addressOrder > 0:
			lowerPort, upperPort = packet.dstPort, packet.srcPort
		default:
			lowerPort, upperPort = packet.srcPort, packet.dstPort
			if lowerPort > upperPort {
				lowerPort, upperPort = upperPort, lowerPort
			}
		}
		if lowerPort < upperPort {
			originLower = false
		} else if lowerPort > upperPort {
			originLower = true
		}
	}
	return originLower
}

func nativeDPIIPDirection(packet networkPacket) int {
	if cmp := packet.src.Compare(packet.dst); cmp < 0 {
		return -1
	} else if cmp > 0 {
		return 1
	}
	// The Agent's capture path compares IP addresses only. Equal-address
	// packets therefore retain direction zero even when their ports differ.
	return 0
}

// nativeGTPPacketMatchesTunnelState reports whether a TCP SYN still belongs
// to the tunnel already associated with this inner tuple. It is intentionally
// stricter than tuple equality: both outer endpoints and the TEID for this
// packet direction must match before a changed SYN sequence can reset state.
func nativeGTPPacketMatchesTunnelState(packet networkPacket, state *nativeDPIGTPFlowState) bool {
	if state == nil || packet.gtp == nil {
		return false
	}
	outerLower, outerUpper := packet.gtp.OuterSrc, packet.gtp.OuterDst
	if outerLower.Compare(outerUpper) >= 0 {
		outerLower, outerUpper = outerUpper, outerLower
	}
	if state.meta.Version != packet.gtp.Version ||
		state.meta.OuterIPVersion != packet.gtp.OuterIPVersion ||
		state.meta.LowerIP != outerLower || state.meta.UpperIP != outerUpper {
		return false
	}

	sameOriginDirection := packet.src == state.firstSource && packet.srcPort == state.firstSourcePort
	sourceIsLower := sameOriginDirection == state.originLower
	if sourceIsLower {
		return state.lowerTEIDSeen && state.meta.LowerTEID == packet.gtp.TEID
	}
	return state.upperTEIDSeen && state.meta.UpperTEID == packet.gtp.TEID
}

func (r *nativeDPIReader) updateGTPFlow(packet networkPacket, now time.Time) {
	if r == nil || packet.gtp == nil || !packet.src.IsValid() || !packet.dst.IsValid() {
		return
	}
	flowKey := nativeDPIDetectionFlowKey(packet)
	if flowKey == (nativeDPIFlowKey{}) {
		return
	}
	if r.gtpFlows == nil {
		r.gtpFlows = make(map[nativeDPIFlowKey]*nativeDPIGTPFlowState)
	}
	state := r.gtpFlows[flowKey]
	// A tuple reused after the GTP observation window is a new candidate flow,
	// not a continuation of an old or ambiguous tunnel association.
	if state != nil && now.Sub(state.lastSeen) > nativeDPIStateTTL {
		delete(r.gtpFlows, flowKey)
		r.gtpDirty = true
		state = nil
	}
	if state != nil && !state.ambiguous && packet.protocol == ipProtoTCP && packet.tcpFlags&0x02 != 0 {
		direction := nativeDPITCPDirection(packet)
		noSYNObserved := !state.tcpSYNSSeen[0] && !state.tcpSYNSSeen[1]
		newIncarnation := state.tcpSYNSSeen[direction] && state.tcpSYNSeq[direction] != packet.seq
		newIncarnation = newIncarnation || (state.packets > 0 && noSYNObserved)
		// A changed TCP SYN sequence only proves tuple reuse inside the same
		// GTP tunnel. A different outer tunnel or TEID is an identity collision,
		// not a new incarnation; let the ambiguity check below retain the
		// tombstone instead of replacing it with the most recently seen tunnel.
		if newIncarnation && nativeGTPPacketMatchesTunnelState(packet, state) {
			delete(r.gtpFlows, flowKey)
			r.gtpDirty = true
			state = nil
		}
	}
	if state == nil {
		// Reclaim expired entries before enforcing the bound. Never evict a
		// still-live tunnel identity to make room: forgetting one silently
		// turns a later packet from a colliding outer tunnel into an apparently
		// new, unambiguous flow. When every slot is active, leave the new tuple
		// untracked; observeGTPFlow/processPacket fail closed for that packet.
		for key, candidate := range r.gtpFlows {
			if candidate == nil || now.Sub(candidate.lastSeen) > nativeDPIStateTTL {
				delete(r.gtpFlows, key)
				r.gtpDirty = true
			}
		}
		if len(r.gtpFlows) >= nativeDPIMaxFlowStates {
			return
		}
		outerLower, outerUpper := packet.gtp.OuterSrc, packet.gtp.OuterDst
		if outerLower.Compare(outerUpper) >= 0 {
			outerLower, outerUpper = outerUpper, outerLower
		}
		state = &nativeDPIGTPFlowState{
			meta: nativeGTPMapEntry{
				Version: packet.gtp.Version, OuterIPVersion: packet.gtp.OuterIPVersion,
				LowerIP: outerLower, UpperIP: outerUpper,
			},
			firstSource: packet.src, firstSourcePort: packet.srcPort,
			originLower: nativeDPIFlowOriginLower(packet), lastSeen: now,
		}
		if state.originLower {
			state.meta.LowerTEID = packet.gtp.TEID
			state.lowerTEIDSeen = true
		} else {
			state.meta.UpperTEID = packet.gtp.TEID
			state.upperTEIDSeen = true
		}
		r.gtpFlows[flowKey] = state
		r.gtpDirty = true
	} else if !state.ambiguous {
		outerLower, outerUpper := packet.gtp.OuterSrc, packet.gtp.OuterDst
		if outerLower.Compare(outerUpper) >= 0 {
			outerLower, outerUpper = outerUpper, outerLower
		}
		// The sidecar is keyed by the inner tuple only. A second outer tunnel
		// using that tuple cannot safely inherit the first tunnel's endpoints.
		if state.meta.Version != packet.gtp.Version ||
			state.meta.OuterIPVersion != packet.gtp.OuterIPVersion ||
			state.meta.LowerIP != outerLower || state.meta.UpperIP != outerUpper {
			state.ambiguous = true
			r.gtpDirty = true
		} else {
			// Match the exact source endpoint of the first observation. Comparing
			// only IP direction would collapse both directions when src==dst.
			sameOriginDirection := packet.src == state.firstSource && packet.srcPort == state.firstSourcePort
			sourceIsLower := sameOriginDirection == state.originLower
			if sourceIsLower {
				if state.lowerTEIDSeen && state.meta.LowerTEID != packet.gtp.TEID {
					state.ambiguous = true
					r.gtpDirty = true
				} else if !state.lowerTEIDSeen {
					state.meta.LowerTEID = packet.gtp.TEID
					state.lowerTEIDSeen = true
					r.gtpDirty = true
				}
			} else {
				if state.upperTEIDSeen && state.meta.UpperTEID != packet.gtp.TEID {
					state.ambiguous = true
					r.gtpDirty = true
				} else if !state.upperTEIDSeen {
					state.meta.UpperTEID = packet.gtp.TEID
					state.upperTEIDSeen = true
					r.gtpDirty = true
				}
			}
		}
	}
	// Keep an ambiguous state resident until the inner flow has been idle for
	// the full observation TTL. Otherwise a single tunnel's next packet could
	// incorrectly make an overlapping inner tuple look unambiguous again.
	state.lastSeen = now
	state.packets++
	if packet.protocol == ipProtoTCP && packet.tcpFlags&0x02 != 0 {
		direction := nativeDPITCPDirection(packet)
		state.tcpSYNSSeen[direction] = true
		state.tcpSYNSeq[direction] = packet.seq
	}
	if expiry := now.Add(nativeDPIStateTTL).Unix(); state.meta.ExpiryUnix != expiry {
		state.meta.ExpiryUnix = expiry
		r.gtpDirty = true
	}
}

// observeGTPFlow publishes tunnel identity to the capture packet before any
// tuple-keyed consumer runs. GTP metadata is keyed by the inner transport
// tuple; once two outer tunnels collide on that tuple, DNS/TCP and TLS state
// must be suppressed just like VLAN-ambiguous state. The flag also prevents
// Native DPI from counting the same GTP packet a second time during registry
// dispatch.
func (r *nativeDPIReader) observeGTPFlow(packet *networkPacket, now time.Time) {
	if r == nil || packet == nil || packet.gtp == nil {
		return
	}
	r.updateGTPFlow(*packet, now)
	packet.gtpFlowObserved = true
	flowKey := nativeDPIDetectionFlowKey(*packet)
	if flowKey == (nativeDPIFlowKey{}) {
		return
	}
	state := r.gtpFlows[flowKey]
	if state == nil || state.ambiguous {
		// A nil state after update means the bounded tracker is saturated and
		// deliberately refused to forget a live identity. Untracked GTP tuples
		// cannot safely enter any tuple-keyed DNS/TCP/DPI consumer.
		packet.gtpAmbiguous = true
	}
}

func (r *nativeDPIReader) writeGTPMap(now time.Time, force bool) error {
	if r == nil || r.gtpPath == "" || r.outDir == "" || (!r.gtpDirty && !force) {
		return nil
	}
	rows := make(map[string]nativeGTPMapEntry, len(r.gtpFlows)*2)
	for flowKey, state := range r.gtpFlows {
		if state == nil || now.Sub(state.lastSeen) > nativeDPIStateTTL {
			delete(r.gtpFlows, flowKey)
			continue
		}
		if state.ambiguous || state.meta.Version == 0 || !state.meta.LowerIP.IsValid() || !state.meta.UpperIP.IsValid() {
			continue
		}
		state.meta.ExpiryUnix = state.lastSeen.Add(nativeDPIStateTTL).Unix()
		proto := protocolName(flowKey.protocol)
		if !validNativeGTPProtocol(proto) {
			continue
		}
		// The in-memory key already owns the canonical endpoints. Render
		// conntrack tuple strings only during map publication, never per packet.
		leftAddr, rightAddr := flowKey.leftAddr.String(), flowKey.rightAddr.String()
		forward := tupleKey(proto, leftAddr, rightAddr, int(flowKey.leftPort), int(flowKey.rightPort))
		reverse := tupleKey(proto, rightAddr, leftAddr, int(flowKey.rightPort), int(flowKey.leftPort))
		if forward != "" {
			rows[forward] = state.meta
		}
		if reverse != "" {
			rows[reverse] = state.meta
		}
	}
	keys := make([]string, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var data strings.Builder
	for _, key := range keys {
		entry := rows[key]
		fmt.Fprintf(&data, "%s\t%d\t%d\t%s\t%s\t%d\t%d\t%d\n",
			key, entry.Version, entry.OuterIPVersion, entry.LowerIP, entry.UpperIP,
			entry.LowerTEID, entry.UpperTEID, entry.ExpiryUnix)
	}
	if err := atomicWrite(r.gtpPath, []byte(data.String()), 0600); err != nil {
		r.gtpDirty = true
		return err
	}
	r.gtpSequence++
	version := fmt.Sprintf("%s.%d\n", r.captureGeneration, r.gtpSequence)
	if err := atomicWrite(r.gtpPath+".ver", []byte(version), 0600); err != nil {
		r.gtpDirty = true
		return err
	}
	r.gtpDirty = false
	return nil
}

func validNativeGTPProtocol(proto string) bool {
	switch proto {
	case "tcp", "udp", "udplite", "icmp", "igmp", "ipip", "egp", "gre", "esp", "ah", "icmpv6", "ospf", "pim", "vrrp", "pgm", "sctp":
		return true
	default:
		return false
	}
}
