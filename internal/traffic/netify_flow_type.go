package traffic

import "net/netip"

type netifyAddressKind uint8

const (
	netifyAddressError netifyAddressKind = iota
	netifyAddressNone
	netifyAddressLocal
	netifyAddressLocalNet
	netifyAddressReserved
	netifyAddressMulticast
	netifyAddressBroadcast
	netifyAddressOther
)

const (
	netifyOtherUnknown     = "unknown"
	netifyOtherUnsupported = "unsupported"
	netifyOtherLocal       = "local"
	netifyOtherMulticast   = "multicast"
	netifyOtherBroadcast   = "broadcast"
	netifyOtherRemote      = "remote"
	netifyOtherError       = "error"
)

var netifyReservedAddressPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fd00::/8"),
	netip.MustParsePrefix("fe80::/10"),
}

// netifyAddressType follows ndAddrType::Classify() from Netify Agent 4.5.13
// for IP endpoints. Interface/router addresses and configured LAN networks
// take precedence over the built-in reserved, multicast and broadcast ranges.
// Link-layer-only address types are not applicable to conntrack IP tuples.
func (a *Aggregator) netifyAddressType(ip netip.Addr) netifyAddressKind {
	if !ip.IsValid() {
		return netifyAddressError
	}
	if ip.Is4() {
		if ip == netip.IPv4Unspecified() {
			return netifyAddressNone
		}
		if ip == netip.MustParseAddr("255.255.255.255") || ip == netip.MustParseAddr("169.254.255.255") {
			return netifyAddressBroadcast
		}
	}
	if a != nil {
		if a.cfg.RouterIPs[ip] || a.helperRouterIPs[ip] {
			return netifyAddressLocal
		}
		for _, prefix := range a.cfg.LANPrefixes {
			if prefix.IsValid() && prefix.Contains(ip) {
				// ndAddrType stores the interface network as LOCALNET;
				// Classify() changes host addresses inside it to LOCAL.
				if ip == prefix.Masked().Addr() {
					return netifyAddressLocalNet
				}
				return netifyAddressLocal
			}
		}
	}
	if ip.Is6() && !ip.Is4In6() {
		// This reproduces the nDPI-era IPv6 atNONE check in
		// ndAddrType::Classify(): the first 96 bits are zero and the
		// final 32-bit word is non-zero (for example ::1).
		b := ip.As16()
		if b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
			b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
			b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 &&
			(b[12] != 0 || b[13] != 0 || b[14] != 0 || b[15] != 0) {
			return netifyAddressNone
		}
	}
	if ip.IsMulticast() {
		return netifyAddressMulticast
	}
	for _, prefix := range netifyReservedAddressPrefixes {
		if prefix.Contains(ip) {
			return netifyAddressReserved
		}
	}
	return netifyAddressOther
}

// netifyOtherType ports ndFlow::GetLowerMap()'s externally visible
// other_type classification. The result is symmetric in the two endpoints;
// the lower/upper ordering only affects the local/other orientation.
func (a *Aggregator) netifyOtherType(src, dst netip.Addr) string {
	sourceType, destType := a.netifyAddressType(src), a.netifyAddressType(dst)
	if sourceType == netifyAddressError || destType == netifyAddressError {
		return netifyOtherError
	}
	if sourceType == netifyAddressMulticast || destType == netifyAddressMulticast {
		return netifyOtherMulticast
	}
	if sourceType == netifyAddressBroadcast || destType == netifyAddressBroadcast {
		return netifyOtherBroadcast
	}
	isLocal := func(kind netifyAddressKind) bool {
		return kind == netifyAddressLocal || kind == netifyAddressLocalNet
	}
	if isLocal(sourceType) && isLocal(destType) {
		return netifyOtherLocal
	}
	if (sourceType == netifyAddressLocalNet && destType == netifyAddressReserved) ||
		(destType == netifyAddressLocalNet && sourceType == netifyAddressReserved) {
		return netifyOtherLocal
	}
	if (sourceType == netifyAddressLocal && destType == netifyAddressReserved) ||
		(destType == netifyAddressLocal && sourceType == netifyAddressReserved) {
		return netifyOtherRemote
	}
	if sourceType == netifyAddressReserved && destType == netifyAddressReserved {
		// Netify's GetLowerMap() special-cases reserved/reserved IPv4 but
		// leaves the IPv6 equivalent without a resolved lower map.
		if src.Is4() && dst.Is4() {
			return netifyOtherLocal
		}
		return netifyOtherUnknown
	}
	if sourceType == netifyAddressOther || destType == netifyAddressOther {
		return netifyOtherRemote
	}
	return netifyOtherUnknown
}

// netifyFlowOrigin maps the conntrack original direction to the local/other
// origin used by ndFlowParser. Conntrack's original tuple starts with the
// packet initiator; when the address classifier cannot determine one local
// side, the Agent's lower_map/origin pair is likewise unresolved.
func (a *Aggregator) netifyFlowOrigin(src, dst netip.Addr) string {
	sourceType, destType := a.netifyAddressType(src), a.netifyAddressType(dst)
	isLocal := func(kind netifyAddressKind) bool {
		return kind == netifyAddressLocal || kind == netifyAddressLocalNet
	}
	sourceLocal, destLocal := isLocal(sourceType), isLocal(destType)
	if sourceLocal == destLocal {
		if sourceType == netifyAddressReserved && destType == netifyAddressOther {
			return "local"
		}
		if sourceType == netifyAddressOther && destType == netifyAddressReserved {
			return "other"
		}
		return "unknown"
	}
	if sourceLocal {
		return "local"
	}
	return "other"
}

// netifyFlowIPNAT mirrors ndConntrackThread::UpdateFlow(): compare the
// original source/destination sockaddr values to the reversed reply tuple.
// Address and transport-port changes both mark the flow as NATed.
func (a *Aggregator) netifyFlowIPNAT(flow Flow) bool {
	if !flow.Src.IsValid() || !flow.Dst.IsValid() ||
		!flow.ReplySrc.IsValid() || !flow.ReplyDst.IsValid() {
		return false
	}
	sourceType, destType := a.netifyAddressType(flow.Src), a.netifyAddressType(flow.Dst)
	if !((sourceType == netifyAddressLocal && destType == netifyAddressOther) ||
		(sourceType == netifyAddressOther && destType == netifyAddressLocal)) {
		return false
	}
	return flow.Src != flow.ReplyDst || flow.Dst != flow.ReplySrc ||
		flow.SrcPort != flow.ReplyDPort || flow.DstPort != flow.ReplySPort
}

// netifyGTPMetadata converts the tunnel tuple held in GTPMAP into Netify's
// nested flow representation. It mirrors ndFlow::GetLowerMap() for the outer
// endpoints and the encoder's GTP-specific OTHER_TYPE mapping.
func (a *Aggregator) netifyGTPMetadata(entry nativeGTPMapEntry, flow Flow) *NetifyFlowGTP {
	if !entry.LowerIP.IsValid() || !entry.UpperIP.IsValid() {
		return nil
	}
	// ndFlow::Encode() reuses the already-selected local_ip/other_ip key names
	// from the *inner* flow when serializing gtp.lower_addr/upper_addr. The
	// capture code sorts these outer addresses independently, but it does not
	// populate gtp.lower_type/upper_type before UpdateLowerMaps(); consequently
	// GTP other_type is the encoder's default "unsupported" value.
	innerLower, innerUpper := flow.Src, flow.Dst
	if innerLower.Compare(innerUpper) > 0 || (innerLower == innerUpper && flow.SrcPort > flow.DstPort) {
		innerLower, innerUpper = innerUpper, innerLower
	}
	innerIPVersion := uint8(4)
	if innerLower.Is6() && !innerLower.Is4In6() {
		innerIPVersion = 6
	}
	lowerIsLocal, _ := a.netifyGTPLowerMap(innerLower, innerUpper, innerIPVersion)
	localIP, otherIP := entry.LowerIP, entry.UpperIP
	localTEID, otherTEID := entry.LowerTEID, entry.UpperTEID
	if !lowerIsLocal {
		localIP, otherIP = otherIP, localIP
		localTEID, otherTEID = otherTEID, localTEID
	}
	// ndFlow::Encode() serializes the GTP outer addresses before the capture
	// path has assigned its UDP ports; those two fields are therefore zero.
	return &NetifyFlowGTP{
		Version: entry.Version, IPVersion: entry.OuterIPVersion,
		LocalIP: localIP.String(), OtherIP: otherIP.String(),
		LocalPort: 0, OtherPort: 0, LocalTEID: localTEID, OtherTEID: otherTEID,
		OtherType: "unsupported",
	}
}

// netifyGTPLowerMap is the IP-only part of ndFlow::GetLowerMap() for an
// encapsulating tunnel. The bool is true for LOWER_LOCAL and false for
// LOWER_OTHER. An unresolved Agent lower-map uses the default local/other
// output field names and serializes its GTP other_type as unsupported.
func (a *Aggregator) netifyGTPLowerMap(lower, upper netip.Addr, flowIPVersion uint8) (bool, string) {
	lt, ut := a.netifyAddressType(lower), a.netifyAddressType(upper)
	isLocal := func(kind netifyAddressKind) bool {
		return kind == netifyAddressLocal || kind == netifyAddressLocalNet
	}
	switch {
	case lt == netifyAddressError || ut == netifyAddressError:
		return true, "error"
	case isLocal(lt) && isLocal(ut):
		return true, "local"
	case lt == netifyAddressMulticast || lt == netifyAddressBroadcast:
		return false, "unsupported"
	case ut == netifyAddressMulticast || ut == netifyAddressBroadcast:
		return true, "unsupported"
	case lt == netifyAddressReserved && ut == netifyAddressLocalNet:
		return false, "local"
	case lt == netifyAddressLocalNet && ut == netifyAddressReserved:
		return true, "local"
	case lt == netifyAddressReserved && ut == netifyAddressReserved && flowIPVersion != 6:
		return true, "local"
	case lt == netifyAddressReserved && ut == netifyAddressLocal:
		return false, "remote"
	case lt == netifyAddressLocal && ut == netifyAddressReserved:
		return true, "remote"
	case lt == netifyAddressLocalNet && ut == netifyAddressLocalNet:
		return true, "local"
	case lt == netifyAddressOther:
		return false, "remote"
	case ut == netifyAddressOther:
		return true, "remote"
	default:
		return true, "unsupported"
	}
}
