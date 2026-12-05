//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
)

const (
	conntrackNetlinkProtocol = 12 // NETLINK_NETFILTER
	nfnetlinkSubsystemCT     = 1  // NFNL_SUBSYS_CTNETLINK
	nlmsgHeaderLen           = 16
	nfgenMsgLen              = 4

	nlmsgNoop    = 1
	nlmsgError   = 2
	nlmsgDone    = 3
	nlmsgOverrun = 4

	ctaTupleOrig = 1
	ctaZone      = 18

	ctaTupleIP    = 1
	ctaTupleProto = 2
	ctaTupleZone  = 3

	ctaIPV4Src = 1
	ctaIPV4Dst = 2
	ctaIPV6Src = 3
	ctaIPV6Dst = 4

	ctaProtoNum       = 1
	ctaProtoSrcPort   = 2
	ctaProtoDstPort   = 3
	ctaProtoICMPID    = 4
	ctaProtoICMPType  = 5
	ctaProtoICMPCode  = 6
	ctaProtoICMPv6ID  = 7
	ctaProtoICMPv6Typ = 8
	ctaProtoICMPv6Cod = 9

	nfProtoIPv4 = 2
	nfProtoIPv6 = 10
)

func parseConntrackNetlinkTuple(data []byte) (Flow, error) {
	flow, _, err := parseConntrackNetlinkTupleWithFamily(data)
	return flow, err
}

func parseConntrackNetlinkTupleWithFamily(data []byte) (Flow, uint8, error) {
	var flow Flow
	tuple, err := parseNetlinkAttrs(data)
	if err != nil {
		return flow, 0, fmt.Errorf("conntrack tuple: %w", err)
	}
	ipData, ok := tuple[ctaTupleIP]
	if !ok {
		return flow, 0, fmt.Errorf("conntrack tuple has no IP attributes")
	}
	ipAttrs, err := parseNetlinkAttrs(ipData)
	if err != nil {
		return flow, 0, fmt.Errorf("conntrack tuple IP: %w", err)
	}
	protoData, ok := tuple[ctaTupleProto]
	if !ok {
		return flow, 0, fmt.Errorf("conntrack tuple has no protocol attributes")
	}
	protoAttrs, err := parseNetlinkAttrs(protoData)
	if err != nil {
		return flow, 0, fmt.Errorf("conntrack tuple protocol: %w", err)
	}
	protoNum, ok := protoAttrs[ctaProtoNum]
	if !ok || len(protoNum) != 1 {
		return flow, 0, fmt.Errorf("conntrack tuple protocol number has invalid size %d", len(protoNum))
	}
	flow.Protocol = conntrackProtocolName(protoNum[0])
	if zone, exists := tuple[ctaTupleZone]; exists {
		if len(zone) != 2 {
			return flow, 0, fmt.Errorf("conntrack tuple zone has invalid size %d", len(zone))
		}
		flow.Zone = strconv.Itoa(int(binary.BigEndian.Uint16(zone)))
	}

	family, src, dst, err := decodeConntrackTupleIPs(ipAttrs)
	if err != nil {
		return flow, 0, err
	}
	flow.Src, flow.Dst = src, dst
	if (flow.Protocol == "icmp" && family != nfProtoIPv4) || (flow.Protocol == "icmpv6" && family != nfProtoIPv6) {
		return flow, 0, fmt.Errorf("conntrack protocol %s is incompatible with network family %d", flow.Protocol, family)
	}

	srcPort, hasSrcPort := protoAttrs[ctaProtoSrcPort]
	dstPort, hasDstPort := protoAttrs[ctaProtoDstPort]
	if hasSrcPort && len(srcPort) != 2 {
		return flow, 0, fmt.Errorf("conntrack source port/key has invalid size %d", len(srcPort))
	}
	if hasDstPort && len(dstPort) != 2 {
		return flow, 0, fmt.Errorf("conntrack destination port/key has invalid size %d", len(dstPort))
	}
	if conntrackProtocolUsesPortTuple(protoNum[0]) && (!hasSrcPort || !hasDstPort) {
		return flow, 0, fmt.Errorf("conntrack %s tuple is missing source or destination port/key", flow.Protocol)
	}
	if hasSrcPort {
		flow.SrcPort = binary.BigEndian.Uint16(srcPort)
	}
	if hasDstPort {
		flow.DstPort = binary.BigEndian.Uint16(dstPort)
	}

	if flow.Protocol == "icmp" || flow.Protocol == "icmpv6" {
		idAttr, typeAttr, codeAttr := uint16(ctaProtoICMPID), uint16(ctaProtoICMPType), uint16(ctaProtoICMPCode)
		otherFamilyAttrs := []uint16{ctaProtoICMPv6ID, ctaProtoICMPv6Typ, ctaProtoICMPv6Cod}
		if flow.Protocol == "icmpv6" {
			idAttr, typeAttr, codeAttr = uint16(ctaProtoICMPv6ID), uint16(ctaProtoICMPv6Typ), uint16(ctaProtoICMPv6Cod)
			otherFamilyAttrs = []uint16{ctaProtoICMPID, ctaProtoICMPType, ctaProtoICMPCode}
		}
		for _, attr := range otherFamilyAttrs {
			if _, exists := protoAttrs[attr]; exists {
				return flow, 0, fmt.Errorf("conntrack %s tuple contains ICMP attributes for the other address family", flow.Protocol)
			}
		}
		id, hasID := protoAttrs[idAttr]
		typ, hasType := protoAttrs[typeAttr]
		code, hasCode := protoAttrs[codeAttr]
		if !hasID || len(id) != 2 || !hasType || len(typ) != 1 || !hasCode || len(code) != 1 {
			return flow, 0, fmt.Errorf("conntrack %s tuple has incomplete or malformed ICMP identity attributes", flow.Protocol)
		}
		flow.ExtraID = "type=" + strconv.Itoa(int(typ[0])) + ",code=" + strconv.Itoa(int(code[0])) + ",id=" + strconv.Itoa(int(binary.BigEndian.Uint16(id)))
	}
	return flow, family, nil
}

func decodeConntrackTupleIPs(attrs map[uint16][]byte) (uint8, netip.Addr, netip.Addr, error) {
	v4Src, hasV4Src := attrs[ctaIPV4Src]
	v4Dst, hasV4Dst := attrs[ctaIPV4Dst]
	v6Src, hasV6Src := attrs[ctaIPV6Src]
	v6Dst, hasV6Dst := attrs[ctaIPV6Dst]
	hasV4 := hasV4Src || hasV4Dst
	hasV6 := hasV6Src || hasV6Dst
	if hasV4 && hasV6 {
		return 0, netip.Addr{}, netip.Addr{}, fmt.Errorf("conntrack tuple mixes IPv4 and IPv6 address attributes")
	}
	if hasV4 {
		if !hasV4Src || !hasV4Dst || len(v4Src) != 4 || len(v4Dst) != 4 {
			return 0, netip.Addr{}, netip.Addr{}, fmt.Errorf("conntrack tuple has incomplete or malformed IPv4 address attributes")
		}
		var src, dst [4]byte
		copy(src[:], v4Src)
		copy(dst[:], v4Dst)
		return nfProtoIPv4, netip.AddrFrom4(src), netip.AddrFrom4(dst), nil
	}
	if hasV6 {
		if !hasV6Src || !hasV6Dst || len(v6Src) != 16 || len(v6Dst) != 16 {
			return 0, netip.Addr{}, netip.Addr{}, fmt.Errorf("conntrack tuple has incomplete or malformed IPv6 address attributes")
		}
		var src, dst [16]byte
		copy(src[:], v6Src)
		copy(dst[:], v6Dst)
		// The nfgen family is authoritative: an IPv4-mapped address inside an
		// IPv6 tuple remains IPv6. The original procfs/AWK path keeps all 128 bits
		// for flow identity and DNS label lookup, so do not call Unmap() here.
		return nfProtoIPv6, netip.AddrFrom16(src), netip.AddrFrom16(dst), nil
	}
	return 0, netip.Addr{}, netip.Addr{}, fmt.Errorf("conntrack tuple has no complete IPv4 or IPv6 address pair")
}

func conntrackProtocolUsesPortTuple(protocol byte) bool {
	switch protocol {
	case 6, 17, 33, 47, 132, 136: // TCP, UDP, DCCP, GRE keys, SCTP, UDP-Lite.
		return true
	default:
		return false
	}
}

// decodeConntrackZone decodes CTA_ZONE / CTA_TUPLE_ZONE. The presence bit is
// important: zone zero is a real, explicit value and must not be confused with
// an omitted attribute when validating the original, reply and entry-level
// representations returned by ctnetlink.
func decodeConntrackZone(value []byte, present bool, attribute string) (string, bool, error) {
	if !present {
		return "", false, nil
	}
	if len(value) != 2 {
		return "", false, fmt.Errorf("%s has invalid size %d", attribute, len(value))
	}
	return strconv.Itoa(int(binary.BigEndian.Uint16(value))), true, nil
}

func parseNetlinkAttrs(data []byte) (map[uint16][]byte, error) {
	order := nativeNetlinkOrder()
	attrs := make(map[uint16][]byte)
	for len(data) > 0 {
		if len(data) < 4 {
			return nil, fmt.Errorf("truncated attribute header")
		}
		length := int(order.Uint16(data[:2]))
		if length < 4 || length > len(data) {
			return nil, fmt.Errorf("invalid attribute length %d", length)
		}
		typ := order.Uint16(data[2:4]) & 0x3fff // NLA_TYPE_MASK
		attrs[typ] = data[4:length]
		aligned := (length + 3) &^ 3
		if aligned > len(data) {
			if length == len(data) {
				data = nil
			} else {
				return nil, fmt.Errorf("truncated attribute padding")
			}
		} else {
			data = data[aligned:]
		}
	}
	return attrs, nil
}

func conntrackProtocolName(number byte) string {
	switch number {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 33:
		return "dccp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 51:
		return "ah"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	case 136:
		return "udplite"
	default:
		return strconv.Itoa(int(number))
	}
}

func nativeNetlinkOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "mips", "mips64", "ppc64", "s390x", "sparc64":
		return binary.BigEndian
	default:
		return binary.LittleEndian
	}
}
