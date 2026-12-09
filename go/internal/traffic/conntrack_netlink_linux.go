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
	order := nativeNetlinkOrder()
	var ipData, protoData, zoneData []byte
	var hasIP, hasProto, hasZone bool
	for len(data) > 0 {
		typ, val, rest, ok, err := nextNetlinkAttr(data, order)
		if err != nil {
			return flow, 0, fmt.Errorf("conntrack tuple: %w", err)
		}
		if !ok {
			break
		}
		data = rest
		switch typ {
		case ctaTupleIP:
			ipData, hasIP = val, true
		case ctaTupleProto:
			protoData, hasProto = val, true
		case ctaTupleZone:
			zoneData, hasZone = val, true
		}
	}
	if !hasIP {
		return flow, 0, fmt.Errorf("conntrack tuple has no IP attributes")
	}
	var v4Src, v4Dst, v6Src, v6Dst []byte
	var hasV4Src, hasV4Dst, hasV6Src, hasV6Dst bool
	for len(ipData) > 0 {
		typ, val, rest, ok, err := nextNetlinkAttr(ipData, order)
		if err != nil {
			return flow, 0, fmt.Errorf("conntrack tuple IP: %w", err)
		}
		if !ok {
			break
		}
		ipData = rest
		switch typ {
		case ctaIPV4Src:
			v4Src, hasV4Src = val, true
		case ctaIPV4Dst:
			v4Dst, hasV4Dst = val, true
		case ctaIPV6Src:
			v6Src, hasV6Src = val, true
		case ctaIPV6Dst:
			v6Dst, hasV6Dst = val, true
		}
	}
	if !hasProto {
		return flow, 0, fmt.Errorf("conntrack tuple has no protocol attributes")
	}
	var protoNum, srcPort, dstPort []byte
	var hasProtoNum, hasSrcPort, hasDstPort bool
	var icmpID, icmpType, icmpCode, icmpv6ID, icmpv6Type, icmpv6Code []byte
	var hasICMPID, hasICMPType, hasICMPCode, hasICMPv6ID, hasICMPv6Type, hasICMPv6Code bool
	for len(protoData) > 0 {
		typ, val, rest, ok, err := nextNetlinkAttr(protoData, order)
		if err != nil {
			return flow, 0, fmt.Errorf("conntrack tuple protocol: %w", err)
		}
		if !ok {
			break
		}
		protoData = rest
		switch typ {
		case ctaProtoNum:
			protoNum, hasProtoNum = val, true
		case ctaProtoSrcPort:
			srcPort, hasSrcPort = val, true
		case ctaProtoDstPort:
			dstPort, hasDstPort = val, true
		case ctaProtoICMPID:
			icmpID, hasICMPID = val, true
		case ctaProtoICMPType:
			icmpType, hasICMPType = val, true
		case ctaProtoICMPCode:
			icmpCode, hasICMPCode = val, true
		case ctaProtoICMPv6ID:
			icmpv6ID, hasICMPv6ID = val, true
		case ctaProtoICMPv6Typ:
			icmpv6Type, hasICMPv6Type = val, true
		case ctaProtoICMPv6Cod:
			icmpv6Code, hasICMPv6Code = val, true
		}
	}
	if !hasProtoNum || len(protoNum) != 1 {
		return flow, 0, fmt.Errorf("conntrack tuple protocol number has invalid size %d", len(protoNum))
	}
	flow.Protocol = conntrackProtocolName(protoNum[0])
	if hasZone {
		if len(zoneData) != 2 {
			return flow, 0, fmt.Errorf("conntrack tuple zone has invalid size %d", len(zoneData))
		}
		flow.Zone = conntrackZoneString(binary.BigEndian.Uint16(zoneData))
	}

	family, src, dst, err := decodeConntrackTupleIPBytes(v4Src, hasV4Src, v4Dst, hasV4Dst, v6Src, hasV6Src, v6Dst, hasV6Dst)
	if err != nil {
		return flow, 0, err
	}
	flow.Src, flow.Dst = src, dst
	if (flow.Protocol == "icmp" && family != nfProtoIPv4) || (flow.Protocol == "icmpv6" && family != nfProtoIPv6) {
		return flow, 0, fmt.Errorf("conntrack protocol %s is incompatible with network family %d", flow.Protocol, family)
	}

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
		id, hasID := icmpID, hasICMPID
		typ, hasType := icmpType, hasICMPType
		code, hasCode := icmpCode, hasICMPCode
		otherPresent := hasICMPv6ID || hasICMPv6Type || hasICMPv6Code
		if flow.Protocol == "icmpv6" {
			id, hasID = icmpv6ID, hasICMPv6ID
			typ, hasType = icmpv6Type, hasICMPv6Type
			code, hasCode = icmpv6Code, hasICMPv6Code
			otherPresent = hasICMPID || hasICMPType || hasICMPCode
		}
		if otherPresent {
			return flow, 0, fmt.Errorf("conntrack %s tuple contains ICMP attributes for the other address family", flow.Protocol)
		}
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
	return decodeConntrackTupleIPBytes(v4Src, hasV4Src, v4Dst, hasV4Dst, v6Src, hasV6Src, v6Dst, hasV6Dst)
}

func decodeConntrackTupleIPBytes(v4Src []byte, hasV4Src bool, v4Dst []byte, hasV4Dst bool, v6Src []byte, hasV6Src bool, v6Dst []byte, hasV6Dst bool) (uint8, netip.Addr, netip.Addr, error) {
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

var smallZoneStrings = [...]string{
	"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15",
	"16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31",
}

func conntrackZoneString(zone uint16) string {
	if int(zone) < len(smallZoneStrings) {
		return smallZoneStrings[zone]
	}
	return strconv.Itoa(int(zone))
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
	return conntrackZoneString(binary.BigEndian.Uint16(value)), true, nil
}

func nextNetlinkAttr(data []byte, order binary.ByteOrder) (typ uint16, value, rest []byte, ok bool, err error) {
	if len(data) == 0 {
		return 0, nil, nil, false, nil
	}
	if len(data) < 4 {
		return 0, nil, nil, false, fmt.Errorf("truncated attribute header")
	}
	length := int(order.Uint16(data[:2]))
	if length < 4 || length > len(data) {
		return 0, nil, nil, false, fmt.Errorf("invalid attribute length %d", length)
	}
	typ = order.Uint16(data[2:4]) & 0x3fff // NLA_TYPE_MASK
	value = data[4:length]
	aligned := (length + 3) &^ 3
	if aligned > len(data) {
		if length == len(data) {
			rest = nil
		} else {
			return 0, nil, nil, false, fmt.Errorf("truncated attribute padding")
		}
	} else {
		rest = data[aligned:]
	}
	return typ, value, rest, true, nil
}

func parseNetlinkAttrs(data []byte) (map[uint16][]byte, error) {
	order := nativeNetlinkOrder()
	attrs := make(map[uint16][]byte)
	for len(data) > 0 {
		typ, value, rest, ok, err := nextNetlinkAttr(data, order)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		attrs[typ] = value
		data = rest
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
