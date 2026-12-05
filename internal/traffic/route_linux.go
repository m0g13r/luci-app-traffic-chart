//go:build linux

package traffic

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	rtmNewRoute  = 24
	rtmGetRoute  = 26
	rtMessageLen = 12

	rtaDestination = 1
	rtaSource      = 2
	rtaInput       = 3
	rtaOutput      = 4
	rtaGateway     = 5
	rtaPriority    = 6
	rtaPrefSource  = 7
	rtaMetrics     = 8
	rtaMultipath   = 9
	rtaTable       = 15
	rtaMark        = 16
	rtaVia         = 18
	rtaPreference  = 20
	rtaEncapType   = 21
	rtaEncap       = 22
	rtaExpires     = 23
	rtaPad         = 24
	rtaUID         = 25
	rtaNHID        = 30

	rtTableMain     = 254
	rtScopeUniverse = 0
	rtnUnicast      = 1
)

type routeDumpMode uint8

const (
	routeDumpDefault routeDumpMode = iota + 1
	routeDumpIPv6Global
)

// readDefaultRouteSnapshot returns the default routes in an iproute2-compatible
// textual form. On Linux/OpenWrt this is a direct RTM_GETROUTE dump; the optional
// ROUTE4_FILE/ROUTE6_FILE overrides are for deterministic diagnostics/tests.
func readDefaultRouteSnapshot(family int) ([]byte, error) {
	if family != 4 && family != 6 {
		return nil, fmt.Errorf("unsupported route address family %d", family)
	}
	key := "ROUTE4_FILE"
	if family == 6 {
		key = "ROUTE6_FILE"
	}
	if path := os.Getenv(key); path != "" {
		return os.ReadFile(path)
	}
	kernelFamily := byte(syscall.AF_INET)
	if family == 6 {
		kernelFamily = syscall.AF_INET6
	}
	return kernelRouteOutput(kernelFamily, routeDumpDefault)
}

// readIPv6GlobalRouteSnapshot replaces `ip -6 route show scope global`.
func readIPv6GlobalRouteSnapshot() ([]byte, error) {
	if path := os.Getenv("ROUTE6_GLOBAL_FILE"); path != "" {
		return os.ReadFile(path)
	}
	return kernelRouteOutput(syscall.AF_INET6, routeDumpIPv6Global)
}

func kernelRouteOutput(family byte, mode routeDumpMode) ([]byte, error) {
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return nil, fmt.Errorf("unsupported kernel route family %d", family)
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRouteProtocol)
	if err != nil {
		return nil, fmt.Errorf("open route netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind route netlink socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	timeout := syscall.NsecToTimeval((5 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return nil, fmt.Errorf("set route netlink receive timeout: %w", err)
	}

	request := make([]byte, netlinkHeaderLen+rtMessageLen)
	hostNativeEndian.PutUint32(request[0:4], uint32(len(request)))
	hostNativeEndian.PutUint16(request[4:6], rtmGetRoute)
	hostNativeEndian.PutUint16(request[6:8], uint16(syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP))
	hostNativeEndian.PutUint32(request[8:12], 1)
	request[netlinkHeaderLen] = family
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("request kernel routes: %w", err)
	}

	lines := make([]string, 0, 16)
	buffer := make([]byte, 1<<20)
	for {
		n, from, recvErr := syscall.Recvfrom(fd, buffer, 0)
		if recvErr == syscall.EINTR {
			continue
		}
		if recvErr != nil {
			return nil, fmt.Errorf("receive kernel routes: %w", recvErr)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			return nil, fmt.Errorf("parse kernel route dump: %w", parseErr)
		}
		done := false
		for _, message := range messages {
			if message.Header.Flags&netlinkDumpIntr != 0 {
				return nil, fmt.Errorf("kernel route dump was interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_NOOP:
				continue
			case syscall.NLMSG_DONE:
				done = true
			case syscall.NLMSG_OVERRUN:
				return nil, fmt.Errorf("kernel route dump overrun")
			case syscall.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("short route netlink error response")
				}
				code := int32(hostNativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, fmt.Errorf("kernel route dump: %w", syscall.Errno(-code))
				}
			case rtmNewRoute:
				line, ok, formatErr := formatRouteMessage(message.Data, family, mode)
				if formatErr != nil {
					return nil, formatErr
				}
				if ok {
					lines = append(lines, line)
				}
			}
		}
		if done {
			// Order default routes by preference metric (as iproute2 does); stable
			// sorting preserves kernel order for equal-metric route groups.
			sort.SliceStable(lines, func(i, j int) bool {
				mi, mj := routeMetric(lines[i]), routeMetric(lines[j])
				return mi < mj
			})
			if len(lines) == 0 {
				return nil, nil
			}
			return []byte(strings.Join(lines, "\n") + "\n"), nil
		}
	}
}

func routeMetric(line string) uint64 {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "metric" {
			metric, err := strconv.ParseUint(fields[i+1], 10, 32)
			if err == nil {
				return metric
			}
		}
	}
	// An omitted metric is the kernel's zero/default metric.
	return 0
}

func formatRouteMessage(data []byte, family byte, mode routeDumpMode) (string, bool, error) {
	if len(data) < rtMessageLen {
		return "", false, fmt.Errorf("short RTM_NEWROUTE payload")
	}
	if data[0] != family {
		return "", false, nil
	}
	dstBits, srcBits, tos := int(data[1]), int(data[2]), data[3]
	table := uint32(data[4])
	protocol, scope, routeType := data[5], data[6], data[7]
	flags := hostNativeEndian.Uint32(data[8:12])
	attrs, err := parseRouteAttributes(data[rtMessageLen:])
	if err != nil {
		return "", false, err
	}
	if raw := attrs[rtaTable]; len(raw) >= 4 {
		table = hostNativeEndian.Uint32(raw[:4])
	}
	// iproute2's unqualified `route show` selects the main table. Keep that
	// exact selection rather than accidentally including policy-routing tables.
	if table != rtTableMain {
		return "", false, nil
	}

	if mode == routeDumpDefault {
		if dstBits != 0 {
			return "", false, nil
		}
	} else if mode == routeDumpIPv6Global {
		if family != syscall.AF_INET6 || dstBits == 0 || scope != rtScopeUniverse || routeType != rtnUnicast {
			return "", false, nil
		}
	} else {
		return "", false, fmt.Errorf("unknown route dump mode %d", mode)
	}

	fields := make([]string, 0, 20)
	if routeType != rtnUnicast {
		name := routeTypeName(routeType)
		if name != "" {
			fields = append(fields, name)
		}
	}
	prefix, err := routePrefix(attrs[rtaDestination], family, dstBits)
	if err != nil {
		return "", false, err
	}
	if prefix == "" {
		if dstBits != 0 {
			return "", false, nil
		}
		prefix = "default"
	}
	fields = append(fields, prefix)

	if srcBits > 0 {
		source, sourceErr := routePrefix(attrs[rtaSource], family, srcBits)
		if sourceErr != nil {
			return "", false, sourceErr
		}
		if source != "" {
			fields = append(fields, "from", source)
		}
	}
	if tos != 0 {
		fields = append(fields, "tos", fmt.Sprintf("0x%x", tos))
	}

	if gateway := routeAttributeAddress(attrs[rtaGateway], family); gateway != "" {
		fields = append(fields, "via", gateway)
	} else if via := routeViaAddress(attrs[rtaVia]); via != "" {
		fields = append(fields, "via", via)
	}
	if output := routeInterfaceName(attrs[rtaOutput]); output != "" {
		fields = append(fields, "dev", output)
	}
	if input := routeInterfaceName(attrs[rtaInput]); input != "" {
		fields = append(fields, "iif", input)
	}
	if proto := routeProtocolName(protocol); proto != "" {
		fields = append(fields, "proto", proto)
	}
	if scopeName := routeScopeName(scope); scopeName != "" {
		fields = append(fields, "scope", scopeName)
	}
	if metric := routeUint32(attrs[rtaPriority]); metric != nil {
		fields = append(fields, "metric", strconv.FormatUint(uint64(*metric), 10))
	}
	if source := routeAttributeAddress(attrs[rtaPrefSource], family); source != "" {
		fields = append(fields, "src", source)
	}
	if pref := routePreferenceName(attrs[rtaPreference]); pref != "" {
		fields = append(fields, "pref", pref)
	}
	if id := routeUint32(attrs[rtaNHID]); id != nil {
		fields = append(fields, "nhid", strconv.FormatUint(uint64(*id), 10))
	}
	if mark := routeUint32(attrs[rtaMark]); mark != nil {
		fields = append(fields, "mark", fmt.Sprintf("0x%x", *mark))
	}
	if metrics := attrs[rtaMetrics]; len(metrics) != 0 {
		fields = append(fields, "metrics", hex.EncodeToString(metrics))
	}
	if multipath := attrs[rtaMultipath]; len(multipath) != 0 {
		nexthops, parseErr := formatRouteMultipath(multipath, family)
		if parseErr != nil {
			return "", false, parseErr
		}
		fields = append(fields, nexthops...)
	}
	if flags != 0 {
		fields = append(fields, "rtflags", fmt.Sprintf("0x%x", flags))
	}
	if encapType := attrs[rtaEncapType]; len(encapType) >= 2 {
		fields = append(fields, "encap-type", strconv.FormatUint(uint64(hostNativeEndian.Uint16(encapType[:2])), 10))
	}
	if encap := attrs[rtaEncap]; len(encap) != 0 {
		fields = append(fields, "encap", hex.EncodeToString(encap))
	}
	// Retain otherwise unfamiliar routing attributes in the topology signal,
	// but omit cache/expiry fields which change as timers count down.
	for _, kind := range sortedRouteAttributeKinds(attrs) {
		switch kind {
		case rtaDestination, rtaSource, rtaInput, rtaOutput, rtaGateway, rtaPriority,
			rtaPrefSource, rtaMetrics, rtaMultipath, rtaTable, rtaMark, rtaVia,
			rtaPreference, rtaEncapType, rtaEncap, rtaExpires, rtaPad, rtaUID, rtaNHID, 12:
			continue
		default:
			fields = append(fields, fmt.Sprintf("rta%d=%s", kind, hex.EncodeToString(attrs[kind])))
		}
	}
	return strings.Join(fields, " "), true, nil
}

func parseRouteAttributes(data []byte) (map[uint16][]byte, error) {
	attrs := make(map[uint16][]byte)
	for len(data) > 0 {
		if len(data) < 4 {
			return nil, fmt.Errorf("trailing bytes in route attributes")
		}
		length := int(hostNativeEndian.Uint16(data[:2]))
		kind := hostNativeEndian.Uint16(data[2:4]) & nlaTypeMask
		if length < 4 || length > len(data) {
			return nil, fmt.Errorf("malformed route attribute %d", kind)
		}
		attrs[kind] = append([]byte(nil), data[4:length]...)
		aligned := (length + 3) &^ 3
		if aligned > len(data) {
			if length == len(data) {
				data = nil
				break
			}
			return nil, fmt.Errorf("misaligned route attribute %d", kind)
		}
		data = data[aligned:]
	}
	return attrs, nil
}

func formatRouteMultipath(data []byte, family byte) ([]string, error) {
	var out []string
	for len(data) > 0 {
		if len(data) < 8 {
			return nil, fmt.Errorf("short multipath nexthop")
		}
		length := int(hostNativeEndian.Uint16(data[:2]))
		if length < 8 || length > len(data) {
			return nil, fmt.Errorf("malformed multipath nexthop")
		}
		flags, hops := data[2], data[3]
		ifindex := int(int32(hostNativeEndian.Uint32(data[4:8])))
		attrs, err := parseRouteAttributes(data[8:length])
		if err != nil {
			return nil, err
		}
		parts := []string{"nexthop"}
		if gateway := routeAttributeAddress(attrs[rtaGateway], family); gateway != "" {
			parts = append(parts, "via", gateway)
		}
		if via := routeViaAddress(attrs[rtaVia]); via != "" {
			parts = append(parts, "via", via)
		}
		if ifindex > 0 {
			parts = append(parts, "dev", routeInterfaceIndexName(ifindex))
		}
		parts = append(parts, "weight", strconv.Itoa(int(hops)+1))
		if flags != 0 {
			parts = append(parts, "nhflags", fmt.Sprintf("0x%x", flags))
		}
		out = append(out, strings.Join(parts, " "))
		aligned := (length + 3) &^ 3
		if aligned > len(data) {
			if length == len(data) {
				data = nil
				break
			}
			return nil, fmt.Errorf("misaligned multipath nexthop")
		}
		data = data[aligned:]
	}
	return out, nil
}

func routePrefix(raw []byte, family byte, bits int) (string, error) {
	want := 16
	maxBits := 128
	if family == syscall.AF_INET {
		want, maxBits = 4, 32
	}
	if bits < 0 || bits > maxBits {
		return "", fmt.Errorf("invalid route prefix length %d", bits)
	}
	if len(raw) != want {
		if len(raw) == 0 && bits == 0 {
			return "", nil
		}
		return "", fmt.Errorf("route address has %d bytes for family %d", len(raw), family)
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return "", fmt.Errorf("invalid route address")
	}
	if bits == maxBits {
		return addr.String(), nil
	}
	return netip.PrefixFrom(addr, bits).Masked().String(), nil
}

func routeAttributeAddress(raw []byte, family byte) string {
	want := 16
	if family == syscall.AF_INET {
		want = 4
	}
	if len(raw) != want {
		return ""
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return ""
	}
	return addr.String()
}

func routeViaAddress(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	family := hostNativeEndian.Uint16(raw[:2])
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return ""
	}
	return routeAttributeAddress(raw[2:], byte(family))
}

func routeInterfaceName(raw []byte) string {
	if len(raw) < 4 {
		return ""
	}
	index := int(int32(hostNativeEndian.Uint32(raw[:4])))
	if index <= 0 {
		return ""
	}
	return routeInterfaceIndexName(index)
}

func routeInterfaceIndexName(index int) string {
	if iface, err := net.InterfaceByIndex(index); err == nil && validIfaceName(iface.Name) {
		return iface.Name
	}
	return fmt.Sprintf("if%d", index)
}

func routeUint32(raw []byte) *uint32 {
	if len(raw) < 4 {
		return nil
	}
	value := hostNativeEndian.Uint32(raw[:4])
	return &value
}

func routeScopeName(scope byte) string {
	switch scope {
	case 0:
		return ""
	case 200:
		return "site"
	case 253:
		return "link"
	case 254:
		return "host"
	case 255:
		return "nowhere"
	default:
		return strconv.Itoa(int(scope))
	}
}

func routeProtocolName(protocol byte) string {
	switch protocol {
	case 0:
		return "unspec"
	case 2:
		return "kernel"
	case 3:
		return "boot"
	case 4:
		return "static"
	case 8:
		return "gated"
	case 9:
		return "ra"
	case 10:
		return "mrt"
	case 11:
		return "zebra"
	case 12:
		return "bird"
	case 13:
		return "dnrouted"
	case 14:
		return "xorp"
	case 15:
		return "ntk"
	case 16:
		return "dhcp"
	default:
		return strconv.Itoa(int(protocol))
	}
}

func routeTypeName(routeType byte) string {
	switch routeType {
	case 1:
		return ""
	case 2:
		return "local"
	case 3:
		return "broadcast"
	case 4:
		return "anycast"
	case 5:
		return "multicast"
	case 6:
		return "blackhole"
	case 7:
		return "unreachable"
	case 8:
		return "prohibit"
	case 9:
		return "throw"
	case 10:
		return "nat"
	case 11:
		return "xresolve"
	default:
		return "type" + strconv.Itoa(int(routeType))
	}
}

func routePreferenceName(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	switch raw[0] {
	case 0:
		return "medium"
	case 1:
		return "high"
	case 3:
		return "low"
	default:
		return strconv.Itoa(int(raw[0]))
	}
}

func sortedRouteAttributeKinds(attrs map[uint16][]byte) []uint16 {
	kinds := make([]uint16, 0, len(attrs))
	for kind := range attrs {
		kinds = append(kinds, kind)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	return kinds
}
