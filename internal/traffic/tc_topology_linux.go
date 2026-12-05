//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	rtmNewTClass  = 40
	rtmGetTClass  = 42
	rtmNewTFilter = 44
	rtmGetTFilter = 46

	tcaKindAttr            = 1
	tcaOptionsAttr         = 2
	tcaHTBParms            = 1
	tcaHTBRate64           = 6
	tcaHTBCeil64           = 7
	tcaU32Sel              = 5
	tcaU32Act              = 7
	tcaActKind             = 1
	tcaActOptions          = 2
	tcaMirredParms         = 2
	tcaSkbeditPriority     = 4
	tcMirredEgressRedirect = 1
	tcU32SelectorLen       = 12
	tcU32KeyLen            = 16
)

type tcKernelMessage struct {
	IfIndex int
	Handle  uint32
	Parent  uint32
	Info    uint32
	Attrs   map[uint16][]byte
}

// readTCClassSnapshot reads class topology directly from RTM_GETTCLASS.
// The optional file is a deterministic fixture input, never a runtime command
// adapter. OpenWrt production operation always uses NETLINK_ROUTE.
func readTCClassSnapshot(override, device string) ([]byte, error) {
	if override != "" {
		raw, err := os.ReadFile(override)
		if err != nil {
			return nil, err
		}
		return filterTCTextByDevice(raw, device, "class "), nil
	}
	messages, err := kernelTCDump(rtmGetTClass, rtmNewTClass)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	for _, message := range messages {
		name := tcInterfaceName(message.IfIndex)
		if name == "" || (device != "" && name != device) {
			continue
		}
		if line := formatTCClassMessage(message, name); line != "" {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return []byte(out.String()), nil
}

// readTCFilterSnapshot reads classifier/action topology directly from
// RTM_GETTFILTER. It emits only the narrow normalized fields consumed by the
// resolver: classifier kind, a verified L2 destination match when present,
// skb priority and explicit mirred redirect target.
func readTCFilterSnapshot(override, device, direction string) ([]byte, error) {
	if override != "" {
		raw, err := os.ReadFile(override)
		if err != nil {
			return nil, err
		}
		return filterTCTextByDeviceAndDirection(raw, device, direction), nil
	}
	messages, err := kernelTCDump(rtmGetTFilter, rtmNewTFilter)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	for _, message := range messages {
		name := tcInterfaceName(message.IfIndex)
		if name == "" || (device != "" && name != device) {
			continue
		}
		if line := formatTCFilterMessage(message, name, direction); line != "" {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return []byte(out.String()), nil
}

func filterTCTextByDevice(raw []byte, device, prefix string) []byte {
	var out strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimLeft(line, " \t"), prefix) {
			continue
		}
		fields := awkFields(line)
		found := ""
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				found = fields[i+1]
				break
			}
		}
		if device == "" || found == device {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return []byte(out.String())
}

func filterTCTextByDeviceAndDirection(raw []byte, device, direction string) []byte {
	var out strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" {
			continue
		}
		fields := awkFields(trimmed)
		if len(fields) < 2 || fields[0] != "filter" {
			continue
		}
		foundDev, foundDirection := "", ""
		for i := 0; i+1 < len(fields); i++ {
			// The filter's ingress/egress hook appears before its action list.
			// A mirred action commonly contains the word "egress" too; that is
			// the redirect operation, not the filter attachment direction.
			if fields[i] == "action" {
				break
			}
			switch fields[i] {
			case "dev":
				foundDev = fields[i+1]
			case "ingress", "egress":
				foundDirection = fields[i]
			}
		}
		if (device == "" || foundDev == device) && (direction == "" || foundDirection == direction) {
			out.WriteString(trimmed)
			out.WriteByte('\n')
		}
	}
	return []byte(out.String())
}

func kernelTCDump(requestType, responseType uint16) ([]tcKernelMessage, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRouteProtocol)
	if err != nil {
		return nil, fmt.Errorf("open route netlink socket for traffic control: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind route netlink socket for traffic control: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	timeout := syscall.NsecToTimeval((5 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return nil, fmt.Errorf("set traffic-control netlink timeout: %w", err)
	}

	request := make([]byte, netlinkHeaderLen+tcMessageLen)
	hostNativeEndian.PutUint32(request[0:4], uint32(len(request)))
	hostNativeEndian.PutUint16(request[4:6], requestType)
	hostNativeEndian.PutUint16(request[6:8], uint16(syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP))
	hostNativeEndian.PutUint32(request[8:12], 1)
	request[netlinkHeaderLen] = syscall.AF_UNSPEC
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("request traffic-control netlink dump: %w", err)
	}

	var out []tcKernelMessage
	buffer := make([]byte, 1<<20)
	for {
		n, from, recvErr := syscall.Recvfrom(fd, buffer, 0)
		if recvErr == syscall.EINTR {
			continue
		}
		if recvErr != nil {
			return nil, fmt.Errorf("receive traffic-control netlink dump: %w", recvErr)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			return nil, fmt.Errorf("parse traffic-control netlink dump: %w", parseErr)
		}
		done := false
		for _, message := range messages {
			if message.Header.Flags&netlinkDumpIntr != 0 {
				return nil, fmt.Errorf("traffic-control netlink dump was interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_NOOP:
				continue
			case syscall.NLMSG_DONE:
				done = true
			case syscall.NLMSG_OVERRUN:
				return nil, fmt.Errorf("traffic-control netlink dump overrun")
			case syscall.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("short traffic-control netlink error response")
				}
				code := int32(hostNativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, fmt.Errorf("traffic-control netlink dump: %w", syscall.Errno(-code))
				}
			case responseType:
				parsed, ok, parseErr := parseTCKernelMessage(message.Data)
				if parseErr != nil {
					return nil, parseErr
				}
				if ok {
					out = append(out, parsed)
				}
			}
		}
		if done {
			return out, nil
		}
	}
}

func parseTCKernelMessage(data []byte) (tcKernelMessage, bool, error) {
	if len(data) < tcMessageLen {
		return tcKernelMessage{}, false, fmt.Errorf("short traffic-control message")
	}
	ifindex := int(int32(hostNativeEndian.Uint32(data[4:8])))
	if ifindex <= 0 {
		return tcKernelMessage{}, false, nil
	}
	attrs, err := parseRouteAttributes(data[tcMessageLen:])
	if err != nil {
		return tcKernelMessage{}, false, fmt.Errorf("parse traffic-control attributes: %w", err)
	}
	return tcKernelMessage{
		IfIndex: ifindex,
		Handle:  hostNativeEndian.Uint32(data[8:12]),
		Parent:  hostNativeEndian.Uint32(data[12:16]),
		Info:    hostNativeEndian.Uint32(data[16:20]),
		Attrs:   attrs,
	}, true, nil
}

func formatTCClassMessage(message tcKernelMessage, device string) string {
	kind := strings.TrimRight(string(message.Attrs[tcaKindAttr]), "\x00")
	if kind == "" {
		return ""
	}
	parts := []string{"class", kind, tcFormatHandle(message.Handle)}
	if message.Parent == tcHandleRoot {
		parts = append(parts, "root")
	} else {
		parts = append(parts, "parent", tcFormatHandle(message.Parent))
	}
	parts = append(parts, "dev", device)
	options, err := parseRouteAttributes(message.Attrs[tcaOptionsAttr])
	if err != nil {
		return strings.Join(parts, " ")
	}
	if kind == "htb" {
		if parms := options[tcaHTBParms]; len(parms) >= 44 {
			rate := uint64(hostNativeEndian.Uint32(parms[8:12]))
			ceil := uint64(hostNativeEndian.Uint32(parms[20:24]))
			if raw := options[tcaHTBRate64]; len(raw) >= 8 {
				rate = hostNativeEndian.Uint64(raw[:8])
			}
			if raw := options[tcaHTBCeil64]; len(raw) >= 8 {
				ceil = hostNativeEndian.Uint64(raw[:8])
			}
			if rate > 0 {
				parts = append(parts, "rate", strconv.FormatUint(rate*8, 10)+"bit")
			}
			if ceil > 0 {
				parts = append(parts, "ceil", strconv.FormatUint(ceil*8, 10)+"bit")
			}
		}
	}
	return strings.Join(parts, " ")
}

func formatTCFilterMessage(message tcKernelMessage, device, direction string) string {
	kind := strings.TrimRight(string(message.Attrs[tcaKindAttr]), "\x00")
	if kind == "" {
		return ""
	}
	parts := []string{"filter", "protocol", "all", "pref", strconv.FormatUint(uint64(message.Info>>16), 10), "dev", device}
	if direction != "" {
		parts = append(parts, direction)
	}
	parts = append(parts, kind)
	options, err := parseRouteAttributes(message.Attrs[tcaOptionsAttr])
	if err != nil {
		return strings.Join(parts, " ")
	}
	if kind == "u32" {
		if selector := options[tcaU32Sel]; len(selector) >= tcU32SelectorLen {
			nkeys := int(selector[2])
			if nkeys > 0 && len(selector) >= tcU32SelectorLen+nkeys*tcU32KeyLen {
				// Keep the raw selector available for the specialized matcher.
				if mac := tcU32DestinationMAC(selector); mac != "" {
					parts = append(parts, "dst_mac", mac)
				}
			}
		}
		if action := tcU32ActionSummary(options[tcaU32Act]); action != "" {
			parts = append(parts, action)
		}
	}
	return strings.Join(parts, " ")
}

func tcU32DestinationMAC(selector []byte) string {
	if len(selector) < tcU32SelectorLen {
		return ""
	}
	nkeys := int(selector[2])
	if nkeys <= 0 || len(selector) < tcU32SelectorLen+nkeys*tcU32KeyLen {
		return ""
	}
	var address [6]byte
	var covered [6]bool
	keys := selector[tcU32SelectorLen : tcU32SelectorLen+nkeys*tcU32KeyLen]
	for i := 0; i+tcU32KeyLen <= len(keys); i += tcU32KeyLen {
		mask := binary.BigEndian.Uint32(keys[i : i+4])
		value := binary.BigEndian.Uint32(keys[i+4 : i+8])
		offset := int32(hostNativeEndian.Uint32(keys[i+8 : i+12]))
		start := int(offset + 14)
		maskBytes := []byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)}
		valueBytes := []byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
		for j := 0; j < 4; j++ {
			pos := start + j
			if pos >= 0 && pos < len(address) && maskBytes[j] == 0xff {
				address[pos] = valueBytes[j]
				covered[pos] = true
			}
		}
	}
	for _, ok := range covered {
		if !ok {
			return ""
		}
	}
	return net.HardwareAddr(address[:]).String()
}

func tcU32ActionSummary(raw []byte) string {
	var summaries []string
	for len(raw) >= 4 {
		length := int(hostNativeEndian.Uint16(raw[:2]))
		if length < 4 || length > len(raw) {
			return strings.Join(summaries, " ")
		}
		attrs, err := parseRouteAttributes(raw[4:length])
		if err == nil {
			kind := strings.TrimRight(string(attrs[tcaActKind]), "\x00")
			options, parseErr := parseRouteAttributes(attrs[tcaActOptions])
			if parseErr == nil {
				switch kind {
				case "mirred":
					if parms := options[tcaMirredParms]; len(parms) >= 28 {
						eaction := hostNativeEndian.Uint32(parms[20:24])
						ifindex := int(int32(hostNativeEndian.Uint32(parms[24:28])))
						if eaction == tcMirredEgressRedirect && ifindex > 0 {
							if iface, lookupErr := net.InterfaceByIndex(ifindex); lookupErr == nil {
								summaries = append(summaries, "action order 1: mirred (Egress Redirect to device "+iface.Name+")")
							}
						}
					}
				case "skbedit":
					if priority := options[tcaSkbeditPriority]; len(priority) >= 4 && hostNativeEndian.Uint32(priority[:4]) == 8 {
						summaries = append(summaries, "action skbedit priority 8")
					}
				}
			}
		}
		aligned := (length + 3) &^ 3
		if aligned > len(raw) {
			break
		}
		raw = raw[aligned:]
	}
	return strings.Join(summaries, " ")
}
