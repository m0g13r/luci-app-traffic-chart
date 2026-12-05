//go:build linux

package traffic

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	netlinkGenericProtocol    = 16
	genlControlFamilyID       = 0x10
	genlControlGetFamily      = 3
	genlControlFamilyIDAttr   = 1
	genlControlFamilyNameAttr = 2
	genlHeaderLen             = 4

	nl80211CommandGetInterface  = 5
	nl80211CommandGetStation    = 17
	nl80211AttributeIfIndex     = 3
	nl80211AttributeIfName      = 4
	nl80211AttributeIfType      = 5
	nl80211AttributeMAC         = 6
	nl80211AttributeStationInfo = 21

	nl80211InterfaceTypeAP        = 3
	nl80211InterfaceTypeAPVLAN    = 4
	nl80211InterfaceTypeMeshPoint = 7

	nl80211StationInfoRXBytes   = 2
	nl80211StationInfoTXBytes   = 3
	nl80211StationInfoRXPackets = 9
	nl80211StationInfoTXPackets = 10
	nl80211StationInfoRXBytes64 = 23
	nl80211StationInfoTXBytes64 = 24

	nlAttributeTypeMask   = 0x3fff
	nlAttributeFlagNested = 0x8000
)

type nl80211Interface struct {
	Index uint32
	Name  string
	Type  uint32
}

type nl80211Client struct {
	fd       int
	familyID uint16
	seq      uint32
}

type genericNetlinkAttribute struct {
	Type  uint16
	Value []byte
}

func openNL80211Client() (*nl80211Client, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkGenericProtocol)
	if err != nil {
		return nil, fmt.Errorf("open generic netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("bind generic netlink socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	timeout := syscall.NsecToTimeval((8 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("set generic netlink receive timeout: %w", err)
	}
	client := &nl80211Client{fd: fd, seq: 0}
	family, err := client.resolveFamily("nl80211")
	if err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	client.familyID = family
	return client, nil
}

func (c *nl80211Client) Close() error { return syscall.Close(c.fd) }

func (c *nl80211Client) nextSequence() uint32 {
	c.seq++
	if c.seq == 0 {
		c.seq++
	}
	return c.seq
}

func appendGenericAttribute(dst []byte, kind uint16, value []byte) []byte {
	length := 4 + len(value)
	start := len(dst)
	dst = append(dst, make([]byte, (length+3)&^3)...)
	hostNativeEndian.PutUint16(dst[start:start+2], uint16(length))
	hostNativeEndian.PutUint16(dst[start+2:start+4], kind)
	copy(dst[start+4:start+length], value)
	return dst
}

func buildGenericNetlinkRequest(familyID uint16, command, version byte, flags uint16, sequence uint32, attributes []byte) []byte {
	length := netlinkHeaderLen + genlHeaderLen + len(attributes)
	request := make([]byte, length)
	hostNativeEndian.PutUint32(request[0:4], uint32(length))
	hostNativeEndian.PutUint16(request[4:6], familyID)
	hostNativeEndian.PutUint16(request[6:8], flags)
	hostNativeEndian.PutUint32(request[8:12], sequence)
	request[netlinkHeaderLen] = command
	request[netlinkHeaderLen+1] = version
	copy(request[netlinkHeaderLen+genlHeaderLen:], attributes)
	return request
}

func (c *nl80211Client) request(familyID uint16, command, version byte, flags uint16, attributes []byte, dump bool) ([]syscall.NetlinkMessage, error) {
	sequence := c.nextSequence()
	request := buildGenericNetlinkRequest(familyID, command, version, flags, sequence, attributes)
	if err := syscall.Sendto(c.fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("send generic netlink request: %w", err)
	}

	var result []syscall.NetlinkMessage
	buffer := make([]byte, 1<<20)
	for {
		n, from, err := syscall.Recvfrom(c.fd, buffer, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("receive generic netlink response: %w", err)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return nil, fmt.Errorf("parse generic netlink response: %w", err)
		}
		done := false
		for _, message := range messages {
			if message.Header.Seq != sequence {
				continue
			}
			if message.Header.Flags&netlinkDumpIntr != 0 {
				return nil, fmt.Errorf("generic netlink dump was interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_NOOP:
				continue
			case syscall.NLMSG_DONE:
				if len(message.Data) >= 4 {
					code := int32(hostNativeEndian.Uint32(message.Data[:4]))
					if code < 0 {
						return nil, fmt.Errorf("generic netlink dump: %w", syscall.Errno(-code))
					}
				}
				done = true
			case syscall.NLMSG_OVERRUN:
				return nil, fmt.Errorf("generic netlink receive overrun")
			case syscall.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("short generic netlink error response")
				}
				code := int32(hostNativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, fmt.Errorf("generic netlink request: %w", syscall.Errno(-code))
				}
			default:
				result = append(result, message)
			}
		}
		if done || (!dump && len(result) > 0) {
			return result, nil
		}
	}
}

func (c *nl80211Client) resolveFamily(name string) (uint16, error) {
	attrs := appendGenericAttribute(nil, genlControlFamilyNameAttr, append([]byte(name), 0))
	messages, err := c.request(genlControlFamilyID, genlControlGetFamily, 1, syscall.NLM_F_REQUEST, attrs, false)
	if err != nil {
		return 0, fmt.Errorf("resolve generic netlink family %q: %w", name, err)
	}
	for _, message := range messages {
		_, attrs, err := splitGenericNetlinkPayload(message.Data)
		if err != nil {
			return 0, err
		}
		for _, attr := range attrs {
			if attr.Type == genlControlFamilyIDAttr && len(attr.Value) >= 2 {
				return hostNativeEndian.Uint16(attr.Value[:2]), nil
			}
		}
	}
	return 0, fmt.Errorf("generic netlink family %q not found in response", name)
}

func splitGenericNetlinkPayload(payload []byte) (byte, []genericNetlinkAttribute, error) {
	if len(payload) < genlHeaderLen {
		return 0, nil, fmt.Errorf("short generic netlink payload")
	}
	attrs, err := parseGenericNetlinkAttributes(payload[genlHeaderLen:])
	if err != nil {
		return 0, nil, err
	}
	return payload[0], attrs, nil
}

func parseGenericNetlinkAttributes(raw []byte) ([]genericNetlinkAttribute, error) {
	var attrs []genericNetlinkAttribute
	for len(raw) > 0 {
		if len(raw) < 4 {
			return nil, fmt.Errorf("truncated generic netlink attribute header")
		}
		length := int(hostNativeEndian.Uint16(raw[:2]))
		kind := hostNativeEndian.Uint16(raw[2:4]) & nlAttributeTypeMask
		if length < 4 || length > len(raw) {
			return nil, fmt.Errorf("invalid generic netlink attribute length %d", length)
		}
		attrs = append(attrs, genericNetlinkAttribute{Type: kind, Value: append([]byte(nil), raw[4:length]...)})
		aligned := (length + 3) &^ 3
		if aligned > len(raw) {
			if length == len(raw) {
				break
			}
			return nil, fmt.Errorf("misaligned generic netlink attribute")
		}
		raw = raw[aligned:]
	}
	return attrs, nil
}

func (c *nl80211Client) interfaces() ([]nl80211Interface, error) {
	messages, err := c.request(c.familyID, nl80211CommandGetInterface, 1, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, nil, true)
	if err != nil {
		return nil, fmt.Errorf("dump nl80211 interfaces: %w", err)
	}
	var interfaces []nl80211Interface
	for _, message := range messages {
		item, ok, err := parseNL80211Interface(message.Data)
		if err != nil {
			return nil, err
		}
		if ok {
			interfaces = append(interfaces, item)
		}
	}
	return interfaces, nil
}

func parseNL80211Interface(payload []byte) (nl80211Interface, bool, error) {
	_, attrs, err := splitGenericNetlinkPayload(payload)
	if err != nil {
		return nl80211Interface{}, false, err
	}
	var item nl80211Interface
	for _, attr := range attrs {
		switch attr.Type {
		case nl80211AttributeIfIndex:
			if len(attr.Value) >= 4 {
				item.Index = hostNativeEndian.Uint32(attr.Value[:4])
			}
		case nl80211AttributeIfName:
			item.Name = strings.TrimRight(string(attr.Value), "\x00")
		case nl80211AttributeIfType:
			if len(attr.Value) >= 4 {
				item.Type = hostNativeEndian.Uint32(attr.Value[:4])
			}
		}
	}
	if item.Index == 0 || !validIfaceName(item.Name) {
		return nl80211Interface{}, false, nil
	}
	switch item.Type {
	case nl80211InterfaceTypeAP, nl80211InterfaceTypeAPVLAN, nl80211InterfaceTypeMeshPoint:
		return item, true, nil
	default:
		return nl80211Interface{}, false, nil
	}
}

func (c *nl80211Client) stations(ifindex uint32) ([]WiFiCounter, int, int, error) {
	var ifindexBytes [4]byte
	hostNativeEndian.PutUint32(ifindexBytes[:], ifindex)
	attrs := appendGenericAttribute(nil, nl80211AttributeIfIndex, ifindexBytes[:])
	messages, err := c.request(c.familyID, nl80211CommandGetStation, 1, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, attrs, true)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("dump nl80211 stations for interface index %d: %w", ifindex, err)
	}
	var rows []WiFiCounter
	stations, counted := 0, 0
	for _, message := range messages {
		row, isStation, hasCounters, err := parseNL80211Station(message.Data)
		if err != nil {
			return nil, stations, counted, err
		}
		if !isStation {
			continue
		}
		stations++
		if hasCounters {
			rows = append(rows, row)
			counted++
		}
	}
	return rows, stations, counted, nil
}

func parseNL80211Station(payload []byte) (WiFiCounter, bool, bool, error) {
	_, attrs, err := splitGenericNetlinkPayload(payload)
	if err != nil {
		return WiFiCounter{}, false, false, err
	}
	var mac string
	var stationInfo []byte
	for _, attr := range attrs {
		switch attr.Type {
		case nl80211AttributeMAC:
			if len(attr.Value) == 6 {
				mac = strings.ToLower(net.HardwareAddr(attr.Value).String())
			}
		case nl80211AttributeStationInfo:
			stationInfo = attr.Value
		}
	}
	if !stationMACRE.MatchString(mac) {
		return WiFiCounter{}, false, false, nil
	}
	counters, hasRX, hasTX, err := parseNL80211StationInfo(stationInfo)
	if err != nil {
		return WiFiCounter{}, true, false, err
	}
	counters.MAC = mac
	return counters, true, hasRX || hasTX, nil
}

func parseNL80211StationInfo(raw []byte) (WiFiCounter, bool, bool, error) {
	attrs, err := parseGenericNetlinkAttributes(raw)
	if err != nil {
		return WiFiCounter{}, false, false, fmt.Errorf("parse nl80211 station info: %w", err)
	}
	var out WiFiCounter
	var rx32, tx32 uint64
	var hasRX32, hasTX32 bool
	var hasRX64, hasTX64 bool
	for _, attr := range attrs {
		switch attr.Type {
		case nl80211StationInfoRXBytes:
			if len(attr.Value) >= 4 {
				rx32, hasRX32 = uint64(hostNativeEndian.Uint32(attr.Value[:4])), true
			}
		case nl80211StationInfoTXBytes:
			if len(attr.Value) >= 4 {
				tx32, hasTX32 = uint64(hostNativeEndian.Uint32(attr.Value[:4])), true
			}
		case nl80211StationInfoRXBytes64:
			if len(attr.Value) >= 8 {
				out.RXBytes, hasRX64 = hostNativeEndian.Uint64(attr.Value[:8]), true
			}
		case nl80211StationInfoTXBytes64:
			if len(attr.Value) >= 8 {
				out.TXBytes, hasTX64 = hostNativeEndian.Uint64(attr.Value[:8]), true
			}
		case nl80211StationInfoRXPackets:
			if len(attr.Value) >= 4 {
				out.RXPackets = uint64(hostNativeEndian.Uint32(attr.Value[:4]))
			}
		case nl80211StationInfoTXPackets:
			if len(attr.Value) >= 4 {
				out.TXPackets = uint64(hostNativeEndian.Uint32(attr.Value[:4]))
			}
		}
	}
	if !hasRX64 && hasRX32 {
		out.RXBytes = rx32
	}
	if !hasTX64 && hasTX32 {
		out.TXBytes = tx32
	}
	return out, hasRX64 || hasRX32, hasTX64 || hasTX32, nil
}

func aggregateNL80211WiFiRows(groups ...[]WiFiCounter) []WiFiCounter {
	type awkCounters struct {
		rx, tx, rxp, txp float64
	}
	total := make(map[string]awkCounters)
	walk := newBusyBoxAWKArray()
	for _, group := range groups {
		for _, row := range group {
			mac := normalizeMAC(row.MAC)
			if mac == "" {
				continue
			}
			// trafficchart-wifi's first AWK pass formats every Station block
			// with %.0f before the second AWK process sums duplicate MAC rows.
			// That intermediate decimal text is observable above 2^53, where
			// awk's double representation can round away low counter bits.
			firstPass := func(value uint64) float64 {
				return float64(busyBoxPrintfUint64(float64(value)))
			}
			current := total[mac]
			current.rx += firstPass(row.RXBytes)
			current.tx += firstPass(row.TXBytes)
			current.rxp += firstPass(row.RXPackets)
			current.txp += firstPass(row.TXPackets)
			total[mac] = current
			walk.Insert(mac)
		}
	}
	rows := make([]WiFiCounter, 0, len(total))
	for _, mac := range walk.Keys() {
		current := total[mac]
		// The second AWK pass accumulates the already formatted rows as
		// doubles and applies another %.0f at final emission.
		rows = append(rows, WiFiCounter{
			MAC:     mac,
			RXBytes: busyBoxPrintfUint64(current.rx), TXBytes: busyBoxPrintfUint64(current.tx),
			RXPackets: busyBoxPrintfUint64(current.rxp), TXPackets: busyBoxPrintfUint64(current.txp),
		})
	}
	return rows
}

type nl80211WiFiSnapshot struct {
	Rows          []WiFiCounter
	APInterfaces  int
	Success       int
	Failed        int
	TotalStations int
	TotalCounted  int
}

func readNL80211WiFiSnapshot(candidateNames []string) (nl80211WiFiSnapshot, error) {
	client, err := openNL80211Client()
	if err != nil {
		return nl80211WiFiSnapshot{}, err
	}
	defer client.Close()
	interfaces, err := client.interfaces()
	if err != nil {
		return nl80211WiFiSnapshot{}, err
	}
	byName := make(map[string]nl80211Interface, len(interfaces))
	for _, iface := range interfaces {
		byName[iface.Name] = iface
	}
	snapshot := nl80211WiFiSnapshot{APInterfaces: len(candidateNames)}
	var stationRows [][]WiFiCounter
	for _, name := range candidateNames {
		iface, ok := byName[name]
		if !ok {
			// iw dev saw this AP/mesh interface, but it disappeared from the
			// nl80211 interface dump before station enumeration. This is the
			// same failed station-dump class as a concurrent radio removal.
			snapshot.Failed++
			continue
		}
		rows, stations, counted, err := client.stations(iface.Index)
		if err != nil {
			snapshot.Failed++
			continue
		}
		snapshot.Success++
		snapshot.TotalStations += stations
		snapshot.TotalCounted += counted
		stationRows = append(stationRows, rows)
	}
	snapshot.Rows = aggregateNL80211WiFiRows(stationRows...)
	return snapshot, nil
}

// wifiCommandPath mirrors BusyBox ash's `command -v` lookup for the external
// iw utility. BusyBox reports a regular file even when it lacks execute bits;
// the subsequent command invocation then fails with permission denied. Do
// not use exec.LookPath here because it intentionally rejects that case.
func wifiCommandPath(path, name string) string {
	if name == "" || strings.ContainsRune(name, filepath.Separator) {
		return ""
	}
	entries := filepath.SplitList(path)
	if len(entries) == 0 {
		entries = []string{""}
	}
	for _, dir := range entries {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		absolute, err := filepath.Abs(candidate)
		if err == nil {
			return absolute
		}
	}
	return ""
}

func parseIWDevInterfaces(output string) []string {
	var names []string
	current := ""
	for _, line := range strings.Split(output, "\n") {
		fields := awkFields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Interface" {
			current = ""
			if len(fields) > 1 {
				current = fields[1]
			}
			continue
		}
		if fields[0] == "type" && current != "" && len(fields) > 1 {
			if fields[1] == "AP" || fields[1] == "AP/VLAN" || (fields[1] == "mesh" && len(fields) > 2 && fields[2] == "point") {
				names = append(names, current)
			}
		}
	}
	return names
}

func readIWDevInterfaces(iwPath string) ([]string, error) {
	cmd := exec.Command(iwPath, "dev")
	cmd.Stderr = io.Discard
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("iw dev: %w", err)
	}
	return parseIWDevInterfaces(string(output)), nil
}
