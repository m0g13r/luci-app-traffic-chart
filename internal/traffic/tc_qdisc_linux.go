//go:build linux

package traffic

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	rtmNewQdisc  = 36
	rtmGetQdisc  = 38
	tcMessageLen = 20

	tcaKind    = 1
	tcaOptions = 2
	tcaStats   = 3
	tcaStats2  = 7

	tcaStatsBasic = 1
	tcaStatsQueue = 3
	tcaStatsApp   = 4

	tcaCakeBaseRate64     = 2
	tcaCakeDiffserv       = 3
	tcaCakeRTT            = 7
	tcaCakeTarget         = 8
	tcaCakeTinStats       = 10
	tcaCakeMemoryLimit    = 3
	tcaCakeMemoryUsed     = 4
	tcaCakeSentPkts       = 2
	tcaCakeDropPkts       = 4
	tcaCakeECNPackets     = 8
	tcaCakeTargetUS       = 13
	tcaCakeSparseFlows    = 22
	tcaCakeBulkFlows      = 23
	tcaCakeMaxSKBLen      = 25
	tcaFQCoDelXStatsQdisc = 0

	tcaFQCLimit    = 2
	tcaFQCFlows    = 5
	tcaFQCTarget   = 1
	tcaFQCInterval = 3

	tcHandleRoot    = 0xffffffff
	tcHandleIngress = 0xfffffff1
	tcHandleEgress  = 0xfffffff2
)

type tcQdiscNetlinkRecord struct {
	kind    string
	ifindex int
	handle  uint32
	parent  uint32
	options []byte
	attrs   map[uint16][]byte
}

type tcQdiscNetlinkStats struct {
	bytes      *uint64
	packets    *uint64
	drops      *uint64
	overlimits *uint64
	requeues   *uint64
	backlog    *uint64
	qlen       *uint64
	ecnMarks   uint64
	hasECN     bool
	fqCoDel    *tcFQCoDelXStats
	nssFQCoDel *tcNSSFQCoDelXStats
	cake       *tcCakeXStats
}

type tcFQCoDelXStats struct {
	maxPacket      *uint32
	dropOverlimit  *uint32
	eCNMark        *uint32
	newFlowCount   *uint32
	newFlowsLen    *uint32
	oldFlowsLen    *uint32
	ceMark         *uint32
	memoryUsage    *uint32
	dropOvermemory *uint32
}

type tcNSSFQCoDelXStats struct {
	eCNMark       *uint64
	newFlowCount  *uint64
	dropOverlimit *uint64
	newFlowsLen   *uint32
	oldFlowsLen   *uint32
	maxPacket     *uint32
}

type tcCakeTinXStats struct {
	targetUS    *uint32
	sparseFlows *uint32
	bulkFlows   *uint32
	maxSKBLen   *uint32
}

type tcCakeXStats struct {
	memoryUsed  *uint32
	memoryLimit *uint32
	tins        []tcCakeTinXStats
}

// readTCQdiscSnapshot reads qdisc topology and (optionally) counters directly
// from rtnetlink. TC_QDISC_FILE keeps deterministic iproute2-shaped fixtures
// available for tests and diagnostics without making tc a runtime dependency.
func readTCQdiscSnapshot(override, device string, stats bool) ([]byte, error) {
	if override != "" {
		raw, err := os.ReadFile(override)
		if err != nil {
			return nil, err
		}
		return filterTCQdiscOutput(raw, device, stats), nil
	}
	records, err := kernelTCQdiscDump()
	if err != nil {
		return nil, err
	}
	// Resolve all interface indexes from sysfs once per qdisc dump. Calling
	// net.InterfaceByIndex for every qdisc record performs repeated route-
	// netlink interface-table dumps on embedded routers.
	interfaceNames := readInterfaceNamesByIndex("/sys/class/net")
	fallbackNames := make(map[int]string)
	var out strings.Builder
	for _, record := range records {
		name := tcInterfaceNameFromSnapshot(record.ifindex, interfaceNames, fallbackNames)
		if name == "" || (device != "" && name != device) {
			continue
		}
		line := formatTCQdiscHeader(record, name)
		out.WriteString(line)
		out.WriteByte('\n')
		if stats {
			if detail := formatTCQdiscStats(record); detail != "" {
				out.WriteString(detail)
			}
		}
	}
	return []byte(out.String()), nil
}

func kernelTCQdiscDump() ([]tcQdiscNetlinkRecord, error) {
	return kernelTCQdiscDumpForInterface(0)
}

// kernelTCQdiscDumpForInterface mirrors `tc qdisc show [dev IFACE]` at the
// rtnetlink boundary. A zero index requests the global dump used by the
// collector; a non-zero index asks the kernel to dump only that device.
func kernelTCQdiscDumpForInterface(ifindex int) ([]tcQdiscNetlinkRecord, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRouteProtocol)
	if err != nil {
		return nil, fmt.Errorf("open route netlink socket for qdiscs: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind route netlink socket for qdiscs: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	timeout := syscall.NsecToTimeval((5 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return nil, fmt.Errorf("set qdisc netlink receive timeout: %w", err)
	}

	request := make([]byte, netlinkHeaderLen+tcMessageLen)
	hostNativeEndian.PutUint32(request[0:4], uint32(len(request)))
	hostNativeEndian.PutUint16(request[4:6], rtmGetQdisc)
	hostNativeEndian.PutUint16(request[6:8], uint16(syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP))
	hostNativeEndian.PutUint32(request[8:12], 1)
	request[netlinkHeaderLen] = syscall.AF_UNSPEC
	if ifindex < 0 {
		return nil, fmt.Errorf("invalid qdisc dump interface index %d", ifindex)
	}
	hostNativeEndian.PutUint32(request[netlinkHeaderLen+4:netlinkHeaderLen+8], uint32(ifindex))
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("request kernel qdisc dump: %w", err)
	}

	var records []tcQdiscNetlinkRecord
	buffer := make([]byte, 1<<20)
	for {
		n, from, recvErr := syscall.Recvfrom(fd, buffer, 0)
		if recvErr == syscall.EINTR {
			continue
		}
		if recvErr != nil {
			return nil, fmt.Errorf("receive kernel qdisc dump: %w", recvErr)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			return nil, fmt.Errorf("parse kernel qdisc dump: %w", parseErr)
		}
		done := false
		for _, message := range messages {
			if message.Header.Flags&netlinkDumpIntr != 0 {
				return nil, fmt.Errorf("kernel qdisc dump was interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_NOOP:
				continue
			case syscall.NLMSG_DONE:
				done = true
			case syscall.NLMSG_OVERRUN:
				return nil, fmt.Errorf("kernel qdisc dump overrun")
			case syscall.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("short qdisc netlink error response")
				}
				code := int32(hostNativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, fmt.Errorf("kernel qdisc dump: %w", syscall.Errno(-code))
				}
			case rtmNewQdisc:
				record, ok, recordErr := parseTCQdiscMessage(message.Data)
				if recordErr != nil {
					return nil, recordErr
				}
				if ok {
					records = append(records, record)
				}
			}
		}
		if done {
			return records, nil
		}
	}
}

func parseTCQdiscMessage(data []byte) (tcQdiscNetlinkRecord, bool, error) {
	if len(data) < tcMessageLen {
		return tcQdiscNetlinkRecord{}, false, fmt.Errorf("short RTM_NEWQDISC payload")
	}
	ifindex := int(int32(hostNativeEndian.Uint32(data[4:8])))
	if ifindex <= 0 {
		return tcQdiscNetlinkRecord{}, false, nil
	}
	attrs, err := parseRouteAttributes(data[tcMessageLen:])
	if err != nil {
		return tcQdiscNetlinkRecord{}, false, fmt.Errorf("parse qdisc attributes: %w", err)
	}
	kind := strings.TrimRight(string(attrs[tcaKind]), "\x00")
	if kind == "" {
		return tcQdiscNetlinkRecord{}, false, nil
	}
	return tcQdiscNetlinkRecord{
		kind: kind, ifindex: ifindex,
		handle:  hostNativeEndian.Uint32(data[8:12]),
		parent:  hostNativeEndian.Uint32(data[12:16]),
		options: append([]byte(nil), attrs[tcaOptions]...), attrs: attrs,
	}, true, nil
}

func tcInterfaceName(index int) string {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return ""
	}
	return iface.Name
}

// tcInterfaceNameFromSnapshot prefers the per-dump sysfs index map and only
// falls back to net.InterfaceByIndex once for an index absent from sysfs.
// Both successful and unsuccessful fallbacks are cached for this dump.
func tcInterfaceNameFromSnapshot(index int, names, fallback map[int]string) string {
	if name := names[index]; name != "" {
		return name
	}
	if name, ok := fallback[index]; ok {
		return name
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		fallback[index] = ""
		return ""
	}
	fallback[index] = iface.Name
	return iface.Name
}

func tcFormatHandle(handle uint32) string {
	major, minor := handle>>16, handle&0xffff
	if minor == 0 {
		return fmt.Sprintf("%x:", major)
	}
	return fmt.Sprintf("%x:%x", major, minor)
}

func formatTCQdiscHeader(record tcQdiscNetlinkRecord, device string) string {
	parts := []string{"qdisc", record.kind, tcFormatHandle(record.handle)}
	switch record.parent {
	case tcHandleRoot:
		parts = append(parts, "root")
	case tcHandleIngress:
		parts = append(parts, "ingress")
	case tcHandleEgress:
		parts = append(parts, "egress")
	default:
		parts = append(parts, "parent", tcFormatHandle(record.parent))
	}
	parts = append(parts, "dev", device)
	parts = append(parts, formatTCQdiscOptions(record.kind, record.options)...)
	// Include opaque option bytes in topology snapshots. This ensures a new
	// qdisc-specific option affects the fingerprint even before a formatter for
	// that option is added, while remaining invisible to the existing parser.
	if len(record.options) != 0 {
		parts = append(parts, "nlopt="+hex.EncodeToString(record.options))
	}
	return strings.Join(parts, " ")
}

func formatTCQdiscOptions(kind string, raw []byte) []string {
	attrs, err := parseRouteAttributes(raw)
	if err != nil {
		return nil
	}
	var out []string
	switch kind {
	case "cake":
		if rate := attrs[tcaCakeBaseRate64]; len(rate) >= 8 {
			if value := hostNativeEndian.Uint64(rate[:8]); value > 0 && value <= ^uint64(0)/8 {
				// TCA_CAKE_BASE_RATE64 stores bytes per second; tc_print_rate
				// converts that value to bits per second for display.
				out = append(out, "bandwidth", tcFormatBitRate(value*8))
			}
		}
		if rtt := attrs[tcaCakeRTT]; len(rtt) >= 4 {
			out = append(out, "rtt", tcFormatMicroseconds(hostNativeEndian.Uint32(rtt[:4])))
		}
		if target := attrs[tcaCakeTarget]; len(target) >= 4 {
			out = append(out, "target", tcFormatMicroseconds(hostNativeEndian.Uint32(target[:4])))
		}
		if diffserv := attrs[tcaCakeDiffserv]; len(diffserv) >= 4 {
			modes := map[uint32]string{0: "diffserv3", 1: "diffserv4", 2: "diffserv8", 3: "besteffort", 4: "precedence"}
			if mode, ok := modes[hostNativeEndian.Uint32(diffserv[:4])]; ok {
				out = append(out, mode)
			}
		}
	case "nsstbl":
		if raw := attrs[tcaNSSNSSTBLParms]; len(raw) >= tcNSSNSSTBLQoptSize {
			if rate := hostNativeEndian.Uint32(raw[4:8]); rate > 0 {
				out = append(out, "rate", tcFormatBitRate(uint64(rate)*8))
			}
		}
	case "nssfq_codel":
		if raw := attrs[tcaNSSNSSCODELParms]; len(raw) >= tcNSSNSSCODELQoptSize {
			if limit := hostNativeEndian.Uint32(raw[4:8]); limit > 0 {
				out = append(out, "limit", strconv.FormatUint(uint64(limit), 10)+"p")
			}
			if flows := hostNativeEndian.Uint32(raw[12:16]); flows > 0 {
				out = append(out, "flows", strconv.FormatUint(uint64(flows), 10))
			}
			if target := hostNativeEndian.Uint32(raw[0:4]); target > 0 {
				out = append(out, "target", tcFormatMicroseconds(target))
			}
			if interval := hostNativeEndian.Uint32(raw[8:12]); interval > 0 {
				out = append(out, "interval", tcFormatMicroseconds(interval))
			}
		}
	case "fq_codel", "fq-codel":
		if limit := attrs[tcaFQCLimit]; len(limit) >= 4 {
			out = append(out, "limit", strconv.FormatUint(uint64(hostNativeEndian.Uint32(limit[:4])), 10)+"p")
		}
		if flows := attrs[tcaFQCFlows]; len(flows) >= 4 {
			out = append(out, "flows", strconv.FormatUint(uint64(hostNativeEndian.Uint32(flows[:4])), 10))
		}
		if target := attrs[tcaFQCTarget]; len(target) >= 4 {
			out = append(out, "target", tcFormatMicroseconds(hostNativeEndian.Uint32(target[:4])))
		}
		if interval := attrs[tcaFQCInterval]; len(interval) >= 4 {
			out = append(out, "interval", tcFormatMicroseconds(hostNativeEndian.Uint32(interval[:4])))
		}
	}
	return out
}

func tcFormatBitRate(bitsPerSecond uint64) string {
	// Mirrors iproute2's print_rate() with use_iec disabled. In particular,
	// non-integral values below 1 Mbit/s stay in bit/s; above that threshold
	// the formatter promotes only when exact decimal divisibility permits it.
	units := [...]string{"", "K", "M", "G", "T"}
	value := bitsPerSecond
	unit := 0
	for unit < len(units)-1 {
		if value < 1000 || (value%1000 != 0 && value < 1_000_000) {
			break
		}
		value /= 1000
		unit++
	}
	return strconv.FormatUint(value, 10) + units[unit] + "bit"
}

func tcFormatMicroseconds(usec uint32) string {
	// Mirrors iproute2's sprint_time(): one decimal place for milliseconds
	// and seconds, otherwise an integer number of microseconds.
	if usec >= 1_000_000 {
		return strconv.FormatFloat(float64(usec)/1_000_000, 'f', 1, 64) + "s"
	}
	if usec >= 1_000 {
		return strconv.FormatFloat(float64(usec)/1_000, 'f', 1, 64) + "ms"
	}
	return strconv.FormatUint(uint64(usec), 10) + "us"
}

// tcFormatSize mirrors iproute2's sprint_size(): it uses binary Kb/Mb
// suffixes only when rounding to the nearest unit stays within the same
// tolerance as tc_util.c. The suffix spelling is intentionally lowercase b.
func tcFormatSize(size uint32) string {
	formatUnit := func(unit, tolerance uint64, suffix string) (string, bool) {
		n := uint64(size)
		q, r := n/unit, n%unit
		// C rint() uses round-to-nearest, ties-to-even under the default mode.
		if 2*r > unit || (2*r == unit && q%2 != 0) {
			q++
		}
		rounded := q * unit
		var difference uint64
		if rounded > n {
			difference = rounded - n
		} else {
			difference = n - rounded
		}
		if difference < tolerance {
			return strconv.FormatUint(q, 10) + suffix, true
		}
		return "", false
	}

	if size >= 1024*1024 {
		if value, ok := formatUnit(1024*1024, 1024, "Mb"); ok {
			return value
		}
	}
	if size >= 1024 {
		if value, ok := formatUnit(1024, 16, "Kb"); ok {
			return value
		}
	}
	return strconv.FormatUint(uint64(size), 10) + "b"
}

func formatTCQdiscStats(record tcQdiscNetlinkRecord) string {
	stats := parseTCQdiscStats(record)
	var out strings.Builder
	if stats.bytes != nil || stats.packets != nil {
		bytes, packets := uint64(0), uint64(0)
		if stats.bytes != nil {
			bytes = *stats.bytes
		}
		if stats.packets != nil {
			packets = *stats.packets
		}
		fmt.Fprintf(&out, " Sent %d bytes %d pkt", bytes, packets)
		if stats.drops != nil || stats.overlimits != nil || stats.requeues != nil {
			drops, overlimits, requeues := uint64(0), uint64(0), uint64(0)
			if stats.drops != nil {
				drops = *stats.drops
			}
			if stats.overlimits != nil {
				overlimits = *stats.overlimits
			}
			if stats.requeues != nil {
				requeues = *stats.requeues
			}
			fmt.Fprintf(&out, " (dropped %d, overlimits %d requeues %d)", drops, overlimits, requeues)
		}
		out.WriteByte('\n')
	}
	if stats.backlog != nil || stats.qlen != nil {
		backlog, qlen := uint64(0), uint64(0)
		if stats.backlog != nil {
			backlog = *stats.backlog
		}
		if stats.qlen != nil {
			qlen = *stats.qlen
		}
		fmt.Fprintf(&out, " backlog %db %dp requeues 0\n", backlog, qlen)
	}
	if stats.hasECN {
		fmt.Fprintf(&out, " marks %d\n", stats.ecnMarks)
	}
	if x := stats.fqCoDel; x != nil {
		baseFields := make([]string, 0, 10)
		flowFields := make([]string, 0, 4)
		appendU32 := func(fields *[]string, name string, value *uint32) {
			if value != nil {
				*fields = append(*fields, name, strconv.FormatUint(uint64(*value), 10))
			}
		}
		appendU32(&baseFields, "maxpacket", x.maxPacket)
		appendU32(&baseFields, "drop_overlimit", x.dropOverlimit)
		appendU32(&baseFields, "new_flow_count", x.newFlowCount)
		appendU32(&baseFields, "ecn_mark", x.eCNMark)
		appendU32(&baseFields, "ce_mark", x.ceMark)
		appendU32(&baseFields, "memory_usage", x.memoryUsage)
		appendU32(&baseFields, "drop_overmemory", x.dropOvermemory)
		appendU32(&flowFields, "new_flows_len", x.newFlowsLen)
		appendU32(&flowFields, "old_flows_len", x.oldFlowsLen)
		if len(baseFields) != 0 {
			fmt.Fprintf(&out, " %s\n", strings.Join(baseFields, " "))
		}
		if len(flowFields) != 0 {
			fmt.Fprintf(&out, " %s\n", strings.Join(flowFields, " "))
		}
	}
	if x := stats.nssFQCoDel; x != nil {
		baseFields := make([]string, 0, 8)
		flowFields := make([]string, 0, 4)
		appendU64 := func(fields *[]string, name string, value *uint64) {
			if value != nil {
				*fields = append(*fields, name, strconv.FormatUint(*value, 10))
			}
		}
		appendU32 := func(fields *[]string, name string, value *uint32) {
			if value != nil {
				*fields = append(*fields, name, strconv.FormatUint(uint64(*value), 10))
			}
		}
		appendU32(&baseFields, "maxpacket", x.maxPacket)
		appendU64(&baseFields, "drop_overlimit", x.dropOverlimit)
		appendU64(&baseFields, "new_flow_count", x.newFlowCount)
		appendU64(&baseFields, "ecn_mark", x.eCNMark)
		appendU32(&flowFields, "new_flows_len", x.newFlowsLen)
		appendU32(&flowFields, "old_flows_len", x.oldFlowsLen)
		if len(baseFields) != 0 {
			fmt.Fprintf(&out, " %s\n", strings.Join(baseFields, " "))
		}
		if len(flowFields) != 0 {
			fmt.Fprintf(&out, " %s\n", strings.Join(flowFields, " "))
		}
	}
	if cake := stats.cake; cake != nil {
		if cake.memoryUsed != nil && cake.memoryLimit != nil {
			fmt.Fprintf(&out, " memory used: %s of %s\n", tcFormatSize(*cake.memoryUsed), tcFormatSize(*cake.memoryLimit))
		}
		formatTinValues := func(label string, value func(tcCakeTinXStats) *uint32, format func(uint32) string) {
			values := make([]string, 0, len(cake.tins))
			for _, tin := range cake.tins {
				if v := value(tin); v != nil {
					if format == nil {
						values = append(values, strconv.FormatUint(uint64(*v), 10))
					} else {
						values = append(values, format(*v))
					}
				}
			}
			if len(values) != 0 {
				fmt.Fprintf(&out, " %s %s\n", label, strings.Join(values, " "))
			}
		}
		formatTinValues("target", func(t tcCakeTinXStats) *uint32 { return t.targetUS }, func(v uint32) string { return tcFormatMicroseconds(v) })
		formatTinValues("sp_flows", func(t tcCakeTinXStats) *uint32 { return t.sparseFlows }, nil)
		formatTinValues("bk_flows", func(t tcCakeTinXStats) *uint32 { return t.bulkFlows }, nil)
		formatTinValues("max_len", func(t tcCakeTinXStats) *uint32 { return t.maxSKBLen }, nil)
	}
	return out.String()
}

func parseTCQdiscStats(record tcQdiscNetlinkRecord) tcQdiscNetlinkStats {
	var result tcQdiscNetlinkStats
	if legacy := record.attrs[tcaStats]; len(legacy) >= 36 {
		bytes := hostNativeEndian.Uint64(legacy[0:8])
		packets := uint64(hostNativeEndian.Uint32(legacy[8:12]))
		drops := uint64(hostNativeEndian.Uint32(legacy[12:16]))
		over := uint64(hostNativeEndian.Uint32(legacy[16:20]))
		qlen := uint64(hostNativeEndian.Uint32(legacy[28:32]))
		backlog := uint64(hostNativeEndian.Uint32(legacy[32:36]))
		result.bytes, result.packets = &bytes, &packets
		result.drops, result.overlimits = &drops, &over
		result.qlen, result.backlog = &qlen, &backlog
	}
	if raw := record.attrs[tcaStats2]; len(raw) != 0 {
		attrs, err := parseRouteAttributes(raw)
		if err == nil {
			if basic := attrs[tcaStatsBasic]; len(basic) >= 12 {
				bytes := hostNativeEndian.Uint64(basic[:8])
				packets := uint64(hostNativeEndian.Uint32(basic[8:12]))
				result.bytes, result.packets = &bytes, &packets
			}
			if queue := attrs[tcaStatsQueue]; len(queue) >= 20 {
				qlen := uint64(hostNativeEndian.Uint32(queue[0:4]))
				backlog := uint64(hostNativeEndian.Uint32(queue[4:8]))
				drops := uint64(hostNativeEndian.Uint32(queue[8:12]))
				requeues := uint64(hostNativeEndian.Uint32(queue[12:16]))
				overlimits := uint64(hostNativeEndian.Uint32(queue[16:20]))
				result.qlen, result.backlog = &qlen, &backlog
				result.drops, result.requeues, result.overlimits = &drops, &requeues, &overlimits
			}
			if app := attrs[tcaStatsApp]; len(app) != 0 {
				switch record.kind {
				case "cake":
					result.ecnMarks, result.hasECN = parseTCQdiscCakeECN(app)
					result.cake = parseTCQdiscCakeXStats(app)
				case "fq_codel":
					result.fqCoDel = parseTCQdiscFQCoDelXStats(app)
				case "nssfq_codel":
					result.nssFQCoDel = parseTCQdiscNSSFQCoDelXStats(app)
				}
			}
		}
	}
	return result
}

func tcStatsU32(raw []byte, offset int) *uint32 {
	if offset < 0 || len(raw) < offset+4 {
		return nil
	}
	value := hostNativeEndian.Uint32(raw[offset : offset+4])
	return &value
}

// TCA_STATS_APP for fq_codel is struct tc_fq_codel_xstats: a u32 type
// discriminator followed by the qdisc counters in kernel UAPI order. Accept
// shorter payloads from older kernels and only expose fields actually sent.
func parseTCQdiscFQCoDelXStats(raw []byte) *tcFQCoDelXStats {
	if len(raw) < 4 || hostNativeEndian.Uint32(raw[:4]) != tcaFQCoDelXStatsQdisc {
		return nil
	}
	x := &tcFQCoDelXStats{
		maxPacket:      tcStatsU32(raw, 4),
		dropOverlimit:  tcStatsU32(raw, 8),
		eCNMark:        tcStatsU32(raw, 12),
		newFlowCount:   tcStatsU32(raw, 16),
		newFlowsLen:    tcStatsU32(raw, 20),
		oldFlowsLen:    tcStatsU32(raw, 24),
		ceMark:         tcStatsU32(raw, 28),
		memoryUsage:    tcStatsU32(raw, 32),
		dropOvermemory: tcStatsU32(raw, 36),
	}
	if x.maxPacket == nil && x.dropOverlimit == nil && x.eCNMark == nil && x.newFlowCount == nil && x.newFlowsLen == nil && x.oldFlowsLen == nil && x.ceMark == nil && x.memoryUsage == nil && x.dropOvermemory == nil {
		return nil
	}
	return x
}

func tcStatsU64(raw []byte, offset int) *uint64 {
	if offset < 0 || len(raw) < offset+8 {
		return nil
	}
	value := hostNativeEndian.Uint64(raw[offset : offset+8])
	return &value
}

// NSS FQ-CoDel has a vendor-specific TCA_STATS_APP layout. Unlike upstream
// fq_codel it has no leading type discriminator: three u64 lifetime counters
// are followed by three u32 instantaneous queue fields.
func parseTCQdiscNSSFQCoDelXStats(raw []byte) *tcNSSFQCoDelXStats {
	x := &tcNSSFQCoDelXStats{
		eCNMark:       tcStatsU64(raw, 0),
		newFlowCount:  tcStatsU64(raw, 8),
		dropOverlimit: tcStatsU64(raw, 16),
		newFlowsLen:   tcStatsU32(raw, 24),
		oldFlowsLen:   tcStatsU32(raw, 28),
		maxPacket:     tcStatsU32(raw, 32),
	}
	if x.eCNMark == nil && x.newFlowCount == nil && x.dropOverlimit == nil && x.newFlowsLen == nil && x.oldFlowsLen == nil && x.maxPacket == nil {
		return nil
	}
	return x
}

func parseTCQdiscCakeXStats(raw []byte) *tcCakeXStats {
	attrs, err := parseRouteAttributes(raw)
	if err != nil {
		return nil
	}
	x := &tcCakeXStats{}
	if value := attrs[tcaCakeMemoryUsed]; len(value) >= 4 {
		x.memoryUsed = tcStatsU32(value, 0)
	}
	if value := attrs[tcaCakeMemoryLimit]; len(value) >= 4 {
		x.memoryLimit = tcStatsU32(value, 0)
	}
	if rawTins := attrs[tcaCakeTinStats]; len(rawTins) != 0 {
		tins, parseErr := parseRouteAttributes(rawTins)
		if parseErr == nil {
			indices := make([]int, 0, len(tins))
			for index := range tins {
				indices = append(indices, int(index))
			}
			sort.Ints(indices)
			for _, index := range indices {
				rawTin := tins[uint16(index)]
				values, tinErr := parseRouteAttributes(rawTin)
				if tinErr != nil {
					continue
				}
				x.tins = append(x.tins, tcCakeTinXStats{
					targetUS:    tcStatsU32(values[tcaCakeTargetUS], 0),
					sparseFlows: tcStatsU32(values[tcaCakeSparseFlows], 0),
					bulkFlows:   tcStatsU32(values[tcaCakeBulkFlows], 0),
					maxSKBLen:   tcStatsU32(values[tcaCakeMaxSKBLen], 0),
				})
			}
		}
	}
	if x.memoryUsed == nil && x.memoryLimit == nil && len(x.tins) == 0 {
		return nil
	}
	return x
}

func parseTCQdiscCakeECN(raw []byte) (uint64, bool) {
	cake, err := parseRouteAttributes(raw)
	if err != nil {
		return 0, false
	}
	tins := cake[tcaCakeTinStats]
	if len(tins) == 0 {
		return 0, false
	}
	// Tins are indexed nested attributes. Each tin contains its own stats.
	tinAttrs, err := parseRouteAttributes(tins)
	if err != nil {
		return 0, false
	}
	var total uint64
	found := false
	for _, tin := range tinAttrs {
		attrs, parseErr := parseRouteAttributes(tin)
		if parseErr != nil {
			continue
		}
		if rawCount := attrs[tcaCakeECNPackets]; len(rawCount) >= 4 {
			total += uint64(hostNativeEndian.Uint32(rawCount[:4]))
			found = true
		}
	}
	return total, found
}
