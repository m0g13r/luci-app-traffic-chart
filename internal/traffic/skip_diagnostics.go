package traffic

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
)

const (
	maxSkipSources = 100
	skipTopLimit   = 5
)

type skipFlowBaseline struct {
	bytes    uint64
	lastSeen uint64
}

// trackUnclassifiedPublicFlow mirrors trafficchart-agg's skip_track() path.
// It records byte deltas for flows whose two original endpoints are public,
// but which the normal client/router attribution rules intentionally omit.
func (a *Aggregator) trackUnclassifiedPublicFlow(flow Flow) {
	if !flow.Src.IsValid() || !flow.Dst.IsValid() || isNonHost(flow.Src) || isNonHost(flow.Dst) {
		return
	}
	if a.isLAN(flow.Src) || a.isLAN(flow.Dst) {
		return
	}

	key := skipFlowKey(flow)
	if key == "" {
		return
	}
	total := addSaturating(flow.Bytes[0], flow.Bytes[1])
	baseline, exists := a.skipBaselines[key]
	var delta uint64
	if exists {
		if total < baseline.bytes {
			delta = total // Counter reset or tuple reuse.
		} else {
			delta = total - baseline.bytes
		}
	} else if !a.warm && awkLessEqual(float64(total), a.cfg.BirthMaxBytes) {
		delta = total
	}
	a.skipBaselines[key] = skipFlowBaseline{bytes: total, lastSeen: a.skipPollSequence}
	if delta == 0 {
		return
	}
	a.skipBytes = addSaturating(a.skipBytes, delta)

	source := appTupleAddrKey(flow.Src)
	if _, exists := a.skipByIP[source]; !exists && len(a.skipByIP) >= maxSkipSources {
		return
	}
	a.skipByIP[source] = addSaturating(a.skipByIP[source], delta)
	// `skip_ip[src] += d` creates the AWK array element on first use.
	if a.skipIPOrder == nil {
		a.skipIPOrder = newBusyBoxAWKArray()
	}
	a.skipIPOrder.Insert(source)
}

// skipFlowKey follows the original diagnostic identity: protocol, original
// source/destination and the original transport or ICMP selector. Conntrack
// zones deliberately remain outside this legacy diagnostic key.
func skipFlowKey(flow Flow) string {
	protocol := strings.ToLower(flow.Protocol)
	selector := ""
	switch protocol {
	case "tcp", "udp", "udplite", "sctp", "dccp":
		selector = fmt.Sprintf("sport=%d dport=%d", flow.SrcPort, flow.DstPort)
	case "icmp", "icmpv6":
		selector = strings.ReplaceAll(flow.ExtraID, ",", " ")
	default:
		selector = flow.ExtraID
	}
	return protocol + "|" + appTupleAddrKey(flow.Src) + "|" + appTupleAddrKey(flow.Dst) + "|" + selector
}

// skipTopRows mirrors skip_json(): five passes over `for (k in skip_ip)` that
// pick the first strictly largest unused entry, so equal byte totals keep the
// BusyBox hash-walk order of the raw source key. Display shortening
// (v6short) is applied only to the emitted address.
func (a *Aggregator) skipTopRows() [][]any {
	if a.skipIPOrder == nil {
		a.skipIPOrder = newBusyBoxAWKArray()
	}
	// Keys seeded outside skip_track() (fixtures) enter in sorted order.
	var missing []string
	for address := range a.skipByIP {
		if !a.skipIPOrder.Contains(address) {
			missing = append(missing, address)
		}
	}
	sort.Strings(missing)
	for _, address := range missing {
		a.skipIPOrder.Insert(address)
	}
	type skipRow struct {
		key   string
		bytes uint64
	}
	rows := make([]skipRow, 0, len(a.skipByIP))
	for _, key := range a.skipIPOrder.Keys() {
		if bytes := a.skipByIP[key]; bytes > 0 {
			rows = append(rows, skipRow{key: key, bytes: bytes})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].bytes > rows[j].bytes })
	if len(rows) > skipTopLimit {
		rows = rows[:skipTopLimit]
	}
	out := make([][]any, 0, len(rows))
	for _, row := range rows {
		address := row.key
		if parsed, err := netip.ParseAddr(address); err == nil {
			address = legacyIPv6Short(parsed)
		}
		out = append(out, []any{address, row.bytes})
	}
	return out
}

func addSaturating(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}
