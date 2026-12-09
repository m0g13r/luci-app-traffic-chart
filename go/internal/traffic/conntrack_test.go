package traffic

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// parseConntrackFixture is test-only shorthand for constructing expected Flow
// values. Production obtains snapshots exclusively from the binary ctnetlink
// decoder; this fixture helper is excluded from the application binary.
var conntrackFixtureKV = regexp.MustCompile(`([A-Za-z0-9_]+)=([^ ]+)`)

func parseConntrackFixture(line string) (Flow, error) {
	var flow Flow
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return flow, fmt.Errorf("short conntrack fixture")
	}
	flow.Protocol = strings.ToLower(fields[2])
	flow.Zone = "0"
	if flow.Protocol == "tcp" && len(fields) > 5 && isFixtureState(fields[5]) {
		flow.State = fields[5]
	}
	var srcs, dsts, sports, dports, packets, bytes, types, codes, ids []string
	for _, match := range conntrackFixtureKV.FindAllStringSubmatch(line, -1) {
		key, value := match[1], match[2]
		switch key {
		case "src":
			srcs = append(srcs, value)
		case "dst":
			dsts = append(dsts, value)
		case "sport":
			sports = append(sports, value)
		case "dport":
			dports = append(dports, value)
		case "packets":
			packets = append(packets, value)
		case "bytes":
			bytes = append(bytes, value)
		case "zone":
			flow.Zone = value
		case "type":
			types = append(types, value)
		case "code":
			codes = append(codes, value)
		case "id":
			ids = append(ids, value)
		case "srckey", "dstkey", "spi":
			flow.ExtraID += key + "=" + value + "|"
		}
	}
	if len(srcs) < 2 || len(dsts) < 2 {
		return flow, fmt.Errorf("fixture is missing both tuple directions")
	}
	parseIP := func(raw string) (netip.Addr, error) {
		address, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Addr{}, err
		}
		return address, nil
	}
	var err error
	if flow.Src, err = parseIP(srcs[0]); err != nil {
		return flow, err
	}
	if flow.Dst, err = parseIP(dsts[0]); err != nil {
		return flow, err
	}
	if flow.ReplySrc, err = parseIP(srcs[1]); err != nil {
		return flow, err
	}
	if flow.ReplyDst, err = parseIP(dsts[1]); err != nil {
		return flow, err
	}
	parsePort := func(values []string, index int) uint16 {
		if index >= len(values) {
			return 0
		}
		n, _ := strconv.ParseUint(values[index], 10, 16)
		return uint16(n)
	}
	flow.SrcPort, flow.ReplySPort = parsePort(sports, 0), parsePort(sports, 1)
	flow.DstPort, flow.ReplyDPort = parsePort(dports, 0), parsePort(dports, 1)
	for i := 0; i < 2; i++ {
		if i < len(packets) {
			flow.Packets[i], _ = strconv.ParseUint(packets[i], 10, 64)
		}
		if i < len(bytes) {
			flow.Bytes[i], _ = strconv.ParseUint(bytes[i], 10, 64)
		}
	}
	if flow.Protocol == "icmp" || flow.Protocol == "icmpv6" {
		get := func(values []string) string {
			if len(values) > 0 {
				return values[0]
			}
			return ""
		}
		flow.ExtraID += "type=" + get(types) + ",code=" + get(codes) + ",id=" + get(ids)
	}
	return flow, nil
}

func TestParseConntrackFixturePreservesIPv4MappedIPv6(t *testing.T) {
	line := "ipv6 2 tcp 6 30 ESTABLISHED src=::ffff:192.0.2.10 dst=::ffff:198.51.100.20 sport=51000 dport=443 packets=4 bytes=400 src=::ffff:198.51.100.20 dst=::ffff:192.0.2.10 sport=443 dport=51000 packets=3 bytes=300"
	flow, err := parseConntrackFixture(line)
	if err != nil {
		t.Fatal(err)
	}
	for name, address := range map[string]netip.Addr{
		"source": flow.Src, "destination": flow.Dst,
		"reply source": flow.ReplySrc, "reply destination": flow.ReplyDst,
	} {
		if !address.Is4In6() {
			t.Errorf("%s lost mapped IPv6 family in conntrack fixture: %s", name, address)
		}
	}
}

func isFixtureState(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func TestConntrackFlowKeyIncludesZoneAndOriginalTuple(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	if flow.Key() != "tcp|192.0.2.10|203.0.113.20|51000|443|zone=5|" {
		t.Fatalf("flow key=%q", flow.Key())
	}
}
