//go:build linux

package traffic

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
)

func routeAttribute(kind uint16, value []byte) []byte {
	length := 4 + len(value)
	out := make([]byte, (length+3)&^3)
	hostNativeEndian.PutUint16(out[:2], uint16(length))
	hostNativeEndian.PutUint16(out[2:4], kind)
	copy(out[4:length], value)
	return out
}

func routeMessage(family, dstBits, srcBits, table, protocol, scope, routeType byte, flags uint32, attrs ...[]byte) []byte {
	data := make([]byte, rtMessageLen)
	data[0], data[1], data[2], data[4], data[5], data[6], data[7] = family, dstBits, srcBits, table, protocol, scope, routeType
	hostNativeEndian.PutUint32(data[8:12], flags)
	for _, attr := range attrs {
		data = append(data, attr...)
	}
	return data
}

func routeUint32Bytes(value uint32) []byte {
	out := make([]byte, 4)
	hostNativeEndian.PutUint32(out, value)
	return out
}

func TestFormatDefaultRouteMessageIPv4(t *testing.T) {
	data := routeMessage(syscall.AF_INET, 0, 0, rtTableMain, 16, rtScopeUniverse, rtnUnicast, 0,
		routeAttribute(rtaGateway, []byte{192, 0, 2, 1}),
		routeAttribute(rtaOutput, routeUint32Bytes(9876)),
		routeAttribute(rtaPriority, routeUint32Bytes(100)),
	)
	got, ok, err := formatRouteMessage(data, syscall.AF_INET, routeDumpDefault)
	if err != nil || !ok {
		t.Fatalf("formatRouteMessage() = %q, %v, %v", got, ok, err)
	}
	for _, want := range []string{"default", "via 192.0.2.1", "dev if9876", "proto dhcp", "metric 100"} {
		if !strings.Contains(got, want) {
			t.Errorf("route line %q does not contain %q", got, want)
		}
	}
}

func TestRouteMetricSortUsesNumericPriority(t *testing.T) {
	lines := []string{
		"default via 192.0.2.1 dev eth1 metric 100",
		"default via 192.0.2.2 dev eth2 metric 20",
		"default dev eth0",
	}
	sort.SliceStable(lines, func(i, j int) bool {
		mi, mj := routeMetric(lines[i]), routeMetric(lines[j])
		if mi != mj {
			return mi < mj
		}
		return false
	})
	if want := []string{"default dev eth0", "default via 192.0.2.2 dev eth2 metric 20", "default via 192.0.2.1 dev eth1 metric 100"}; !reflect.DeepEqual(lines, want) {
		t.Fatalf("route order = %#v, want %#v", lines, want)
	}
}

func TestFormatDefaultRouteViaAttribute(t *testing.T) {
	via := make([]byte, 2+16)
	hostNativeEndian.PutUint16(via[:2], syscall.AF_INET6)
	copy(via[2:], netip.MustParseAddr("fe80::1").AsSlice())
	data := routeMessage(syscall.AF_INET, 0, 0, rtTableMain, 4, 0, rtnUnicast, 0,
		routeAttribute(rtaVia, via),
		routeAttribute(rtaOutput, routeUint32Bytes(9875)),
	)
	got, ok, err := formatRouteMessage(data, syscall.AF_INET, routeDumpDefault)
	if err != nil || !ok || !strings.Contains(got, "via fe80::1") || !strings.Contains(got, "dev if9875") {
		t.Fatalf("formatRouteMessage() = %q, %v, %v", got, ok, err)
	}
}

func TestFormatDefaultRouteMultipath(t *testing.T) {
	gateway1 := routeAttribute(rtaGateway, []byte{192, 0, 2, 1})
	gateway2 := routeAttribute(rtaGateway, []byte{192, 0, 2, 2})
	makeNexthop := func(index int32, attrs []byte, weight byte) []byte {
		length := 8 + len(attrs)
		out := make([]byte, (length+3)&^3)
		hostNativeEndian.PutUint16(out[:2], uint16(length))
		out[3] = weight
		hostNativeEndian.PutUint32(out[4:8], uint32(index))
		copy(out[8:length], attrs)
		return out
	}
	multipath := append(makeNexthop(1001, gateway1, 0), makeNexthop(1002, gateway2, 2)...)
	data := routeMessage(syscall.AF_INET, 0, 0, rtTableMain, 4, 0, rtnUnicast, 0,
		routeAttribute(rtaMultipath, multipath),
	)
	got, ok, err := formatRouteMessage(data, syscall.AF_INET, routeDumpDefault)
	if err != nil || !ok {
		t.Fatalf("formatRouteMessage() = %q, %v, %v", got, ok, err)
	}
	for _, want := range []string{"nexthop via 192.0.2.1 dev if1001 weight 1", "nexthop via 192.0.2.2 dev if1002 weight 3"} {
		if !strings.Contains(got, want) {
			t.Errorf("multipath line %q missing %q", got, want)
		}
	}
}

func TestFormatIPv6GlobalRouteAndFilters(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:1234::/48")
	data := routeMessage(syscall.AF_INET6, 48, 0, rtTableMain, 2, rtScopeUniverse, rtnUnicast, 0,
		routeAttribute(rtaDestination, prefix.Addr().AsSlice()),
		routeAttribute(rtaOutput, routeUint32Bytes(77)),
	)
	got, ok, err := formatRouteMessage(data, syscall.AF_INET6, routeDumpIPv6Global)
	if err != nil || !ok {
		t.Fatalf("formatRouteMessage() = %q, %v, %v", got, ok, err)
	}
	if !strings.HasPrefix(got, "2001:db8:1234::/48 dev if77") {
		t.Fatalf("unexpected IPv6 route line %q", got)
	}

	policyTable := routeMessage(syscall.AF_INET6, 48, 0, rtTableMain, 2, rtScopeUniverse, rtnUnicast, 0,
		routeAttribute(rtaDestination, prefix.Addr().AsSlice()),
		routeAttribute(rtaTable, routeUint32Bytes(100)),
	)
	if line, keep, err := formatRouteMessage(policyTable, syscall.AF_INET6, routeDumpIPv6Global); err != nil || keep {
		t.Fatalf("policy routing table accepted: %q %v %v", line, keep, err)
	}
	linkScope := routeMessage(syscall.AF_INET6, 48, 0, rtTableMain, 2, 253, rtnUnicast, 0,
		routeAttribute(rtaDestination, prefix.Addr().AsSlice()),
	)
	if line, keep, err := formatRouteMessage(linkScope, syscall.AF_INET6, routeDumpIPv6Global); err != nil || keep {
		t.Fatalf("link-scope route accepted as global: %q %v %v", line, keep, err)
	}
}

func TestFormatRouteMessageRejectsMalformedAttributes(t *testing.T) {
	data := routeMessage(syscall.AF_INET, 0, 0, rtTableMain, 4, 0, rtnUnicast, 0)
	data = append(data, 3, 0, 1, 0)
	if _, _, err := formatRouteMessage(data, syscall.AF_INET, routeDumpDefault); err == nil {
		t.Fatal("malformed route attribute was accepted")
	}
}

func TestReadDefaultRouteSnapshotOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes4")
	want := []byte("default via 192.0.2.1 dev eth0 metric 10\n")
	if err := os.WriteFile(path, want, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", path)
	got, err := readDefaultRouteSnapshot(4)
	if err != nil || string(got) != string(want) {
		t.Fatalf("readDefaultRouteSnapshot() = %q, %v; want %q", got, err, want)
	}
}

func TestKernelRouteOutputNetlinkIntegration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family byte
		mode   routeDumpMode
	}{
		{"IPv4 defaults", syscall.AF_INET, routeDumpDefault},
		{"IPv6 defaults", syscall.AF_INET6, routeDumpDefault},
		{"IPv6 global", syscall.AF_INET6, routeDumpIPv6Global},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, err := kernelRouteOutput(tc.family, tc.mode)
			if err != nil {
				t.Skipf("route netlink dump unavailable in this test environment: %v", err)
			}
			for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
				if line == "" {
					continue
				}
				fields := strings.Fields(line)
				if tc.mode == routeDumpDefault && fields[0] != "default" && routeTypeNameFromLine(fields) == "" {
					t.Fatalf("unexpected default route row %q", line)
				}
				if tc.mode == routeDumpIPv6Global {
					if _, err := netip.ParsePrefix(fields[0]); err != nil {
						t.Fatalf("invalid global IPv6 prefix in %q: %v", line, err)
					}
				}
			}
		})
	}
}

func routeTypeNameFromLine(fields []string) string {
	if len(fields) == 0 {
		return ""
	}
	switch fields[0] {
	case "unreachable", "blackhole", "prohibit", "throw", "local", "broadcast", "multicast", "anycast":
		return fields[0]
	default:
		return ""
	}
}
