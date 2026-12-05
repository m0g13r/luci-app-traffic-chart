//go:build linux

package traffic

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func appendAddressAttribute(dst []byte, kind uint16, value []byte) []byte {
	length := 4 + len(value)
	start := len(dst)
	dst = append(dst, make([]byte, (length+3)&^3)...)
	hostNativeEndian.PutUint16(dst[start:start+2], uint16(length))
	hostNativeEndian.PutUint16(dst[start+2:start+4], kind)
	copy(dst[start+4:start+length], value)
	return dst
}

func interfaceAddressMessage(family, prefixBits byte, ifindex uint32, attrs ...struct {
	kind  uint16
	value []byte
}) []byte {
	data := make([]byte, ifAddrMessageLen)
	data[0] = family
	data[1] = prefixBits
	data[3] = 0 // RT_SCOPE_UNIVERSE
	hostNativeEndian.PutUint32(data[4:8], ifindex)
	for _, attr := range attrs {
		data = appendAddressAttribute(data, attr.kind, attr.value)
	}
	return data
}

func addressAttr(kind uint16, value []byte) struct {
	kind  uint16
	value []byte
} {
	return struct {
		kind  uint16
		value []byte
	}{kind: kind, value: value}
}

func TestFormatInterfaceAddressMessageIPv4PrefersLocal(t *testing.T) {
	data := interfaceAddressMessage(syscall.AF_INET, 24, 7,
		addressAttr(ifaAddress, []byte{192, 0, 2, 1}), // peer on P2P links
		addressAttr(ifaLocal, []byte{192, 0, 2, 2}),
	)
	got, ok, err := formatInterfaceAddressMessage(data)
	if err != nil || !ok {
		t.Fatalf("formatInterfaceAddressMessage() = %q, %v, %v", got, ok, err)
	}
	if !strings.Contains(got, "inet 192.0.2.2/24") {
		t.Fatalf("IPv4 local address not selected: %q", got)
	}
	inv := newHostInventory()
	parseRouterAddresses(got, inv)
	if !inv.router["192.0.2.2"] || inv.router["192.0.2.1"] {
		t.Fatalf("parsed router addresses = %#v; want only local IPv4", inv.router)
	}
}

func TestFormatInterfaceAddressMessageIPv6(t *testing.T) {
	want := netip.MustParseAddr("2001:db8::20")
	data := interfaceAddressMessage(syscall.AF_INET6, 64, 9,
		addressAttr(ifaAddress, want.AsSlice()),
	)
	got, ok, err := formatInterfaceAddressMessage(data)
	if err != nil || !ok {
		t.Fatalf("formatInterfaceAddressMessage() = %q, %v, %v", got, ok, err)
	}
	if !strings.Contains(got, "inet6 2001:db8::20/64") {
		t.Fatalf("unexpected IPv6 address row %q", got)
	}
	inv := newHostInventory()
	parseRouterAddresses(got, inv)
	if !inv.router[expandIPv6(want)] {
		t.Fatalf("IPv6 router address not recorded: %#v", inv.router)
	}
}

func TestFormatInterfaceAddressMessageSkipsInvalidRecords(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"unsupported family", interfaceAddressMessage(syscall.AF_UNIX, 8, 1)},
		{"invalid IPv4 prefix", interfaceAddressMessage(syscall.AF_INET, 33, 1, addressAttr(ifaLocal, []byte{192, 0, 2, 1}))},
		{"missing address", interfaceAddressMessage(syscall.AF_INET, 24, 1)},
		{"wrong address size", interfaceAddressMessage(syscall.AF_INET6, 64, 1, addressAttr(ifaAddress, []byte{192, 0, 2, 1}))},
		{"invalid interface index", interfaceAddressMessage(syscall.AF_INET, 24, 0, addressAttr(ifaLocal, []byte{192, 0, 2, 1}))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if line, ok, err := formatInterfaceAddressMessage(tc.data); err != nil || ok {
				t.Fatalf("formatInterfaceAddressMessage() = %q, %v, %v; want skipped record", line, ok, err)
			}
		})
	}
}

func TestFormatInterfaceAddressMessageRejectsMalformedAttributes(t *testing.T) {
	data := make([]byte, ifAddrMessageLen+4)
	data[0] = syscall.AF_INET
	hostNativeEndian.PutUint32(data[4:8], 1)
	hostNativeEndian.PutUint16(data[ifAddrMessageLen:ifAddrMessageLen+2], 3)
	if _, _, err := formatInterfaceAddressMessage(data); err == nil {
		t.Fatal("malformed RTM_NEWADDR attribute was accepted")
	}
}

func TestReadInterfaceAddressSnapshotOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addr")
	want := "2: br-lan inet 192.168.1.1/24 scope global br-lan\n"
	if err := os.WriteFile(path, []byte(want), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readInterfaceAddressSnapshot(path)
	if err != nil || string(got) != want {
		t.Fatalf("readInterfaceAddressSnapshot() = %q, %v; want %q", got, err, want)
	}
}

func TestKernelInterfaceAddressOutputNetlinkIntegration(t *testing.T) {
	output, err := kernelInterfaceAddressOutput()
	if err != nil {
		t.Skipf("route netlink address dump unavailable in this test environment: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[2] != "inet" && fields[2] != "inet6" {
			t.Fatalf("unexpected address row from netlink: %q", line)
		}
		address := strings.SplitN(fields[3], "/", 2)[0]
		if canonicalIP(address) == "" {
			t.Fatalf("invalid interface address in netlink row: %q", line)
		}
	}
}

func TestReadInterfaceNamesByIndexUsesSysfs(t *testing.T) {
	sysNet := t.TempDir()
	for name, index := range map[string]string{"br-lan": "7\n", "wan": "2\n"} {
		path := filepath.Join(sysNet, name)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "ifindex"), []byte(index), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got := readInterfaceNamesByIndex(sysNet)
	if got[7] != "br-lan" || got[2] != "wan" {
		t.Fatalf("readInterfaceNamesByIndex() = %#v; want indexes 7=br-lan and 2=wan", got)
	}
}

func TestFormatInterfaceAddressMessageUsesPreloadedInterfaceName(t *testing.T) {
	data := interfaceAddressMessage(syscall.AF_INET, 24, 7,
		addressAttr(ifaLocal, []byte{192, 0, 2, 1}),
	)
	got, ok, err := formatInterfaceAddressMessageWithNames(data, map[int]string{7: "br-lan"}, map[int]string{})
	if err != nil || !ok {
		t.Fatalf("formatInterfaceAddressMessageWithNames() = %q, %v, %v", got, ok, err)
	}
	if !strings.Contains(got, "br-lan inet 192.0.2.1/24") {
		t.Fatalf("preloaded interface name not used: %q", got)
	}
}
