//go:build linux

package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func appendNeighbourAttribute(dst []byte, kind uint16, value []byte) []byte {
	length := 4 + len(value)
	start := len(dst)
	dst = append(dst, make([]byte, (length+3)&^3)...)
	hostNativeEndian.PutUint16(dst[start:start+2], uint16(length))
	hostNativeEndian.PutUint16(dst[start+2:start+4], kind)
	copy(dst[start+4:start+length], value)
	return dst
}

func neighbourMessageData(family byte, ifindex int32, destination, mac []byte) []byte {
	data := make([]byte, ndmMessageLen)
	data[0] = family
	hostNativeEndian.PutUint32(data[4:8], uint32(ifindex))
	data = appendNeighbourAttribute(data, ndaDestination, destination)
	data = appendNeighbourAttribute(data, ndaLinkLayerAddress, mac)
	return data
}

func TestFormatNeighbourMessageIPv4AndIPv6(t *testing.T) {
	cases := []struct {
		name        string
		family      byte
		destination []byte
		want        string
	}{
		{
			name: "IPv4", family: syscall.AF_INET,
			destination: []byte{192, 0, 2, 44},
			want:        "192.0.2.44 dev if7 lladdr aa:bb:cc:dd:ee:07",
		},
		{
			name: "IPv6", family: syscall.AF_INET6,
			destination: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x44},
			want:        "2001:db8::44 dev if7 lladdr aa:bb:cc:dd:ee:07",
		},
	}
	mac := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := formatNeighbourMessage(neighbourMessageData(tc.family, 7, tc.destination, mac))
			if err != nil || !ok || got != tc.want {
				t.Fatalf("formatNeighbourMessage() = %q, %v, %v; want %q, true, nil", got, ok, err, tc.want)
			}
		})
	}
}

func TestFormatNeighbourMessageSkipsUnsupportedAndInvalidRecords(t *testing.T) {
	mac := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07}
	cases := []struct {
		name string
		data []byte
	}{
		{"unsupported family", neighbourMessageData(syscall.AF_UNIX, 1, []byte{192, 0, 2, 1}, mac)},
		{"family address mismatch", neighbourMessageData(syscall.AF_INET, 1, make([]byte, 16), mac)},
		{"no link address", neighbourMessageData(syscall.AF_INET, 1, []byte{192, 0, 2, 1}, nil)},
		{"multicast MAC", neighbourMessageData(syscall.AF_INET, 1, []byte{192, 0, 2, 1}, []byte{1, 0, 0, 0, 0, 1})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, ok, err := formatNeighbourMessage(tc.data)
			if err != nil || ok {
				t.Fatalf("formatNeighbourMessage() = ok %v, err %v; want skipped record", ok, err)
			}
		})
	}
}

func TestFormatNeighbourMessageRejectsMalformedAttributes(t *testing.T) {
	data := make([]byte, ndmMessageLen+4)
	data[0] = syscall.AF_INET
	hostNativeEndian.PutUint16(data[ndmMessageLen:ndmMessageLen+2], 3)
	if _, _, err := formatNeighbourMessage(data); err == nil {
		t.Fatal("malformed RTM_NEWNEIGH attribute was accepted")
	}
}

func TestReadNeighbourSnapshotOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "neigh")
	want := "192.0.2.2 dev br-lan lladdr aa:bb:cc:dd:ee:02 REACHABLE\n"
	if err := os.WriteFile(path, []byte(want), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readNeighbourSnapshot(path)
	if err != nil || string(got) != want {
		t.Fatalf("readNeighbourSnapshot() = %q, %v; want %q", got, err, want)
	}
}

func TestKernelNeighbourOutputNetlinkIntegration(t *testing.T) {
	output, err := kernelNeighbourOutput()
	if err != nil {
		t.Skipf("route netlink dump unavailable in this test environment: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[1] != "dev" || fields[3] != "lladdr" {
			t.Fatalf("unexpected neighbour row from netlink: %q", line)
		}
		if canonicalIP(fields[0]) == "" || normalizeMAC(fields[4]) == "" {
			t.Fatalf("invalid neighbour identity from netlink: %q", line)
		}
	}
}
