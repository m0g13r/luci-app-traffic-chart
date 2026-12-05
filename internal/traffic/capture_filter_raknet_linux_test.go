//go:build linux

package traffic

import (
	"fmt"
	"testing"
)

// RakNet only reaches the dissector on its default (Minecraft Bedrock) ports.
func TestNativeCaptureBPFIncludesRakNetPorts(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	type packet struct {
		name string
		data []byte
		want bool
	}
	var tests []packet
	for _, port := range []uint16{19132, 19133} {
		tests = append(tests,
			packet{fmt.Sprintf("IPv4 UDP dst %d", port), makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, port, []byte{1}), true},
			packet{fmt.Sprintf("IPv4 UDP src %d", port), makeIPv4UDP("192.0.2.10", "198.51.100.20", port, 50000, []byte{1}), true},
			packet{fmt.Sprintf("IPv6 UDP dst %d", port), makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, port, []byte{1}), true},
		)
	}
	for _, port := range []uint16{19131, 19134, 19130} {
		tests = append(tests,
			packet{fmt.Sprintf("IPv4 UDP neighbour %d", port), makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, port, []byte{1}), false},
		)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, tc.data); got != tc.want {
				t.Fatalf("filter accept=%v, want %v", got, tc.want)
			}
		})
	}
}
