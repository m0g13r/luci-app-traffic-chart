//go:build linux

package traffic

import (
	"fmt"
	"testing"
)

// The Go406 dissectors only see packets that pass the capture filter. Pin the
// well-known ports they depend on, in both IP families and both directions,
// and make sure unrelated neighbouring ports remain filtered out.
func TestNativeCaptureBPFIncludesGo406ServiceCandidates(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	tcpPorts := []uint16{4662, 6000, 6003, 6005, 6346, 6881, 6885, 6889, 6969, 51413}
	udpPorts := []uint16{177, 1985, 2029, 6346, 6666, 6667, 6771, 6881, 6889, 6969, 21027, 51413, 64738}
	type packet struct {
		name string
		data []byte
		want bool
	}
	var tests []packet
	for _, port := range tcpPorts {
		tests = append(tests,
			packet{fmt.Sprintf("IPv4 TCP dst %d", port), makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, port, 1, []byte{1}), true},
			packet{fmt.Sprintf("IPv4 TCP src %d", port), makeIPv4TCP("192.0.2.10", "198.51.100.20", port, 50000, 1, []byte{1}), true},
			packet{fmt.Sprintf("IPv6 TCP dst %d", port), makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, port, 1, []byte{1}), true},
		)
	}
	for _, port := range udpPorts {
		tests = append(tests,
			packet{fmt.Sprintf("IPv4 UDP dst %d", port), makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, port, []byte{1}), true},
			packet{fmt.Sprintf("IPv6 UDP dst %d", port), makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, port, []byte{1}), true},
		)
	}
	// Ports next to the admitted ones must stay filtered out so the candidate
	// set does not silently grow into a range.
	for _, port := range []uint16{6006, 6890, 6880, 4663, 51414, 64739, 21028, 1986} {
		tests = append(tests,
			packet{fmt.Sprintf("IPv4 TCP neighbour %d", port), makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, port, 1, []byte{1}), false},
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
