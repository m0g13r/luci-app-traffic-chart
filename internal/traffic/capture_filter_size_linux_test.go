//go:build linux

package traffic

import (
	"encoding/binary"
	"testing"
)

// The kernel charges an attached socket filter against net.core.optmem_max,
// which is only 10240 bytes on 32-bit kernels. A larger program fails to attach
// with ENOMEM and capture falls back to the IP-only filter (every packet is
// delivered to userspace, roughly double CPU load). The optimized filter must
// therefore stay below that limit, including the maximum dynamic UDP port set.
func TestNativeCaptureFilterFitsDefaultOptmemMax(t *testing.T) {
	const optmemMax32Bit = 10240
	const instructionBytes = 8

	var dynamic []uint16
	for i := 0; i < nativeDPIMaxDynamicUDPPorts; i++ {
		dynamic = append(dynamic, uint16(40000+i))
	}
	for name, ports := range map[string][]uint16{"static": nil, "max dynamic UDP ports": dynamic} {
		var program, err = buildIPTransportFilterMode(false)
		if ports != nil {
			program, err = buildIPTransportFilterMode(false, ports)
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if size := len(program) * instructionBytes; size > optmemMax32Bit {
			t.Fatalf("%s: filter is %d bytes (%d instructions), above the 32-bit default net.core.optmem_max of %d",
				name, size, len(program), optmemMax32Bit)
		}
	}
}

func filterTestPacket(v6 bool, proto byte, srcPort, dstPort uint16, ihl int) []byte {
	var packet []byte
	offset := 40
	if v6 {
		packet = make([]byte, 40+8+20)
		packet[0] = 0x60
		packet[6] = proto
	} else {
		offset = ihl * 4
		packet = make([]byte, offset+8+20)
		packet[0] = 0x40 | byte(ihl)
		packet[9] = proto
	}
	binary.BigEndian.PutUint16(packet[offset:], srcPort)
	binary.BigEndian.PutUint16(packet[offset+2:], dstPort)
	return packet
}

// IPv4 (any header length) and IPv6 share the port blocks through the index
// register; both must admit exactly the same ports in both directions.
func TestNativeCaptureFilterSharedPortBlocksAreConsistent(t *testing.T) {
	program, err := buildIPTransportFilterMode(false)
	if err != nil {
		t.Fatal(err)
	}
	const unused = 61234
	for _, proto := range []byte{ipProtoTCP, ipProtoUDP} {
		for port := 0; port <= 65535; port++ {
			want := nativeFilterAccepts(program, filterTestPacket(false, proto, unused, uint16(port), 5))
			for _, ihl := range []int{5, 6, 8} {
				if got := nativeFilterAccepts(program, filterTestPacket(false, proto, unused, uint16(port), ihl)); got != want {
					t.Fatalf("proto %d dst %d ihl %d accept=%v, want %v", proto, port, ihl, got, want)
				}
				if got := nativeFilterAccepts(program, filterTestPacket(false, proto, uint16(port), unused, ihl)); got != want {
					t.Fatalf("proto %d src %d ihl %d accept=%v, want %v", proto, port, ihl, got, want)
				}
			}
			if got := nativeFilterAccepts(program, filterTestPacket(true, proto, unused, uint16(port), 0)); got != want {
				t.Fatalf("IPv6 proto %d dst %d accept=%v, want %v", proto, port, got, want)
			}
			if got := nativeFilterAccepts(program, filterTestPacket(true, proto, uint16(port), unused, 0)); got != want {
				t.Fatalf("IPv6 proto %d src %d accept=%v, want %v", proto, port, got, want)
			}
		}
	}
	for _, v6 := range []bool{false, true} {
		if !nativeFilterAccepts(program, filterTestPacket(v6, ipProtoTCP, unused, 443, 5)) ||
			!nativeFilterAccepts(program, filterTestPacket(v6, ipProtoUDP, unused, 53, 5)) ||
			!nativeFilterAccepts(program, filterTestPacket(v6, ipProtoUDP, 51820, unused, 5)) {
			t.Fatalf("v6=%v: known service ports are not admitted", v6)
		}
		if nativeFilterAccepts(program, filterTestPacket(v6, ipProtoTCP, unused, unused, 5)) ||
			nativeFilterAccepts(program, filterTestPacket(v6, ipProtoUDP, unused, unused, 5)) {
			t.Fatalf("v6=%v: unknown ports are admitted", v6)
		}
	}
}
