//go:build linux

package traffic

import (
	"encoding/binary"
	"syscall"
	"testing"
)

func nativeFilterExecuteCount(program []syscall.SockFilter, packet []byte) (bool, int) {
	var a, x uint32
	steps := 0
	for pc := 0; pc >= 0 && pc < len(program); pc++ {
		steps++
		instruction := program[pc]
		switch instruction.Code {
		case bpfLD | bpfB | bpfABS:
			offset := int(instruction.K)
			if offset >= len(packet) {
				return false, steps
			}
			a = uint32(packet[offset])
		case bpfLD | bpfH | bpfABS:
			offset := int(instruction.K)
			if offset+2 > len(packet) {
				return false, steps
			}
			a = uint32(binary.BigEndian.Uint16(packet[offset : offset+2]))
		case bpfLD | bpfH | bpfIND:
			offset := int(x + instruction.K)
			if offset+2 > len(packet) {
				return false, steps
			}
			a = uint32(binary.BigEndian.Uint16(packet[offset : offset+2]))
		case bpfLDX | bpfW | bpfIMM:
			x = instruction.K
		case bpfLDX | bpfB | bpfMSH:
			offset := int(instruction.K)
			if offset >= len(packet) {
				return false, steps
			}
			x = uint32(packet[offset]&0x0f) * 4
		case bpfALU | bpfAND | bpfK:
			a &= instruction.K
		case bpfJMP | bpfJEQ | bpfK:
			if a == instruction.K {
				pc += int(instruction.Jt)
			} else {
				pc += int(instruction.Jf)
			}
		case bpfJMP | bpfJGT | bpfK:
			if a > instruction.K {
				pc += int(instruction.Jt)
			} else {
				pc += int(instruction.Jf)
			}
		case bpfJMP | bpfJA | bpfK:
			pc += int(instruction.K)
		case bpfRET | bpfK:
			return instruction.K != 0, steps
		default:
			return false, steps
		}
	}
	return false, steps
}

var captureBPFCPUSink bool

func BenchmarkCaptureBPFOutgoingHTTPSv4(b *testing.B) {
	program, err := buildIPTransportFilter()
	if err != nil {
		b.Fatal(err)
	}
	packet := makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 443, 100, []byte{0x17, 0x03, 0x03, 0, 1, 0})
	accepted, steps := nativeFilterExecuteCount(program, packet)
	if !accepted {
		b.Fatal("outgoing HTTPS fixture rejected")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		captureBPFCPUSink = nativeFilterAccepts(program, packet)
	}
	b.ReportMetric(float64(len(program)), "program-insns")
	b.ReportMetric(float64(steps), "executed-insns/op")
}

func BenchmarkCaptureBPFOutgoingHTTPSv6(b *testing.B) {
	program, err := buildIPTransportFilter()
	if err != nil {
		b.Fatal(err)
	}
	packet := makeIPv6TCP("2001:db8::10", "2001:db8::20", 52000, 443, 100, []byte{0x17, 0x03, 0x03, 0, 1, 0})
	accepted, steps := nativeFilterExecuteCount(program, packet)
	if !accepted {
		b.Fatal("outgoing IPv6 HTTPS fixture rejected")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		captureBPFCPUSink = nativeFilterAccepts(program, packet)
	}
	b.ReportMetric(float64(len(program)), "program-insns")
	b.ReportMetric(float64(steps), "executed-insns/op")
}

func BenchmarkCaptureBPFOutgoingQUICv4(b *testing.B) {
	program, err := buildIPTransportFilter()
	if err != nil {
		b.Fatal(err)
	}
	packet := makeIPv4UDP("192.0.2.10", "198.51.100.20", 52000, 443, []byte{0xc0, 0, 0, 0, 1})
	accepted, steps := nativeFilterExecuteCount(program, packet)
	if !accepted {
		b.Fatal("outgoing QUIC fixture rejected")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		captureBPFCPUSink = nativeFilterAccepts(program, packet)
	}
	b.ReportMetric(float64(len(program)), "program-insns")
	b.ReportMetric(float64(steps), "executed-insns/op")
}

func BenchmarkCaptureBPFOutgoingQUICv6(b *testing.B) {
	program, err := buildIPTransportFilter()
	if err != nil {
		b.Fatal(err)
	}
	packet := makeIPv6UDP("2001:db8::10", "2001:db8::20", 52000, 443, []byte{0xc0, 0, 0, 0, 1})
	accepted, steps := nativeFilterExecuteCount(program, packet)
	if !accepted {
		b.Fatal("outgoing IPv6 QUIC fixture rejected")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		captureBPFCPUSink = nativeFilterAccepts(program, packet)
	}
	b.ReportMetric(float64(len(program)), "program-insns")
	b.ReportMetric(float64(steps), "executed-insns/op")
}

func TestCaptureBPFChecksUDPHotPortsBothTupleEndpoints(t *testing.T) {
	program, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		packet []byte
		want   bool
	}{
		{name: "IPv4 QUIC client to server", packet: makeIPv4UDP("192.0.2.10", "198.51.100.20", 52000, 443, []byte{0xc0}), want: true},
		{name: "IPv4 QUIC server to client", packet: makeIPv4UDP("198.51.100.20", "192.0.2.10", 443, 52000, []byte{0xc0}), want: true},
		{name: "IPv6 QUIC client to server", packet: makeIPv6UDP("2001:db8::10", "2001:db8::20", 52000, 443, []byte{0xc0}), want: true},
		{name: "IPv6 QUIC server to client", packet: makeIPv6UDP("2001:db8::20", "2001:db8::10", 443, 52000, []byte{0xc0}), want: true},
		{name: "unlisted UDP ports", packet: makeIPv4UDP("192.0.2.10", "198.51.100.20", 52000, 52001, []byte{0xc0}), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, steps := nativeFilterExecuteCount(program, tc.packet)
			if got != tc.want {
				t.Fatalf("BPF accept=%v, want %v (steps=%d)", got, tc.want, steps)
			}
			if tc.want && steps > 32 {
				t.Fatalf("hot QUIC tuple required %d instructions, want at most 32", steps)
			}
		})
	}
}

func TestCaptureBPFChecksHTTPSHotPortsOnBothTupleEndpoints(t *testing.T) {
	program, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		packet []byte
		want   bool
	}{
		{name: "IPv4 client to server", packet: makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 443, 100, nil), want: true},
		{name: "IPv4 server to client", packet: makeIPv4TCP("198.51.100.20", "192.0.2.10", 443, 52000, 100, nil), want: true},
		{name: "IPv6 client to server", packet: makeIPv6TCP("2001:db8::10", "2001:db8::20", 52000, 443, 100, nil), want: true},
		{name: "IPv6 server to client", packet: makeIPv6TCP("2001:db8::20", "2001:db8::10", 443, 52000, 100, nil), want: true},
		{name: "unlisted TCP ports", packet: makeIPv4TCP("192.0.2.10", "198.51.100.20", 52000, 52001, 100, nil), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, steps := nativeFilterExecuteCount(program, tc.packet)
			if got != tc.want {
				t.Fatalf("BPF accept=%v, want %v (steps=%d)", got, tc.want, steps)
			}
			if tc.want && steps > 32 {
				t.Fatalf("hot HTTPS tuple required %d instructions, want at most 32", steps)
			}
		})
	}
}

func TestCaptureBPFPortFilterProgramBelowLinuxLimit(t *testing.T) {
	program, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	if len(program) > 4096 {
		t.Fatalf("classic BPF program has %d instructions, exceeds Linux 4096 limit", len(program))
	}
	if len(program) == 0 {
		t.Fatal("classic BPF program is empty")
	}
}
