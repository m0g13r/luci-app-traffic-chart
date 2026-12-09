//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func nativeFilterAccepts(program []syscall.SockFilter, packet []byte) bool {
	var a, x uint32
	for pc := 0; pc >= 0 && pc < len(program); pc++ {
		instruction := program[pc]
		switch instruction.Code {
		case bpfLD | bpfB | bpfABS:
			offset := int(instruction.K)
			if offset >= len(packet) {
				return false
			}
			a = uint32(packet[offset])
		case bpfLD | bpfH | bpfABS:
			offset := int(instruction.K)
			if offset+2 > len(packet) {
				return false
			}
			a = uint32(binary.BigEndian.Uint16(packet[offset : offset+2]))
		case bpfLD | bpfH | bpfIND:
			offset := int(x + instruction.K)
			if offset+2 > len(packet) {
				return false
			}
			a = uint32(binary.BigEndian.Uint16(packet[offset : offset+2]))
		case bpfLDX | bpfW | bpfIMM:
			x = instruction.K
		case bpfLDX | bpfB | bpfMSH:
			offset := int(instruction.K)
			if offset >= len(packet) {
				return false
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
			return instruction.K != 0
		default:
			return false
		}
	}
	return false
}

func TestNativeCaptureIPOnlyFallbackAcceptsIPv4AndIPv6(t *testing.T) {
	filter := buildIPOnlyFilter()
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"IPv4", makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 5353, []byte{1}), true},
		{"IPv6", makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 5353, []byte{1}), true},
		{"empty packet", nil, false},
		{"unknown IP version", []byte{0x70}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, test.data); got != test.want {
				t.Fatalf("fallback filter accepted=%t, want %t", got, test.want)
			}
		})
	}
}

func TestDynamicCaptureFilterFailureFallsBackOnEverySocket(t *testing.T) {
	filter, err := buildIPTransportFilter([]uint16{40001})
	if err != nil {
		t.Fatal(err)
	}
	allPorts, err := buildIPTransportFilterAllPorts()
	if err != nil {
		t.Fatal(err)
	}
	fallbackSockets := 0
	fallbackMode, err := updateCaptureSocketFilters([]int{10, 11}, filter, func(_ int, program []syscall.SockFilter) error {
		if len(program) == len(filter) {
			return fmt.Errorf("optimized filter rejected")
		}
		if len(program) != len(allPorts) {
			return fmt.Errorf("unexpected fallback filter size %d", len(program))
		}
		fallbackSockets++
		return nil
	})
	if err != nil {
		t.Fatalf("update filters: %v", err)
	}
	if fallbackMode != packetFilterAllTCPUDP {
		t.Fatalf("filter update fallback mode=%d, want all-TCP/UDP", fallbackMode)
	}
	if fallbackSockets != 2 {
		t.Fatalf("all-TCP/UDP fallback filter attached to %d sockets, want 2", fallbackSockets)
	}
}

func TestDynamicCaptureFilterFallsBackToIPOnlyOnlyIfAllPortAttachFails(t *testing.T) {
	filter, err := buildIPTransportFilter([]uint16{40001})
	if err != nil {
		t.Fatal(err)
	}
	ipOnlyLength := len(buildIPOnlyFilter())
	ipOnlySockets := 0
	fallbackMode, err := updateCaptureSocketFilters([]int{10, 11}, filter, func(_ int, program []syscall.SockFilter) error {
		if len(program) == len(filter) || len(program) != ipOnlyLength {
			return fmt.Errorf("optimized and all-port filters rejected")
		}
		ipOnlySockets++
		return nil
	})
	if err != nil {
		t.Fatalf("update filters: %v", err)
	}
	if fallbackMode != packetFilterIPOnly || ipOnlySockets != 2 {
		t.Fatalf("last-resort IP fallback mode=%d attached sockets=%d, want IP-only and 2", fallbackMode, ipOnlySockets)
	}
}

func TestNativeCapturePacketFilterFallsBackToAllTCPUDPAndReusesMode(t *testing.T) {
	optimized, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	allPorts, err := buildIPTransportFilterAllPorts()
	if err != nil {
		t.Fatal(err)
	}
	capture := &nativePacketCapture{}
	attached := make(map[int]int)
	attach := func(fd int, program []syscall.SockFilter) error {
		attached[fd] = len(program)
		if len(program) == len(optimized) {
			return syscall.ENOMEM
		}
		if len(program) != len(allPorts) {
			return fmt.Errorf("unexpected filter length %d", len(program))
		}
		return nil
	}
	if err := attachCapturePacketFilterWith(capture, 10, "br-lan", attach); err != nil {
		t.Fatal(err)
	}
	if capture.filterFallbackMode != packetFilterAllTCPUDP {
		t.Fatalf("fallback mode=%d, want all-TCP/UDP", capture.filterFallbackMode)
	}
	// The second capture socket must receive the already-selected fallback
	// directly; it must not retry the oversized known-port filter.
	if err := attachCapturePacketFilterWith(capture, 11, "wan", attach); err != nil {
		t.Fatal(err)
	}
	if attached[11] != len(allPorts) {
		t.Fatalf("second socket received %d instructions, want all-TCP/UDP filter (%d)", attached[11], len(allPorts))
	}
	if attached[10] != len(allPorts) {
		t.Fatalf("first socket filter length=%d, want %d", attached[10], len(allPorts))
	}
}

func TestNativeCapturePacketFilterFallsBackToIPOnlyWhenAllPortsFails(t *testing.T) {
	optimized, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	allPorts, err := buildIPTransportFilterAllPorts()
	if err != nil {
		t.Fatal(err)
	}
	ipOnly := buildIPOnlyFilter()
	capture := &nativePacketCapture{}
	attached := make(map[int]int)
	attach := func(fd int, program []syscall.SockFilter) error {
		attached[fd] = len(program)
		switch len(program) {
		case len(optimized), len(allPorts):
			return syscall.ENOMEM
		case len(ipOnly):
			return nil
		default:
			return fmt.Errorf("unexpected filter length %d", len(program))
		}
	}
	if err := attachCapturePacketFilterWith(capture, 10, "br-lan", attach); err != nil {
		t.Fatal(err)
	}
	if capture.filterFallbackMode != packetFilterIPOnly || attached[10] != len(ipOnly) {
		t.Fatalf("fallback mode=%d attached=%d, want IP-only mode and %d instructions", capture.filterFallbackMode, attached[10], len(ipOnly))
	}
	if err := attachCapturePacketFilterWith(capture, 11, "wan", attach); err != nil {
		t.Fatal(err)
	}
	if attached[11] != len(ipOnly) {
		t.Fatalf("new socket got %d instructions, want IP-only filter (%d)", attached[11], len(ipOnly))
	}
}

func TestNativeCaptureBPFAllPortsModeAdmitsNonStandardTCPUDP(t *testing.T) {
	filter, err := buildIPTransportFilterAllPorts()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"IPv4 TCP unknown port", makeIPv4TCP("192.0.2.10", "198.51.100.20", 51000, 49152, 1, []byte("GET / HTTP/1.1\r\n")), true},
		{"IPv4 UDP unknown port", makeIPv4UDP("192.0.2.10", "198.51.100.20", 51000, 49152, []byte{1, 2, 3, 4}), true},
		{"IPv4 TCP reverse unknown port", makeIPv4TCP("198.51.100.20", "192.0.2.10", 49152, 51000, 1, []byte{1}), true},
		{"IPv6 TCP unknown port", makeIPv6TCP("2001:db8::10", "2001:db8::20", 51000, 49152, 1, []byte{1}), true},
		{"IPv6 UDP unknown port", makeIPv6UDP("2001:db8::10", "2001:db8::20", 51000, 49152, []byte{1}), true},
		{"IPv4 supported non-TCP UDP protocol", makeIPv4ProtocolPacket("192.0.2.10", "198.51.100.20", ipProtoSCTP, make([]byte, 12)), true},
		{"IPv4 unsupported IP protocol", makeIPv4ProtocolPacket("192.0.2.10", "198.51.100.20", 99, []byte{1}), false},
		{"IPv6 unsupported IP protocol", makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::20", 99, []byte{1}), false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, test.data); got != test.want {
				t.Fatalf("all-port BPF accepted=%t, want %t", got, test.want)
			}
		})
	}
}

func fragmentedIPv4WithProtocol(protocol uint8) []byte {
	base := makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 5353, bytesOf(24))
	base[9] = protocol
	return makeIPv4Fragment(base, 16, 16, false)
}

func TestNativeCaptureBPFRestrictsDirectTransportPorts(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"IPv4 DNS query", makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 53, []byte{1}), true},
		{"IPv4 DNS response", makeIPv4UDP("192.0.2.53", "192.0.2.10", 53, 53000, []byte{1}), true},
		{"IPv4 QUIC v1 destination", makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 443, []byte{1}), true},
		{"IPv4 QUIC alternate destination", makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 8443, []byte{1}), true},
		{"IPv4 QUIC source response candidate", makeIPv4UDP("192.0.2.53", "192.0.2.10", 443, 53000, []byte{1}), true},
		{"IPv4 WireGuard UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 51820, []byte{1}), true},
		{"IPv4 OpenVPN UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 1194, []byte{1}), true},
		{"IPv4 STUN UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 3478, []byte{1}), true},
		{"IPv4 TFTP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 69, []byte{1}), true},
		{"IPv4 SNMP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 161, []byte{1}), true},
		{"IPv4 LDAP CLDAP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 389, []byte{1}), true},
		{"IPv4 Kerberos UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 88, []byte{1}), true},
		{"IPv4 RADIUS auth UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 1812, []byte{1}), true},
		{"IPv4 RADIUS accounting UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 1813, []byte{1}), true},
		{"IPv4 SSDP UDP", makeIPv4UDP("192.0.2.10", "239.255.255.250", 50000, 1900, []byte{1}), true},
		{"IPv4 SIP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 5060, []byte{1}), true},
		{"IPv4 mDNS UDP", makeIPv4UDP("192.0.2.10", "224.0.0.251", 5353, 5353, []byte{1}), true},
		{"IPv4 LLMNR UDP", makeIPv4UDP("192.0.2.10", "224.0.0.252", 5355, 5355, []byte{1}), true},
		{"IPv4 DHCP UDP", makeIPv4UDP("192.0.2.10", "255.255.255.255", 68, 67, []byte{1}), true},
		{"IPv4 NTP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 123, []byte{1}), true},
		{"IPv4 BFD echo UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 3785, []byte{1}), true},
		{"IPv4 BFD control UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 3784, []byte{1}), true},
		{"IPv4 PTPv2 event UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 319, 319, []byte{1}), true},
		{"IPv4 PTPv2 general UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 320, 320, []byte{1}), true},
		{"IPv4 PFCP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 8805, []byte{1}), true},
		{"IPv4 Roughtime UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 2002, []byte{1}), true},
		{"IPv4 DLEP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 854, []byte{1}), true},
		{"IPv4 RTPS UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 7400, 7410, []byte{1}), true},
		{"IPv4 CoAP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 5683, []byte{1}), true},
		{"IPv4 NFS UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 2049, []byte{1}), true},
		{"IPv4 Syslog UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 514, []byte{1}), true},
		{"IPv4 Memcached UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 11211, []byte{1}), true},
		{"IPv4 RTSP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 554, []byte{1}), true},
		{"IPv4 unrelated UDP", makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 9999, []byte{1}), false},
		{"IPv4 unrelated dynamic UDP payload", makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 9999, []byte{0, 2, 0, 1}), false},
		{"IPv4 first fragment", makeIPv4Fragment(makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 5353, bytesOf(24)), 0, 16, true), true},
		{"IPv4 non-initial fragment", makeIPv4Fragment(makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 5353, bytesOf(24)), 16, 16, false), true},
		{"IPv4 fragmented ICMP protocol", fragmentedIPv4WithProtocol(ipProtoICMP), true},
		{"IPv4 ICMP", makeIPv4ProtocolPacket("192.0.2.10", "192.0.2.53", ipProtoICMP, []byte{8, 0, 0, 0, 0, 1, 0, 1}), true},
		{"IPv4 IPSEC ESP", makeIPv4ProtocolPacket("192.0.2.10", "192.0.2.53", ipProtoESP, []byte{1, 2, 3, 4}), true},
		{"IPv4 GRE", makeIPv4ProtocolPacket("192.0.2.10", "192.0.2.53", ipProtoGRE, []byte{1, 2, 3, 4}), true},
		{"IPv4 SCTP", makeIPv4ProtocolPacket("192.0.2.10", "192.0.2.53", ipProtoSCTP, make([]byte, 12)), true},
		{"IPv4 unrelated IP protocol", makeIPv4ProtocolPacket("192.0.2.10", "192.0.2.53", 99, []byte{1, 2, 3, 4}), false},
		{"IPv4 TLS destination", makeIPv4TCP("192.0.2.10", "192.0.2.53", 53000, 443, 1, []byte{1}), true},
		{"IPv4 TLS source response candidate", makeIPv4TCP("192.0.2.53", "192.0.2.10", 443, 53000, 1, []byte{1}), true},
		{"IPv4 SSH TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 22, 1, []byte("SSH-2.0-test\r\n")), true},
		{"IPv4 OpenVPN TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 1194, 1, []byte{0, 14, 8}), true},
		{"IPv4 MQTT TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 1883, 1, []byte{0x10, 0x0a}), true},
		{"IPv4 RDP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 3389, 1, []byte{0x03, 0x00}), true},
		{"IPv4 SIP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 5060, 1, []byte("INVITE sip:a@example.test SIP/2.0")), true},
		{"IPv4 HTTP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 80, 1, []byte("GET / HTTP/1.1")), true},
		{"IPv4 FTP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 21, 1, []byte("USER")), true},
		{"IPv4 SMTP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 587, 1, []byte("EHLO")), true},
		{"IPv4 BGP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 179, 1, []byte{1}), true},
		{"IPv4 Ceph TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 3300, 1, []byte{1}), true},
		{"IPv4 Gearman TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 4730, 1, []byte{1}), true},
		{"IPv4 Radmin TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 4899, 1, []byte{1}), true},
		{"IPv4 Roughtime TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 2002, 1, []byte{1}), true},
		{"IPv4 DICOM TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 104, 1, []byte{1}), true},
		{"IPv4 S7comm TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 102, 1, []byte{1}), true},
		{"IPv4 DLEP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 854, 1, []byte{1}), true},
		{"IPv4 OPC UA TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 4840, 1, []byte{1}), true},
		{"IPv4 OpenFlow TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 6653, 1, []byte{1}), true},
		{"IPv4 Kafka TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 9092, 1, []byte{1}), true},
		{"IPv4 STOMP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 61613, 1, []byte{1}), true},
		{"IPv4 C12.22 TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 1153, 1, []byte{1}), true},
		{"IPv4 NFS TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 2049, 1, []byte{1}), true},
		{"IPv4 NFS portmapper TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 111, 1, []byte{1}), true},
		{"IPv4 Syslog TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 514, 1, []byte{1}), true},
		{"IPv4 Memcached TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 11211, 1, []byte{1}), true},
		{"IPv4 Modbus TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 502, 1, []byte{1}), true},
		{"IPv4 MongoDB TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 27017, 1, []byte{1}), true},
		{"IPv4 RTSP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 554, 1, []byte{1}), true},
		{"IPv4 POP3 TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 110, 1, []byte("USER")), true},
		{"IPv4 IMAP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 143, 1, []byte("A001")), true},
		{"IPv4 SMB TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 445, 1, []byte{0xfe, 'S', 'M', 'B'}), true},
		{"IPv4 LDAP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 389, 1, []byte{0x30, 0x05}), true},
		{"IPv4 Kerberos TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 88, 1, []byte{0, 0, 0, 80}), true},
		{"IPv4 MySQL TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 3306, 1, []byte{1}), true},
		{"IPv4 PostgreSQL TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 5432, 1, []byte{1}), true},
		{"IPv4 Redis TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 6379, 1, []byte{1}), true},
		{"IPv4 NATS TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 4222, 1, []byte("PING\r\n")), true},
		{"IPv4 AMQP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 5672, 1, []byte{1}), true},
		{"IPv4 Cassandra CQL TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 9042, 1, []byte{1}), true},
		{"IPv4 Cassandra internode TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 7000, 1, []byte{1}), true},
		{"IPv6 TLS source response candidate", makeIPv6TCP("2001:db8::53", "2001:db8::10", 443, 53000, 1, []byte{1}), true},
		{"IPv6 BGP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 179, 1, []byte{1}), true},
		{"IPv6 NATS TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 4222, 1, []byte("PING\r\n")), true},
		{"IPv6 AMQP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 5672, 1, []byte{1}), true},
		{"IPv6 Cassandra CQL TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 9042, 1, []byte{1}), true},
		{"IPv6 Ceph TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 3300, 1, []byte{1}), true},
		{"IPv6 Gearman TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 4730, 1, []byte{1}), true},
		{"IPv6 Radmin TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 4899, 1, []byte{1}), true},
		{"IPv6 DICOM TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 104, 1, []byte{1}), true},
		{"IPv6 OPC UA TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 4840, 1, []byte{1}), true},
		{"IPv6 NFS TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 2049, 1, []byte{1}), true},
		{"IPv6 Syslog TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 514, 1, []byte{1}), true},
		{"IPv6 Memcached TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 11211, 1, []byte{1}), true},
		{"IPv6 Modbus TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 502, 1, []byte{1}), true},
		{"IPv6 MongoDB TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 27017, 1, []byte{1}), true},
		{"IPv6 RTSP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 554, 1, []byte{1}), true},
		{"IPv4 unrelated TCP", makeIPv4TCP("192.0.2.10", "192.0.2.53", 53000, 9999, 1, []byte{1}), false},
		{"IPv6 DNS query", makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 53, []byte{1}), true},
		{"IPv6 QUIC destination", makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 443, []byte{1}), true},
		{"IPv6 QUIC source response candidate", makeIPv6UDP("2001:db8::53", "2001:db8::10", 443, 53000, []byte{1}), true},
		{"IPv6 WireGuard UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 53000, 51820, []byte{1}), true},
		{"IPv6 STUN UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 53000, 3478, []byte{1}), true},
		{"IPv6 DHCP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 546, 547, []byte{1}), true},
		{"IPv6 NTP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 53000, 123, []byte{1}), true},
		{"IPv6 CoAP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 53000, 5683, []byte{1}), true},
		{"IPv6 BFD UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 53000, 3784, []byte{1}), true},
		{"IPv6 PTPv2 UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 319, 319, []byte{1}), true},
		{"IPv6 PFCP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 53000, 8805, []byte{1}), true},
		{"IPv6 Roughtime UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 53000, 2002, []byte{1}), true},
		{"IPv6 RTPS UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 7400, 7410, []byte{1}), true},
		{"IPv6 mDNS UDP", makeIPv6UDP("2001:db8::10", "ff02::fb", 5353, 5353, []byte{1}), true},
		{"IPv6 LLMNR UDP", makeIPv6UDP("2001:db8::10", "ff02::1:3", 5355, 5355, []byte{1}), true},
		{"IPv6 SNMP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 162, []byte{1}), true},
		{"IPv6 LDAP CLDAP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 389, []byte{1}), true},
		{"IPv6 Kerberos UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 88, []byte{1}), true},
		{"IPv6 RADIUS auth UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 1812, []byte{1}), true},
		{"IPv6 SSDP UDP", makeIPv6UDP("2001:db8::10", "ff02::c", 50000, 1900, []byte{1}), true},
		{"IPv6 atomic fragment DNS query", addIPv6FragmentHeader(makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 53, []byte{1}), 0), true},
		{"IPv6 first fragment", makeIPv6Fragment(makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 5353, bytesOf(24)), 0, 16, true, 1), true},
		{"IPv6 non-initial fragment", makeIPv6Fragment(makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 5353, bytesOf(24)), 16, 16, false, 1), true},
		{"IPv6 unrelated UDP", makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 9999, []byte{1}), false},
		{"IPv6 ICMPv6", makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::53", ipProtoICMPv6, []byte{128, 0, 0, 0, 0, 1, 0, 1}), true},
		{"IPv6 GRE", makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::53", ipProtoGRE, []byte{1, 2, 3, 4}), true},
		{"IPv6 SCTP", makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::53", ipProtoSCTP, make([]byte, 12)), true},
		{"IPv6 unrelated IP protocol", makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::53", 99, []byte{1, 2, 3, 4}), false},
		{"IPv6 TLS destination", makeIPv6TCP("2001:db8::10", "2001:db8::53", 53000, 8443, 1, []byte{1}), true},
		{"IPv6 SSH TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 22, 1, []byte("SSH-2.0-test\r\n")), true},
		{"IPv6 MQTT TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 1883, 1, []byte{0x10, 0x0a}), true},
		{"IPv6 SIP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 5060, 1, []byte("INVITE sip:a@example.test SIP/2.0")), true},
		{"IPv6 HTTP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 80, 1, []byte("GET / HTTP/1.1")), true},
		{"IPv6 SMB TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 445, 1, []byte{0xfe, 'S', 'M', 'B'}), true},
		{"IPv6 LDAP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 389, 1, []byte{0x30, 0x05}), true},
		{"IPv6 Kerberos TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 88, 1, []byte{0, 0, 0, 80}), true},
		{"IPv6 MySQL TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 3306, 1, []byte{1}), true},
		{"IPv6 PostgreSQL TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 5432, 1, []byte{1}), true},
		{"IPv6 Redis TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 6379, 1, []byte{1}), true},
		{"IPv6 unrelated TCP", makeIPv6TCP("2001:db8::10", "2001:db8::53", 53000, 9999, 1, []byte{1}), false},
		{"non-IP version", []byte{0x50, 0, 0, 0, 0, 0, ipProtoTCP, 0, 0}, false},
	}
	for _, protocol := range nativeNonTCPUDPProtocolNumbers {
		protocol := protocol
		tests = append(tests,
			struct {
				name string
				data []byte
				want bool
			}{name: fmt.Sprintf("IPv4 raw IP protocol %d", protocol), data: makeIPv4ProtocolPacket("192.0.2.10", "192.0.2.53", protocol, bytesOf(16)), want: true},
			struct {
				name string
				data []byte
				want bool
			}{name: fmt.Sprintf("IPv6 raw IP protocol %d", protocol), data: makeIPv6ProtocolPacket("2001:db8::10", "2001:db8::53", protocol, bytesOf(16)), want: true},
		)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, test.data); got != test.want {
				t.Fatalf("BPF accepted=%v, want %v", got, test.want)
			}
		})
	}
}

func TestNativeCaptureBPFPassesIPv6ExtensionCandidatesToGo(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	packet := makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 5353, []byte{1})
	extended := make([]byte, len(packet)+8)
	copy(extended[:40], packet[:40])
	binary.BigEndian.PutUint16(extended[4:6], uint16(len(extended)-40))
	extended[6] = 60
	extended[40] = ipProtoUDP
	extended[41] = 0
	copy(extended[48:], packet[40:])
	if !nativeFilterAccepts(filter, extended) {
		t.Fatal("IPv6 extension header candidate was rejected before Go could inspect its transport ports")
	}
	parsed, ok := parseNetworkPacket(extended)
	if !ok || parsed.dstPort != 5353 {
		t.Fatalf("Go parser did not validate extension-header candidate: %#v ok=%v", parsed, ok)
	}
}

func TestNativeCaptureBPFAddsBoundedDynamicTFTPTransferPorts(t *testing.T) {
	base, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	extraPorts := normalizeDynamicUDPPorts([]uint16{51000, 40000, 51000, 0})
	if len(extraPorts) != 2 || extraPorts[0] != 40000 || extraPorts[1] != 51000 {
		t.Fatalf("dynamic TFTP ports were not canonicalized: %v", extraPorts)
	}
	withTFTP, err := buildIPTransportFilter(extraPorts)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
	}{
		{"IPv4 client TID to server TID", makeIPv4UDP("192.0.2.10", "198.51.100.20", 51000, 40000, []byte{0, 4, 0, 1})},
		{"IPv4 server TID to client TID", makeIPv4UDP("198.51.100.20", "192.0.2.10", 40000, 51000, []byte{0, 3, 0, 1})},
		{"IPv6 client TID to server TID", makeIPv6UDP("2001:db8::10", "2001:db8::20", 51000, 40000, []byte{0, 4, 0, 1})},
		{"IPv6 server TID to client TID", makeIPv6UDP("2001:db8::20", "2001:db8::10", 40000, 51000, []byte{0, 3, 0, 1})},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if nativeFilterAccepts(base, test.data) {
				t.Fatal("base candidate filter unexpectedly admitted an unlisted transfer ID")
			}
			if !nativeFilterAccepts(withTFTP, test.data) {
				t.Fatal("dynamic filter rejected a learned TFTP transfer ID")
			}
		})
	}
	if got := normalizeDynamicUDPPorts([]uint16{0, 69, 51000, 69}); len(got) != 2 || got[0] != 69 || got[1] != 51000 {
		t.Fatalf("dynamic port normalization=%v, want [69 51000]", got)
	}
}

func TestNativeCaptureDynamicUDPPortUpdateIsBounded(t *testing.T) {
	capture := &nativePacketCapture{done: make(chan struct{})}
	ports := make([]uint16, nativeDPIMaxDynamicUDPPorts)
	for index := range ports {
		ports[index] = uint16(21000 + index)
	}
	if err := capture.UpdateDynamicUDPPorts(ports); err != nil {
		t.Fatalf("accept maximum dynamic UDP port set: %v", err)
	}
	if len(capture.dynamicUDPPorts) != nativeDPIMaxDynamicUDPPorts {
		t.Fatalf("stored dynamic UDP port count=%d, want %d", len(capture.dynamicUDPPorts), nativeDPIMaxDynamicUDPPorts)
	}
	tooMany := append(append([]uint16(nil), ports...), 22000)
	if err := capture.UpdateDynamicUDPPorts(tooMany); err == nil {
		t.Fatal("dynamic UDP port set above the configured limit was accepted")
	}
	if !equalUDPPorts(capture.dynamicUDPPorts, normalizeDynamicUDPPorts(ports)) {
		t.Fatal("rejected oversized update changed the active dynamic UDP port set")
	}
}

func TestNativeCaptureBPFSupportsMaximumDynamicTFTPPorts(t *testing.T) {
	ports := make([]uint16, nativeDPIMaxDynamicUDPPorts)
	for i := range ports {
		ports[i] = uint16(20000 + i)
	}
	filter, err := buildIPTransportFilter(ports)
	if err != nil {
		t.Fatalf("build BPF filter with %d dynamic ports: %v", len(ports), err)
	}
	if len(filter) > 4096 {
		t.Fatalf("BPF program exceeds classic BPF instruction limit: %d", len(filter))
	}
	for _, packet := range [][]byte{
		makeIPv4UDP("192.0.2.10", "198.51.100.20", 20000, 20255, []byte{0, 4, 0, 1}),
		makeIPv4UDP("198.51.100.20", "192.0.2.10", 20255, 20000, []byte{0, 3, 0, 1}),
		makeIPv6UDP("2001:db8::10", "2001:db8::20", 20000, 20255, []byte{0, 4, 0, 1}),
		makeIPv6UDP("2001:db8::20", "2001:db8::10", 20255, 20000, []byte{0, 3, 0, 1}),
	} {
		if !nativeFilterAccepts(filter, packet) {
			t.Fatal("maximum-size dynamic TFTP filter rejected a learned transfer ID")
		}
	}
}

func TestNativeCaptureMatchesLegacyFullSNIFilter(t *testing.T) {
	largePayload := bytesOf(601)
	largePayload[0], largePayload[1] = 0x17, 0x03 // application data, not a TLS handshake record.
	largeHandshake := bytesOf(601)
	largeHandshake[0], largeHandshake[1] = 0x16, 0x03
	tests := []struct {
		name string
		raw  []byte
		want bool
	}{
		{"IPv4 small TLS destination payload admitted by length", makeIPv4TCP("192.0.2.10", "198.51.100.20", 53000, 443, 1, []byte{0x17, 0x03}), true},
		{"IPv4 empty TCP payload follows total-length expression", makeIPv4TCP("192.0.2.10", "198.51.100.20", 53000, 443, 1, nil), true},
		{"IPv4 large application payload excluded", makeIPv4TCP("192.0.2.10", "198.51.100.20", 53000, 443, 1, largePayload), false},
		{"IPv4 large handshake record admitted by prefix", makeIPv4TCP("192.0.2.10", "198.51.100.20", 53000, 443, 1, largeHandshake), true},
		{"IPv4 TLS source port is not a destination match", makeIPv4TCP("198.51.100.20", "192.0.2.10", 443, 53000, 1, []byte{0x16, 0x03}), false},
		{"IPv6 small TLS destination payload admitted by length", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 443, 1, []byte{0x17, 0x03}), true},
		{"IPv6 empty TCP payload fails strict greater-than expression", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 443, 1, nil), false},
		{"IPv6 large application payload excluded", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 443, 1, largePayload), false},
		{"IPv6 large handshake record admitted by prefix", makeIPv6TCP("2001:db8::10", "2001:db8::20", 53000, 443, 1, largeHandshake), true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packet, ok := parseNetworkPacket(test.raw)
			if !ok {
				t.Fatal("test packet did not parse")
			}
			if got := legacyCaptureFullSNIFilterMatch(test.raw, packet); got != test.want {
				t.Fatalf("FILTER_FULL match=%v, want %v", got, test.want)
			}
		})
	}
	// The IPv4 expression computes H4 from IHL, not a hard-coded offset.
	base := makeIPv4TCP("192.0.2.10", "198.51.100.20", 53000, 443, 1, largeHandshake)
	withOptions := make([]byte, len(base)+4)
	copy(withOptions[:20], base[:20])
	copy(withOptions[24:], base[20:])
	withOptions[0] = 0x46
	binary.BigEndian.PutUint16(withOptions[2:4], uint16(len(withOptions)))
	packet, ok := parseNetworkPacket(withOptions)
	if !ok || !legacyCaptureFullSNIFilterMatch(withOptions, packet) {
		t.Fatal("IPv4 options were not included in the FILTER_FULL handshake offset")
	}
}

func TestNativeCaptureAppliesFilterFullOnlyToSNI(t *testing.T) {
	out := t.TempDir()
	sni := newSNIReader(out, time.Hour)
	now := time.Unix(1_700_001_000, 0)

	largeApplication := bytesOf(601)
	largeApplication[0], largeApplication[1] = 0x17, 0x03
	raw := makeIPv4TCP("192.0.2.10", "198.51.100.20", 53000, 443, 100, largeApplication)
	packet, ok := parseNetworkPacket(raw)
	if !ok {
		t.Fatal("large application packet did not parse")
	}
	processNativeCapturedPacket(nil, sni, newDNSTCPAssembler(), raw, packet, now, nil, nil, true)
	if len(sni.entries) != 0 || len(sni.streams) != 0 {
		t.Fatalf("large non-handshake TLS data reached SNI reader: entries=%d streams=%d", len(sni.entries), len(sni.streams))
	}

	// FILTER_FULL admits a handshake record even when its IP length is above
	// the 600-byte size window. The SNI reader then parses the ClientHello.
	largeHandshake := append(makeClientHelloSNI("capture-filter.example.test"), bytesOf(601)...)
	raw = makeIPv4TCP("192.0.2.10", "198.51.100.20", 53000, 443, 200, largeHandshake)
	packet, ok = parseNetworkPacket(raw)
	if !ok {
		t.Fatal("large handshake packet did not parse")
	}
	processNativeCapturedPacket(nil, sni, newDNSTCPAssembler(), raw, packet, now, nil, nil, true)
	if _, exists := sni.entries[sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 53000, dport: 443}]; !exists {
		t.Fatalf("large handshake record did not reach SNI reader: entries=%#v", sni.entries)
	}

	// The original capture expression ORs DNS port 53 outside FILTER_FULL.
	// DNS therefore remains available even when the caller disables SNI.
	dns := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "rules"), 48*3600, nil)
	query := testDNSQuery(0x9911, "dns-filter.example.test", 1)
	raw = makeIPv4UDP("192.0.2.10", "192.0.2.1", 53000, 53, query)
	packet, ok = parseNetworkPacket(raw)
	if !ok {
		t.Fatal("DNS query packet did not parse")
	}
	processNativeCapturedPacket(dns, sni, newDNSTCPAssembler(), raw, packet, now, nil, nil, false)
	if len(dns.pending) != 1 {
		t.Fatalf("DNS query was affected by the SNI capture filter: pending=%d", len(dns.pending))
	}
}

func TestNativeCaptureLearnsJA3SOnlyForObservedClientHello(t *testing.T) {
	out := t.TempDir()
	sni := newSNIReader(out, time.Hour)
	now := time.Unix(1_800_001_000, 0)
	clientHello, _ := ja4ReferenceClientHello()
	clientRaw := makeIPv4TCP("192.0.2.10", "198.51.100.20", 52345, 443, 1000, clientHello)
	clientPacket, ok := parseNetworkPacket(clientRaw)
	if !ok {
		t.Fatal("ClientHello packet did not parse")
	}
	processNativeCapturedPacket(nil, sni, newDNSTCPAssembler(), clientRaw, clientPacket, now, nil, nil, true)

	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}, {typ: 51}})
	serverRaw := makeIPv4TCP("198.51.100.20", "192.0.2.10", 443, 52345, 9000, serverHello)
	serverPacket, ok := parseNetworkPacket(serverRaw)
	if !ok {
		t.Fatal("ServerHello packet did not parse")
	}
	if !legacyCaptureFullSNIResponseFilterMatch(serverRaw, serverPacket) {
		t.Fatal("response-side FILTER_FULL did not admit ServerHello")
	}
	processNativeCapturedPacket(nil, sni, newDNSTCPAssembler(), serverRaw, serverPacket, now.Add(time.Millisecond), nil, nil, true)
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 52345, dport: 443}
	if got := sni.tlsFingerprints[key].Fingerprint.JA3S; got != "f4febc55ea12b31ae17cfb7e614afda8" {
		t.Fatalf("captured ServerHello JA3S=%q; rows=%#v", got, sni.tlsFingerprints)
	}

	// A response without a previously captured ClientHello is ignored even
	// though the AF_PACKET BPF admits source-side TLS port candidates.
	unknown := newSNIReader(t.TempDir(), time.Hour)
	processNativeCapturedPacket(nil, unknown, newDNSTCPAssembler(), serverRaw, serverPacket, now, nil, nil, true)
	if len(unknown.serverStreams) != 0 || len(unknown.tlsFingerprints) != 0 {
		t.Fatalf("unsolicited TLS response created state: %#v / %#v", unknown.serverStreams, unknown.tlsFingerprints)
	}
}

func TestNativeCaptureLearnsQUICSNIFromUDP443(t *testing.T) {
	out := t.TempDir()
	r := newSNIReader(out, time.Hour)
	tlsRecord := makeClientHelloSNI("quic-capture.example.test")
	dcid := quicMustHex("8394c8f03e515708")
	payload := makeQUICInitialTestPacket(t, quicVersion1, dcid, 0, 0, tlsRecord[5:])
	raw := makeIPv4UDP("192.0.2.10", "198.51.100.20", 53000, 443, payload)
	packet, ok := parseNetworkPacket(raw)
	if !ok {
		t.Fatal("QUIC capture test packet did not parse")
	}
	now := time.Unix(1_800_000_000, 0)
	processNativeCapturedPacket(nil, r, newDNSTCPAssembler(), raw, packet, now, nil, nil, true)
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 53000, dport: 443}
	if got := r.entries[key].host; got != "quic-capture.example.test" {
		t.Fatalf("native capture QUIC SNI = %q, want quic-capture.example.test; entries=%#v", got, r.entries)
	}
}

func TestNativeCaptureBPFIncludesNetifyTLSServicePortsBothFamilies(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range netifyTLSCandidatePortList {
		port := port
		t.Run(strconv.Itoa(int(port)), func(t *testing.T) {
			packets := [][]byte{
				makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, port, 1, []byte{22, 3, 1}),
				makeIPv4TCP("198.51.100.20", "192.0.2.10", port, 50000, 1, []byte{22, 3, 1}),
				makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, port, 1, []byte{22, 3, 1}),
				makeIPv6TCP("2001:db8::20", "2001:db8::10", port, 50000, 1, []byte{22, 3, 1}),
			}
			for i, packet := range packets {
				if !nativeFilterAccepts(filter, packet) {
					t.Fatalf("Netify TLS service port %d packet direction/family %d rejected by BPF", port, i)
				}
			}
		})
	}
}

func TestNativeCaptureBPFIncludesGo335IndustrialServicePorts(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"IPv4 DNP3 TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 20000, 1, []byte{1}), true},
		{"IPv4 IEC 104 TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 2404, 1, []byte{1}), true},
		{"IPv4 IEC 62056 TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 4059, 1, []byte{1}), true},
		{"IPv4 HART-IP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 5094, 1, []byte{1}), true},
		{"IPv4 FINS TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 9600, 1, []byte{1}), true},
		{"IPv4 BACnet TCP candidate", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 47808, 1, []byte{1}), true},
		{"IPv4 BACnet UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 47808, []byte{1}), true},
		{"IPv4 DNP3 UDP candidate", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 20000, []byte{1}), true},
		{"IPv4 IEC 62056 UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 4059, []byte{1}), true},
		{"IPv4 HART-IP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 5094, []byte{1}), true},
		{"IPv4 FINS UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 9600, []byte{1}), true},
		{"IPv4 unrelated industrial UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 9601, []byte{1}), false},
		{"IPv6 DNP3 TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 20000, 1, []byte{1}), true},
		{"IPv6 IEC 104 TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 2404, 1, []byte{1}), true},
		{"IPv6 IEC 62056 TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 4059, 1, []byte{1}), true},
		{"IPv6 HART-IP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 5094, 1, []byte{1}), true},
		{"IPv6 FINS TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 9600, 1, []byte{1}), true},
		{"IPv6 BACnet TCP candidate", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 47808, 1, []byte{1}), true},
		{"IPv6 BACnet UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 47808, []byte{1}), true},
		{"IPv6 DNP3 UDP candidate", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 20000, []byte{1}), true},
		{"IPv6 IEC 62056 UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 4059, []byte{1}), true},
		{"IPv6 HART-IP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 5094, []byte{1}), true},
		{"IPv6 FINS UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 9600, []byte{1}), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, tc.data); got != tc.want {
				t.Fatalf("filter accept=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestNativeCaptureBPFIncludesGo336IndustrialServicePorts(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"IPv4 EtherNet/IP TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 44818, 1, []byte{1}), true},
		{"IPv4 KNX TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 3671, 1, []byte{1}), true},
		{"IPv4 Profinet TCP capture candidate", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 34962, 1, []byte{1}), true},
		{"IPv4 Profinet UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 34964, []byte{1}), true},
		{"IPv4 CIP UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 2222, 2222, []byte{1}), true},
		{"IPv4 SOME/IP-SD UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 30490, []byte{1}), true},
		{"IPv4 partial CIP UDP candidate", makeIPv4UDP("192.0.2.10", "198.51.100.20", 2222, 2223, []byte{1}), true},
		{"IPv4 SOME/IP dynamic TCP port not in default filter", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 30500, 1, []byte{1}), false},
		{"IPv4 CAN arbitrary UDP port not in default filter", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 49999, []byte{1}), false},
		{"IPv6 EtherNet/IP TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 44818, 1, []byte{1}), true},
		{"IPv6 KNX UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 3671, []byte{1}), true},
		{"IPv6 Profinet UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 34963, []byte{1}), true},
		{"IPv6 CIP UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 2222, 2222, []byte{1}), true},
		{"IPv6 SOME/IP-SD UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 30490, []byte{1}), true},
		{"IPv6 unrelated KNX candidate", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 3672, []byte{1}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, tc.data); got != tc.want {
				t.Fatalf("filter accept=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestNativeCaptureBPFIncludesGo337ServiceCandidates(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"IPv4 Diameter TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 3868, 1, []byte{1}), true},
		{"IPv4 DNSCrypt UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 5443, []byte{1}), true},
		{"IPv4 H323 TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 1720, 1, []byte{1}), true},
		{"IPv4 H323 RAS UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 1719, []byte{1}), true},
		{"IPv4 SOCKS TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 1080, 1, []byte{1}), true},
		{"IPv4 ZeroMQ common TCP candidate", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 5555, 1, []byte{1}), true},
		{"IPv4 DNSCrypt/TLS TCP 443", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 443, 1, []byte{1}), true},
		{"IPv4 unsupported Diameter UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 3868, []byte{1}), false},
		{"IPv4 unrelated candidate", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 5554, 1, []byte{1}), false},
		{"IPv6 Diameter TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 3868, 1, []byte{1}), true},
		{"IPv6 DNSCrypt UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 5443, []byte{1}), true},
		{"IPv6 H323 TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 1720, 1, []byte{1}), true},
		{"IPv6 H323 RAS UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 1719, []byte{1}), true},
		{"IPv6 SOCKS TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 1080, 1, []byte{1}), true},
		{"IPv6 ZeroMQ common TCP candidate", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 5555, 1, []byte{1}), true},
		{"IPv6 unrelated candidate", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 5554, []byte{1}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, tc.data); got != tc.want {
				t.Fatalf("filter accept=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestNativeCaptureBPFIncludesGo339ServiceCandidates(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"IPv4 LISP UDP 4341", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 4341, []byte{1}), true},
		{"IPv4 LISP UDP 4342", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 4342, []byte{1}), true},
		{"IPv4 LISP TCP 4342", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 4342, 1, []byte{1}), true},
		{"IPv4 Munin TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 4949, 1, []byte{1}), true},
		{"IPv4 FIX common port candidate", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 9878, 1, []byte{1}), true},
		{"IPv4 Zabbix agent TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 10050, 1, []byte{1}), true},
		{"IPv4 Zabbix server TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 10051, 1, []byte{1}), true},
		{"IPv4 DRDA standard TCP 446", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 446, 1, []byte{1}), true},
		{"IPv4 collectd UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 25826, []byte{1}), true},
		{"IPv4 Z3950 TCP 210", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 210, 1, []byte{1}), true},
		{"IPv4 FastCGI TCP 9000", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 9000, 1, []byte{1}), true},
		{"IPv4 unrelated TCP", makeIPv4TCP("192.0.2.10", "198.51.100.20", 65001, 65000, 1, []byte{1}), false},
		{"IPv4 unrelated UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 25827, []byte{1}), false},
		{"IPv6 LISP UDP 4341", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 4341, []byte{1}), true},
		{"IPv6 LISP UDP 4342", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 4342, []byte{1}), true},
		{"IPv6 DRDA standard TCP 446", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 446, 1, []byte{1}), true},
		{"IPv6 Munin TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 4949, 1, []byte{1}), true},
		{"IPv6 collectd UDP", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 25826, []byte{1}), true},
		{"IPv6 Z3950 TCP 210", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 210, 1, []byte{1}), true},
		{"IPv6 FastCGI TCP 9000", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 9000, 1, []byte{1}), true},
		{"IPv6 unrelated TCP", makeIPv6TCP("2001:db8::10", "2001:db8::20", 65001, 65000, 1, []byte{1}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, tc.data); got != tc.want {
				t.Fatalf("filter accept=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestBPFPortChecksBalancedTreeMatchesExactCandidateSet(t *testing.T) {
	ports := []uint16{1, 21, 22, 53, 80, 110, 443, 445, 853, 1194, 2152, 3306, 443, 65535, 0}
	want := make(map[uint16]struct{}, len(ports))
	for _, port := range ports {
		want[port] = struct{}{}
	}

	builder := newBPFProgramBuilder()
	builder.portChecks(bpfLD|bpfH|bpfABS, 0, ports)
	builder.emit(bpfRET|bpfK, 0)

	var packet [2]byte
	for candidate := 0; candidate <= 65535; candidate++ {
		binary.BigEndian.PutUint16(packet[:], uint16(candidate))
		_, expected := want[uint16(candidate)]
		if got := nativeFilterAccepts(builder.code, packet[:]); got != expected {
			t.Fatalf("candidate port %d accepted=%t, want %t", candidate, got, expected)
		}
	}
}

func TestNativePacketBufferPoolIsBoundedAndReleasesReusableStorage(t *testing.T) {
	// This test is intentionally not parallel: it checks the package-local pool
	// contract without racing another packet-capture instance.
	for {
		select {
		case <-nativePacketBuffers:
		default:
			goto drained
		}
	}

drained:
	buffer := acquireNativePacketBuffer()
	if len(buffer) != nativePacketBufferSize || cap(buffer) < nativePacketBufferSize {
		t.Fatalf("receive buffer length/capacity=%d/%d", len(buffer), cap(buffer))
	}
	buffer[0] = 0xa5
	releaseNativePacketBuffer(buffer)
	reused := acquireNativePacketBuffer()
	if len(reused) != nativePacketBufferSize || reused[0] != 0xa5 {
		t.Fatal("released receive buffer was not returned intact")
	}
	releaseNativePacketBuffer(reused)

	for i := 0; i < nativePacketBufferPoolCap+1; i++ {
		releaseNativePacketBuffer(make([]byte, nativePacketBufferSize))
	}
	if got := len(nativePacketBuffers); got != nativePacketBufferPoolCap {
		t.Fatalf("retained packet buffers=%d, want bounded capacity %d", got, nativePacketBufferPoolCap)
	}
}
