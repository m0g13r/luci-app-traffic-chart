//go:build linux

package traffic

import (
	"net/netip"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestParseUnresolvedIPv6DeduplicatesAndCapsTargets(t *testing.T) {
	input := []byte("2001:db8::1\n192.0.2.1\n2001:db8::1\ninvalid\nfe80::2%br-lan\n::ffff:192.0.2.3\n2001:db8::4\n")
	got := parseUnresolvedIPv6(input, 2)
	want := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("fe80::2%br-lan")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseUnresolvedIPv6() = %v, want %v", got, want)
	}
}

func TestParseUnresolvedIPv6EmptyAndNonPositiveLimit(t *testing.T) {
	if got := parseUnresolvedIPv6([]byte("192.0.2.1\ninvalid\n"), 32); len(got) != 0 {
		t.Fatalf("IPv4/invalid targets returned: %v", got)
	}
	if got := parseUnresolvedIPv6([]byte("2001:db8::1\n"), 0); len(got) != 0 {
		t.Fatalf("non-positive limit returned: %v", got)
	}
}

func TestICMPv6EchoRequestEncoding(t *testing.T) {
	packet := makeICMPv6EchoRequest(0x1234, 0xabcd)
	want := []byte{128, 0, 0, 0, 0x12, 0x34, 0xab, 0xcd}
	if !reflect.DeepEqual(packet, want) {
		t.Fatalf("makeICMPv6EchoRequest() = %v, want %v", packet, want)
	}
}

func TestIPv6ProbeSockaddrIncludesInterfaceZone(t *testing.T) {
	sa, err := ipv6ProbeSockaddr(netip.MustParseAddr("fe80::1%lo"))
	if err != nil {
		t.Fatal(err)
	}
	if sa.ZoneId == 0 {
		t.Fatal("link-local destination lost its interface zone")
	}
	numericZone, err := ipv6ProbeSockaddr(netip.MustParseAddr("fe80::1%1"))
	if err != nil || numericZone.ZoneId != 1 {
		t.Fatalf("numeric IPv6 zone = %#v, %v; want zone id 1", numericZone, err)
	}
	if _, err := ipv6ProbeSockaddr(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Fatal("IPv4 destination accepted by IPv6 probe")
	}
}

func TestProbeIPv6NeighbourTargetsWaitsOnceAfterSuccessfulSends(t *testing.T) {
	addresses := []netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("2001:db8::3"),
	}
	var sent []netip.Addr
	var sequences []uint16
	var waits []time.Duration
	count := probeIPv6NeighbourTargets(addresses, func(addr netip.Addr, seq uint16) error {
		if addr == addresses[1] {
			return syscall.EINVAL
		}
		sent = append(sent, addr)
		sequences = append(sequences, seq)
		return nil
	}, func(d time.Duration) { waits = append(waits, d) })
	if count != 2 || len(sent) != 2 {
		t.Fatalf("probe count/sent = %d/%v, want 2 successful sends", count, sent)
	}
	if !reflect.DeepEqual(sequences, []uint16{1, 3}) {
		t.Fatalf("sequences = %v, want [1 3]", sequences)
	}
	if !reflect.DeepEqual(waits, []time.Duration{ipv6ProbeWait}) {
		t.Fatalf("waits = %v, want one %s wait", waits, ipv6ProbeWait)
	}
}

func TestProbeIPv6NeighbourTargetsDoesNotWaitWhenAllSendsFail(t *testing.T) {
	waited := false
	count := probeIPv6NeighbourTargets([]netip.Addr{netip.MustParseAddr("2001:db8::1")}, func(netip.Addr, uint16) error {
		return syscall.EPERM
	}, func(time.Duration) { waited = true })
	if count != 0 || waited {
		t.Fatalf("count/waited = %d/%v, want 0/false", count, waited)
	}
}

func TestSendIPv6EchoProbeToLoopbackWhenRawSocketAvailable(t *testing.T) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		t.Skipf("raw ICMPv6 socket unavailable: %v", err)
	}
	defer syscall.Close(fd)
	if err := sendIPv6EchoProbe(fd, netip.IPv6Loopback(), 0x1234, 1); err != nil {
		t.Fatalf("send ICMPv6 Echo Request to loopback: %v", err)
	}
}
