//go:build linux

package traffic

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

const (
	icmpv6EchoRequest = 128
	icmpv6EchoPayload = 8
	ipv6ProbeWait     = time.Second
)

// sendIPv6EchoProbes sends one ICMPv6 Echo Request for each unresolved address.
// Sending the packet makes the kernel perform Neighbor Discovery before the
// packet can be routed. OpenWrt runs this helper as root, so a raw ICMPv6 socket
// avoids the former ping6/ping subprocess entirely.
func sendIPv6EchoProbes(addresses []netip.Addr) {
	if len(addresses) == 0 {
		return
	}
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return
	}
	defer syscall.Close(fd)

	identifier := uint16(os.Getpid())
	probeIPv6NeighbourTargets(addresses, func(addr netip.Addr, sequence uint16) error {
		return sendIPv6EchoProbe(fd, addr, identifier, sequence)
	}, time.Sleep)
}

func ipv6ProbeSockaddr(addr netip.Addr) (*syscall.SockaddrInet6, error) {
	if !addr.IsValid() || !addr.Is6() || addr.Is4In6() {
		return nil, fmt.Errorf("not an IPv6 destination: %s", addr)
	}
	sa := &syscall.SockaddrInet6{Addr: addr.As16()}
	if zone := addr.Zone(); zone != "" {
		if index, err := strconv.ParseUint(zone, 10, 32); err == nil {
			sa.ZoneId = uint32(index)
		} else if iface, err := net.InterfaceByName(zone); err == nil {
			sa.ZoneId = uint32(iface.Index)
		} else {
			return nil, fmt.Errorf("resolve IPv6 zone %q: %w", zone, err)
		}
	}
	return sa, nil
}

func sendIPv6EchoProbe(fd int, addr netip.Addr, identifier, sequence uint16) error {
	sockaddr, err := ipv6ProbeSockaddr(addr)
	if err != nil {
		return err
	}
	return syscall.Sendto(fd, makeICMPv6EchoRequest(identifier, sequence), 0, sockaddr)
}

func makeICMPv6EchoRequest(identifier, sequence uint16) []byte {
	packet := make([]byte, icmpv6EchoPayload)
	packet[0] = icmpv6EchoRequest
	packet[1] = 0 // code
	// Linux's ICMPv6 protocol socket calculates the mandatory pseudo-header
	// checksum. The identifier and sequence fields distinguish each probe.
	packet[4] = byte(identifier >> 8)
	packet[5] = byte(identifier)
	packet[6] = byte(sequence >> 8)
	packet[7] = byte(sequence)
	return packet
}

// probeIPv6NeighbourTargets is separated from the socket operation so the
// bounded fan-out and one-second response window can be tested without raw
// socket privileges.
func probeIPv6NeighbourTargets(addresses []netip.Addr, send func(netip.Addr, uint16) error, wait func(time.Duration)) int {
	sent := 0
	for i, addr := range addresses {
		if err := send(addr, uint16(i+1)); err == nil {
			sent++
		}
	}
	if sent > 0 && wait != nil {
		wait(ipv6ProbeWait)
	}
	return sent
}
