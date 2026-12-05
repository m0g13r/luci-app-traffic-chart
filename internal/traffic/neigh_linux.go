//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	netlinkRouteProtocol = 0
	rtmGetNeigh          = syscall.RTM_GETNEIGH
	rtmNewNeigh          = syscall.RTM_NEWNEIGH
	ndmMessageLen        = 12
	netlinkHeaderLen     = 16
	ndaDestination       = 1
	ndaLinkLayerAddress  = 2
	nlaTypeMask          = 0x3fff
	netlinkDumpIntr      = 0x10
)

var hostNativeEndian binary.ByteOrder = detectNativeEndian()

func detectNativeEndian() binary.ByteOrder {
	var value uint16 = 0x0102
	if *(*byte)(unsafe.Pointer(&value)) == 0x01 {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// readNeighbourSnapshot uses NETLINK_ROUTE directly instead of spawning
// `ip neigh show`. The text override remains for deterministic tests and
// compatibility with existing diagnostics.
func readNeighbourSnapshot(override string) ([]byte, error) {
	if override != "" {
		return os.ReadFile(override)
	}
	return kernelNeighbourOutput()
}

func kernelNeighbourOutput() ([]byte, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRouteProtocol)
	if err != nil {
		return nil, fmt.Errorf("open route netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind route netlink socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	timeout := syscall.NsecToTimeval((5 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return nil, fmt.Errorf("set route netlink receive timeout: %w", err)
	}

	request := make([]byte, netlinkHeaderLen+ndmMessageLen)
	hostNativeEndian.PutUint32(request[0:4], uint32(len(request)))
	hostNativeEndian.PutUint16(request[4:6], uint16(rtmGetNeigh))
	hostNativeEndian.PutUint16(request[6:8], uint16(syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP))
	hostNativeEndian.PutUint32(request[8:12], 1) // sequence; this socket is private to the dump
	request[netlinkHeaderLen] = syscall.AF_UNSPEC
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("request kernel neighbour table: %w", err)
	}

	var output strings.Builder
	buffer := make([]byte, 1<<20)
	for {
		n, from, recvErr := syscall.Recvfrom(fd, buffer, 0)
		if recvErr == syscall.EINTR {
			continue
		}
		if recvErr != nil {
			return nil, fmt.Errorf("receive kernel neighbour table: %w", recvErr)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			return nil, fmt.Errorf("parse kernel neighbour dump: %w", parseErr)
		}
		done := false
		for _, message := range messages {
			if message.Header.Flags&netlinkDumpIntr != 0 {
				return nil, fmt.Errorf("kernel neighbour dump was interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_NOOP:
				continue
			case syscall.NLMSG_DONE:
				done = true
			case syscall.NLMSG_OVERRUN:
				return nil, fmt.Errorf("kernel neighbour dump overrun")
			case syscall.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("short netlink error response")
				}
				code := int32(hostNativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, fmt.Errorf("kernel neighbour dump: %w", syscall.Errno(-code))
				}
			case rtmNewNeigh:
				line, ok, parseErr := formatNeighbourMessage(message.Data)
				if parseErr != nil {
					return nil, parseErr
				}
				if ok {
					output.WriteString(line)
					output.WriteByte('\n')
				}
			}
		}
		if done {
			return []byte(output.String()), nil
		}
	}
}

func formatNeighbourMessage(data []byte) (string, bool, error) {
	if len(data) < ndmMessageLen {
		return "", false, fmt.Errorf("short RTM_NEWNEIGH payload")
	}
	family := data[0]
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return "", false, nil
	}
	ifindex := int(int32(hostNativeEndian.Uint32(data[4:8])))
	attributes := data[ndmMessageLen:]
	var destination, linkAddress []byte
	for len(attributes) >= 4 {
		length := int(hostNativeEndian.Uint16(attributes[0:2]))
		kind := hostNativeEndian.Uint16(attributes[2:4]) & nlaTypeMask
		if length < 4 || length > len(attributes) {
			return "", false, fmt.Errorf("malformed RTM_NEWNEIGH attribute")
		}
		value := attributes[4:length]
		switch kind {
		case ndaDestination:
			destination = append(destination[:0], value...)
		case ndaLinkLayerAddress:
			linkAddress = append(linkAddress[:0], value...)
		}
		aligned := (length + 3) &^ 3
		if aligned > len(attributes) {
			if length == len(attributes) {
				attributes = nil
				break
			}
			return "", false, fmt.Errorf("misaligned RTM_NEWNEIGH attribute")
		}
		attributes = attributes[aligned:]
	}
	if len(destination) != 4 && len(destination) != 16 || len(linkAddress) != 6 {
		return "", false, nil
	}
	if family == syscall.AF_INET && len(destination) != 4 || family == syscall.AF_INET6 && len(destination) != 16 {
		return "", false, nil
	}
	addr, ok := netip.AddrFromSlice(destination)
	if !ok {
		return "", false, nil
	}
	mac := normalizeMAC(net.HardwareAddr(linkAddress).String())
	if mac == "" {
		return "", false, nil
	}
	ifaceName := fmt.Sprintf("if%d", ifindex)
	if iface, err := net.InterfaceByIndex(ifindex); err == nil && iface.Name != "" {
		ifaceName = iface.Name
	}
	// parseNeighbourRows intentionally owns the precedence/identity rules;
	// serialize the kernel record into its small, stable text input format.
	return addr.String() + " dev " + ifaceName + " lladdr " + mac, true, nil
}
