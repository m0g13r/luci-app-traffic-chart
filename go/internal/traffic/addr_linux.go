//go:build linux

package traffic

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	rtmNewAddress    = 20
	rtmGetAddress    = 22
	ifAddrMessageLen = 8
	ifaAddress       = 1
	ifaLocal         = 2
)

// readInterfaceAddressSnapshot returns an ip -o addr compatible snapshot for
// the existing host-inventory parser. On Linux/OpenWrt it dumps RTM_GETADDR
// directly from NETLINK_ROUTE, avoiding an iproute2 subprocess. ADDR_FILE is
// retained as a deterministic fixture/diagnostic override.
func readInterfaceAddressSnapshot(override string) ([]byte, error) {
	if override != "" {
		return os.ReadFile(override)
	}
	return kernelInterfaceAddressOutput()
}

func kernelInterfaceAddressOutput() ([]byte, error) {
	// Resolve interface indexes from sysfs once per dump. net.InterfaceByIndex
	// enumerates the system interface table through Netlink; calling it for
	// every RTM_NEWADDR message caused a full interface dump per IP address.
	interfaceNames := readInterfaceNamesByIndex("/sys/class/net")
	fallbackNames := make(map[int]string)
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRouteProtocol)
	if err != nil {
		return nil, fmt.Errorf("open route netlink socket for interface addresses: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind route netlink socket for interface addresses: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	timeout := syscall.NsecToTimeval((5 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return nil, fmt.Errorf("set interface-address netlink receive timeout: %w", err)
	}

	request := make([]byte, netlinkHeaderLen+ifAddrMessageLen)
	hostNativeEndian.PutUint32(request[0:4], uint32(len(request)))
	hostNativeEndian.PutUint16(request[4:6], rtmGetAddress)
	hostNativeEndian.PutUint16(request[6:8], uint16(syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP))
	hostNativeEndian.PutUint32(request[8:12], 1)
	request[netlinkHeaderLen] = syscall.AF_UNSPEC
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("request kernel interface addresses: %w", err)
	}

	var output strings.Builder
	buffer := make([]byte, 1<<20)
	for {
		n, from, recvErr := syscall.Recvfrom(fd, buffer, 0)
		if recvErr == syscall.EINTR {
			continue
		}
		if recvErr != nil {
			return nil, fmt.Errorf("receive kernel interface addresses: %w", recvErr)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			return nil, fmt.Errorf("parse kernel interface-address dump: %w", parseErr)
		}
		done := false
		for _, message := range messages {
			if message.Header.Flags&netlinkDumpIntr != 0 {
				return nil, fmt.Errorf("kernel interface-address dump was interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_NOOP:
				continue
			case syscall.NLMSG_DONE:
				done = true
			case syscall.NLMSG_OVERRUN:
				return nil, fmt.Errorf("kernel interface-address dump overrun")
			case syscall.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("short interface-address netlink error response")
				}
				code := int32(hostNativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, fmt.Errorf("kernel interface-address dump: %w", syscall.Errno(-code))
				}
			case rtmNewAddress:
				line, ok, formatErr := formatInterfaceAddressMessageWithNames(message.Data, interfaceNames, fallbackNames)
				if formatErr != nil {
					return nil, formatErr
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

func readInterfaceNamesByIndex(sysNet string) map[int]string {
	names := make(map[int]string)
	entries, err := os.ReadDir(sysNet)
	if err != nil {
		return names
	}
	for _, entry := range entries {
		name := entry.Name()
		if !validIfaceName(name) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sysNet, name, "ifindex"))
		if err != nil {
			continue
		}
		index, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err == nil && index > 0 {
			names[index] = name
		}
	}
	return names
}

func formatInterfaceAddressMessage(data []byte) (string, bool, error) {
	return formatInterfaceAddressMessageWithNames(data, readInterfaceNamesByIndex("/sys/class/net"), make(map[int]string))
}

func formatInterfaceAddressMessageWithNames(data []byte, interfaceNames, fallbackNames map[int]string) (string, bool, error) {
	if len(data) < ifAddrMessageLen {
		return "", false, fmt.Errorf("short RTM_NEWADDR payload")
	}
	family := data[0]
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return "", false, nil
	}
	prefixBits := int(data[1])
	maxBits := 128
	addrWord := "inet6"
	if family == syscall.AF_INET {
		maxBits = 32
		addrWord = "inet"
	}
	if prefixBits > maxBits {
		return "", false, nil
	}
	ifindex := int(hostNativeEndian.Uint32(data[4:8]))
	if ifindex <= 0 {
		return "", false, nil
	}

	attributes := data[ifAddrMessageLen:]
	var address, local []byte
	for len(attributes) >= 4 {
		length := int(hostNativeEndian.Uint16(attributes[0:2]))
		kind := hostNativeEndian.Uint16(attributes[2:4]) & nlaTypeMask
		if length < 4 || length > len(attributes) {
			return "", false, fmt.Errorf("malformed RTM_NEWADDR attribute")
		}
		value := attributes[4:length]
		switch kind {
		case ifaAddress:
			address = append(address[:0], value...)
		case ifaLocal:
			local = append(local[:0], value...)
		}
		aligned := (length + 3) &^ 3
		if aligned > len(attributes) {
			if length == len(attributes) {
				attributes = nil
				break
			}
			return "", false, fmt.Errorf("misaligned RTM_NEWADDR attribute")
		}
		attributes = attributes[aligned:]
	}
	// For IPv4 point-to-point interfaces IFA_ADDRESS is the peer while
	// IFA_LOCAL is the address assigned to this router. IPv6 uses IFA_ADDRESS.
	selected := address
	if family == syscall.AF_INET && len(local) != 0 {
		selected = local
	}
	wantLen := 16
	if family == syscall.AF_INET {
		wantLen = 4
	}
	if len(selected) != wantLen {
		return "", false, nil
	}
	addr, ok := netip.AddrFromSlice(selected)
	if !ok || family == syscall.AF_INET && !addr.Is4() || family == syscall.AF_INET6 && !addr.Is6() {
		return "", false, nil
	}
	ifaceName := interfaceNames[ifindex]
	if ifaceName == "" {
		if cached, ok := fallbackNames[ifindex]; ok {
			ifaceName = cached
		} else {
			// This fallback is only for systems without the normal sysfs
			// interface index files. Cache even a miss so each distinct index
			// incurs at most one standard-library interface-table lookup.
			iface, err := net.InterfaceByIndex(ifindex)
			if err == nil && validIfaceName(iface.Name) {
				ifaceName = iface.Name
			}
			fallbackNames[ifindex] = ifaceName
		}
	}
	if ifaceName == "" {
		ifaceName = fmt.Sprintf("if%d", ifindex)
	}
	scope := "global"
	switch data[3] {
	case 200:
		scope = "site"
	case 253:
		scope = "link"
	case 254:
		scope = "host"
	case 255:
		scope = "nowhere"
	}
	// Keep the old parser's small, stable textual contract. It only consumes
	// the `inet`/`inet6` token and the following CIDR address; retaining the
	// actual kernel scope makes the snapshot useful for diagnostics too.
	return fmt.Sprintf("%d: %s %s %s/%d scope %s %s", ifindex, ifaceName, addrWord, addr.String(), prefixBits, scope, ifaceName), true, nil
}
