//go:build linux

package traffic

import (
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

const (
	rtmNewLink       = 16
	rtmDelLink       = 17
	rtmDelQdisc      = 37
	ifInfoMessageLen = 16

	iflaIfName   = 3
	iflaLinkInfo = 18
	iflaInfoKind = 1

	nlaNestedFlag = 1 << 15
	iflaUp        = 1
)

// RunNSSQoSLink performs the nssifb lifecycle operations directly over
// NETLINK_ROUTE. It replaces the corresponding ip-link subprocesses.
func RunNSSQoSLink(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-link <exists|add|up|down|delete> <device> [kind]")
	}
	action, name := args[0], args[1]
	if !validNetlinkInterfaceName(name) {
		return fmt.Errorf("invalid network interface name %q", name)
	}
	switch action {
	case "exists":
		_, found, err := lookupNetlinkInterface(name)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("interface %s does not exist", name)
		}
		return nil
	case "add":
		if len(args) != 3 || !validLinkKind(args[2]) {
			return fmt.Errorf("usage: trafficchartd sqm-nss-link add <device> <kind>")
		}
		_, found, err := lookupNetlinkInterface(name)
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("interface %s already exists", name)
		}
		return routeLinkAdd(name, args[2])
	case "up":
		return routeLinkSetUp(name, true)
	case "down":
		return routeLinkSetUp(name, false)
	case "delete":
		return routeLinkDelete(name)
	default:
		return fmt.Errorf("unknown link action %q", action)
	}
}

// RunNSSQoSQdisc handles NSS qdisc installation, root deletion, and
// existence checks directly over rtnetlink.
func RunNSSQoSQdisc(args []string) error {
	if len(args) > 0 && args[0] == "install" {
		return RunNSSQoSQdiscInstall(args)
	}
	if len(args) != 2 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-qdisc <install|exists|delete-root> ...")
	}
	if !validNetlinkInterfaceName(args[1]) {
		return fmt.Errorf("invalid network interface name %q", args[1])
	}
	switch args[0] {
	case "exists":
		iface, found, err := lookupNetlinkInterface(args[1])
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("interface %s does not exist", args[1])
		}
		records, err := kernelTCQdiscDump()
		if err != nil {
			return err
		}
		for _, record := range records {
			if record.ifindex == iface.Index && record.parent == tcHandleRoot {
				return nil
			}
		}
		return fmt.Errorf("no root qdisc on %s", args[1])
	case "delete-root":
		return routeQdiscDeleteRoot(args[1])
	default:
		return fmt.Errorf("unknown qdisc action %q", args[0])
	}
}

func validNetlinkInterfaceName(name string) bool {
	return name != "" && len(name) < 16 && !strings.ContainsAny(name, "/\x00 \t\r\n")
}

func validLinkKind(kind string) bool {
	return kind != "" && len(kind) <= 32 && !strings.ContainsAny(kind, "/\x00 \t\r\n")
}

func lookupNetlinkInterface(name string) (net.Interface, bool, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return net.Interface{}, false, fmt.Errorf("enumerate network interfaces: %w", err)
	}
	for _, iface := range interfaces {
		if iface.Name == name {
			return iface, true, nil
		}
	}
	return net.Interface{}, false, nil
}

func routeLinkAdd(name, kind string) error {
	payload := make([]byte, ifInfoMessageLen)
	payload[0] = syscall.AF_UNSPEC
	attrs := buildNSSLinkAddAttributes(name, kind)
	return routeNetlinkAck(rtmNewLink, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, payload, attrs)
}

func buildNSSLinkAddAttributes(name, kind string) []byte {
	attrs := appendRouteNetlinkAttribute(nil, iflaIfName, append([]byte(name), 0))
	linkInfo := appendRouteNetlinkAttribute(nil, iflaInfoKind, append([]byte(kind), 0))
	return appendRouteNetlinkAttribute(attrs, iflaLinkInfo|nlaNestedFlag, linkInfo)
}

func routeLinkSetUp(name string, up bool) error {
	iface, found, err := lookupNetlinkInterface(name)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("interface %s does not exist", name)
	}
	payload := buildLinkSetPayload(iface.Index, up)
	return routeNetlinkAck(rtmNewLink, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, payload, nil)
}

func routeLinkDelete(name string) error {
	iface, found, err := lookupNetlinkInterface(name)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	payload := make([]byte, ifInfoMessageLen)
	payload[0] = syscall.AF_UNSPEC
	hostNativeEndian.PutUint32(payload[4:8], uint32(int32(iface.Index)))
	if err := routeNetlinkAck(rtmDelLink, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, payload, nil); err != nil && err != syscall.ENODEV {
		return fmt.Errorf("delete interface %s: %w", name, err)
	}
	return nil
}

func routeQdiscDeleteRoot(name string) error {
	iface, found, err := lookupNetlinkInterface(name)
	if err != nil {
		return err
	}
	if !found {
		// SQM stop is intentionally idempotent when the IFB has already gone.
		return nil
	}
	payload := buildQdiscDeletePayload(iface.Index)
	if err := routeNetlinkAck(rtmDelQdisc, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, payload, nil); err != nil {
		if err == syscall.ENOENT || err == syscall.EINVAL || err == syscall.ENODEV {
			return nil
		}
		return fmt.Errorf("delete root qdisc on %s: %w", name, err)
	}
	return nil
}

func buildLinkSetPayload(ifindex int, up bool) []byte {
	payload := make([]byte, ifInfoMessageLen)
	payload[0] = syscall.AF_UNSPEC
	hostNativeEndian.PutUint32(payload[4:8], uint32(int32(ifindex)))
	if up {
		hostNativeEndian.PutUint32(payload[8:12], iflaUp)
	}
	hostNativeEndian.PutUint32(payload[12:16], iflaUp)
	return payload
}

func buildQdiscDeletePayload(ifindex int) []byte {
	payload := make([]byte, tcMessageLen)
	payload[0] = syscall.AF_UNSPEC
	hostNativeEndian.PutUint32(payload[4:8], uint32(int32(ifindex)))
	hostNativeEndian.PutUint32(payload[12:16], tcHandleRoot)
	return payload
}

func appendRouteNetlinkAttribute(dst []byte, kind uint16, value []byte) []byte {
	start := len(dst)
	length := 4 + len(value)
	padded := (length + 3) &^ 3
	dst = append(dst, make([]byte, padded)...)
	hostNativeEndian.PutUint16(dst[start:start+2], uint16(length))
	hostNativeEndian.PutUint16(dst[start+2:start+4], kind)
	copy(dst[start+4:start+length], value)
	return dst
}

func routeNetlinkAck(messageType uint16, flags uint16, payload, attrs []byte) error {
	sequence := uint32(time.Now().UnixNano())
	if sequence == 0 {
		sequence = 1
	}
	request := make([]byte, netlinkHeaderLen+len(payload)+len(attrs))
	hostNativeEndian.PutUint32(request[0:4], uint32(len(request)))
	hostNativeEndian.PutUint16(request[4:6], messageType)
	hostNativeEndian.PutUint16(request[6:8], flags)
	hostNativeEndian.PutUint32(request[8:12], sequence)
	copy(request[netlinkHeaderLen:], payload)
	copy(request[netlinkHeaderLen+len(payload):], attrs)

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRouteProtocol)
	if err != nil {
		return fmt.Errorf("open route netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind route netlink socket: %w", err)
	}
	timeout := syscall.NsecToTimeval((3 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return fmt.Errorf("set route netlink timeout: %w", err)
	}
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("send route netlink request: %w", err)
	}

	buffer := make([]byte, 64<<10)
	for {
		n, from, recvErr := syscall.Recvfrom(fd, buffer, 0)
		if recvErr == syscall.EINTR {
			continue
		}
		if recvErr != nil {
			return fmt.Errorf("receive route netlink acknowledgement: %w", recvErr)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			return fmt.Errorf("parse route netlink acknowledgement: %w", parseErr)
		}
		for _, message := range messages {
			if message.Header.Seq != sequence || message.Header.Type != syscall.NLMSG_ERROR {
				continue
			}
			if len(message.Data) < 4 {
				return fmt.Errorf("short route netlink acknowledgement")
			}
			code := int32(hostNativeEndian.Uint32(message.Data[:4]))
			if code == 0 {
				return nil
			}
			return syscall.Errno(-code)
		}
	}
}
