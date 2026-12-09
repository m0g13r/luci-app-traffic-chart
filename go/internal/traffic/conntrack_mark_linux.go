//go:build linux

package traffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"
)

const (
	conntrackUpdateMessageNew    = 0 // IPCTNL_MSG_CT_NEW, without CREATE/EXCL
	conntrackNLMACK              = 0x04
	conntrackNLAFlagNested       = 1 << 15
	conntrackNLAFlagNetByteOrder = 1 << 14

	ctaMark     = 8
	ctaMarkMask = 21

	conntrackMarkUpdateTimeout = 3 * time.Second
	conntrackMarkSysctlPath    = "/proc/sys/net/netfilter/nf_conntrack_acct"
)

type conntrackMarkTarget struct {
	family        uint8
	originalTuple []byte
	zone          []byte
	unsupported   bool
}

// ClearConntrackMarks resets the complete conntrack mark field using the same
// mask semantics as `conntrack -U -m 0` for entries addressable by an original
// tuple and zone. ESP/AH entries are skipped: the kernel update path does not
// use CTA_ID to disambiguate them and the standard tuple omits SPI. Entries
// that expire between the dump and update are counted as stale; skipped ESP/AH
// entries are reported as a partial-reset error after safe targets are handled.
func ClearConntrackMarks() (updated, stale int, err error) {
	targets := make([]conntrackMarkTarget, 0, 1024)
	unsupported := 0
	if err := readConntrackDumpEntries(func(payload []byte) error {
		target, parseErr := parseConntrackMarkTarget(payload)
		if parseErr != nil {
			return parseErr
		}
		if target.unsupported {
			unsupported++
			return nil
		}
		targets = append(targets, target)
		return nil
	}); err != nil {
		return 0, 0, err
	}
	if len(targets) == 0 {
		if unsupported > 0 {
			return 0, 0, fmt.Errorf("skipped %d ESP/AH conntrack entries: ctnetlink mark updates cannot select them by CTA_ID", unsupported)
		}
		return 0, 0, nil
	}

	fd, portID, err := openConntrackMarkSocket()
	if err != nil {
		return 0, 0, err
	}
	defer syscall.Close(fd)

	seq := uint32(time.Now().UnixNano())
	if seq == 0 {
		seq = 1
	}
	for _, target := range targets {
		request := makeConntrackMarkUpdateRequest(seq, portID, target)
		if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
			return updated, stale, fmt.Errorf("send conntrack mark update: %w", err)
		}
		ackErr := receiveConntrackMarkAck(fd, seq)
		switch {
		case ackErr == nil:
			updated++
		case errors.Is(ackErr, syscall.ENOENT), errors.Is(ackErr, syscall.ESRCH):
			stale++
		default:
			return updated, stale, fmt.Errorf("update conntrack mark for tuple: %w", ackErr)
		}
		seq++
		if seq == 0 {
			seq = 1
		}
	}
	if unsupported > 0 {
		return updated, stale, fmt.Errorf("skipped %d ESP/AH conntrack entries: ctnetlink mark updates cannot select them by CTA_ID", unsupported)
	}
	return updated, stale, nil
}

func EnableConntrackAccounting() error {
	file, err := os.OpenFile(conntrackMarkSysctlPath, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open conntrack accounting sysctl: %w", err)
	}
	if _, err := file.Write([]byte("1\n")); err != nil {
		_ = file.Close()
		return fmt.Errorf("write conntrack accounting sysctl: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close conntrack accounting sysctl: %w", err)
	}
	return nil
}

func parseConntrackMarkTarget(payload []byte) (conntrackMarkTarget, error) {
	var target conntrackMarkTarget
	if len(payload) < nfgenMsgLen {
		return target, errors.New("short conntrack entry while preparing mark reset")
	}
	if payload[1] != 0 {
		return target, fmt.Errorf("unsupported conntrack nfnetlink version %d for mark reset", payload[1])
	}
	if binary.BigEndian.Uint16(payload[2:4]) != 0 {
		return target, fmt.Errorf("conntrack nfgen reserved ID is non-zero for mark reset: %#x", binary.BigEndian.Uint16(payload[2:4]))
	}
	family := payload[0]
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return target, fmt.Errorf("unsupported conntrack address family %d for mark reset", family)
	}
	attrs, err := parseNetlinkAttrs(payload[nfgenMsgLen:])
	if err != nil {
		return target, fmt.Errorf("parse conntrack entry for mark reset: %w", err)
	}
	original, ok := attrs[ctaTupleOrig]
	if !ok || len(original) == 0 {
		return target, errors.New("conntrack entry has no original tuple for mark reset")
	}
	originalFlow, tupleFamily, err := parseConntrackNetlinkTupleWithFamily(original)
	if err != nil {
		return target, fmt.Errorf("invalid original tuple for conntrack mark reset: %w", err)
	}
	if family != tupleFamily {
		return target, fmt.Errorf("conntrack nfgen family %d does not match original tuple family %d for mark reset", family, tupleFamily)
	}
	target.unsupported = originalFlow.Protocol == "esp" || originalFlow.Protocol == "ah"
	zone, hasZone, err := decodeConntrackZone(attrs[ctaZone], hasNetlinkAttr(attrs, ctaZone), "conntrack zone")
	if err != nil {
		return target, err
	}
	if hasZone {
		if originalFlow.Zone != "" && originalFlow.Zone != zone {
			return target, fmt.Errorf("conntrack entry/tuple zone mismatch: entry %s, tuple %s", zone, originalFlow.Zone)
		}
		target.zone = append([]byte(nil), attrs[ctaZone]...)
	} else if originalFlow.Zone != "" {
		// Some producers only carry CTA_TUPLE_ZONE. Preserve it in the
		// update request too; otherwise clearing marks could accidentally
		// address the same tuple in the default zone instead of this zone.
		var encoded [2]byte
		zoneValue, parseErr := strconv.ParseUint(originalFlow.Zone, 10, 16)
		if parseErr != nil {
			return target, fmt.Errorf("invalid original tuple zone %q: %w", originalFlow.Zone, parseErr)
		}
		binary.BigEndian.PutUint16(encoded[:], uint16(zoneValue))
		target.zone = append([]byte(nil), encoded[:]...)
	}
	target.family = family
	target.originalTuple = append([]byte(nil), original...)
	return target, nil
}

func makeConntrackMarkUpdateRequest(seq, portID uint32, target conntrackMarkTarget) []byte {
	var attrs []byte
	attrs = appendConntrackNLA(attrs, ctaTupleOrig|conntrackNLAFlagNested, target.originalTuple)
	if len(target.zone) != 0 {
		attrs = appendConntrackNLA(attrs, ctaZone, target.zone)
	}
	attrs = appendConntrackNLA(attrs, ctaMark, []byte{0, 0, 0, 0})
	attrs = appendConntrackNLA(attrs, ctaMarkMask, []byte{0xff, 0xff, 0xff, 0xff})

	request := make([]byte, nlmsgHeaderLen+nfgenMsgLen, nlmsgHeaderLen+nfgenMsgLen+len(attrs))
	order := nativeNetlinkOrder()
	order.PutUint16(request[4:6], uint16(nfnetlinkSubsystemCT<<8|conntrackUpdateMessageNew))
	order.PutUint16(request[6:8], uint16(syscall.NLM_F_REQUEST)|conntrackNLMACK)
	order.PutUint32(request[8:12], seq)
	order.PutUint32(request[12:16], portID)
	request[16] = target.family
	request[17] = 0 // NFNETLINK_V0
	binary.BigEndian.PutUint16(request[18:20], 0)
	request = append(request, attrs...)
	order.PutUint32(request[0:4], uint32(len(request)))
	return request
}

func appendConntrackNLA(dst []byte, typ uint16, value []byte) []byte {
	order := nativeNetlinkOrder()
	length := 4 + len(value)
	aligned := (length + 3) &^ 3
	start := len(dst)
	dst = append(dst, make([]byte, aligned)...)
	order.PutUint16(dst[start:start+2], uint16(length))
	order.PutUint16(dst[start+2:start+4], typ)
	copy(dst[start+4:start+length], value)
	return dst
}

func openConntrackMarkSocket() (int, uint32, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, conntrackNetlinkProtocol)
	if err != nil {
		return -1, 0, fmt.Errorf("open conntrack mark socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return -1, 0, fmt.Errorf("bind conntrack mark socket: %w", err)
	}
	local, err := syscall.Getsockname(fd)
	if err != nil {
		syscall.Close(fd)
		return -1, 0, fmt.Errorf("get conntrack mark netlink port id: %w", err)
	}
	address, ok := local.(*syscall.SockaddrNetlink)
	if !ok {
		syscall.Close(fd)
		return -1, 0, errors.New("conntrack mark socket returned a non-netlink address")
	}
	timeout := syscall.NsecToTimeval(conntrackMarkUpdateTimeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		syscall.Close(fd)
		return -1, 0, fmt.Errorf("set conntrack mark acknowledgement timeout: %w", err)
	}
	return fd, address.Pid, nil
}

func receiveConntrackMarkAck(fd int, seq uint32) error {
	buffer := make([]byte, 64*1024)
	for {
		n, _, flags, from, err := syscall.Recvmsg(fd, buffer, nil, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("receive conntrack mark acknowledgement: %w", err)
		}
		if flags&syscall.MSG_TRUNC != 0 {
			return errors.New("conntrack mark acknowledgement was truncated")
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return fmt.Errorf("parse conntrack mark acknowledgement: %w", err)
		}
		for _, message := range messages {
			if message.Header.Seq != seq {
				continue
			}
			if message.Header.Type != syscall.NLMSG_ERROR || len(message.Data) < 4 {
				return fmt.Errorf("unexpected conntrack mark acknowledgement type %d", message.Header.Type)
			}
			code := int32(nativeNetlinkOrder().Uint32(message.Data[:4]))
			if code == 0 {
				return nil
			}
			return syscall.Errno(-code)
		}
	}
}
