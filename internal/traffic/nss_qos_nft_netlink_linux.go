//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	netlinkNetfilterProtocol = 12
	nfnetlinkSubsystemNFT    = 10
	nfnetlinkBatchBegin      = 0x10
	nfnetlinkBatchEnd        = 0x11

	nftMessageNewTable = 0
	nftMessageGetTable = 1
	nftMessageDelTable = 2
	nftMessageNewChain = 3

	nfprotoInet    = 1
	nftaTableName  = 1
	nftaTableFlags = 2

	nftaChainTable  = 1
	nftaChainName   = 3
	nftaChainHook   = 4
	nftaChainPolicy = 5
	nftaChainType   = 7

	nftaHookNumber   = 1
	nftaHookPriority = 2

	nlaFlagNested   = 1 << 15
	netfilterAccept = 1

	nfInetPreRouting  = 0
	nfInetForward     = 2
	nfInetLocalOut    = 3
	nfInetPostRouting = 4

	nfIPPriorityMangle = -150
	nfIPPriorityDstNAT = -100
)

var nftNetlinkSequence atomic.Uint32

// RunNSSQoSNFT performs the fixed inet qos_custom table lifecycle operations.
// Packet-rule installation is still done by the SQM integration's nft batch
// consumer; this command replaces nft list/delete subprocesses.
func RunNSSQoSNFT(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-nft <exists|delete>")
	}
	switch args[0] {
	case "exists":
		exists, err := nftTableExists(nfprotoInet, "qos_custom")
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("nftables table inet qos_custom does not exist")
		}
		return nil
	case "delete":
		return nftDeleteTable(nfprotoInet, "qos_custom")
	default:
		return fmt.Errorf("unknown nft table action %q", args[0])
	}
}

func nftTableExists(family byte, name string) (bool, error) {
	if !validNFTTableName(name) {
		return false, fmt.Errorf("invalid nftables table name %q", name)
	}
	seq := nextNFTSequence()
	data := appendNFTGenHeader(nil, family, 0)
	data = appendNetlinkAttribute(data, nftaTableName, append([]byte(name), 0))
	request := buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageGetTable, syscall.NLM_F_REQUEST, seq, data)

	fd, err := openNFTNetlinkSocket()
	if err != nil {
		return false, err
	}
	defer syscall.Close(fd)
	if err := sendNFTNetlink(fd, request); err != nil {
		return false, err
	}

	buffer := make([]byte, 64<<10)
	for {
		n, from, err := syscall.Recvfrom(fd, buffer, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("receive nftables table lookup: %w", err)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return false, fmt.Errorf("parse nftables table lookup: %w", err)
		}
		for _, message := range messages {
			if message.Header.Seq != seq {
				continue
			}
			if message.Header.Type == syscall.NLMSG_ERROR {
				code, err := parseNFTNetlinkError(message.Data)
				if err != nil {
					return false, err
				}
				if code == nil {
					continue
				}
				if *code == 0 {
					continue
				}
				if *code == syscall.ENOENT {
					return false, nil
				}
				return false, fmt.Errorf("lookup nftables table inet %s: %w", name, *code)
			}
			if message.Header.Type == (nfnetlinkSubsystemNFT<<8)|nftMessageNewTable {
				return true, nil
			}
		}
	}
}

func nftDeleteTable(family byte, name string) error {
	if !validNFTTableName(name) {
		return fmt.Errorf("invalid nftables table name %q", name)
	}
	exists, err := nftTableExists(family, name)
	if err != nil || !exists {
		return err
	}

	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	operationData := appendNFTGenHeader(nil, family, 0)
	operationData = appendNetlinkAttribute(operationData, nftaTableName, append([]byte(name), 0))
	operationData = appendNetlinkAttribute(operationData, nftaTableFlags, make([]byte, 4))

	beginSeq := nextNFTSequence()
	opSeq := nextNFTSequence()
	endSeq := nextNFTSequence()
	batch := make([]byte, 0, 128)
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkBatchBegin, syscall.NLM_F_REQUEST, beginSeq, batchData)...)
	batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageDelTable, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, opSeq, operationData)...)
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkBatchEnd, syscall.NLM_F_REQUEST, endSeq, batchData)...)

	fd, err := openNFTNetlinkSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := sendNFTNetlink(fd, batch); err != nil {
		return err
	}
	if err := drainNFTNetlinkErrors(fd, opSeq); err != nil {
		if err == syscall.ENOENT {
			return nil
		}
		return fmt.Errorf("delete nftables table inet %s: %w", name, err)
	}
	return nil
}

func drainNFTNetlinkErrors(fd int, sequence uint32) error {
	return drainNFTNetlinkAcks(fd, []uint32{sequence})
}

// drainNFTNetlinkAcks waits for every requested operation ACK in a batch.
// NFT batch begin/end control messages are not ACKed; callers pass only the
// sequence numbers of mutating messages carrying NLM_F_ACK.
func drainNFTNetlinkAcks(fd int, sequences []uint32) error {
	pending := make(map[uint32]struct{}, len(sequences))
	for _, sequence := range sequences {
		if sequence == 0 {
			return fmt.Errorf("invalid zero nftables ACK sequence")
		}
		if _, exists := pending[sequence]; exists {
			return fmt.Errorf("duplicate nftables ACK sequence %d", sequence)
		}
		pending[sequence] = struct{}{}
	}
	if len(pending) == 0 {
		return nil
	}

	buffer := make([]byte, 64<<10)
	for len(pending) != 0 {
		// Wait for each explicit NLM_F_ACK requested by the transaction.
		// A nonblocking read could observe EAGAIN before the kernel completes.
		n, from, err := syscall.Recvfrom(fd, buffer, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("receive nftables transaction acknowledgement: %w", err)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return fmt.Errorf("parse nftables transaction acknowledgement: %w", err)
		}
		if err := consumeNFTNetlinkAcks(messages, pending); err != nil {
			return err
		}
	}
	return nil
}

// consumeNFTNetlinkAcks removes ACKed operation sequences from pending. ACKs
// for unrelated sockets/messages are ignored, and any kernel error aborts.
func consumeNFTNetlinkAcks(messages []syscall.NetlinkMessage, pending map[uint32]struct{}) error {
	for _, message := range messages {
		if message.Header.Type != syscall.NLMSG_ERROR {
			continue
		}
		if _, wanted := pending[message.Header.Seq]; !wanted {
			continue
		}
		code, err := parseNFTNetlinkError(message.Data)
		if err != nil {
			return err
		}
		delete(pending, message.Header.Seq)
		if code != nil && *code != 0 {
			if detail := nftNetlinkExtendedACKMessage(message.Data, message.Header.Flags); detail != "" {
				return fmt.Errorf("nftables operation sequence %d: %w (%s)", message.Header.Seq, *code, detail)
			}
			return fmt.Errorf("nftables operation sequence %d: %w", message.Header.Seq, *code)
		}
	}
	return nil
}

func parseNFTNetlinkAck(messages []syscall.NetlinkMessage, sequence uint32) (bool, error) {
	for _, message := range messages {
		if message.Header.Type != syscall.NLMSG_ERROR || message.Header.Seq != sequence {
			continue
		}
		code, err := parseNFTNetlinkError(message.Data)
		if err != nil {
			return true, err
		}
		if code != nil && *code != 0 {
			return true, *code
		}
		return true, nil
	}
	return false, nil
}

func nftNetlinkExtendedACKMessage(data []byte, flags uint16) string {
	const (
		nlmFCapped         = 0x100
		nlmFAckTLVs        = 0x200
		nlmsgerrHeaderLen  = 4 + 16
		nlmsgerrAttrMsg    = 1
		nlmsgerrAttrOffset = 2
		nlattrHeaderLen    = 4
	)
	if flags&nlmFAckTLVs == 0 || len(data) < nlmsgerrHeaderLen {
		return ""
	}
	offset := nlmsgerrHeaderLen
	if flags&nlmFCapped == 0 {
		originalLength := int(hostNativeEndian.Uint32(data[4:8]))
		if originalLength < 16 {
			return ""
		}
		offset = 4 + alignNFTAttribute(originalLength)
	}
	if offset > len(data) {
		return ""
	}
	var message string
	var requestOffset *uint32
	for offset+nlattrHeaderLen <= len(data) {
		length := int(hostNativeEndian.Uint16(data[offset : offset+2]))
		typeID := hostNativeEndian.Uint16(data[offset+2:offset+4]) & nlaTypeMask
		if length < nlattrHeaderLen || offset+length > len(data) {
			return ""
		}
		value := data[offset+nlattrHeaderLen : offset+length]
		switch typeID {
		case nlmsgerrAttrMsg:
			message = strings.TrimRight(string(value), "\x00")
		case nlmsgerrAttrOffset:
			if len(value) >= 4 {
				parsed := hostNativeEndian.Uint32(value[:4])
				requestOffset = &parsed
			}
		}
		offset += alignNFTAttribute(length)
	}
	var details []string
	if message != "" {
		details = append(details, "kernel message: "+message)
	}
	if requestOffset != nil {
		details = append(details, fmt.Sprintf("kernel reported request offset %d", *requestOffset))
	}
	return strings.Join(details, "; ")
}

func alignNFTAttribute(length int) int { return (length + 3) &^ 3 }

func parseNFTNetlinkError(data []byte) (*syscall.Errno, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("short nftables netlink error acknowledgement")
	}
	code := int32(hostNativeEndian.Uint32(data[:4]))
	if code == 0 {
		return nil, nil
	}
	errno := syscall.Errno(-code)
	return &errno, nil
}

func openNFTNetlinkSocket() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilterProtocol)
	if err != nil {
		return -1, fmt.Errorf("open netfilter netlink socket: %w", err)
	}
	closeOnError := func(err error, operation string) (int, error) {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("%s: %w", operation, err)
	}
	// CAP_ACK omits the full original request from NLMSG_ERROR messages.
	// A complete QoS transaction can contain hundreds of ACKs; without this
	// option the echoed requests can overflow the default netlink receive queue
	// before userspace starts draining it.
	const solNetlink = 270
	const netlinkCapAck = 10
	const netlinkExtAck = 11
	if err := syscall.SetsockoptInt(fd, solNetlink, netlinkCapAck, 1); err != nil && err != syscall.ENOPROTOOPT && err != syscall.EINVAL {
		return closeOnError(err, "enable compact netfilter netlink ACKs")
	}
	if err := syscall.SetsockoptInt(fd, solNetlink, netlinkExtAck, 1); err != nil && err != syscall.ENOPROTOOPT && err != syscall.EINVAL {
		return closeOnError(err, "enable netfilter extended ACK diagnostics")
	}
	// CAP_ACK is supported by current OpenWrt kernels. Keep a modest receive
	// buffer as additional headroom on kernels that do not implement it.
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256<<10); err != nil {
		return closeOnError(err, "set netfilter netlink receive buffer")
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return closeOnError(err, "bind netfilter netlink socket")
	}
	timeout := syscall.NsecToTimeval((3 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return closeOnError(err, "set netfilter netlink timeout")
	}
	return fd, nil
}

func sendNFTNetlink(fd int, data []byte) error {
	if err := syscall.Sendto(fd, data, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("send netfilter netlink request: %w", err)
	}
	return nil
}

func nextNFTSequence() uint32 {
	seq := nftNetlinkSequence.Add(1)
	if seq == 0 {
		seq = nftNetlinkSequence.Add(1)
	}
	return seq
}

func buildRawNetlinkMessage(messageType, flags uint16, sequence uint32, data []byte) []byte {
	const headerLen = 16
	length := headerLen + len(data)
	padded := (length + 3) &^ 3
	message := make([]byte, padded)
	hostNativeEndian.PutUint32(message[0:4], uint32(length))
	hostNativeEndian.PutUint16(message[4:6], messageType)
	hostNativeEndian.PutUint16(message[6:8], flags)
	hostNativeEndian.PutUint32(message[8:12], sequence)
	hostNativeEndian.PutUint32(message[12:16], 0)
	copy(message[headerLen:length], data)
	return message
}

func appendNFTGenHeader(dst []byte, family byte, subsystem uint16) []byte {
	header := make([]byte, 4)
	header[0] = family
	header[1] = 0 // NFNETLINK_V0
	binary.BigEndian.PutUint16(header[2:4], subsystem)
	return append(dst, header...)
}

func appendNetlinkAttribute(dst []byte, kind uint16, value []byte) []byte {
	start := len(dst)
	length := 4 + len(value)
	padded := (length + 3) &^ 3
	dst = append(dst, make([]byte, padded)...)
	hostNativeEndian.PutUint16(dst[start:start+2], uint16(length))
	hostNativeEndian.PutUint16(dst[start+2:start+4], kind)
	copy(dst[start+4:start+length], value)
	return dst
}

func validNFTTableName(name string) bool {
	return name != "" && len(name) < 256 && !strings.ContainsAny(name, "\x00/ \t\r\n")
}

type nftChainSpec struct {
	Name     string
	Type     string
	Hook     uint32
	Priority int32
	Base     bool
}

// nssQoSNFTChainPlan describes the table's chain objects separately from its
// rules. The native NEWTABLE/NEWCHAIN batch can be validated independently
// while rule-expression encoding is still being completed.
func nssQoSNFTChainPlan(cfg nssQoSRuleConfig) []nftChainSpec {
	chains := make([]nftChainSpec, 0, 7)
	if cfg.DNSRedirect {
		chains = append(chains, nftChainSpec{
			Name: "prerouting_nat", Type: "nat", Hook: nfInetPreRouting,
			Priority: nfIPPriorityDstNAT, Base: true,
		})
	}
	if cfg.PPPoEMSSDevice != "" {
		chains = append(chains, nftChainSpec{
			Name: "forward_mangle", Type: "filter", Hook: nfInetForward,
			Priority: nfIPPriorityMangle, Base: true,
		})
	}
	chains = append(chains,
		nftChainSpec{Name: "prerouting_mangle", Type: "filter", Hook: nfInetPreRouting, Priority: nfIPPriorityMangle, Base: true},
		nftChainSpec{Name: "postrouting_mangle", Type: "filter", Hook: nfInetPostRouting, Priority: nfIPPriorityMangle, Base: true},
		nftChainSpec{Name: "output_mangle", Type: "route", Hook: nfInetLocalOut, Priority: nfIPPriorityMangle, Base: true},
		nftChainSpec{Name: "qos_dscp"},
		nftChainSpec{Name: "qos_classify"},
	)
	return chains
}

// buildNSSQoSNativeNFTObjectBatch serializes the native object-creation part
// of the qos_custom ruleset. Every mutating message requests an ACK and uses
// CREATE|EXCL so an unexpected pre-existing object fails instead of being
// silently repurposed. No kernel operation is performed by this function.
func buildNSSQoSNativeNFTObjectBatch(cfg nssQoSRuleConfig) ([]byte, []uint32, error) {
	if len(cfg.Interfaces) == 0 {
		return nil, nil, fmt.Errorf("no WAN interface match set")
	}
	for _, iface := range cfg.Interfaces {
		if !nssQoSIfnameRE.MatchString(iface) {
			return nil, nil, fmt.Errorf("invalid network interface name %q", iface)
		}
	}
	if cfg.PPPoEMSSDevice != "" && !nssQoSIfnameRE.MatchString(cfg.PPPoEMSSDevice) {
		return nil, nil, fmt.Errorf("invalid PPPoE MSS interface %q", cfg.PPPoEMSSDevice)
	}

	beginSeq := nextNFTSequence()
	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	batch := buildRawNetlinkMessage(nfnetlinkBatchBegin, syscall.NLM_F_REQUEST, beginSeq, batchData)
	ackSequences := make([]uint32, 0, 1+len(nssQoSNFTChainPlan(cfg)))

	tableFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL)
	if cfg.ReplaceExisting {
		// Match the text compiler's "delete table; add table" replacement
		// semantics, but keep both operations in the same kernel transaction.
		// If any later object or rule fails, nf_tables rolls the deletion back.
		deletePayload := appendNFTGenHeader(nil, nfprotoInet, 0)
		deletePayload = appendNetlinkAttribute(deletePayload, nftaTableName, append([]byte("qos_custom"), 0))
		deleteSeq := nextNFTSequence()
		deleteFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK)
		batch = append(batch, buildRawNetlinkMessage(nfnetlinkSubsystemNFT<<8|nftMessageDelTable, deleteFlags, deleteSeq, deletePayload)...)
		ackSequences = append(ackSequences, deleteSeq)
	}

	tablePayload := appendNFTGenHeader(nil, nfprotoInet, 0)
	tablePayload = appendNetlinkAttribute(tablePayload, nftaTableName, append([]byte("qos_custom"), 0))
	tableSeq := nextNFTSequence()
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkSubsystemNFT<<8|nftMessageNewTable, tableFlags, tableSeq, tablePayload)...)
	ackSequences = append(ackSequences, tableSeq)

	for _, chain := range nssQoSNFTChainPlan(cfg) {
		if !validNFTTableName(chain.Name) {
			return nil, nil, fmt.Errorf("invalid nftables chain name %q", chain.Name)
		}
		chainPayload, err := buildNFTChainPayload("qos_custom", chain)
		if err != nil {
			return nil, nil, err
		}
		seq := nextNFTSequence()
		batch = append(batch, buildRawNetlinkMessage(nfnetlinkSubsystemNFT<<8|nftMessageNewChain, tableFlags, seq, chainPayload)...)
		ackSequences = append(ackSequences, seq)
	}

	endSeq := nextNFTSequence()
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkBatchEnd, syscall.NLM_F_REQUEST, endSeq, batchData)...)
	return batch, ackSequences, nil
}

func buildNFTChainPayload(table string, chain nftChainSpec) ([]byte, error) {
	if !validNFTTableName(table) || !validNFTTableName(chain.Name) {
		return nil, fmt.Errorf("invalid nftables table or chain name")
	}
	if chain.Base && chain.Type == "" {
		return nil, fmt.Errorf("base chain %q has no chain type", chain.Name)
	}
	if !chain.Base && (chain.Type != "" || chain.Hook != 0 || chain.Priority != 0) {
		return nil, fmt.Errorf("regular chain %q must not define base-chain hook metadata", chain.Name)
	}

	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaChainTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaChainName, append([]byte(chain.Name), 0))
	if !chain.Base {
		return payload, nil
	}

	hook := make([]byte, 0, 16)
	hook = appendNFTU32Attribute(hook, nftaHookNumber, chain.Hook)
	hook = appendNFTU32Attribute(hook, nftaHookPriority, uint32(chain.Priority))
	payload = appendNetlinkAttribute(payload, nftaChainHook|nlaFlagNested, hook)
	payload = appendNetlinkAttribute(payload, nftaChainPolicy, nftU32(netfilterAccept))
	payload = appendNetlinkAttribute(payload, nftaChainType, append([]byte(chain.Type), 0))
	return payload, nil
}

func appendNFTU32Attribute(dst []byte, kind uint16, value uint32) []byte {
	return appendNetlinkAttribute(dst, kind, nftU32(value))
}

func nftU32(value uint32) []byte {
	data := make([]byte, 4)
	binary.BigEndian.PutUint32(data, value)
	return data
}
