//go:build linux

package traffic

import (
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"testing"
)

func nftNetlinkErrorMessage(sequence uint32, code int32) syscall.NetlinkMessage {
	data := make([]byte, 4)
	hostNativeEndian.PutUint32(data, uint32(code))
	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: syscall.NLMSG_ERROR, Seq: sequence},
		Data:   data,
	}
}

func TestNFTNetlinkExtendedACKIncludesKernelMessageAndRequestOffset(t *testing.T) {
	data := make([]byte, 20) // nlmsgerr: errno + capped original nlmsghdr
	enoentCode := int32(-int(syscall.ENOENT))
	hostNativeEndian.PutUint32(data[:4], uint32(enoentCode))
	hostNativeEndian.PutUint32(data[4:8], 16)
	data = appendNetlinkAttribute(data, 1, append([]byte("No such file or directory"), 0))
	offsetValue := make([]byte, 4)
	hostNativeEndian.PutUint32(offsetValue, 156)
	data = appendNetlinkAttribute(data, 2, offsetValue)
	detail := nftNetlinkExtendedACKMessage(data, 0x100|0x200) // NLM_F_CAPPED | NLM_F_ACK_TLVS
	if !strings.Contains(detail, "No such file or directory") || !strings.Contains(detail, "offset 156") {
		t.Fatalf("extended ACK detail = %q, want kernel message and offset 156", detail)
	}
}

func TestConsumeNFTNetlinkACKPreservesErrnoAndExtendedOffset(t *testing.T) {
	data := make([]byte, 20)
	enoentCode := int32(-int(syscall.ENOENT))
	hostNativeEndian.PutUint32(data[:4], uint32(enoentCode))
	hostNativeEndian.PutUint32(data[4:8], 16)
	data = appendNetlinkAttribute(data, 1, append([]byte("No such file or directory"), 0))
	offsetValue := make([]byte, 4)
	hostNativeEndian.PutUint32(offsetValue, 156)
	data = appendNetlinkAttribute(data, 2, offsetValue)
	pending := map[uint32]struct{}{31: {}}
	err := consumeNFTNetlinkAcks([]syscall.NetlinkMessage{{
		Header: syscall.NlMsghdr{Type: syscall.NLMSG_ERROR, Flags: 0x100 | 0x200, Seq: 31},
		Data:   data,
	}}, pending)
	if !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("extended ACK error = %v, want ENOENT", err)
	}
	if err == nil || !strings.Contains(err.Error(), "offset 156") {
		t.Fatalf("extended ACK error = %v, want request offset", err)
	}
}

func TestParseNFTNetlinkAckWaitsForMatchingSequence(t *testing.T) {
	messages := []syscall.NetlinkMessage{
		{Header: syscall.NlMsghdr{Type: syscall.NLMSG_DONE, Seq: 17}},
		nftNetlinkErrorMessage(19, 0),
	}
	done, err := parseNFTNetlinkAck(messages, 23)
	if err != nil || done {
		t.Fatalf("unrelated messages produced ACK: done=%v err=%v", done, err)
	}
}

func TestParseNFTNetlinkAckAcceptsKernelSuccess(t *testing.T) {
	done, err := parseNFTNetlinkAck([]syscall.NetlinkMessage{
		nftNetlinkErrorMessage(23, 0),
	}, 23)
	if err != nil || !done {
		t.Fatalf("success ACK = done %v, err %v; want done=true", done, err)
	}
}

func TestParseNFTNetlinkAckReturnsKernelFailure(t *testing.T) {
	done, err := parseNFTNetlinkAck([]syscall.NetlinkMessage{
		nftNetlinkErrorMessage(23, -int32(syscall.EPERM)),
	}, 23)
	if !done || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("failure ACK = done %v, err %v; want EPERM", done, err)
	}
}

func TestParseNFTNetlinkAckRejectsTruncatedError(t *testing.T) {
	done, err := parseNFTNetlinkAck([]syscall.NetlinkMessage{{
		Header: syscall.NlMsghdr{Type: syscall.NLMSG_ERROR, Seq: 23},
		Data:   []byte{0, 0},
	}}, 23)
	if !done || err == nil {
		t.Fatalf("truncated ACK = done %v, err %v; want error", done, err)
	}
}

func TestNFTDeleteRequestAsksForAck(t *testing.T) {
	message := buildRawNetlinkMessage(
		(nfnetlinkSubsystemNFT<<8)|nftMessageDelTable,
		syscall.NLM_F_REQUEST|syscall.NLM_F_ACK,
		23,
		appendNFTGenHeader(nil, nfprotoInet, 0),
	)
	messages, err := syscall.ParseNetlinkMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("got %d messages, want 1", len(messages))
	}
	want := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK)
	if messages[0].Header.Flags != want {
		t.Fatalf("delete flags = %#x, want %#x", messages[0].Header.Flags, want)
	}
}

func TestNSSQoSNativeNFTObjectBatchBuildsTableAndChains(t *testing.T) {
	cfg := nssQoSRuleConfig{
		Interfaces:     []string{"eth0", "eth0.7"},
		PPPoEMSSDevice: "pppoe-wan",
		DNSRedirect:    true,
	}
	batch, ackSequences, err := buildNSSQoSNativeNFTObjectBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatalf("parse native object batch: %v", err)
	}
	chains := nssQoSNFTChainPlan(cfg)
	if got, want := len(messages), len(chains)+3; got != want {
		t.Fatalf("message count = %d, want %d (begin + table + chains + end)", got, want)
	}
	if got, want := len(ackSequences), len(chains)+1; got != want {
		t.Fatalf("ACK sequence count = %d, want %d", got, want)
	}
	if messages[0].Header.Type != nfnetlinkBatchBegin {
		t.Fatalf("first message type = %#x, want batch begin", messages[0].Header.Type)
	}
	if messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatalf("last message type = %#x, want batch end", messages[len(messages)-1].Header.Type)
	}

	table := messages[1]
	if table.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewTable {
		t.Fatalf("table message type = %#x", table.Header.Type)
	}
	wantFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL)
	if table.Header.Flags != wantFlags {
		t.Fatalf("table flags = %#x, want %#x", table.Header.Flags, wantFlags)
	}
	if table.Data[0] != nfprotoInet {
		t.Fatalf("table family = %d, want NFPROTO_INET (%d)", table.Data[0], nfprotoInet)
	}
	tableAttrs := parseNFTTestAttributes(t, table.Data[4:])
	if got := string(tableAttrs[nftaTableName]); got != "qos_custom\x00" {
		t.Fatalf("table name attribute = %q, want qos_custom NUL string", got)
	}

	for i, spec := range chains {
		message := messages[i+2]
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewChain {
			t.Fatalf("chain %q message type = %#x", spec.Name, message.Header.Type)
		}
		if message.Header.Flags != wantFlags {
			t.Errorf("chain %q flags = %#x, want %#x", spec.Name, message.Header.Flags, wantFlags)
		}
		attrs := parseNFTTestAttributes(t, message.Data[4:])
		if got := string(attrs[nftaChainTable]); got != "qos_custom\x00" {
			t.Errorf("chain %q table attr = %q", spec.Name, got)
		}
		if got := string(attrs[nftaChainName]); got != spec.Name+"\x00" {
			t.Errorf("chain name attr = %q, want %q", got, spec.Name+"\\x00")
		}
		if spec.Base {
			hookRaw, ok := attrs[nftaChainHook|nlaFlagNested]
			if !ok {
				t.Fatalf("base chain %q missing nested hook attribute", spec.Name)
			}
			hookAttrs := parseNFTTestAttributes(t, hookRaw)
			if got := binary.BigEndian.Uint32(hookAttrs[nftaHookNumber]); got != spec.Hook {
				t.Errorf("chain %q hook = %d, want %d", spec.Name, got, spec.Hook)
			}
			if got := int32(binary.BigEndian.Uint32(hookAttrs[nftaHookPriority])); got != spec.Priority {
				t.Errorf("chain %q priority = %d, want %d", spec.Name, got, spec.Priority)
			}
			if got := binary.BigEndian.Uint32(attrs[nftaChainPolicy]); got != netfilterAccept {
				t.Errorf("chain %q policy = %d, want NF_ACCEPT", spec.Name, got)
			}
			if got := string(attrs[nftaChainType]); got != spec.Type+"\x00" {
				t.Errorf("chain %q type = %q, want %q", spec.Name, got, spec.Type)
			}
		} else if _, exists := attrs[nftaChainHook|nlaFlagNested]; exists {
			t.Errorf("regular chain %q unexpectedly has hook metadata", spec.Name)
		}
	}

	seen := make(map[uint32]bool, len(ackSequences))
	for _, sequence := range ackSequences {
		if sequence == 0 || seen[sequence] {
			t.Errorf("invalid or duplicate ACK sequence %d", sequence)
		}
		seen[sequence] = true
	}
}

func TestNSSQoSNativeNFTChainPlanMatchesGeneratedPolicy(t *testing.T) {
	cfg := nssQoSRuleConfig{
		Interfaces:     []string{"eth0"},
		PPPoEMSSDevice: "pppoe-wan",
		DNSRedirect:    true,
	}
	policy, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range nssQoSNFTChainPlan(cfg) {
		if !strings.Contains(policy, "chain "+chain.Name+" {") {
			t.Errorf("native chain plan contains %q but generated policy does not", chain.Name)
		}
	}
}

func TestBuildNFTChainPayloadRejectsMalformedChainSpecs(t *testing.T) {
	cases := []struct {
		name  string
		chain nftChainSpec
	}{
		{name: "base chain missing type", chain: nftChainSpec{Name: "hook", Base: true}},
		{name: "regular chain with hook", chain: nftChainSpec{Name: "regular", Hook: 1}},
		{name: "invalid chain name", chain: nftChainSpec{Name: "bad/name"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildNFTChainPayload("qos_custom", tc.chain); err == nil {
				t.Fatal("malformed chain spec unexpectedly accepted")
			}
		})
	}
}

func parseNFTTestAttributes(t *testing.T, data []byte) map[uint16][]byte {
	t.Helper()
	attrs := make(map[uint16][]byte)
	for len(data) > 0 {
		if len(data) < 4 {
			t.Fatalf("truncated netlink attribute header: %d bytes", len(data))
		}
		length := int(hostNativeEndian.Uint16(data[:2]))
		kind := hostNativeEndian.Uint16(data[2:4])
		if length < 4 || length > len(data) {
			t.Fatalf("invalid netlink attribute length %d for %d remaining bytes", length, len(data))
		}
		if _, exists := attrs[kind]; exists {
			t.Fatalf("duplicate netlink attribute type %#x", kind)
		}
		attrs[kind] = append([]byte(nil), data[4:length]...)
		padded := (length + 3) &^ 3
		if padded > len(data) {
			t.Fatalf("invalid netlink attribute padding length %d", padded)
		}
		data = data[padded:]
	}
	return attrs
}

func TestConsumeNFTNetlinkAcksTracksEveryRequestedSequence(t *testing.T) {
	pending := map[uint32]struct{}{31: {}, 37: {}, 41: {}}
	messages := []syscall.NetlinkMessage{
		nftNetlinkErrorMessage(29, 0), // unrelated sequence
		nftNetlinkErrorMessage(37, 0),
		{Header: syscall.NlMsghdr{Type: syscall.NLMSG_DONE, Seq: 31}},
		nftNetlinkErrorMessage(31, 0),
	}
	if err := consumeNFTNetlinkAcks(messages, pending); err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending sequences = %#v, want only sequence 41", pending)
	}
	if _, ok := pending[41]; !ok {
		t.Fatalf("pending map = %#v, want sequence 41", pending)
	}
	if err := consumeNFTNetlinkAcks([]syscall.NetlinkMessage{nftNetlinkErrorMessage(41, 0)}, pending); err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending sequences after final ACK = %#v, want empty", pending)
	}
}

func TestConsumeNFTNetlinkAcksRejectsKernelError(t *testing.T) {
	pending := map[uint32]struct{}{53: {}, 59: {}}
	err := consumeNFTNetlinkAcks([]syscall.NetlinkMessage{
		nftNetlinkErrorMessage(53, -int32(syscall.EBUSY)),
	}, pending)
	if !errors.Is(err, syscall.EBUSY) {
		t.Fatalf("ACK error = %v, want EBUSY", err)
	}
}

func TestDrainNFTNetlinkAcksValidatesSequenceSet(t *testing.T) {
	for _, sequences := range [][]uint32{{0}, {7, 7}} {
		if err := drainNFTNetlinkAcks(-1, sequences); err == nil {
			t.Errorf("drainNFTNetlinkAcks(%v) unexpectedly accepted invalid sequences", sequences)
		}
	}
	if err := drainNFTNetlinkAcks(-1, nil); err != nil {
		t.Fatalf("empty ACK set should be a no-op: %v", err)
	}
}
