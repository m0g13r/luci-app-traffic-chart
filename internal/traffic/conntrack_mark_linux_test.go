//go:build linux

package traffic

import (
	"bytes"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

func TestParseConntrackMarkTargetSkipsProtocolsWithoutTupleDiscriminator(t *testing.T) {
	for _, protocol := range []string{"esp", "ah"} {
		t.Run(protocol, func(t *testing.T) {
			proto := map[string]byte{"esp": 50, "ah": 51}[protocol]
			payload := []byte{syscall.AF_INET, 0, 0, 0}
			orig := testConntrackDumpTuple(t,
				netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.20"),
				proto, 0, 0, 0, 0, 0, 0)
			payload = append(payload, testNetlinkAttr(ctaTupleOrig, orig)...)
			target, err := parseConntrackMarkTarget(payload)
			if err != nil {
				t.Fatal(err)
			}
			if !target.unsupported {
				t.Fatalf("%s mark reset target was not marked unsafe", protocol)
			}
		})
	}
}

func TestParseConntrackMarkTargetValidatesNFGenFamilyVersionAndReservedID(t *testing.T) {
	flow := Flow{
		Protocol: "udp", Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("203.0.113.1"),
		SrcPort: 53000, DstPort: 53,
	}
	entry := testConntrackDumpEntry(t, flow)
	tests := []struct {
		name   string
		mutate func([]byte)
	}{
		{name: "wrong family", mutate: func(payload []byte) { payload[0] = syscall.AF_INET6 }},
		{name: "unsupported version", mutate: func(payload []byte) { payload[1] = 1 }},
		{name: "reserved id", mutate: func(payload []byte) { payload[2] = 0; payload[3] = 1 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := append([]byte(nil), entry[nlmsgHeaderLen:]...)
			tc.mutate(payload)
			if _, err := parseConntrackMarkTarget(payload); err == nil {
				t.Fatal("malformed nfgen message accepted by mark target parser")
			}
		})
	}
}

func TestParseConntrackMarkTargetPreservesIPv4TupleAndZone(t *testing.T) {
	flow := Flow{
		Protocol: "tcp",
		Src:      netip.MustParseAddr("192.0.2.10"),
		Dst:      netip.MustParseAddr("203.0.113.20"),
		ReplySrc: netip.MustParseAddr("203.0.113.20"),
		ReplyDst: netip.MustParseAddr("192.0.2.10"),
		SrcPort:  51000, DstPort: 443, ReplySPort: 443, ReplyDPort: 51000,
		Zone: "5",
	}
	entry := testConntrackDumpEntry(t, flow)
	entry[16] = syscall.AF_INET
	length := int(nativeNetlinkOrder().Uint32(entry[:4]))
	target, err := parseConntrackMarkTarget(entry[nlmsgHeaderLen:length])
	if err != nil {
		t.Fatal(err)
	}
	if target.family != syscall.AF_INET {
		t.Fatalf("family=%d, want AF_INET", target.family)
	}
	if len(target.originalTuple) == 0 {
		t.Fatal("original tuple was not retained")
	}
	if !bytes.Equal(target.zone, []byte{0, 5}) {
		t.Fatalf("zone=%v, want [0 5]", target.zone)
	}
}

func TestParseConntrackMarkTargetPreservesIPv6Tuple(t *testing.T) {
	payload := []byte{syscall.AF_INET6, 0, 0, 0}
	orig := testConntrackDumpTuple(t,
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"),
		17, 53000, 53, 0, 0, 0, 0)
	payload = append(payload, testNetlinkAttr(ctaTupleOrig, orig)...)
	target, err := parseConntrackMarkTarget(payload)
	if err != nil {
		t.Fatal(err)
	}
	if target.family != syscall.AF_INET6 {
		t.Fatalf("family=%d, want AF_INET6", target.family)
	}
	if !bytes.Equal(target.zone, []byte{0, 0}) {
		t.Fatalf("tuple-only zone=%x, want explicit zone zero", target.zone)
	}
	attrs, err := parseNetlinkAttrs(target.originalTuple)
	if err != nil {
		t.Fatal(err)
	}
	ipAttrs, err := parseNetlinkAttrs(attrs[ctaTupleIP])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ipAttrs[ctaIPV6Src], netip.MustParseAddr("2001:db8::1").AsSlice()) {
		t.Fatalf("IPv6 source tuple was changed: %x", ipAttrs[ctaIPV6Src])
	}
}

func TestParseConntrackMarkTargetUsesTupleOnlyNonzeroZone(t *testing.T) {
	payload := []byte{syscall.AF_INET6, 0, 0, 0}
	orig := testConntrackDumpTuple(t,
		netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("2001:db8::20"),
		17, 53000, 53, 9, 0, 0, 0)
	payload = append(payload, testNetlinkAttr(ctaTupleOrig, orig)...)
	target, err := parseConntrackMarkTarget(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(target.zone, []byte{0, 9}) {
		t.Fatalf("tuple-only zone=%x, want [0 9]", target.zone)
	}
}

func TestMakeConntrackMarkUpdateRequestClearsFullMarkAndRetainsTuple(t *testing.T) {
	target := conntrackMarkTarget{
		family:        syscall.AF_INET,
		originalTuple: []byte{1, 2, 3, 4, 5, 6, 7, 8},
		zone:          []byte{0, 9},
	}
	request := makeConntrackMarkUpdateRequest(77, 1234, target)
	order := nativeNetlinkOrder()
	if got := order.Uint32(request[:4]); got != uint32(len(request)) {
		t.Fatalf("message length=%d, actual=%d", got, len(request))
	}
	if got := order.Uint16(request[4:6]); got != uint16(nfnetlinkSubsystemCT<<8|conntrackUpdateMessageNew) {
		t.Fatalf("message type=%#x", got)
	}
	flags := order.Uint16(request[6:8])
	if flags != uint16(syscall.NLM_F_REQUEST)|conntrackNLMACK {
		t.Fatalf("flags=%#x, want request+ack", flags)
	}
	if flags&(syscall.NLM_F_CREATE|syscall.NLM_F_EXCL) != 0 {
		t.Fatalf("update request unexpectedly has create/exclusive flags: %#x", flags)
	}
	if order.Uint32(request[8:12]) != 77 || order.Uint32(request[12:16]) != 1234 {
		t.Fatalf("sequence/port id not preserved: %d/%d", order.Uint32(request[8:12]), order.Uint32(request[12:16]))
	}
	if request[16] != syscall.AF_INET {
		t.Fatalf("family=%d", request[16])
	}
	attrs, err := parseNetlinkAttrs(request[nlmsgHeaderLen+nfgenMsgLen:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(attrs[ctaTupleOrig], target.originalTuple) {
		t.Fatalf("original tuple=%x, want %x", attrs[ctaTupleOrig], target.originalTuple)
	}
	if !bytes.Equal(attrs[ctaZone], target.zone) {
		t.Fatalf("zone=%x, want %x", attrs[ctaZone], target.zone)
	}
	if mark := attrs[ctaMark]; !bytes.Equal(mark, []byte{0, 0, 0, 0}) {
		t.Fatalf("mark=%x, want zero", mark)
	}
	if mask := attrs[ctaMarkMask]; !bytes.Equal(mask, []byte{0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("mark mask=%x, want all bits", mask)
	}
}

func TestParseConntrackMarkTargetRejectsMalformedEntries(t *testing.T) {
	cases := [][]byte{
		{},
		{syscall.AF_UNSPEC, 0, 0, 0},
		{syscall.AF_INET, 0, 0, 0},
		append([]byte{syscall.AF_INET, 0, 0, 0}, testNetlinkAttr(ctaTupleOrig, []byte{1, 2})...),
	}
	for i, raw := range cases {
		if _, err := parseConntrackMarkTarget(raw); err == nil {
			t.Errorf("case %d unexpectedly accepted", i)
		}
	}
	flow := Flow{
		Protocol: "udp", Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("203.0.113.1"),
		ReplySrc: netip.MustParseAddr("203.0.113.1"), ReplyDst: netip.MustParseAddr("192.0.2.1"),
		SrcPort: 53000, DstPort: 53, ReplySPort: 53, ReplyDPort: 53000, Zone: "5",
	}
	entry := testConntrackDumpEntry(t, flow)
	entry[16] = syscall.AF_INET
	entry = append(entry, testNetlinkAttr(ctaZone, []byte{0, 6})...)
	nativeNetlinkOrder().PutUint32(entry[:4], uint32(len(entry)))
	if _, err := parseConntrackMarkTarget(entry[nlmsgHeaderLen:]); err == nil || !strings.Contains(err.Error(), "entry/tuple zone mismatch") {
		t.Fatalf("entry/tuple zone mismatch accepted by mark parser: %v", err)
	}
}

func TestAppendConntrackNLAUsesNativeHeaderAndAlignment(t *testing.T) {
	got := appendConntrackNLA(nil, 17, []byte{1, 2, 3})
	if len(got) != 8 {
		t.Fatalf("encoded attribute length=%d, want aligned 8", len(got))
	}
	if nativeNetlinkOrder().Uint16(got[:2]) != 7 || nativeNetlinkOrder().Uint16(got[2:4]) != 17 {
		t.Fatalf("attribute header=%v", got[:4])
	}
	if !bytes.Equal(got[4:7], []byte{1, 2, 3}) || got[7] != 0 {
		t.Fatalf("attribute payload/padding=%v", got[4:])
	}
}
