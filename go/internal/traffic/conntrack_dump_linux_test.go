//go:build linux

package traffic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func testNetlinkAttr(typ uint16, value []byte) []byte {
	order := nativeNetlinkOrder()
	length := 4 + len(value)
	out := make([]byte, (length+3)&^3)
	order.PutUint16(out[:2], uint16(length))
	order.PutUint16(out[2:4], typ)
	copy(out[4:], value)
	return out
}

func testNetlinkMessage(messageType uint16, payload []byte) []byte {
	order := nativeNetlinkOrder()
	length := nlmsgHeaderLen + len(payload)
	out := make([]byte, (length+3)&^3)
	order.PutUint32(out[:4], uint32(length))
	order.PutUint16(out[4:6], messageType)
	copy(out[nlmsgHeaderLen:], payload)
	return out
}

func testConntrackDumpTuple(t testing.TB, src, dst netip.Addr, proto byte, srcPort, dstPort uint16, zone uint16, icmpType, icmpCode byte, icmpID uint16) []byte {
	t.Helper()
	var ipAttrs []byte
	if src.Is4() && dst.Is4() {
		s, d := src.As4(), dst.As4()
		ipAttrs = append(ipAttrs, testNetlinkAttr(ctaIPV4Src, s[:])...)
		ipAttrs = append(ipAttrs, testNetlinkAttr(ctaIPV4Dst, d[:])...)
	} else {
		s, d := src.As16(), dst.As16()
		ipAttrs = append(ipAttrs, testNetlinkAttr(ctaIPV6Src, s[:])...)
		ipAttrs = append(ipAttrs, testNetlinkAttr(ctaIPV6Dst, d[:])...)
	}
	var protoAttrs []byte
	protoAttrs = append(protoAttrs, testNetlinkAttr(ctaProtoNum, []byte{proto})...)
	if proto == 1 || proto == 58 {
		var id [2]byte
		binary.BigEndian.PutUint16(id[:], icmpID)
		idAttr, typeAttr, codeAttr := uint16(ctaProtoICMPID), uint16(ctaProtoICMPType), uint16(ctaProtoICMPCode)
		if proto == 58 {
			idAttr, typeAttr, codeAttr = uint16(ctaProtoICMPv6ID), uint16(ctaProtoICMPv6Typ), uint16(ctaProtoICMPv6Cod)
		}
		protoAttrs = append(protoAttrs, testNetlinkAttr(idAttr, id[:])...)
		protoAttrs = append(protoAttrs, testNetlinkAttr(typeAttr, []byte{icmpType})...)
		protoAttrs = append(protoAttrs, testNetlinkAttr(codeAttr, []byte{icmpCode})...)
	} else if proto != 50 && proto != 51 {
		// ESP/AH use the generic ctnetlink tuple attributes upstream; the
		// procfs SPI text is not part of the standard tuple-proto schema.
		var port [2]byte
		binary.BigEndian.PutUint16(port[:], srcPort)
		protoAttrs = append(protoAttrs, testNetlinkAttr(ctaProtoSrcPort, port[:])...)
		binary.BigEndian.PutUint16(port[:], dstPort)
		protoAttrs = append(protoAttrs, testNetlinkAttr(ctaProtoDstPort, port[:])...)
	}
	var tupleAttrs []byte
	tupleAttrs = append(tupleAttrs, testNetlinkAttr(ctaTupleIP, ipAttrs)...)
	tupleAttrs = append(tupleAttrs, testNetlinkAttr(ctaTupleProto, protoAttrs)...)
	var zoneValue [2]byte
	binary.BigEndian.PutUint16(zoneValue[:], zone)
	tupleAttrs = append(tupleAttrs, testNetlinkAttr(ctaTupleZone, zoneValue[:])...)
	return tupleAttrs
}

func testConntrackDumpCounters(packets, bytes uint64) []byte {
	var packetValue, byteValue [8]byte
	binary.BigEndian.PutUint64(packetValue[:], packets)
	binary.BigEndian.PutUint64(byteValue[:], bytes)
	var out []byte
	out = append(out, testNetlinkAttr(ctaCountersPackets, packetValue[:])...)
	out = append(out, testNetlinkAttr(ctaCountersBytes, byteValue[:])...)
	return out
}

func testConntrackDumpEntry(t testing.TB, flow Flow) []byte {
	t.Helper()
	proto := map[string]byte{
		"icmp": 1, "tcp": 6, "udp": 17, "dccp": 33, "gre": 47,
		"esp": 50, "ah": 51, "icmpv6": 58, "sctp": 132, "udplite": 136,
	}[flow.Protocol]
	if proto == 0 {
		t.Fatalf("unsupported test conntrack protocol %q", flow.Protocol)
	}
	var origType, origCode byte
	var origID uint16
	var tupleZone uint16
	if flow.Zone != "" {
		if _, err := fmt.Sscan(flow.Zone, &tupleZone); err != nil {
			t.Fatal(err)
		}
	}
	orig := testConntrackDumpTuple(t, flow.Src, flow.Dst, proto, flow.SrcPort, flow.DstPort, tupleZone, origType, origCode, origID)
	reply := testConntrackDumpTuple(t, flow.ReplySrc, flow.ReplyDst, proto, flow.ReplySPort, flow.ReplyDPort, tupleZone, 0, 0, 0)
	var zone [2]byte
	var top []byte
	top = append(top, testNetlinkAttr(ctaTupleOrig, orig)...)
	top = append(top, testNetlinkAttr(ctaTupleReply, reply)...)
	if flow.HasConntrackID || flow.ConntrackID != 0 {
		var id [4]byte
		binary.BigEndian.PutUint32(id[:], flow.ConntrackID)
		top = append(top, testNetlinkAttr(ctaConntrackID, id[:])...)
	}
	if flow.Fwmark != 0 {
		var mark [4]byte
		binary.BigEndian.PutUint32(mark[:], flow.Fwmark)
		top = append(top, testNetlinkAttr(ctaMark|conntrackNLAFlagNetByteOrder, mark[:])...)
	}
	if flow.Zone != "" {
		var zoneNum uint16
		if _, err := fmt.Sscan(flow.Zone, &zoneNum); err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint16(zone[:], zoneNum)
		top = append(top, testNetlinkAttr(ctaZone, zone[:])...)
	}
	top = append(top, testNetlinkAttr(ctaCountersOrig, testConntrackDumpCounters(flow.Packets[0], flow.Bytes[0]))...)
	top = append(top, testNetlinkAttr(ctaCountersReply, testConntrackDumpCounters(flow.Packets[1], flow.Bytes[1]))...)
	if flow.State != "" {
		states := map[string]byte{"NONE": 0, "SYN_SENT": 1, "SYN_RECV": 2, "ESTABLISHED": 3, "FIN_WAIT": 4, "CLOSE_WAIT": 5, "LAST_ACK": 6, "TIME_WAIT": 7, "CLOSE": 8, "SYN_SENT2": 9, "RETRANS": 10, "UNACK": 11}
		state, ok := states[flow.State]
		if !ok {
			t.Fatalf("unsupported test TCP state %q", flow.State)
		}
		tcp := testNetlinkAttr(ctaProtoInfoTCPState, []byte{state})
		protoInfo := testNetlinkAttr(ctaProtoInfoTCP, tcp)
		top = append(top, testNetlinkAttr(ctaProtoInfo, protoInfo)...)
	}
	family := byte(syscall.AF_INET6)
	if flow.Src.Is4() {
		family = syscall.AF_INET
	}
	payload := []byte{family, 0, 0, 0}
	payload = append(payload, top...)
	return testNetlinkMessage(uint16(nfnetlinkSubsystemCT<<8|conntrackDumpMessageNew), payload)
}

func withTestNetlinkSequence(message []byte, seq uint32) []byte {
	order := nativeNetlinkOrder()
	order.PutUint32(message[8:12], seq)
	return message
}

func TestMakeConntrackDumpRequest(t *testing.T) {
	request := makeConntrackDumpRequest(42, 1234)
	order := nativeNetlinkOrder()
	if got := order.Uint32(request[:4]); got != uint32(nlmsgHeaderLen+nfgenMsgLen) {
		t.Fatalf("request length=%d", got)
	}
	if got := order.Uint16(request[4:6]); got != uint16(nfnetlinkSubsystemCT<<8|conntrackDumpMessageGet) {
		t.Fatalf("request type=%#x", got)
	}
	if got := order.Uint16(request[6:8]); got != conntrackNLMRequest|conntrackNLMDump {
		t.Fatalf("request flags=%#x", got)
	}
	if got := order.Uint32(request[8:12]); got != 42 {
		t.Fatalf("request sequence=%d", got)
	}
	if got := order.Uint32(request[12:16]); got != 1234 {
		t.Fatalf("request port id=%d", got)
	}
	if request[16] != syscall.AF_UNSPEC || request[17] != 0 || binary.BigEndian.Uint16(request[18:20]) != 0 {
		t.Fatalf("invalid nfgenmsg: %v", request[16:])
	}
}

func TestParseConntrackDumpIPv4TCPPreservesTuplesCountersZoneAndState(t *testing.T) {
	want, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	want.ConntrackID = 0x10203040
	want.HasConntrackID = true
	const seq = 501
	entry := withTestNetlinkSequence(testConntrackDumpEntry(t, want), seq)
	done := withTestNetlinkSequence(testNetlinkMessage(nlmsgDone, nil), seq)
	flows, complete, err := parseConntrackDumpDatagram(append(entry, done...), seq)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(flows) != 1 {
		t.Fatalf("dump result complete=%v flows=%d", complete, len(flows))
	}
	got := flows[0]
	if got.Key() != want.Key() || got.ReplySrc != want.ReplySrc || got.ReplyDst != want.ReplyDst || got.ReplySPort != want.ReplySPort || got.ReplyDPort != want.ReplyDPort {
		t.Fatalf("decoded tuple mismatch: got=%#v want=%#v", got, want)
	}
	if got.Bytes != want.Bytes || got.Packets != want.Packets || got.State != want.State ||
		got.ConntrackID != want.ConntrackID || got.HasConntrackID != want.HasConntrackID {
		t.Fatalf("decoded counters/state mismatch: got=%#v want=%#v", got, want)
	}
}

func TestParseConntrackDumpPreservesFwmark(t *testing.T) {
	flow := Flow{
		Protocol: "tcp",
		Src:      netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.20"),
		ReplySrc: netip.MustParseAddr("203.0.113.20"), ReplyDst: netip.MustParseAddr("192.0.2.10"),
		SrcPort: 51000, DstPort: 443, ReplySPort: 443, ReplyDPort: 51000,
		Fwmark: 0x1234abcd,
	}
	message := testConntrackDumpEntry(t, flow)
	payload := message[nlmsgHeaderLen:]
	decoded, err := parseConntrackDumpEntry(payload)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Fwmark != flow.Fwmark {
		t.Fatalf("decoded fwmark=%#x, want %#x", decoded.Fwmark, flow.Fwmark)
	}
	payload = append(payload, testNetlinkAttr(ctaMark, []byte{1, 2})...)
	if _, err := parseConntrackDumpEntry(payload); err == nil {
		t.Fatal("malformed fwmark attribute was accepted")
	}
}

func TestParseConntrackDumpPreservesIPv4MappedIPv6TupleFamily(t *testing.T) {
	flow := Flow{
		Protocol:   "tcp",
		Src:        netip.MustParseAddr("::ffff:203.0.113.10"),
		Dst:        netip.MustParseAddr("::ffff:198.51.100.8"),
		ReplySrc:   netip.MustParseAddr("::ffff:198.51.100.8"),
		ReplyDst:   netip.MustParseAddr("::ffff:203.0.113.10"),
		SrcPort:    53000,
		DstPort:    443,
		ReplySPort: 443,
		ReplyDPort: 53000,
	}
	const seq = 0x154
	entry := withTestNetlinkSequence(testConntrackDumpEntry(t, flow), seq)
	done := withTestNetlinkSequence(testNetlinkMessage(nlmsgDone, nil), seq)
	flows, complete, err := parseConntrackDumpDatagram(append(entry, done...), seq)
	if err != nil {
		t.Fatal(err)
	}
	if !complete || len(flows) != 1 {
		t.Fatalf("dump result complete=%v flows=%d", complete, len(flows))
	}
	got := flows[0]
	for name, address := range map[string]netip.Addr{
		"source": got.Src, "destination": got.Dst,
		"reply source": got.ReplySrc, "reply destination": got.ReplyDst,
	} {
		if !address.Is4In6() {
			t.Errorf("%s address lost IPv4-mapped IPv6 family: %s", name, address)
		}
	}
	class, ok := (&Aggregator{ipMAC: map[string]string{hostIdentityAddrKey(got.Src): "aa:bb:cc:dd:ee:10"}}).classify(got)
	if !ok {
		t.Fatal("decoded IPv4-mapped IPv6 flow was not classified")
	}
	const wantRemoteKey = "0000:0000:0000:0000:0000:ffff:c633:6408"
	if class.remoteKey != wantRemoteKey {
		t.Fatalf("decoded flow DNS remote key=%q, want %q (remote display=%q)", class.remoteKey, wantRemoteKey, class.remote)
	}
	ipv4Tuple := got
	ipv4Tuple.Src, ipv4Tuple.Dst = got.Src.Unmap(), got.Dst.Unmap()
	ipv4Tuple.ReplySrc, ipv4Tuple.ReplyDst = got.ReplySrc.Unmap(), got.ReplyDst.Unmap()
	if got.Key() == ipv4Tuple.Key() {
		t.Fatal("IPv4-mapped IPv6 flow identity collapsed into an IPv4 flow key")
	}
}

func TestParseConntrackDumpIPv6ICMPv6AndMissingAccounting(t *testing.T) {
	flow := Flow{
		Protocol: "icmpv6", Src: netip.MustParseAddr("2001:db8::1"), Dst: netip.MustParseAddr("2001:db8::2"),
		ReplySrc: netip.MustParseAddr("2001:db8::2"), ReplyDst: netip.MustParseAddr("2001:db8::1"), Zone: "0",
		ExtraID: "type=128,code=0,id=42",
	}
	payload := []byte{syscall.AF_INET6, 0, 0, 0}
	orig := testConntrackDumpTuple(t, flow.Src, flow.Dst, 58, 0, 0, 0, 128, 0, 42)
	reply := testConntrackDumpTuple(t, flow.ReplySrc, flow.ReplyDst, 58, 0, 0, 0, 129, 0, 42)
	var top []byte
	top = append(top, testNetlinkAttr(ctaTupleOrig, orig)...)
	top = append(top, testNetlinkAttr(ctaTupleReply, reply)...)
	payload = append(payload, top...)
	entry := testNetlinkMessage(uint16(nfnetlinkSubsystemCT<<8|conntrackDumpMessageNew), payload)
	got, err := parseConntrackDumpEntry(entry[nlmsgHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if got.Src != flow.Src || got.Dst != flow.Dst || got.ReplySrc != flow.ReplySrc || got.ReplyDst != flow.ReplyDst {
		t.Fatalf("IPv6 tuples decoded incorrectly: %#v", got)
	}
	if got.Bytes != [2]uint64{} || got.Packets != [2]uint64{} {
		t.Fatalf("missing accounting should decode as zero: %#v", got)
	}
	if got.ExtraID != "type=128,code=0,id=42" {
		t.Fatalf("ICMPv6 identity=%q", got.ExtraID)
	}
}

func TestParseConntrackDumpRequiresConsistentZonesAcrossTuplesAndEntry(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=60 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=70 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	proto := byte(17)
	orig := testConntrackDumpTuple(t, flow.Src, flow.Dst, proto, flow.SrcPort, flow.DstPort, 5, 0, 0, 0)
	reply := testConntrackDumpTuple(t, flow.ReplySrc, flow.ReplyDst, proto, flow.ReplySPort, flow.ReplyDPort, 6, 0, 0, 0)
	var top []byte
	top = append(top, testNetlinkAttr(ctaTupleOrig, orig)...)
	top = append(top, testNetlinkAttr(ctaTupleReply, reply)...)
	payload := []byte{syscall.AF_INET, 0, 0, 0}
	payload = append(payload, top...)
	entry := testNetlinkMessage(uint16(nfnetlinkSubsystemCT<<8|conntrackDumpMessageNew), payload)
	if _, err := parseConntrackDumpEntry(entry[nlmsgHeaderLen:]); err == nil || !strings.Contains(err.Error(), "original/reply tuple zone mismatch") {
		t.Fatalf("mismatched tuple zones accepted: %v", err)
	}

	// A consistent pair of tuple zones must also agree with the entry-level
	// CTA_ZONE attribute when the kernel includes all three representations.
	reply = testConntrackDumpTuple(t, flow.ReplySrc, flow.ReplyDst, proto, flow.ReplySPort, flow.ReplyDPort, 5, 0, 0, 0)
	top = nil
	top = append(top, testNetlinkAttr(ctaTupleOrig, orig)...)
	top = append(top, testNetlinkAttr(ctaTupleReply, reply)...)
	var zone [2]byte
	binary.BigEndian.PutUint16(zone[:], 7)
	top = append(top, testNetlinkAttr(ctaZone, zone[:])...)
	payload = []byte{syscall.AF_INET, 0, 0, 0}
	payload = append(payload, top...)
	entry = testNetlinkMessage(uint16(nfnetlinkSubsystemCT<<8|conntrackDumpMessageNew), payload)
	if _, err := parseConntrackDumpEntry(entry[nlmsgHeaderLen:]); err == nil || !strings.Contains(err.Error(), "entry/tuple zone mismatch") {
		t.Fatalf("entry/tuple zone mismatch accepted: %v", err)
	}
}

func TestParseConntrackDumpRejectsMalformedZoneAttributes(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=60 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=70 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	entry := testConntrackDumpEntry(t, flow)
	// The final duplicate attribute wins in the generic NLA map decoder. Use
	// that property to model a truncated CTA_ZONE returned by a bad producer.
	entry = append(entry, testNetlinkAttr(ctaZone, []byte{0x00})...)
	nativeNetlinkOrder().PutUint32(entry[:4], uint32(len(entry)))
	if _, err := parseConntrackDumpEntry(entry[nlmsgHeaderLen:]); err == nil || !strings.Contains(err.Error(), "conntrack zone has invalid size") {
		t.Fatalf("malformed CTA_ZONE accepted: %v", err)
	}

	orig := testConntrackDumpTuple(t, flow.Src, flow.Dst, 17, flow.SrcPort, flow.DstPort, 5, 0, 0, 0)
	orig = append(orig, testNetlinkAttr(ctaTupleZone, []byte{0x00})...)
	if _, err := parseConntrackNetlinkTuple(orig); err == nil || !strings.Contains(err.Error(), "tuple zone has invalid size") {
		t.Fatalf("malformed CTA_TUPLE_ZONE accepted: %v", err)
	}
}

func TestParseConntrackDumpRejectsIncompleteAndMismatchedMessages(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=60 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=70")
	if err != nil {
		t.Fatal(err)
	}
	entry := testConntrackDumpEntry(t, flow)
	if _, done, err := parseConntrackDumpDatagram(withTestNetlinkSequence(entry, 7), 8); err == nil || done {
		t.Fatalf("sequence mismatch accepted: done=%v err=%v", done, err)
	}
	interrupted := withTestNetlinkSequence(testNetlinkMessage(nlmsgDone, nil), 9)
	order := nativeNetlinkOrder()
	order.PutUint16(interrupted[6:8], conntrackNLMDumpIntr)
	if _, done, err := parseConntrackDumpDatagram(interrupted, 9); err == nil || done {
		t.Fatalf("interrupted dump accepted: done=%v err=%v", done, err)
	}
	bad := withTestNetlinkSequence(testNetlinkMessage(nlmsgError, make([]byte, 4)), 10)
	errorCode := -int32(syscall.EPERM)
	order.PutUint32(bad[nlmsgHeaderLen:nlmsgHeaderLen+4], uint32(errorCode))
	if _, _, err := parseConntrackDumpDatagram(bad, 10); err == nil {
		t.Fatal("kernel error response was accepted")
	}
	if _, _, err := parseConntrackDumpDatagram(entry[:nlmsgHeaderLen-1], 7); err == nil {
		t.Fatal("truncated netlink header was accepted")
	}
}

func TestParseConntrackDumpDistinguishesZeroCTAIDFromMissingID(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 udp 17 20 src=192.0.2.1 dst=203.0.113.2 sport=53000 dport=53 packets=1 bytes=64 src=203.0.113.2 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=80")
	if err != nil {
		t.Fatal(err)
	}
	flow.HasConntrackID = true
	flow.ConntrackID = 0
	parsed, err := parseConntrackDumpEntry(testConntrackDumpEntry(t, flow)[nlmsgHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.HasConntrackID || parsed.ConntrackID != 0 {
		t.Fatalf("zero CTA_ID lost its presence bit: %#v", parsed)
	}
}

func TestConntrackGREKeysRemainPartOfTupleIdentity(t *testing.T) {
	base, err := parseConntrackFixture("ipv4 2 gre 47 30 src=192.0.2.10 dst=203.0.113.20 src=203.0.113.20 dst=192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	base.SrcPort, base.DstPort = 0x1111, 0x2222 // ctnetlink carries GRE keys in the port slots.
	base.ReplySPort, base.ReplyDPort = 0x2222, 0x1111
	firstEntry := testConntrackDumpEntry(t, base)
	first, err := parseConntrackDumpEntry(firstEntry[nlmsgHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if first.SrcPort != 0x1111 || first.DstPort != 0x2222 {
		t.Fatalf("GRE keys decoded as source=%#x destination=%#x", first.SrcPort, first.DstPort)
	}

	other := base
	other.SrcPort = 0x3333
	secondEntry := testConntrackDumpEntry(t, other)
	second, err := parseConntrackDumpEntry(secondEntry[nlmsgHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if first.Key() == second.Key() {
		t.Fatalf("distinct GRE key pairs collapsed to one flow key: %q", first.Key())
	}
}

func TestConntrackESPAndAHUseStableConntrackIDWhenSPIIsNotInNetlinkTuple(t *testing.T) {
	for _, protocol := range []string{"esp", "ah"} {
		t.Run(protocol, func(t *testing.T) {
			base, err := parseConntrackFixture("ipv4 2 " + protocol + " " + map[string]string{"esp": "50", "ah": "51"}[protocol] + " 30 src=192.0.2.10 dst=203.0.113.20 src=203.0.113.20 dst=192.0.2.10")
			if err != nil {
				t.Fatal(err)
			}
			base.ConntrackID, base.HasConntrackID = 0x10203040, true
			firstEntry := testConntrackDumpEntry(t, base)
			first, err := parseConntrackDumpEntry(firstEntry[nlmsgHeaderLen:])
			if err != nil {
				t.Fatal(err)
			}
			if first.ExtraID != "ctid=10203040" {
				t.Fatalf("%s fallback identity=%q", protocol, first.ExtraID)
			}

			other := base
			other.ConntrackID++
			secondEntry := testConntrackDumpEntry(t, other)
			second, err := parseConntrackDumpEntry(secondEntry[nlmsgHeaderLen:])
			if err != nil {
				t.Fatal(err)
			}
			if first.Key() == second.Key() {
				t.Fatalf("distinct %s conntrack objects collapsed to one key: %q", protocol, first.Key())
			}
			// Re-reading the same kernel object must keep a stable key.
			repeat, err := parseConntrackDumpEntry(firstEntry[nlmsgHeaderLen:])
			if err != nil {
				t.Fatal(err)
			}
			if repeat.Key() != first.Key() {
				t.Fatalf("%s key changed between dumps: %q != %q", protocol, repeat.Key(), first.Key())
			}
		})
	}
}

func TestConntrackESPAHWithoutCTAIDCanBeDisambiguatedByProcfsSPI(t *testing.T) {
	for _, protocol := range []string{"esp", "ah"} {
		t.Run(protocol, func(t *testing.T) {
			proto := map[string]string{"esp": "50", "ah": "51"}[protocol]
			flow := Flow{
				Protocol: protocol, Zone: "0",
				Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.20"),
				ReplySrc: netip.MustParseAddr("203.0.113.20"), ReplyDst: netip.MustParseAddr("192.0.2.10"),
				Bytes: [2]uint64{100, 80}, Packets: [2]uint64{2, 1},
			}
			entry := testConntrackDumpEntry(t, flow)
			decoded, err := parseConntrackDumpEntry(entry[nlmsgHeaderLen:])
			if err != nil {
				t.Fatalf("%s entry without CTA_ID must be decoded for procfs SPI correlation: %v", protocol, err)
			}
			if decoded.HasConntrackID {
				t.Fatalf("unexpected CTA_ID: %#v", decoded)
			}
			row := "ipv4 2 " + protocol + " " + proto + " 30 src=192.0.2.10 dst=203.0.113.20 spi=0x1234 " +
				"src=203.0.113.20 dst=192.0.2.10 spi=0x5678 packets=2 bytes=100 packets=1 bytes=80"
			decodedFlows := []Flow{decoded}
			if err := annotateSecurityAssociationSPIs(decodedFlows, strings.NewReader(row)); err != nil {
				t.Fatalf("%s procfs correlation failed without CTA_ID: %v", protocol, err)
			}
			if decodedFlows[0].ExtraID != "spi=0x1234" {
				t.Fatalf("%s key identity=%q, want procfs SPI", protocol, decodedFlows[0].ExtraID)
			}
		})
	}
}

func TestParseConntrackNetlinkTupleRejectsMalformedProtocolAndAddressAttributes(t *testing.T) {
	valid := testConntrackDumpTuple(t,
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.20"),
		6, 51000, 443, 0, 0, 0, 0)
	validAttrs, err := parseNetlinkAttrs(valid)
	if err != nil {
		t.Fatal(err)
	}
	ipAttrs := validAttrs[ctaTupleIP]
	protoAttrs := validAttrs[ctaTupleProto]
	validProto, err := parseNetlinkAttrs(protoAttrs)
	if err != nil {
		t.Fatal(err)
	}

	buildTuple := func(ip, proto []byte) []byte {
		var tuple []byte
		tuple = append(tuple, testNetlinkAttr(ctaTupleIP, ip)...)
		tuple = append(tuple, testNetlinkAttr(ctaTupleProto, proto)...)
		return tuple
	}
	withProtoAttr := func(attr uint16, value []byte) []byte {
		var proto []byte
		proto = append(proto, testNetlinkAttr(ctaProtoNum, []byte{6})...)
		if attr != 0 {
			proto = append(proto, testNetlinkAttr(attr, value)...)
		}
		if attr != ctaProtoSrcPort {
			proto = append(proto, testNetlinkAttr(ctaProtoSrcPort, validProto[ctaProtoSrcPort])...)
		}
		if attr != ctaProtoDstPort {
			proto = append(proto, testNetlinkAttr(ctaProtoDstPort, validProto[ctaProtoDstPort])...)
		}
		return proto
	}

	var dstOnly []byte
	dstOnly = append(dstOnly, testNetlinkAttr(ctaProtoNum, []byte{6})...)
	dstOnly = append(dstOnly, testNetlinkAttr(ctaProtoDstPort, validProto[ctaProtoDstPort])...)
	tests := []struct {
		name  string
		tuple []byte
	}{
		{name: "short source port", tuple: buildTuple(ipAttrs, withProtoAttr(ctaProtoSrcPort, []byte{1}))},
		{name: "long destination port", tuple: buildTuple(ipAttrs, withProtoAttr(ctaProtoDstPort, []byte{1, 2, 3}))},
		{name: "missing source port", tuple: buildTuple(ipAttrs, dstOnly)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConntrackNetlinkTuple(tc.tuple); err == nil {
				t.Fatal("malformed conntrack tuple was accepted")
			}
		})
	}

	var shortProto []byte
	shortProto = append(shortProto, testNetlinkAttr(ctaProtoNum, []byte{6, 17})...)
	shortProto = append(shortProto, testNetlinkAttr(ctaProtoSrcPort, validProto[ctaProtoSrcPort])...)
	shortProto = append(shortProto, testNetlinkAttr(ctaProtoDstPort, validProto[ctaProtoDstPort])...)
	if _, err := parseConntrackNetlinkTuple(buildTuple(ipAttrs, shortProto)); err == nil {
		t.Fatal("multi-byte CTA_PROTO_NUM was accepted")
	}

	// An address pair must be complete, correctly sized and from one family.
	v4SrcOnly := testNetlinkAttr(ctaIPV4Src, []byte{192, 0, 2, 10})
	if _, err := parseConntrackNetlinkTuple(buildTuple(v4SrcOnly, protoAttrs)); err == nil {
		t.Fatal("incomplete IPv4 address pair was accepted")
	}
	mixedIP := append(append([]byte(nil), ipAttrs...), testNetlinkAttr(ctaIPV6Src, make([]byte, 16))...)
	if _, err := parseConntrackNetlinkTuple(buildTuple(mixedIP, protoAttrs)); err == nil {
		t.Fatal("mixed IPv4/IPv6 tuple attributes were accepted")
	}
	badV4 := []byte{}
	badV4 = append(badV4, testNetlinkAttr(ctaIPV4Src, []byte{192, 0, 2, 10, 1})...)
	badV4 = append(badV4, testNetlinkAttr(ctaIPV4Dst, []byte{203, 0, 113, 20})...)
	if _, err := parseConntrackNetlinkTuple(buildTuple(badV4, protoAttrs)); err == nil {
		t.Fatal("overlong IPv4 address attribute was accepted")
	}
}

func TestParseConntrackNetlinkTupleValidatesICMPIdentityAndFamily(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.20")
	valid := testConntrackDumpTuple(t, src, dst, 1, 0, 0, 0, 8, 0, 123)
	attrs, err := parseNetlinkAttrs(valid)
	if err != nil {
		t.Fatal(err)
	}
	validIP, validProto := attrs[ctaTupleIP], attrs[ctaTupleProto]
	protoAttrs, err := parseNetlinkAttrs(validProto)
	if err != nil {
		t.Fatal(err)
	}
	buildTuple := func(ip, proto []byte) []byte {
		var tuple []byte
		tuple = append(tuple, testNetlinkAttr(ctaTupleIP, ip)...)
		tuple = append(tuple, testNetlinkAttr(ctaTupleProto, proto)...)
		return tuple
	}
	buildProto := func(omit uint16, replaceType uint16, replacement []byte, extraType uint16) []byte {
		var proto []byte
		proto = append(proto, testNetlinkAttr(ctaProtoNum, []byte{1})...)
		for _, typ := range []uint16{ctaProtoICMPID, ctaProtoICMPType, ctaProtoICMPCode} {
			if typ == omit {
				continue
			}
			value := protoAttrs[typ]
			if typ == replaceType {
				value = replacement
			}
			proto = append(proto, testNetlinkAttr(typ, value)...)
		}
		if extraType != 0 {
			proto = append(proto, testNetlinkAttr(extraType, []byte{1})...)
		}
		return proto
	}
	if _, err := parseConntrackNetlinkTuple(valid); err != nil {
		t.Fatalf("valid ICMP identity rejected: %v", err)
	}
	tests := []struct {
		name  string
		proto []byte
	}{
		{name: "missing identifier", proto: buildProto(ctaProtoICMPID, 0, nil, 0)},
		{name: "short identifier", proto: buildProto(0, ctaProtoICMPID, []byte{1}, 0)},
		{name: "long type", proto: buildProto(0, ctaProtoICMPType, []byte{8, 0}, 0)},
		{name: "wrong ICMP family attributes", proto: buildProto(0, 0, nil, ctaProtoICMPv6Typ)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConntrackNetlinkTuple(buildTuple(validIP, tc.proto)); err == nil {
				t.Fatal("malformed ICMP tuple was accepted")
			}
		})
	}
	wrongFamily := testConntrackDumpTuple(t, src, dst, 58, 0, 0, 0, 128, 0, 1)
	if _, err := parseConntrackNetlinkTuple(wrongFamily); err == nil {
		t.Fatal("IPv6 ICMP protocol in an IPv4 tuple was accepted")
	}
}

func TestParseConntrackDumpValidatesNFGenFamilyVersionAndReservedID(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300")
	if err != nil {
		t.Fatal(err)
	}
	entry := testConntrackDumpEntry(t, flow)
	cases := []struct {
		name   string
		mutate func([]byte)
	}{
		{name: "wrong address family", mutate: func(b []byte) { b[nlmsgHeaderLen] = syscall.AF_INET6 }},
		{name: "unsupported nfnetlink version", mutate: func(b []byte) { b[nlmsgHeaderLen+1] = 1 }},
		{name: "nonzero reserved id", mutate: func(b []byte) { binary.BigEndian.PutUint16(b[nlmsgHeaderLen+2:nlmsgHeaderLen+4], 1) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := append([]byte(nil), entry...)
			tc.mutate(mutated)
			if _, err := parseConntrackDumpEntry(mutated[nlmsgHeaderLen:]); err == nil {
				t.Fatal("malformed nfgen envelope was accepted")
			}
		})
	}
}

func TestParseConntrackCountersRequireExactU64Lengths(t *testing.T) {
	for _, size := range []int{1, 7, 9, 16} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			attrs := testNetlinkAttr(ctaCountersBytes, make([]byte, size))
			if _, _, err := parseConntrackCounters(attrs); err == nil {
				t.Fatal("counter with non-u64 payload length was accepted")
			}
		})
	}
}

func TestConntrackSnapshotFastPathReusesDecodedEntryAndIgnoresTimeout(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	flow.ConntrackID, flow.HasConntrackID = 0x12345678, true
	message := testConntrackDumpEntry(t, flow)
	payload := append([]byte(nil), message[nlmsgHeaderLen:]...)
	reader := NewConntrackSnapshotReader(true)

	next := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	first, err := reader.decodeEntry(payload, &next)
	if err != nil {
		t.Fatal(err)
	}
	if first.Key() != flow.Key() || next.count != 1 {
		t.Fatalf("first decode=%#v staged=%d", first, next.count)
	}
	if next.values[0].flow.replyIndex != 0 || len(next.replies) != 0 {
		t.Fatalf("reverse reply tuple was stored redundantly: replyIndex=%d overrides=%d", next.values[0].flow.replyIndex, len(next.replies))
	}
	reader.cache = next

	// CTA_TIMEOUT ticks down in procfs/ctnetlink but is not represented in Flow.
	// It must not defeat reuse of all otherwise unchanged attributes.
	withTimeout := append([]byte(nil), payload...)
	var timeout [4]byte
	nativeNetlinkOrder().PutUint32(timeout[:], 25)
	withTimeout = append(withTimeout, testNetlinkAttr(ctaTimeout, timeout[:])...)
	next2 := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	second, err := reader.decodeEntry(withTimeout, &next2)
	if err != nil {
		t.Fatal(err)
	}
	hits, misses, entries := reader.FastPathStats()
	secondWithoutHint := second
	secondWithoutHint.snapshotUnchanged = false
	if !reflect.DeepEqual(secondWithoutHint, first) || !second.snapshotUnchanged || hits != 1 || misses != 1 || entries != 1 {
		t.Fatalf("cache result flow=%#v hint=%t hits=%d misses=%d entries=%d", second, second.snapshotUnchanged, hits, misses, entries)
	}
	if next2.count != 1 {
		t.Fatalf("cache hit not carried into next generation: %d entries", next2.count)
	}
}

func TestConntrackSnapshotFastPathInvalidatesOnCounterStateOrZoneChange(t *testing.T) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	base.ConntrackID, base.HasConntrackID = 42, true
	reader := NewConntrackSnapshotReader(true)
	seed := func(f Flow) {
		msg := testConntrackDumpEntry(t, f)
		stage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
		if _, err := reader.decodeEntry(msg[nlmsgHeaderLen:], &stage); err != nil {
			t.Fatal(err)
		}
		reader.cache = stage
	}
	seed(base)

	changedCounter := base
	changedCounter.Bytes[0]++
	changedState := base
	changedState.State = "TIME_WAIT"
	changedZone := base
	changedZone.Zone = "6"
	changedID := base
	changedID.ConntrackID++
	for name, changed := range map[string]Flow{"counter": changedCounter, "state": changedState, "zone": changedZone, "CTA_ID": changedID} {
		t.Run(name, func(t *testing.T) {
			msg := testConntrackDumpEntry(t, changed)
			stage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
			got, err := reader.decodeEntry(msg[nlmsgHeaderLen:], &stage)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, changed) {
				t.Fatalf("stale cached flow reused after %s change: got=%#v want=%#v", name, got, changed)
			}
			if stage.count != 1 {
				t.Fatalf("changed entry was not staged for the next generation: %d", stage.count)
			}
		})
	}
}

func TestConntrackSnapshotFastPathDoesNotCacheMalformedPayloadOrExceedBound(t *testing.T) {
	reader := NewConntrackSnapshotReader(true)
	stage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	if _, err := reader.decodeEntry([]byte{syscall.AF_INET, 0, 0, 0, 1, 2}, &stage); err == nil {
		t.Fatal("malformed payload accepted")
	}
	if stage.count != 0 {
		t.Fatalf("malformed payload staged: %d", stage.count)
	}
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=64 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=80")
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the asymmetric/NAT path as well: a full cache must not append
	// an orphan reply override when it refuses the flow entry itself.
	flow.ReplyDst = netip.MustParseAddr("198.51.100.8")
	msg := testConntrackDumpEntry(t, flow)
	payload := msg[nlmsgHeaderLen:]
	stage.count = conntrackFastPathMaxEntries
	if _, err := reader.decodeEntry(payload, &stage); err != nil {
		t.Fatal(err)
	}
	if stage.count != conntrackFastPathMaxEntries {
		t.Fatalf("cache exceeded cap: %d", stage.count)
	}
	if len(stage.replies) != 0 {
		t.Fatalf("cache cap refusal leaked NAT reply overrides: %d", len(stage.replies))
	}
	if stage.currentPayloadBlock != nil {
		t.Fatal("cache cap refusal retained an unreferenced canonical payload block")
	}
}

func TestConntrackFastPayloadDigestAndEqualitySkipTimeoutWithoutAllocating(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	baseMessage := testConntrackDumpEntry(t, flow)
	base := append([]byte(nil), baseMessage[nlmsgHeaderLen:]...)
	withTimeout := append([]byte(nil), base...)
	var timeout [4]byte
	nativeNetlinkOrder().PutUint32(timeout[:], 25)
	withTimeout = append(withTimeout, testNetlinkAttr(ctaTimeout, timeout[:])...)
	seed := maphash.MakeSeed()
	baseDigest, err := conntrackFastPayloadDigest(base, seed)
	if err != nil {
		t.Fatal(err)
	}
	timeoutDigest, err := conntrackFastPayloadDigest(withTimeout, seed)
	if err != nil {
		t.Fatal(err)
	}
	if baseDigest != timeoutDigest {
		t.Fatalf("CTA_TIMEOUT changed fast digest: %x != %x", baseDigest, timeoutDigest)
	}
	canonical, err := canonicalConntrackFastPayload(base)
	if err != nil {
		t.Fatal(err)
	}
	if equal, err := canonicalConntrackFastPayloadEqual(canonical, withTimeout); err != nil || !equal {
		t.Fatalf("timeout-only change compare equal=%v err=%v", equal, err)
	}
	changed := append([]byte(nil), base...)
	// The fixture's original packet counter is encoded in the netlink payload;
	// flipping a byte changes canonical identity and must fail exact equality.
	changed[len(changed)-1] ^= 1
	if equal, err := canonicalConntrackFastPayloadEqual(canonical, changed); err != nil || equal {
		t.Fatalf("changed payload compare equal=%v err=%v", equal, err)
	}
}

func TestConntrackSnapshotFastPathVerifiesDigestCollisionAndSharesCanonicalBlocks(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=64 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=80")
	if err != nil {
		t.Fatal(err)
	}
	message := testConntrackDumpEntry(t, flow)
	payload := message[nlmsgHeaderLen:]
	reader := NewConntrackSnapshotReader(true)
	firstStage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	if _, err := reader.decodeEntry(payload, &firstStage); err != nil {
		t.Fatal(err)
	}
	var firstRef conntrackPayloadRef
	var originalEntry conntrackFastEntry
	var digest uint64
	for value, slot := range firstStage.entries {
		digest = value
		originalEntry = firstStage.values[slot]
		firstRef = originalEntry.payload
	}
	if len(firstRef.bytes()) == 0 {
		t.Fatal("initial canonical payload was not cached")
	}
	reader.cache = firstStage

	// Force a digest collision with a different canonical payload. Exact byte
	// comparison must reject it and run the real decoder, never return stale flow.
	wrongFlow := flow
	wrongFlow.Bytes[0]++
	wrongCached := compactConntrackFlow(wrongFlow)
	collisionStorage := conntrackSnapshotCache{}
	collisionRef := collisionStorage.storeCanonicalBytes([]byte("collision"))
	reader.cache.values[reader.cache.entries[digest]] = conntrackFastEntry{payload: collisionRef, flow: wrongCached}
	secondStage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	got, err := reader.decodeEntry(payload, &secondStage)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, flow) || got.snapshotUnchanged {
		t.Fatalf("digest collision reused stale flow: got=%#v want=%#v", got, flow)
	}

	// Restore the valid cache record and prove an unchanged entry reuses the
	// immutable canonical block reference in the next generation.
	reader.cache = firstStage
	reader.cache.values[reader.cache.entries[digest]] = originalEntry
	thirdStage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	got, err = reader.decodeEntry(payload, &thirdStage)
	if err != nil {
		t.Fatal(err)
	}
	if !got.snapshotUnchanged {
		t.Fatal("unchanged entry did not carry the snapshot hint")
	}
	var nextRef conntrackPayloadRef
	for _, slot := range thirdStage.entries {
		nextRef = thirdStage.values[slot].payload
	}
	if len(nextRef.bytes()) == 0 || nextRef.block != firstRef.block || nextRef.offset != firstRef.offset || nextRef.length != firstRef.length {
		t.Fatal("cache hit copied canonical bytes instead of sharing the immutable block reference")
	}
}

func TestConntrackSnapshotCompactCachePreservesNATReplyTuple(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.168.1.254 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	if conntrackReplyIsReverse(flow) {
		t.Fatal("fixture did not create an asymmetric/NAT reply tuple")
	}
	message := testConntrackDumpEntry(t, flow)
	payload := message[nlmsgHeaderLen:]
	reader := NewConntrackSnapshotReader(true)
	firstStage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	first, err := reader.decodeEntry(payload, &firstStage)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, flow) || len(firstStage.replies) != 1 || firstStage.values[0].flow.replyIndex != 1 {
		t.Fatalf("first decode or NAT override mismatch: flow=%#v staged=%#v", first, firstStage)
	}
	reader.cache = firstStage

	secondStage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	second, err := reader.decodeEntry(payload, &secondStage)
	if err != nil {
		t.Fatal(err)
	}
	if !second.snapshotUnchanged {
		t.Fatal("cache hit did not report unchanged")
	}
	second.snapshotUnchanged = false
	if !reflect.DeepEqual(second, flow) {
		t.Fatalf("cached NAT reply tuple changed: got=%#v want=%#v", second, flow)
	}
	if len(secondStage.replies) != 1 || secondStage.values[0].flow.replyIndex != 1 {
		t.Fatalf("NAT reply override was not carried to next cache generation: %#v", secondStage)
	}
}

func TestConntrackSnapshotCollisionReusesReplyOverrideSlot(t *testing.T) {
	natFlow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.168.1.254 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	reverseFlow := natFlow
	reverseFlow.ReplySrc, reverseFlow.ReplyDst = reverseFlow.Dst, reverseFlow.Src
	reverseFlow.ReplySPort, reverseFlow.ReplyDPort = reverseFlow.DstPort, reverseFlow.SrcPort

	next := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	const digest = uint64(0x1234)
	stageConntrackFastEntry(&next, digest, []byte("nat-candidate"), natFlow)
	if len(next.replies) != 1 || next.values[0].flow.flags&conntrackCachedHasReplyOverride == 0 {
		t.Fatalf("initial NAT candidate not stored: replies=%d flow=%#v", len(next.replies), next.values[0].flow)
	}

	stageConntrackFastEntry(&next, digest, []byte("reverse-collision"), reverseFlow)
	if len(next.replies) != 1 || next.values[0].flow.replyIndex != 1 || next.values[0].flow.flags&conntrackCachedHasReplyOverride != 0 {
		t.Fatalf("reverse collision orphaned the reserved reply slot: replies=%d flow=%#v", len(next.replies), next.values[0].flow)
	}
	if got := next.values[0].flow.materialize(next.replies); got.ReplyDst != reverseFlow.ReplyDst || got.ReplyDPort != reverseFlow.ReplyDPort {
		t.Fatalf("reserved but inactive reply slot changed reverse tuple: got=%#v want=%#v", got, reverseFlow)
	}

	stageConntrackFastEntry(&next, digest, []byte("nat-candidate-again"), natFlow)
	if len(next.replies) != 1 || next.values[0].flow.replyIndex != 1 || next.values[0].flow.flags&conntrackCachedHasReplyOverride == 0 {
		t.Fatalf("later NAT collision did not reuse reserved slot: replies=%d flow=%#v", len(next.replies), next.values[0].flow)
	}
	if got := next.values[0].flow.materialize(next.replies); !reflect.DeepEqual(got, natFlow) {
		t.Fatalf("reused NAT reply slot changed flow: got=%#v want=%#v", got, natFlow)
	}
}

func TestConntrackCachedFlowUsesLessMemoryThanPublicFlow(t *testing.T) {
	publicSize := unsafe.Sizeof(Flow{})
	cachedSize := unsafe.Sizeof(conntrackCachedFlow{})
	replySize := unsafe.Sizeof(conntrackReplyTuple{})
	fullReplySize := 2*unsafe.Sizeof(netip.Addr{}) + 2*unsafe.Sizeof(uint16(0))
	if cachedSize >= publicSize {
		t.Fatalf("compact cache flow is not smaller: cached=%d public=%d", cachedSize, publicSize)
	}
	if replySize >= fullReplySize {
		t.Fatalf("compact NAT reply override is not smaller: override=%d full tuple fields=%d", replySize, fullReplySize)
	}
	t.Logf("per-entry storage: public Flow=%d bytes; reverse-tuple cache=%d bytes (save %d); NAT cache=%d bytes (save %d; reply override=%d)", publicSize, cachedSize, publicSize-cachedSize, cachedSize+replySize, publicSize-cachedSize-replySize, replySize)
}

func TestConntrackCachedFlowRoundTripsEveryFlowField(t *testing.T) {
	flow := Flow{
		Protocol: "tcp", State: "ESTABLISHED",
		Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.20"),
		SrcMAC: "00:11:22:33:44:55", DstMAC: "00:aa:bb:cc:dd:ee",
		ReplySrc: netip.MustParseAddr("203.0.113.20"), ReplyDst: netip.MustParseAddr("198.51.100.7"),
		SrcPort: 51000, DstPort: 443, ReplySPort: 443, ReplyDPort: 51000,
		Bytes: [2]uint64{1234, 5678}, Packets: [2]uint64{12, 34},
		ConntrackID: 0x12345678, HasConntrackID: true, Fwmark: 0x87654321,
		Zone: "5", ExtraID: "spi=0x10203040", VLANID: 37, HasVLANID: true,
	}
	cached := compactConntrackFlow(flow)
	replies := []conntrackReplyTuple{compactConntrackReply(flow)}
	cached.replyIndex = 1
	cached.flags |= conntrackCachedHasReplyOverride
	got := cached.materialize(replies)
	if !reflect.DeepEqual(got, flow) {
		t.Fatalf("compact cache changed Flow fields: got=%#v want=%#v", got, flow)
	}
}

func TestConntrackReplyOverrideRoundTripsIPv4IPv6AndMappedIPv6(t *testing.T) {
	cases := []struct {
		name     string
		src, dst netip.Addr
	}{
		{name: "IPv4", src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("198.51.100.2")},
		{name: "IPv6", src: netip.MustParseAddr("2001:db8::1"), dst: netip.MustParseAddr("2001:db8::2")},
		{name: "IPv4-mapped-IPv6", src: netip.MustParseAddr("::ffff:192.0.2.1"), dst: netip.MustParseAddr("::ffff:198.51.100.2")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flow := Flow{ReplySrc: tc.src, ReplyDst: tc.dst, ReplySPort: 443, ReplyDPort: 51000}
			got := compactConntrackReply(flow)
			src, dst := got.addresses()
			if src != tc.src || dst != tc.dst || got.srcPort != flow.ReplySPort || got.dstPort != flow.ReplyDPort {
				t.Fatalf("compact reply tuple changed: got=%v:%d -> %v:%d want=%v:%d -> %v:%d", src, got.srcPort, dst, got.dstPort, tc.src, flow.ReplySPort, tc.dst, flow.ReplyDPort)
			}
		})
	}
}

func TestCanonicalConntrackFastPayloadRejectsMalformedAttributes(t *testing.T) {
	for name, payload := range map[string][]byte{
		"short header": {syscall.AF_INET, 0, 0},
		"short attr":   {syscall.AF_INET, 0, 0, 0, 1, 2, 3},
		"bad length":   {syscall.AF_INET, 0, 0, 0, 5, 0, 1, 0},
		"bad padding":  {syscall.AF_INET, 0, 0, 0, 5, 0, 1, 0, 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := canonicalConntrackFastPayload(payload); err == nil {
				t.Fatalf("malformed payload accepted: %v", payload)
			}
		})
	}
}

func TestConntrackSnapshotCanonicalPayloadsShareBlocksAndPreserveExactBytes(t *testing.T) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	reader := NewConntrackSnapshotReader(true)
	stage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	refs := make([]conntrackPayloadRef, 48)
	for i := range refs {
		flow := base
		flow.SrcPort = uint16(40000 + i)
		flow.ReplyDPort = flow.SrcPort
		flow.ConntrackID = uint32(i + 1)
		flow.HasConntrackID = true
		message := testConntrackDumpEntry(t, flow)
		payload := message[nlmsgHeaderLen:]
		if _, err := reader.decodeEntry(payload, &stage); err != nil {
			t.Fatalf("decode entry %d: %v", i, err)
		}
		digest, err := conntrackFastPayloadDigest(payload, reader.hashSeed)
		if err != nil {
			t.Fatal(err)
		}
		slot := stage.entries[digest]
		refs[i] = stage.values[slot].payload
		want, err := canonicalConntrackFastPayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		if got := refs[i].bytes(); !bytes.Equal(got, want) {
			t.Fatalf("entry %d canonical bytes differ: got=%d want=%d", i, len(got), len(want))
		}
	}
	blockCounts := make(map[*conntrackPayloadBlock]int)
	for i, ref := range refs {
		if ref.block == nil {
			t.Fatalf("entry %d has a nil canonical payload block", i)
		}
		blockCounts[ref.block]++
		for j := 0; j < i; j++ {
			if ref.block != refs[j].block {
				continue
			}
			a0, a1 := int(ref.offset), int(ref.offset+ref.length)
			b0, b1 := int(refs[j].offset), int(refs[j].offset+refs[j].length)
			if a0 < b1 && b0 < a1 {
				t.Fatalf("canonical records %d and %d overlap in shared block", i, j)
			}
		}
	}
	sharedBlock := false
	for _, count := range blockCounts {
		if count > 1 {
			sharedBlock = true
			break
		}
	}
	if !sharedBlock {
		t.Fatalf("payloads were not grouped into shared blocks: %d blocks for %d entries", len(blockCounts), len(refs))
	}
}

func TestConntrackSnapshotCanonicalPayloadOverflowBlockPreservesLargeAttributes(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=64 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=80")
	if err != nil {
		t.Fatal(err)
	}
	message := testConntrackDumpEntry(t, flow)
	payload := append([]byte(nil), message[nlmsgHeaderLen:]...)
	large := make([]byte, conntrackPayloadBlockSize+257)
	for i := range large {
		large[i] = byte(i * 31)
	}
	payload = append(payload, testNetlinkAttr(250, large)...)
	reader := NewConntrackSnapshotReader(true)
	stage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
	if _, err := reader.decodeEntry(payload, &stage); err != nil {
		t.Fatal(err)
	}
	if len(stage.values) != 1 {
		t.Fatalf("cached entries=%d, want 1", len(stage.values))
	}
	ref := stage.values[0].payload
	if ref.block == nil || len(ref.block.data) <= conntrackPayloadBlockSize {
		t.Fatal("large canonical payload did not use exact-sized standalone storage")
	}
	want, err := canonicalConntrackFastPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ref.bytes(), want) {
		t.Fatalf("large canonical payload mismatch: got=%d want=%d", len(ref.bytes()), len(want))
	}
}

func TestConntrackSnapshotReleasesSpareGenerationPayloadReferences(t *testing.T) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	firstFlow := base
	firstFlow.ConntrackID, firstFlow.HasConntrackID = 1, true
	secondFlow := base
	secondFlow.SrcPort = 51001
	secondFlow.ReplyDPort = 51001
	secondFlow.ConntrackID, secondFlow.HasConntrackID = 2, true
	flows := []Flow{firstFlow, secondFlow}
	payloads := make([][]byte, len(flows))
	for i, flow := range flows {
		payloads[i] = testConntrackDumpEntry(t, flow)[nlmsgHeaderLen:]
	}
	reader := NewConntrackSnapshotReader(true)
	read := func() {
		t.Helper()
		_, readErr := reader.readWithDump(func(consume func([]byte) error) error {
			for _, payload := range payloads {
				if err := consume(payload); err != nil {
					return err
				}
			}
			return nil
		})
		if readErr != nil {
			t.Fatal(readErr)
		}
	}
	assertScratchReleased := func() {
		t.Helper()
		spare := &reader.spare
		if spare.count != 0 || len(spare.entries) != 0 || len(spare.values) != 0 || len(spare.replies) != 0 || spare.currentPayloadBlock != nil {
			t.Fatalf("spare cache retained generation state: count=%d entries=%d values=%d replies=%d currentBlock=%p", spare.count, len(spare.entries), len(spare.values), len(spare.replies), spare.currentPayloadBlock)
		}
		for i, entry := range spare.values[:cap(spare.values)] {
			if entry != (conntrackFastEntry{}) {
				t.Fatalf("spare backing array retained pointer-bearing entry %d: %#v", i, entry)
			}
		}
	}
	read()
	if len(reader.cache.values) != 2 {
		t.Fatalf("initial active cache entries=%d, want 2", len(reader.cache.values))
	}
	firstRefs := []conntrackPayloadRef{reader.cache.values[0].payload, reader.cache.values[1].payload}
	if firstRefs[0].block == nil || firstRefs[1].block == nil {
		t.Fatal("initial cache did not retain both canonical payloads")
	}

	// A stable generation must continue sharing the old immutable blocks even
	// though the old generation itself is zeroed and reused as scratch.
	read()
	assertScratchReleased()
	for i, ref := range firstRefs {
		if got := reader.cache.values[i].payload; got.block != ref.block || got.offset != ref.offset || got.length != ref.length {
			t.Fatalf("unchanged entry %d stopped sharing its canonical block: got=%#v want=%#v", i, got, ref)
		}
	}

	// Once an entry changes, its old block is no longer retained by the spare
	// cache. The unchanged peer still pins its own shared block in the new cache.
	oldChangedBlock := reader.cache.values[0].payload.block
	oldSharedBlock := reader.cache.values[1].payload.block
	flows[0].Bytes[0]++
	payloads[0] = testConntrackDumpEntry(t, flows[0])[nlmsgHeaderLen:]
	read()
	assertScratchReleased()
	if reader.cache.values[0].payload.block == oldChangedBlock {
		t.Fatal("changed entry unexpectedly retained its obsolete canonical block")
	}
	if reader.cache.values[1].payload.block != oldSharedBlock {
		t.Fatal("unchanged peer lost its still-live canonical block")
	}
}

func TestConntrackSnapshotCacheReleasesHighWaterCapacityAfterLargeDrop(t *testing.T) {
	const peak = 4096
	const live = 32
	seedCache := func(cache *conntrackSnapshotCache, entries, valueCapacity, replyCapacity int) {
		t.Helper()
		cache.entries = make(map[uint64]uint32, entries)
		for i := 0; i < entries; i++ {
			cache.entries[uint64(i)+0x100000000] = uint32(i)
		}
		cache.values = make([]conntrackFastEntry, entries, valueCapacity)
		cache.replies = make([]conntrackReplyTuple, 0, replyCapacity)
		cache.count = entries
		cache.highWaterCount = entries
	}

	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, live)
	for i := range payloads {
		flow := base
		flow.SrcPort = uint16(40000 + i)
		flow.ReplyDPort = flow.SrcPort
		flow.ConntrackID = uint32(i + 1)
		flow.HasConntrackID = true
		payloads[i] = testConntrackDumpEntry(t, flow)[nlmsgHeaderLen:]
	}

	reader := NewConntrackSnapshotReader(true)
	seedCache(&reader.cache, peak, peak, peak/2)
	// The spare generation has the same high-water allocation but no live
	// entries. Its backing arrays are the ones used while staging this dump.
	seedCache(&reader.spare, peak, peak, peak/2)
	reader.spare.entries = make(map[uint64]uint32, peak)
	for i := 0; i < peak; i++ {
		reader.spare.entries[uint64(i)+0x200000000] = uint32(i)
	}
	reader.spare.values = make([]conntrackFastEntry, 0, peak)
	reader.spare.replies = make([]conntrackReplyTuple, 0, peak/2)
	reader.spare.count = 0
	reader.spare.highWaterCount = peak

	flows, err := reader.readWithDump(func(consume func([]byte) error) error {
		for _, payload := range payloads {
			if err := consume(payload); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read small post-peak snapshot: %v", err)
	}
	if len(flows) != live || reader.cache.count != live || len(reader.cache.values) != live {
		t.Fatalf("committed generation size: flows=%d cache=%d values=%d, want %d", len(flows), reader.cache.count, len(reader.cache.values), live)
	}
	if len(reader.cache.entries) != live || cap(reader.cache.values) > conntrackCacheCapacityFor(live) || cap(reader.cache.replies) > conntrackCacheCapacityFor(live) {
		t.Fatalf("active cache was not compacted: entries=%d values=%d/%d replies=%d/%d", len(reader.cache.entries), len(reader.cache.values), cap(reader.cache.values), len(reader.cache.replies), cap(reader.cache.replies))
	}
	if reader.cache.highWaterCount != live {
		t.Fatalf("active high-water=%d, want reset to live count %d", reader.cache.highWaterCount, live)
	}
	if reader.spare.entries != nil || reader.spare.values != nil || reader.spare.replies != nil || reader.spare.highWaterCount != 0 {
		t.Fatalf("spare cache retained high-water capacity: entriesNil=%t valuesNil=%t repliesNil=%t highWater=%d", reader.spare.entries == nil, reader.spare.values == nil, reader.spare.replies == nil, reader.spare.highWaterCount)
	}
}

func TestConntrackSnapshotMapCapacitySeedCountsTowardHighWater(t *testing.T) {
	const peak = 3000
	const middle = 1000
	const low = 256
	const final = 64

	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, peak)
	for i := range payloads {
		flow := base
		flow.SrcPort = uint16(10000 + i)
		flow.ReplyDPort = flow.SrcPort
		flow.ConntrackID = uint32(i + 1)
		flow.HasConntrackID = true
		payloads[i] = testConntrackDumpEntry(t, flow)[nlmsgHeaderLen:]
	}

	reader := NewConntrackSnapshotReader(true)
	// Emulate an established active generation at the high-water mark. The
	// spare map is nil, so the next staging map is created with this count as
	// its allocation hint even though the committed snapshot is only middle.
	reader.cache.entries = make(map[uint64]uint32, peak)
	for i := 0; i < peak; i++ {
		reader.cache.entries[uint64(i)+0x300000000] = uint32(i)
	}
	reader.cache.values = make([]conntrackFastEntry, peak)
	reader.cache.replies = make([]conntrackReplyTuple, 0, peak/2)
	reader.cache.count = peak
	reader.cache.highWaterCount = peak

	read := func(count int) {
		t.Helper()
		flows, readErr := reader.readWithDump(func(consume func([]byte) error) error {
			for _, payload := range payloads[:count] {
				if consumeErr := consume(payload); consumeErr != nil {
					return consumeErr
				}
			}
			return nil
		})
		if readErr != nil {
			t.Fatalf("read %d-entry generation: %v", count, readErr)
		}
		if len(flows) != count || reader.cache.count != count || len(reader.cache.values) != count {
			t.Fatalf("committed generation count: flows=%d cache=%d values=%d, want %d", len(flows), reader.cache.count, len(reader.cache.values), count)
		}
	}

	read(middle)
	if reader.cache.highWaterCount < peak {
		t.Fatalf("staging map allocation hint was not recorded: high-water=%d, want at least %d", reader.cache.highWaterCount, peak)
	}

	// A second drop below one quarter must release the intermediate
	// generation's map buckets, even though its live count was only 1000.
	read(low)
	if reader.spare.entries != nil || reader.spare.values != nil || reader.spare.replies != nil {
		t.Fatalf("intermediate generation retained seeded peak capacity: entriesNil=%t valuesNil=%t repliesNil=%t highWater=%d", reader.spare.entries == nil, reader.spare.values == nil, reader.spare.replies == nil, reader.spare.highWaterCount)
	}
	if reader.cache.highWaterCount != low {
		t.Fatalf("low generation high-water=%d, want reset to %d", reader.cache.highWaterCount, low)
	}

	read(final)
	if reader.cache.count != final || len(reader.cache.entries) != final {
		t.Fatalf("final generation not intact after repeated shrink: count=%d entries=%d", reader.cache.count, len(reader.cache.entries))
	}
	if cap(reader.cache.values) > conntrackCacheCapacityFor(final) {
		t.Fatalf("final value slice retained excess capacity: len=%d cap=%d", len(reader.cache.values), cap(reader.cache.values))
	}
}

func TestConntrackSnapshotCacheKeepsCapacityForSmallFluctuations(t *testing.T) {
	cache := conntrackSnapshotCache{
		entries:        make(map[uint64]uint32, 512),
		values:         make([]conntrackFastEntry, 512),
		replies:        make([]conntrackReplyTuple, 0, 256),
		count:          512,
		highWaterCount: 512,
	}
	cache.entries[7] = 3
	valueCapacity, replyCapacity := cap(cache.values), cap(cache.replies)
	cache.releaseGenerationReferences(400)
	if cache.entries == nil || len(cache.entries) != 0 {
		t.Fatalf("small fluctuation discarded or retained stale map entries: %#v", cache.entries)
	}
	if cap(cache.values) != valueCapacity || cap(cache.replies) != replyCapacity {
		t.Fatalf("small fluctuation unexpectedly shrank buffers: values=%d/%d replies=%d/%d", cap(cache.values), valueCapacity, cap(cache.replies), replyCapacity)
	}
	if cache.highWaterCount != 512 || cache.count != 0 {
		t.Fatalf("unexpected scratch state after small drop: highWater=%d count=%d", cache.highWaterCount, cache.count)
	}
}

func TestConntrackSnapshotSparseUpdatesUseRightSizedBlocks(t *testing.T) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	const count = 64
	flows := make([]Flow, count)
	payloads := make([][]byte, count)
	for i := range flows {
		flows[i] = base
		flows[i].SrcPort = uint16(40000 + i)
		flows[i].ReplyDPort = flows[i].SrcPort
		flows[i].ConntrackID, flows[i].HasConntrackID = uint32(i+1), true
		payloads[i] = testConntrackDumpEntry(t, flows[i])[nlmsgHeaderLen:]
	}
	reader := NewConntrackSnapshotReader(true)
	read := func() {
		t.Helper()
		_, readErr := reader.readWithDump(func(consume func([]byte) error) error {
			for _, payload := range payloads {
				if err := consume(payload); err != nil {
					return err
				}
			}
			return nil
		})
		if readErr != nil {
			t.Fatal(readErr)
		}
	}
	read()
	for i := range flows {
		flows[i].Bytes[0]++
		payloads[i] = testConntrackDumpEntry(t, flows[i])[nlmsgHeaderLen:]
		read()
	}

	blocks := make(map[*conntrackPayloadBlock]struct{})
	allocated := 0
	used := 0
	for _, entry := range reader.cache.values {
		block := entry.payload.block
		if block == nil {
			t.Fatal("active cache entry has no canonical block")
		}
		if _, ok := blocks[block]; !ok {
			blocks[block] = struct{}{}
			allocated += len(block.data)
			used += int(block.used)
		}
	}
	if len(reader.cache.values) != count {
		t.Fatalf("active cache entries=%d, want %d", len(reader.cache.values), count)
	}
	// Every entry was changed in a different generation. A fixed 4-KiB block
	// per sparse update would retain at least 256 KiB; adaptive blocks should
	// keep retained capacity close to actual payload bytes.
	if allocated >= count*conntrackPayloadBlockSize/2 {
		t.Fatalf("sparse updates retained oversized arena blocks: blocks=%d allocated=%d used=%d", len(blocks), allocated, used)
	}
	if allocated < used || allocated > count*512 {
		t.Fatalf("unexpected sparse arena utilization: blocks=%d allocated=%d used=%d", len(blocks), allocated, used)
	}
	if len(reader.spare.values) != 0 || reader.spare.currentPayloadBlock != nil {
		t.Fatalf("spare generation still retains payload refs: values=%d block=%p", len(reader.spare.values), reader.spare.currentPayloadBlock)
	}
	t.Logf("sparse churn retained %d unique blocks: %d allocated bytes for %d live payload bytes", len(blocks), allocated, used)
}

func BenchmarkConntrackSnapshotChanged1000Entries(b *testing.B) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		b.Fatal(err)
	}
	payloadSets := [2][][]byte{make([][]byte, 1000), make([][]byte, 1000)}
	for i := 0; i < 1000; i++ {
		for variant := range payloadSets {
			flow := base
			flow.SrcPort = uint16(40000 + i)
			flow.ReplyDPort = flow.SrcPort
			flow.ConntrackID = uint32(i + 1)
			flow.HasConntrackID = true
			flow.Bytes[0] += uint64(variant + 1)
			message := testConntrackDumpEntry(b, flow)
			payloadSets[variant][i] = message[nlmsgHeaderLen:]
		}
	}
	reader := NewConntrackSnapshotReader(true)
	readSet := func(dst []Flow, set [][]byte) ([]Flow, error) {
		return reader.readWithDumpInto(dst, func(consume func([]byte) error) error {
			for _, payload := range set {
				if err := consume(payload); err != nil {
					return err
				}
			}
			return nil
		})
	}
	flows, err := readSet(nil, payloadSets[0])
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		set := payloadSets[(i+1)&1]
		flows, err = readSet(flows, set)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConntrackCanonicalPayloadStorage1000Entries(b *testing.B) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		b.Fatal(err)
	}
	payloads := make([][]byte, 1000)
	for i := range payloads {
		flow := base
		flow.SrcPort = uint16(40000 + i)
		flow.ReplyDPort = flow.SrcPort
		flow.ConntrackID = uint32(i + 1)
		flow.HasConntrackID = true
		message := testConntrackDumpEntry(b, flow)
		payloads[i] = message[nlmsgHeaderLen:]
	}
	b.Run("legacy-one-slice-per-entry", func(b *testing.B) {
		stored := make([][]byte, len(payloads))
		b.ReportAllocs()
		b.ResetTimer()
		for n := 0; n < b.N; n++ {
			for i, payload := range payloads {
				stored[i], err = canonicalConntrackFastPayload(payload)
				if err != nil {
					b.Fatal(err)
				}
			}
		}
		_ = stored
	})
	b.Run("shared-fixed-blocks", func(b *testing.B) {
		refs := make([]conntrackPayloadRef, len(payloads))
		b.ReportAllocs()
		b.ResetTimer()
		for n := 0; n < b.N; n++ {
			cache := conntrackSnapshotCache{}
			for i, payload := range payloads {
				refs[i], err = cache.storeCanonicalPayload(payload)
				if err != nil {
					b.Fatal(err)
				}
			}
		}
		_ = refs
	})
}

func BenchmarkConntrackDumpEntryDecode(b *testing.B) {
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		b.Fatal(err)
	}
	flow.ConntrackID, flow.HasConntrackID = 0x12345678, true
	message := testConntrackDumpEntry(b, flow)
	payload := message[nlmsgHeaderLen:]

	b.Run("full-decode", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := parseConntrackDumpEntry(payload); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("fastpath-cache-hit", func(b *testing.B) {
		reader := NewConntrackSnapshotReader(true)
		stage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
		if _, err := reader.decodeEntry(payload, &stage); err != nil {
			b.Fatal(err)
		}
		reader.cache = stage
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			next := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
			if _, err := reader.decodeEntry(payload, &next); err != nil {
				b.Fatal(err)
			}
			reader.cache = next
		}
	})
}

func BenchmarkConntrackSnapshotStable1000Entries(b *testing.B) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		b.Fatal(err)
	}

	for _, variant := range []struct {
		name    string
		reverse bool
		nat     bool
	}{
		{name: "reverse-tuple", reverse: true},
		{name: "reply-port-override"},
		{name: "nat-reply-override", reverse: true, nat: true},
	} {
		b.Run(variant.name, func(b *testing.B) {
			payloads := make([][]byte, 1000)
			for i := range payloads {
				flow := base
				flow.SrcPort = uint16(40000 + i)
				// The unchanged reverse case derives the reply tuple entirely.
				// The port-only variant preserves the old benchmark's asymmetric
				// fixture; NAT adds a translated reply destination as well.
				if variant.reverse {
					flow.ReplyDPort = flow.SrcPort
				}
				if variant.nat {
					flow.ReplyDst = netip.MustParseAddr("198.51.100.7")
				}
				flow.ConntrackID, flow.HasConntrackID = uint32(i+1), true
				message := testConntrackDumpEntry(b, flow)
				payloads[i] = message[nlmsgHeaderLen:]
			}
			dump := func(consume func([]byte) error) error {
				for _, payload := range payloads {
					if err := consume(payload); err != nil {
						return err
					}
				}
				return nil
			}
			reader := NewConntrackSnapshotReader(true)
			flows, err := reader.readWithDumpInto(nil, dump)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(payloads)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				flows, err = reader.readWithDumpInto(flows, dump)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkConntrackSnapshotSparseChanged1000Entries(b *testing.B) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		b.Fatal(err)
	}
	const count = 1000
	payloads := make([][]byte, count)
	baselines := make([][]byte, count)
	alternates := make([][]byte, count)
	alternateActive := make([]bool, count)
	var totalBytes int64
	for i := 0; i < count; i++ {
		flow := base
		flow.SrcPort = uint16(40000 + i)
		flow.ReplyDPort = flow.SrcPort
		flow.ConntrackID, flow.HasConntrackID = uint32(i+1), true
		payloads[i] = testConntrackDumpEntry(b, flow)[nlmsgHeaderLen:]
		baselines[i] = payloads[i]
		flow.Bytes[0]++
		alternates[i] = testConntrackDumpEntry(b, flow)[nlmsgHeaderLen:]
		totalBytes += int64(len(payloads[i]))
	}
	reader := NewConntrackSnapshotReader(true)
	dump := func(consume func([]byte) error) error {
		for _, payload := range payloads {
			if err := consume(payload); err != nil {
				return err
			}
		}
		return nil
	}
	flows, err := reader.readWithDumpInto(nil, dump)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(totalBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		index := i % count
		if alternateActive[index] {
			payloads[index] = baselines[index]
			alternateActive[index] = false
		} else {
			payloads[index] = alternates[index]
			alternateActive[index] = true
		}
		flows, err = reader.readWithDumpInto(flows, dump)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestConntrackSnapshotReadWithDumpIntoReusesCallerBuffer(t *testing.T) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	base.ConntrackID, base.HasConntrackID = 0x12345678, true
	firstMessage := testConntrackDumpEntry(t, base)
	changed := base
	changed.Bytes[0]++
	secondMessage := testConntrackDumpEntry(t, changed)
	firstPayload := firstMessage[nlmsgHeaderLen:]
	secondPayload := secondMessage[nlmsgHeaderLen:]
	reader := NewConntrackSnapshotReader(true)
	dst := make([]Flow, 0, 1024)
	first, err := reader.readWithDumpInto(dst, func(consume func([]byte) error) error {
		return consume(firstPayload)
	})
	if err != nil || len(first) != 1 {
		t.Fatalf("initial buffered read flows=%d err=%v", len(first), err)
	}
	firstAddress := &first[0]
	second, err := reader.readWithDumpInto(first, func(consume func([]byte) error) error {
		return consume(secondPayload)
	})
	if err != nil || len(second) != 1 {
		t.Fatalf("second buffered read flows=%d err=%v", len(second), err)
	}
	if &second[0] != firstAddress {
		t.Fatal("ReadInto allocated a new Flow backing array despite sufficient caller capacity")
	}
	if second[0].Bytes != changed.Bytes {
		t.Fatalf("reused buffer contains stale flow: got=%v want=%v", second[0].Bytes, changed.Bytes)
	}
}

func TestConntrackSnapshotReadIntoClearsUnusedCallerBufferTail(t *testing.T) {
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	first := base
	first.ConntrackID, first.HasConntrackID = 1, true
	second := base
	second.SrcPort = 51001
	second.ConntrackID, second.HasConntrackID = 2, true
	firstPayload := testConntrackDumpEntry(t, first)[nlmsgHeaderLen:]
	secondPayload := testConntrackDumpEntry(t, second)[nlmsgHeaderLen:]
	reader := NewConntrackSnapshotReader(true)
	flows, err := reader.readWithDumpInto(make([]Flow, 0, 1024), func(consume func([]byte) error) error {
		if err := consume(firstPayload); err != nil {
			return err
		}
		return consume(secondPayload)
	})
	if err != nil || len(flows) != 2 {
		t.Fatalf("initial buffered read flows=%d err=%v", len(flows), err)
	}
	backing := flows[:cap(flows)]
	shrunk, err := reader.readWithDumpInto(flows, func(consume func([]byte) error) error {
		return consume(firstPayload)
	})
	if err != nil || len(shrunk) != 1 {
		t.Fatalf("shrunk buffered read flows=%d err=%v", len(shrunk), err)
	}
	if backing[1] != (Flow{}) {
		t.Fatalf("unused caller buffer tail retained stale flow: %#v", backing[1])
	}
}

func TestConntrackSnapshotReaderCommitsCacheOnlyAfterCompleteDump(t *testing.T) {
	firstFlow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=64 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=80")
	if err != nil {
		t.Fatal(err)
	}
	secondFlow := firstFlow
	secondFlow.Bytes[0] += 60
	firstMessage := testConntrackDumpEntry(t, firstFlow)
	secondMessage := testConntrackDumpEntry(t, secondFlow)
	firstPayload := firstMessage[nlmsgHeaderLen:]
	secondPayload := secondMessage[nlmsgHeaderLen:]

	reader := NewConntrackSnapshotReader(true)
	flows, err := reader.readWithDump(func(consume func([]byte) error) error {
		return consume(firstPayload)
	})
	if err != nil || len(flows) != 1 {
		t.Fatalf("initial complete dump flows=%d err=%v", len(flows), err)
	}
	oldCache := reader.cache
	if oldCache.count != 1 {
		t.Fatalf("initial cache size=%d", oldCache.count)
	}

	flows, err = reader.readWithDump(func(consume func([]byte) error) error {
		if consumeErr := consume(secondPayload); consumeErr != nil {
			return consumeErr
		}
		return errors.New("simulated interrupted dump")
	})
	if err == nil || flows != nil {
		t.Fatalf("partial dump exposed flows=%#v err=%v", flows, err)
	}
	if reader.cache.count != oldCache.count {
		t.Fatalf("failed dump replaced cache: before=%d after=%d", oldCache.count, reader.cache.count)
	}
	for digest, entry := range oldCache.entries {
		if int(entry) >= len(oldCache.values) || int(reader.cache.entries[digest]) >= len(reader.cache.values) || !reflect.DeepEqual(reader.cache.values[reader.cache.entries[digest]], oldCache.values[entry]) {
			t.Fatal("failed dump mutated previously committed cache")
		}
	}

	flows, err = reader.readWithDump(func(consume func([]byte) error) error {
		return consume(secondPayload)
	})
	if err != nil || len(flows) != 1 || flows[0].Bytes != secondFlow.Bytes {
		t.Fatalf("next complete dump flows=%#v err=%v", flows, err)
	}
	if reader.cache.count != 1 {
		t.Fatalf("complete new generation cache size=%d, want 1", reader.cache.count)
	}
	// The next complete dump is byte-identical apart from the cache-excluded
	// timeout attribute and must carry the hint consumed by PollWithWiFi.
	flows, err = reader.readWithDump(func(consume func([]byte) error) error {
		return consume(secondPayload)
	})
	if err != nil || len(flows) != 1 || !flows[0].snapshotUnchanged {
		t.Fatalf("unchanged complete dump hint=%t flows=%d err=%v", len(flows) == 1 && flows[0].snapshotUnchanged, len(flows), err)
	}
}

func TestConntrackSnapshotFastPathDisabledAlwaysRunsFullDecoder(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.0.2.1 dst=203.0.113.1 sport=53000 dport=53 packets=1 bytes=64 src=203.0.113.1 dst=192.0.2.1 sport=53 dport=53000 packets=1 bytes=80")
	if err != nil {
		t.Fatal(err)
	}
	message := testConntrackDumpEntry(t, flow)
	payload := message[nlmsgHeaderLen:]
	reader := NewConntrackSnapshotReader(false)
	for i := 0; i < 2; i++ {
		stage := conntrackSnapshotCache{entries: make(map[uint64]uint32)}
		got, err := reader.decodeEntry(payload, &stage)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, flow) {
			t.Fatalf("uncached decoder result=%#v want=%#v", got, flow)
		}
		if stage.count != 0 {
			t.Fatalf("disabled fastpath staged %d entries", stage.count)
		}
	}
	hits, misses, entries := reader.FastPathStats()
	if hits != 0 || misses != 0 || entries != 0 {
		t.Fatalf("disabled fastpath stats hits=%d misses=%d entries=%d", hits, misses, entries)
	}
}

// conntrackCacheRetainedArrayBytes reports exact slice backing-array capacity
// plus uniquely retained canonical payload-block storage. It intentionally
// excludes Go map bucket storage, whose layout/capacity is runtime-private.
func conntrackCacheRetainedArrayBytes(cache *conntrackSnapshotCache) uintptr {
	if cache == nil {
		return 0
	}
	retained := uintptr(cap(cache.values))*unsafe.Sizeof(conntrackFastEntry{}) +
		uintptr(cap(cache.replies))*unsafe.Sizeof(conntrackReplyTuple{})
	blocks := make(map[*conntrackPayloadBlock]struct{})
	for i := range cache.values {
		block := cache.values[i].payload.block
		if block == nil {
			continue
		}
		if _, ok := blocks[block]; ok {
			continue
		}
		blocks[block] = struct{}{}
		retained += uintptr(cap(block.data))
	}
	if block := cache.currentPayloadBlock; block != nil {
		if _, ok := blocks[block]; !ok {
			retained += uintptr(cap(block.data))
		}
	}
	return retained
}

// BenchmarkConntrackSnapshotStableCacheRetention contrasts the normal
// double-generation reuse model with an experimental single-retained-cache
// policy. The latter discards the spare generation after every commit, which
// saves idle backing storage but forces the next dump to allocate a new map,
// values slice and payload arena. Use results to decide whether that trade-off
// is appropriate for memory-constrained router targets.
func BenchmarkConntrackSnapshotStableCacheRetention(b *testing.B) {
	const count = 5000
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51000 dport=443 packets=4 bytes=400 src=203.0.113.20 dst=192.0.2.10 sport=443 dport=51000 packets=3 bytes=300 zone=5")
	if err != nil {
		b.Fatal(err)
	}
	payloads := make([][]byte, count)
	for i := range payloads {
		flow := base
		flow.SrcPort = uint16(10000 + i)
		flow.ReplyDPort = flow.SrcPort
		flow.ConntrackID, flow.HasConntrackID = uint32(i+1), true
		payloads[i] = testConntrackDumpEntry(b, flow)[nlmsgHeaderLen:]
	}
	dump := func(consume func([]byte) error) error {
		for _, payload := range payloads {
			if err := consume(payload); err != nil {
				return err
			}
		}
		return nil
	}
	for _, variant := range []struct {
		name         string
		discardSpare bool
	}{
		{name: "retain-double-generation"},
		{name: "discard-spare-after-commit", discardSpare: true},
	} {
		b.Run(variant.name, func(b *testing.B) {
			reader := NewConntrackSnapshotReader(true)
			flows, readErr := reader.readWithDumpInto(nil, dump)
			if readErr != nil {
				b.Fatal(readErr)
			}
			// Prime both generations before timing the steady-state loop.
			flows, readErr = reader.readWithDumpInto(flows, dump)
			if readErr != nil {
				b.Fatal(readErr)
			}
			if variant.discardSpare {
				reader.spare = conntrackSnapshotCache{}
			}
			b.ReportAllocs()
			b.SetBytes(int64(count))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				flows, readErr = reader.readWithDumpInto(flows, dump)
				if readErr != nil {
					b.Fatal(readErr)
				}
				if variant.discardSpare {
					reader.spare = conntrackSnapshotCache{}
				}
			}
			b.StopTimer()
			retained := conntrackCacheRetainedArrayBytes(&reader.cache) + conntrackCacheRetainedArrayBytes(&reader.spare)
			b.ReportMetric(float64(retained), "retained-array-B")
			runtime.KeepAlive(reader)
		})
	}
}
