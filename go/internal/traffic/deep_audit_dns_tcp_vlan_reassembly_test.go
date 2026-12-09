package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestDeepAuditDNSTCPReassemblyKeepsVLANStreamsSeparate(t *testing.T) {
	assembler := newDNSTCPAssembler()
	now := time.Unix(1_800_100_000, 0)
	queryA := testDNSQuery(0x6101, "vlan10.example.test", 1)
	queryB := testDNSQuery(0x6202, "vlan20.example.test", 1)
	frameA, frameB := dnsTCPFrame(queryA), dnsTCPFrame(queryB)
	splitA, splitB := len(frameA)/2, len(frameB)/2
	if splitA == 0 || splitB == 0 {
		t.Fatal("DNS fixture unexpectedly too short")
	}

	mk := func(vlan uint16, seq uint32, payload []byte, flags uint8) networkPacket {
		return networkPacket{
			src: netip.MustParseAddr("192.0.2.55"), dst: netip.MustParseAddr("198.51.100.53"),
			protocol: ipProtoTCP, srcPort: 53000, dstPort: 53,
			tcpFlags: flags, seq: seq, payload: payload,
			vlanID: vlan, vlanKnown: true,
		}
	}
	feed := func(packet networkPacket, at time.Time, want []byte) {
		t.Helper()
		got := assembler.push(packet, at)
		if want == nil {
			if len(got) != 0 {
				t.Fatalf("partial DNS/TCP data emitted %d messages", len(got))
			}
			return
		}
		if len(got) != 1 || string(got[0]) != string(want) {
			t.Fatalf("reassembled DNS/TCP stream had %d messages; exact VLAN-scoped payload=%v", len(got), len(got) == 1 && string(got[0]) == string(want))
		}
	}

	// Two isolated TCP connections deliberately reuse the exact same 4-tuple.
	// Their VLAN IDs are the only layer-2 distinction visible to this assembler.
	feed(mk(10, 1000, nil, 0x02), now, nil)
	feed(mk(20, 9000, nil, 0x02), now.Add(time.Millisecond), nil)
	feed(mk(10, 1001, frameA[:splitA], 0x18), now.Add(2*time.Millisecond), nil)
	feed(mk(20, 9001, frameB[:splitB], 0x18), now.Add(3*time.Millisecond), nil)
	feed(mk(10, 1001+uint32(splitA), frameA[splitA:], 0x18), now.Add(4*time.Millisecond), queryA)
	feed(mk(20, 9001+uint32(splitB), frameB[splitB:], 0x18), now.Add(5*time.Millisecond), queryB)
}

func TestDeepAuditDNSTCPVLANAmbiguitySuppressesAlreadyDecodedMessages(t *testing.T) {
	out := t.TempDir()
	rules := writeFixtureFile(t, out, "domains", "")
	observer := newDNSObserver(out, rules, 48*3600, nil)
	decoded, err := decodeDNSMessage(testDNSQuery(0x6303, "ambiguous.example.test", 1))
	if err != nil {
		t.Fatal(err)
	}
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.56"), dst: netip.MustParseAddr("198.51.100.53"),
		protocol: ipProtoTCP, srcPort: 54000, dstPort: 53,
		vlanID: 10, vlanKnown: true, vlanAmbiguous: true,
		dnsTCPDecodeDone: true,
		dnsTCPMessages:   []dnsTCPWireMessage{{decoded: decoded, length: len(testDNSQuery(0x6303, "ambiguous.example.test", 1)), vlanID: 10, vlanKnown: true}},
	}
	processNativeCapturePacket(observer, nil, newDNSTCPAssembler(), packet, time.Unix(1_800_100_100, 0), nil, nil, true)
	if len(observer.pending) != 0 {
		t.Fatalf("DNS/TCP observer accepted %d pending requests even though capture marked the tuple VLAN-ambiguous", len(observer.pending))
	}
}
