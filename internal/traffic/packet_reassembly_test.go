package traffic

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func bytesOf(n int) []byte { return bytes.Repeat([]byte{0x5a}, n) }

// makeIPv4Fragment splits an IPv4 packet's IP payload into one fragment.
// offset is expressed in bytes and must be an eight-byte multiple.
func makeIPv4Fragment(packet []byte, offset, length int, more bool) []byte {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return nil
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen > len(packet) || offset < 0 || offset+length > len(packet)-headerLen || offset%8 != 0 {
		return nil
	}
	out := make([]byte, headerLen+length)
	copy(out[:headerLen], packet[:headerLen])
	copy(out[headerLen:], packet[headerLen+offset:headerLen+offset+length])
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[4:6], 0x4a31)
	field := uint16(offset / 8)
	if more {
		field |= 0x2000
	}
	binary.BigEndian.PutUint16(out[6:8], field)
	return out
}

// makeIPv6Fragment inserts a Fragment header after the IPv6 base header.
// The original IPv6 payload (including any extension headers) becomes the
// fragmentable part, and offset is expressed in bytes.
func makeIPv6Fragment(packet []byte, offset, length int, more bool, id uint32) []byte {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return nil
	}
	payloadLen := int(binary.BigEndian.Uint16(packet[4:6]))
	if payloadLen+40 > len(packet) || offset < 0 || offset+length > payloadLen || offset%8 != 0 {
		return nil
	}
	out := make([]byte, 48+length)
	copy(out[:40], packet[:40])
	out[6] = 44
	binary.BigEndian.PutUint16(out[4:6], uint16(8+length))
	out[40] = packet[6]
	field := uint16(offset & 0xfff8)
	if more {
		field |= 1
	}
	binary.BigEndian.PutUint16(out[42:44], field)
	binary.BigEndian.PutUint32(out[44:48], id)
	copy(out[48:], packet[40+offset:40+offset+length])
	return out
}

func TestIPFragmentReassemblerIPv4OutOfOrderUDP(t *testing.T) {
	payload := []byte("fragmented-dns-request-data") // 27 bytes; UDP segment is 35 bytes.
	base := makeIPv4UDP("192.0.2.10", "192.0.2.53", 53000, 53, payload)
	first := makeIPv4Fragment(base, 0, 16, true)
	last := makeIPv4Fragment(base, 16, len(base)-20-16, false)
	at := time.Unix(100, 0)
	r := newIPFragmentReassembler()

	if _, ok := r.process("eth0", last, at); ok {
		t.Fatal("out-of-order final fragment completed without the first fragment")
	}
	parsed, ok := r.process("eth0", first, at.Add(time.Millisecond))
	if !ok {
		t.Fatal("complete IPv4 datagram was not reassembled")
	}
	if parsed.src != netip.MustParseAddr("192.0.2.10") || parsed.dstPort != 53 || parsed.srcPort != 53000 || !bytes.Equal(parsed.payload, payload) {
		t.Fatalf("unexpected reassembled IPv4 packet: %#v payload=%q", parsed, parsed.payload)
	}
	if r.buffered != 0 || len(r.datagrams) != 0 {
		t.Fatalf("completed datagram retained state: buffered=%d datagrams=%d", r.buffered, len(r.datagrams))
	}
}

func TestIPFragmentReassemblerIPv6OutOfOrderUDP(t *testing.T) {
	payload := []byte("ipv6-fragmented-dns-payload")
	base := makeIPv6UDP("2001:db8::10", "2001:db8::53", 53000, 53, payload)
	first := makeIPv6Fragment(base, 0, 16, true, 0x11223344)
	last := makeIPv6Fragment(base, 16, len(base)-40-16, false, 0x11223344)
	at := time.Unix(200, 0)
	r := newIPFragmentReassembler()

	if _, ok := r.process("eth0", last, at); ok {
		t.Fatal("out-of-order IPv6 final fragment completed without the first fragment")
	}
	parsed, ok := r.process("eth0", first, at.Add(time.Millisecond))
	if !ok {
		t.Fatal("complete IPv6 datagram was not reassembled")
	}
	if parsed.src != netip.MustParseAddr("2001:db8::10") || parsed.dstPort != 53 || parsed.srcPort != 53000 || !bytes.Equal(parsed.payload, payload) {
		t.Fatalf("unexpected reassembled IPv6 packet: %#v payload=%q", parsed, parsed.payload)
	}
}

func TestIPFragmentReassemblerIPv4TCP(t *testing.T) {
	base := makeIPv4TCP("192.0.2.10", "198.51.100.8", 55000, 443, 0x10203040, []byte("hello from fragmented tcp"))
	first := makeIPv4Fragment(base, 0, 24, true)
	last := makeIPv4Fragment(base, 24, len(base)-20-24, false)
	r := newIPFragmentReassembler()
	at := time.Unix(300, 0)
	if _, ok := r.process("eth0", first, at); ok {
		t.Fatal("first TCP fragment completed before final fragment")
	}
	parsed, ok := r.process("eth0", last, at.Add(time.Millisecond))
	if !ok || parsed.protocol != ipProtoTCP || parsed.seq != 0x10203040 || parsed.srcPort != 55000 || parsed.dstPort != 443 || string(parsed.payload) != "hello from fragmented tcp" {
		t.Fatalf("unexpected reassembled TCP packet: %#v ok=%v", parsed, ok)
	}
}

func TestIPFragmentReassemblerIPv6FragmentableExtensionHeader(t *testing.T) {
	udp := makeIPv6UDP("2001:db8::20", "2001:db8::53", 54000, 53, []byte("extension-fragment"))
	fragmentable := make([]byte, 8+len(udp)-40)
	fragmentable[0], fragmentable[1] = ipProtoUDP, 0 // Destination Options header.
	copy(fragmentable[8:], udp[40:])
	base := make([]byte, 40+len(fragmentable))
	copy(base[:40], udp[:40])
	base[6] = 60
	binary.BigEndian.PutUint16(base[4:6], uint16(len(fragmentable)))
	copy(base[40:], fragmentable)

	first := makeIPv6Fragment(base, 0, 16, true, 0xaabbccdd)
	last := makeIPv6Fragment(base, 16, len(fragmentable)-16, false, 0xaabbccdd)
	r := newIPFragmentReassembler()
	at := time.Unix(400, 0)
	_, _ = r.process("eth0", first, at)
	parsed, ok := r.process("eth0", last, at.Add(time.Millisecond))
	if !ok || parsed.srcPort != 54000 || parsed.dstPort != 53 || string(parsed.payload) != "extension-fragment" {
		t.Fatalf("fragmentable IPv6 extension header was not decoded: %#v ok=%v", parsed, ok)
	}
}

func TestIPFragmentReassemblerRejectsOverlapAndExpiresState(t *testing.T) {
	base := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(32))
	r := newIPFragmentReassembler()
	at := time.Unix(500, 0)
	first := makeIPv4Fragment(base, 0, 16, true)
	overlap := makeIPv4Fragment(base, 8, 32, false)
	if _, ok := r.process("eth0", first, at); ok {
		t.Fatal("first fragment unexpectedly completed")
	}
	if _, ok := r.process("eth0", overlap, at.Add(time.Millisecond)); ok {
		t.Fatal("overlapping fragment was accepted")
	}
	if len(r.datagrams) != 0 || r.buffered != 0 || r.overlapped != 1 {
		t.Fatalf("overlap did not invalidate the datagram: state=%d buffered=%d overlaps=%d", len(r.datagrams), r.buffered, r.overlapped)
	}

	if _, ok := r.process("eth0", first, at.Add(time.Second)); ok {
		t.Fatal("partial datagram unexpectedly completed")
	}
	r.clean(at.Add(time.Second + ipFragmentTTL))
	if len(r.datagrams) != 0 || r.buffered != 0 || r.expired != 1 {
		t.Fatalf("expired fragment state retained: state=%d buffered=%d expired=%d", len(r.datagrams), r.buffered, r.expired)
	}
}

func TestIPFragmentReassemblerIPv4KeyIncludesProtocol(t *testing.T) {
	udp := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(24))
	tcp := makeIPv4TCP("192.0.2.1", "192.0.2.53", 53000, 443, 1, bytesOf(24))
	udpFirst := makeIPv4Fragment(udp, 0, 16, true)
	tcpFirst := makeIPv4Fragment(tcp, 0, 16, true)
	r := newIPFragmentReassembler()
	at := time.Unix(650, 0)
	_, _ = r.process("eth0", udpFirst, at)
	_, _ = r.process("eth0", tcpFirst, at.Add(time.Millisecond))
	if len(r.datagrams) != 2 || r.invalidated != 0 {
		t.Fatalf("IPv4 fragment key did not isolate protocol: datagrams=%d invalidated=%d", len(r.datagrams), r.invalidated)
	}
}

func TestIPFragmentReassemblerSeparatesInterfaces(t *testing.T) {
	base := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(24))
	first := makeIPv4Fragment(base, 0, 16, true)
	last := makeIPv4Fragment(base, 16, len(base)-20-16, false)
	r := newIPFragmentReassembler()
	at := time.Unix(600, 0)
	_, _ = r.process("eth0", first, at)
	if _, ok := r.process("eth1", last, at.Add(time.Millisecond)); ok {
		t.Fatal("fragments from different capture interfaces were combined")
	}
	if _, ok := r.process("eth0", last, at.Add(2*time.Millisecond)); !ok {
		t.Fatal("fragments from the same capture interface did not reassemble")
	}
}

func TestIPFragmentReassemblerEnforcesDatagramPieceAndGlobalLimits(t *testing.T) {
	at := time.Unix(680, 0)

	t.Run("concurrent datagrams", func(t *testing.T) {
		r := newIPFragmentReassembler()
		base := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(24))
		for i := 0; i < ipFragmentMaxDatagrams+1; i++ {
			fragment := makeIPv4Fragment(base, 0, 16, true)
			binary.BigEndian.PutUint16(fragment[4:6], uint16(i+1))
			_, _ = r.process("eth0", fragment, at.Add(time.Duration(i)*time.Millisecond))
		}
		if len(r.datagrams) != ipFragmentMaxDatagrams || r.evicted != 1 {
			t.Fatalf("concurrent datagram limit: states=%d evicted=%d", len(r.datagrams), r.evicted)
		}
	})

	t.Run("fragments per datagram", func(t *testing.T) {
		r := newIPFragmentReassembler()
		base := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(1032))
		for i := 0; i < ipFragmentMaxPieces+1; i++ {
			fragment := makeIPv4Fragment(base, i*8, 8, true)
			_, _ = r.process("eth0", fragment, at.Add(time.Duration(i)*time.Millisecond))
		}
		if len(r.datagrams) != 0 || r.buffered != 0 || r.evicted != 1 {
			t.Fatalf("per-datagram fragment limit: states=%d buffered=%d evicted=%d", len(r.datagrams), r.buffered, r.evicted)
		}
	})

	t.Run("global buffer", func(t *testing.T) {
		r := newIPFragmentReassembler()
		base := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(60000))
		for i := 0; i < 70; i++ {
			fragment := makeIPv4Fragment(base, 0, 60000, true)
			binary.BigEndian.PutUint16(fragment[4:6], uint16(i+1))
			_, _ = r.process("eth0", fragment, at.Add(time.Duration(i)*time.Millisecond))
		}
		if r.buffered > ipFragmentMaxBuffered || r.evicted == 0 {
			t.Fatalf("global fragment buffer limit: buffered=%d evicted=%d", r.buffered, r.evicted)
		}
	})
}

func TestIPFragmentReassemblerRejectsSameBytesWithConflictingMoreFlag(t *testing.T) {
	base := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(32))
	first := makeIPv4Fragment(base, 16, 16, true)
	conflicting := makeIPv4Fragment(base, 16, 16, false)
	r := newIPFragmentReassembler()
	at := time.Unix(700, 0)
	if _, ok := r.process("eth0", first, at); ok {
		t.Fatal("first fragment unexpectedly completed")
	}
	if _, ok := r.process("eth0", conflicting, at.Add(time.Millisecond)); ok {
		t.Fatal("same byte range with conflicting M flag was accepted")
	}
	if len(r.datagrams) != 0 || r.buffered != 0 || r.overlapped != 1 {
		t.Fatalf("conflicting M flag did not invalidate datagram: state=%d buffered=%d overlaps=%d", len(r.datagrams), r.buffered, r.overlapped)
	}
}

func TestIPFragmentReassemblerRejectsMisalignedAndMalformedFragments(t *testing.T) {
	base := makeIPv4UDP("192.0.2.1", "192.0.2.53", 53000, 53, bytesOf(24))
	misaligned := makeIPv4Fragment(base, 0, 15, true)
	if _, candidate, valid := inspectIPFragment(misaligned); !candidate || valid {
		t.Fatalf("misaligned non-final IPv4 fragment candidate=%v valid=%v", candidate, valid)
	}
	reserved := makeIPv6Fragment(makeIPv6UDP("2001:db8::1", "2001:db8::53", 53000, 53, bytesOf(24)), 0, 16, true, 1)
	reserved[41] = 1
	if _, candidate, valid := inspectIPFragment(reserved); !candidate || valid {
		t.Fatalf("IPv6 reserved fragment byte candidate=%v valid=%v", candidate, valid)
	}
}
