package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestGo363XMPPTCPStreamReassemblyFindsTruphone(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_800_000_363, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.22")
	const clientPort, serverPort = uint16(51000), uint16(49152)
	stream := []byte("<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' from='im.truphone.com'>")
	split := len(stream) - 8
	first := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: clientPort, dstPort: serverPort, seq: 1000,
		payload: append([]byte(nil), stream[:split]...),
	}
	second := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: clientPort, dstPort: serverPort, seq: 1000 + uint32(split),
		payload: append([]byte(nil), stream[split:]...),
	}
	if app := r.detectTCP(first, now); app != "" {
		t.Fatalf("first partial XML segment classified as %q", app)
	}
	if len(r.tcpStreams) != 1 {
		t.Fatalf("first segment did not retain a bounded TCP stream: %d", len(r.tcpStreams))
	}
	if app := r.detectTCP(second, now.Add(time.Millisecond)); app != "TruPhone" {
		t.Fatalf("reassembled XML classified as %q, want TruPhone", app)
	}
	if len(r.tcpStreams) != 0 {
		t.Fatalf("completed XMPP stream was not released: %d", len(r.tcpStreams))
	}
}

func TestGo363XMPPTCPStreamReassemblyFindsXMPP(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_800_000_363, 0)
	client := netip.MustParseAddr("192.0.2.11")
	server := netip.MustParseAddr("198.51.100.23")
	const clientPort, serverPort = uint16(51001), uint16(5222)
	stream := []byte("<presence xmlns='http://jabber.org/protocol/client' from='alice@example.test'/>")
	split := len("<presence xmlns='http://jabber.org/")
	first := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: clientPort, dstPort: serverPort, seq: 2000, payload: append([]byte(nil), stream[:split]...)}
	second := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: clientPort, dstPort: serverPort, seq: 2000 + uint32(split), payload: append([]byte(nil), stream[split:]...)}
	if app := r.detectTCP(first, now); app != "" {
		t.Fatalf("first partial XMPP segment classified as %q", app)
	}
	if app := r.detectTCP(second, now.Add(time.Millisecond)); app != "XMPP" {
		t.Fatalf("reassembled XMPP stream classified as %q, want XMPP", app)
	}
}

func TestGo363DCERPCSinglePDUReassembledAcrossTCPSegments(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_800_000_364, 0)
	client := netip.MustParseAddr("192.0.2.12")
	server := netip.MustParseAddr("198.51.100.24")
	const clientPort, serverPort = uint16(51002), uint16(49600)

	// A minimal connection-oriented DCE/RPC v5 PDU with a little-endian
	// fragment length. The dissector only needs the common header and declared
	// length for this generic RPC classification.
	pdu := make([]byte, 64)
	pdu[0] = 0x05 // RPC version
	pdu[1] = 0x00 // minor version
	pdu[2] = 0x0b // bind PDU
	pdu[3] = 0x03 // little-endian, ASCII, IEEE float
	binary.LittleEndian.PutUint16(pdu[8:10], uint16(len(pdu)))

	split := 32
	first := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: clientPort, dstPort: serverPort, seq: 3000,
		payload: append([]byte(nil), pdu[:split]...),
	}
	second := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: clientPort, dstPort: serverPort, seq: 3000 + uint32(split),
		payload: append([]byte(nil), pdu[split:]...),
	}

	if app := r.detectTCP(first, now); app != "" {
		t.Fatalf("partial RPC PDU classified as %q", app)
	}
	if len(r.tcpStreams) != 1 {
		t.Fatalf("partial RPC PDU was not retained: stream count=%d", len(r.tcpStreams))
	}
	if app := r.detectTCP(second, now.Add(time.Millisecond)); app != "RPC" {
		t.Fatalf("reassembled RPC PDU classified as %q, want RPC", app)
	}
	if len(r.tcpStreams) != 0 {
		t.Fatalf("completed RPC stream was not released: %d", len(r.tcpStreams))
	}
}
