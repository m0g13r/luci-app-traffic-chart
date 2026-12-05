package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func testDNSQueryRawName(id uint16, wireName []byte, qtype uint16) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x0100)
	binary.BigEndian.PutUint16(message[4:6], 1)
	message = append(message, wireName...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], qtype)
	binary.BigEndian.PutUint16(question[2:4], 1)
	return append(message, question...)
}

func testDNSResponseRCode(id uint16, name string, rcode uint8) []byte {
	message := testDNSQuery(id, name, 1)
	binary.BigEndian.PutUint16(message[2:4], 0x8180|uint16(rcode&0x0f))
	return message
}

func testDNSResponseRecord(id uint16, name string, rrType uint16) []byte {
	return testDNSResponseRecordTTL(id, name, rrType, 60)
}

func testDNSResponseRecordTTL(id uint16, name string, rrType uint16, ttl uint32) []byte {
	message := testDNSQuery(id, name, 1)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, 0xc0, 0x0c) // owner points to QNAME
	record := make([]byte, 10)
	binary.BigEndian.PutUint16(record[0:2], rrType)
	binary.BigEndian.PutUint16(record[2:4], 1) // IN
	binary.BigEndian.PutUint32(record[4:8], ttl)
	binary.BigEndian.PutUint16(record[8:10], 2)
	message = append(message, record...)
	return append(message, 0, 0)
}

func testDNSLargeUDPMessage(id uint16, name string, optPayloadSize uint16, includeOPT bool) []byte {
	message := testDNSQuery(id, name, 1)
	message[2], message[3] = 0x81, 0x80
	message[6], message[7] = 0, 0
	message[8], message[9] = 0, 0
	message[10], message[11] = 0, 1
	message = append(message, 0) // root owner
	record := make([]byte, 10)
	if includeOPT {
		binary.BigEndian.PutUint16(record[0:2], 41)
		binary.BigEndian.PutUint16(record[2:4], optPayloadSize)
	} else {
		binary.BigEndian.PutUint16(record[0:2], 65000)
		binary.BigEndian.PutUint16(record[2:4], 1)
	}
	binary.BigEndian.PutUint32(record[4:8], 0)
	const padding = 520
	binary.BigEndian.PutUint16(record[8:10], padding)
	message = append(message, record...)
	return append(message, make([]byte, padding)...)
}

func testDNSResponseAnswers(id uint16, name string, answers ...struct {
	typ   uint16
	rdata []byte
}) []byte {
	message := testDNSQuery(id, name, 1)
	message[2], message[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(message[6:8], uint16(len(answers)))
	for _, answer := range answers {
		message = append(message, 0xc0, 0x0c) // owner points to QNAME
		rr := make([]byte, 10)
		binary.BigEndian.PutUint16(rr[0:2], answer.typ)
		binary.BigEndian.PutUint16(rr[2:4], 1) // IN
		binary.BigEndian.PutUint32(rr[4:8], 60)
		binary.BigEndian.PutUint16(rr[8:10], uint16(len(answer.rdata)))
		message = append(message, rr...)
		message = append(message, answer.rdata...)
	}
	return message
}

func dnsTCPFrame(message []byte) []byte {
	frame := make([]byte, 2, len(message)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(message)))
	return append(frame, message...)
}

func TestNativeDPIClassifiesValidatedDNSOnPort53(t *testing.T) {
	now := time.Unix(1_800_000_300, 0)
	reader := newNativeDPIReader(t.TempDir())
	valid := testDNSQuery(10, "example.test", 1)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.21"), dst: netip.MustParseAddr("198.51.100.53"),
		protocol: ipProtoUDP, srcPort: 52053, dstPort: 53, payload: valid,
	}
	if got := reader.detectUDP(packet, now); got != "DNS" {
		t.Fatalf("validated UDP/53 payload classified as %q, want DNS", got)
	}
	packet.payload = []byte{0x00, 0x01, 0x02}
	if got := reader.detectUDP(packet, now); got != "" {
		t.Fatalf("malformed UDP/53 payload classified as %q", got)
	}
	packet.payload = valid
	packet.dstPort = 53000
	if got := reader.detectUDP(packet, now); got != "" {
		t.Fatalf("DNS-shaped payload on an unrelated UDP port classified as %q", got)
	}
}

func TestParseDNSTCPFrameRejectsBadLengthAndMalformedWire(t *testing.T) {
	valid := dnsTCPFrame(testDNSQuery(13, "example.test", 1))
	if got, ok := parseDNSTCPFrame(valid); !ok || len(got) != len(valid)-2 {
		t.Fatalf("valid DNS TCP frame parsed=%v length=%d", ok, len(got))
	}
	if _, ok := parseDNSTCPFrame(valid[:len(valid)-1]); ok {
		t.Fatal("truncated DNS TCP frame was accepted")
	}
	bad := []byte{0, 12, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, ok := parseDNSTCPFrame(bad); ok {
		t.Fatal("malformed DNS wire message was accepted")
	}
}

func TestNativeDPIDNSOverTCPConsumesSharedDecodedFramesWithoutSecondStream(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	message := testDNSQuery(901, "shared-dns.example.test", 1)
	decoded, err := decodeDNSMessage(message)
	if err != nil {
		t.Fatalf("decode DNS test message: %v", err)
	}
	frame := make([]byte, 2+len(message))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(message)))
	copy(frame[2:], message)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.90"), dst: netip.MustParseAddr("198.51.100.53"),
		protocol: ipProtoTCP, srcPort: 53090, dstPort: 53, payload: frame,
		dnsTCPDecodeDone: true,
		dnsTCPMessages:   []dnsTCPWireMessage{{decoded: decoded, length: len(message)}},
	}
	reader := newNativeDPIReader(t.TempDir())
	reader.appsEnabled = true
	if !reader.processPacket(packet, now) {
		t.Fatal("shared DNS/TCP message was not classified")
	}
	for _, key := range []string{
		tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort)),
		tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort)),
	} {
		if entry, ok := reader.entries[key]; !ok || entry.App != "DNS" {
			t.Fatalf("shared DNS/TCP flow %q was not recorded as DNS: %#v present=%v", key, entry, ok)
		}
	}
	if len(reader.tcpStreams) != 0 {
		t.Fatalf("Native DPI allocated a second TCP stream for shared DNS: %d streams", len(reader.tcpStreams))
	}
}
