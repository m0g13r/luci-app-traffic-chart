package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func go332KerberosUDPMessage(messageType byte) []byte {
	payload := make([]byte, 80)
	copy(payload[8:11], []byte{0x03, 0x02, 0x01})
	payload[11] = messageType
	return payload
}

func go332KerberosTCPMessage(messageType byte) []byte {
	body := make([]byte, 80)
	copy(body[8:11], []byte{0x03, 0x02, 0x01})
	body[11] = messageType
	payload := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(payload[:4], uint32(len(body)))
	return append(payload, body...)
}

func TestNativeDPIIdentifiesGo332KerberosOnTCPAndUDP88(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.20")

	udpReader := newNativeDPIReader("")
	udp := networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52000, dstPort: 88, payload: go332KerberosUDPMessage(0x0a),
	}
	if got := udpReader.detectUDP(udp, now); got != "Kerberos" {
		t.Fatalf("Kerberos UDP classification=%q, want Kerberos", got)
	}

	tcpReader := newNativeDPIReader("")
	tcpPayload := go332KerberosTCPMessage(0x0c)
	base := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52001, dstPort: 88, seq: 1000,
	}
	cut := 40
	first := base
	first.payload = tcpPayload[:cut]
	if got := tcpReader.detectTCP(first, now); got != "" {
		t.Fatalf("incomplete Kerberos TCP record classified early as %q", got)
	}
	second := base
	second.seq += uint32(cut)
	second.payload = tcpPayload[cut:]
	if got := tcpReader.detectTCP(second, now.Add(time.Millisecond)); got != "Kerberos" {
		t.Fatalf("reassembled Kerberos TCP classification=%q, want Kerberos", got)
	}
}

func TestNativeDPIGo332KerberosParserRejectsInvalidCandidates(t *testing.T) {
	udpPacket := networkPacket{protocol: ipProtoUDP, srcPort: 52000, dstPort: 88}
	if !isKerberosMessage(udpPacket, go332KerberosUDPMessage(0x0d)) {
		t.Fatal("valid Kerberos TGS-REP marker was not accepted")
	}
	if !isKerberosMessage(udpPacket, go332KerberosUDPMessage(0x0e)) {
		t.Fatal("valid Kerberos error marker was not accepted")
	}
	// nDPI skips a 03 02 01 05 marker and continues scanning later offsets.
	skippedMarker := go332KerberosUDPMessage(0x05)
	copy(skippedMarker[12:15], []byte{0x03, 0x02, 0x01})
	skippedMarker[15] = 0x0a
	if !isKerberosMessage(udpPacket, skippedMarker) {
		t.Fatal("Kerberos marker following the skipped 0x05 value was not accepted")
	}
	for name, payload := range map[string][]byte{
		"unknown ASN.1 message type": go332KerberosUDPMessage(0x12),
		"excluded ASN.1 value":       go332KerberosUDPMessage(0x05),
		"short packet":               make([]byte, 64),
		"too long packet":            make([]byte, 12000),
	} {
		t.Run(name, func(t *testing.T) {
			if isKerberosMessage(udpPacket, payload) {
				t.Fatal("invalid Kerberos candidate was accepted")
			}
		})
	}
	wrongPort := udpPacket
	wrongPort.dstPort = 9999
	if isKerberosMessage(wrongPort, go332KerberosUDPMessage(0x0a)) {
		t.Fatal("Kerberos-looking UDP payload on unrelated port was accepted")
	}
	wrongTransport := udpPacket
	wrongTransport.protocol = ipProtoICMP
	if isKerberosMessage(wrongTransport, go332KerberosUDPMessage(0x0a)) {
		t.Fatal("Kerberos-looking payload on unsupported transport was accepted")
	}

	tcpPacket := networkPacket{protocol: ipProtoTCP, srcPort: 88, dstPort: 52000}
	validTCP := go332KerberosTCPMessage(0x0a)
	if !isKerberosMessage(tcpPacket, validTCP) {
		t.Fatal("valid Kerberos TCP record was not accepted")
	}
	badLength := append([]byte(nil), validTCP...)
	binary.BigEndian.PutUint32(badLength[:4], 79)
	if isKerberosMessage(tcpPacket, badLength) {
		t.Fatal("Kerberos TCP record with mismatched length was accepted")
	}
	badLength = append([]byte(nil), validTCP...)
	binary.BigEndian.PutUint32(badLength[:4], 12000)
	if isKerberosMessage(tcpPacket, badLength) {
		t.Fatal("Kerberos TCP record at or above the nDPI length ceiling was accepted")
	}
}

func TestNetifyGo332KerberosIDsAndPolicySelectors(t *testing.T) {
	info, ok := netifyProtocolForApp("Kerberos")
	if !ok || info.ID != 111 || info.MasterID != 111 || info.DetectorID != 111 || info.Name != "KERBEROS" || info.Master != "KERBEROS" {
		t.Fatalf("Kerberos Netify/nDPI mapping=%#v, known=%v", info, ok)
	}
	if detector, ok := netifyDetectorByProtocolID[netifyProtoKerberos]; !ok || detector != ndpiProtoKerberos {
		t.Fatalf("Kerberos reverse mapping=%d, known=%v", detector, ok)
	}
	policy, err := parseNetifyProtocolPolicy("Kerberos=include")
	if err != nil {
		t.Fatalf("parse Kerberos policy selector: %v", err)
	}
	if !policy.Allows("Kerberos") {
		t.Fatal("Kerberos text policy selector did not resolve Netify protocol ID 111")
	}
	numericPolicy, err := parseNetifyProtocolPolicy("111=include")
	if err != nil {
		t.Fatalf("parse numeric Kerberos policy selector: %v", err)
	}
	if !numericPolicy.Allows("Kerberos") {
		t.Fatal("Kerberos numeric policy selector did not resolve Netify protocol ID 111")
	}
}
