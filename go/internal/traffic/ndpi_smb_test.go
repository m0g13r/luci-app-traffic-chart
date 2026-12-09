package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func makeSMB1SessionMessage(command byte) []byte {
	smb := make([]byte, 64)
	copy(smb[:4], []byte{0xff, 'S', 'M', 'B'})
	smb[4] = command
	frame := make([]byte, 4+len(smb))
	frame[0] = 0x00
	frame[1] = byte(len(smb) >> 16)
	frame[2] = byte(len(smb) >> 8)
	frame[3] = byte(len(smb))
	copy(frame[4:], smb)
	return frame
}

func makeSMB2Message() []byte {
	smb := make([]byte, 64)
	copy(smb[:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb[4:6], 64)
	binary.LittleEndian.PutUint16(smb[12:14], 0) // SMB2 NEGOTIATE.
	frame := make([]byte, 4+len(smb))
	frame[0] = 0x00
	frame[1] = byte(len(smb) >> 16)
	frame[2] = byte(len(smb) >> 8)
	frame[3] = byte(len(smb))
	copy(frame[4:], smb)
	return frame
}

func TestNativeDPIDoesNotClassifySMB1Negotiate(t *testing.T) {
	now := time.Unix(1_800_000_501, 0)
	client := netip.MustParseAddr("192.0.2.11")
	server := netip.MustParseAddr("198.51.100.21")
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 52001, dstPort: 445, seq: 9100,
		payload: makeSMB1SessionMessage(0x72),
	}
	reader := newNativeDPIReader("")
	if reader.processPacket(packet, now) {
		t.Fatal("SMB1 NEGOTIATE was classified; nDPI 4.6 skips protocol assignment for command 0x72")
	}
	key := tupleKey("tcp", client.String(), server.String(), int(packet.srcPort), int(packet.dstPort))
	if _, ok := reader.entries[key]; ok {
		t.Fatalf("SMB1 NEGOTIATE unexpectedly produced a flow entry: %+v", reader.entries[key])
	}
	streamKey := sniKey{client: sniPacketAddress(client), server: sniPacketAddress(server), sport: packet.srcPort, dport: packet.dstPort}
	if stream := reader.tcpStreams[streamKey]; stream == nil || len(stream.data) != 0 {
		t.Fatalf("SMB1 NEGOTIATE frame was not consumed from the TCP stream: %+v", stream)
	}
}

func TestNativeDPIDistinguishesSMBV1AndSMBV23ProtocolPairs(t *testing.T) {
	cases := []struct {
		name    string
		message []byte
		wantApp string
		wantID  uint16
	}{
		{"SMBV1", makeSMB1SessionMessage(0x73), "SMBV1", uint16(netifyProtoSMBV1)},
		{"SMBV23", makeSMB2Message(), "SMBV23", uint16(netifyProtoSMBV23)},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			client := netip.MustParseAddr("192.0.2.30")
			server := netip.MustParseAddr("198.51.100.30")
			packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP,
				srcPort: uint16(53000 + i), dstPort: 445, seq: 1000, payload: tc.message}
			if !reader.processPacket(packet, time.Unix(1_800_001_000, 0)) {
				t.Fatal("valid SMB frame was not classified")
			}
			key := tupleKey("tcp", client.String(), server.String(), int(packet.srcPort), int(packet.dstPort))
			entry := reader.entries[key]
			if entry.App != tc.wantApp || entry.ProtocolID != tc.wantID || entry.MasterID != uint16(netifyProtoNETBIOS) {
				t.Fatalf("SMB protocol mapping=%+v, want app=%s id=%d master=%d", entry, tc.wantApp, tc.wantID, netifyProtoNETBIOS)
			}
		})
	}
}

func TestNativeDPIConsumesSMB1NegotiateThenClassifiesFollowingFrame(t *testing.T) {
	negotiate := makeSMB1SessionMessage(0x72)
	sessionSetup := makeSMB1SessionMessage(0x73)
	combined := append(append([]byte(nil), negotiate...), sessionSetup...)
	client := netip.MustParseAddr("192.0.2.40")
	server := netip.MustParseAddr("198.51.100.40")
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 54000, dstPort: 445, seq: 12000, payload: combined,
	}
	reader := newNativeDPIReader("")
	if !reader.processPacket(packet, time.Unix(1_800_001_100, 0)) {
		t.Fatal("SMB1 command after NEGOTIATE in the same TCP segment was not classified")
	}
	key := tupleKey("tcp", client.String(), server.String(), int(packet.srcPort), int(packet.dstPort))
	entry, ok := reader.entries[key]
	if !ok || entry.App != "SMBV1" || entry.ProtocolID != uint16(netifyProtoSMBV1) ||
		entry.MasterID != uint16(netifyProtoNETBIOS) {
		t.Fatalf("coalesced SMB frames produced entry=%+v, want SMBV1/NETBIOS app classification", entry)
	}
}

func TestNativeDPIProtocolPolicyCanExcludeOnlySMBV1(t *testing.T) {
	policy, err := parseNetifyProtocolPolicy("ALL=include,SMBV1=exclude")
	if err != nil {
		t.Fatal(err)
	}
	reader := newNativeDPIReader("")
	reader.protocolPolicy = policy
	client := netip.MustParseAddr("192.0.2.41")
	server := netip.MustParseAddr("198.51.100.41")
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP,
		srcPort: 54001, dstPort: 445, seq: 13000,
		payload: makeSMB1SessionMessage(0x73),
	}
	if reader.processPacket(packet, time.Unix(1_800_001_101, 0)) {
		t.Fatal("SMBV1 was classified despite SMBV1=exclude policy")
	}
	key := tupleKey("tcp", client.String(), server.String(), int(packet.srcPort), int(packet.dstPort))
	if _, ok := reader.entries[key]; ok {
		t.Fatalf("excluded SMBV1 generated a flow entry: %+v", reader.entries[key])
	}
}

func TestNetifySMBFamilyPolicyControlsBothSMBDetectors(t *testing.T) {
	includeBoth, err := parseNetifyProtocolPolicy("ALL=exclude,SMB=include")
	if err != nil {
		t.Fatal(err)
	}
	if !includeBoth.Allows("SMBV1") || !includeBoth.Allows("SMBV23") {
		t.Fatalf("SMB family include failed: SMBV1=%v SMBV23=%v", includeBoth.Allows("SMBV1"), includeBoth.Allows("SMBV23"))
	}
	separate, err := parseNetifyProtocolPolicy("ALL=include,SMBV1=exclude")
	if err != nil {
		t.Fatal(err)
	}
	if separate.Allows("SMBV1") || !separate.Allows("SMBV23") {
		t.Fatalf("individual SMB detector policy failed: SMBV1=%v SMBV23=%v", separate.Allows("SMBV1"), separate.Allows("SMBV23"))
	}
}
