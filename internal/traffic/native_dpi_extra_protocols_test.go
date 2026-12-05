package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func extraTCPPacket(srcPort, dstPort uint16, payload []byte) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: srcPort, dstPort: dstPort, seq: 1000, payload: payload,
	}
}

func extraUDPPacket(srcPort, dstPort uint16, payload []byte) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: srcPort, dstPort: dstPort, payload: payload,
	}
}

func extraProtocolFixtures() []struct {
	name       string
	packet     networkPacket
	app        string
	netifyID   uint16
	detectorID uint16
} {
	bgp := make([]byte, 19)
	for i := 0; i < 16; i++ {
		bgp[i] = 0xff
	}
	binary.BigEndian.PutUint16(bgp[16:18], uint16(len(bgp)))
	bgp[18] = 1

	bfdEcho := make([]byte, 12)
	binary.BigEndian.PutUint64(bfdEcho[:8], 1)
	bfdControl := make([]byte, 24)
	bfdControl[3] = byte(len(bfdControl))

	ptp := make([]byte, 35)
	ptp[1] = 2
	rtps := make([]byte, 16)
	copy(rtps, "RTPS")
	rtps[4], rtps[5] = 2, 5

	dicom := make([]byte, 10)
	dicom[0] = 1
	binary.BigEndian.PutUint32(dicom[2:6], 1000)
	dicom[7] = 1

	opcua := make([]byte, 16)
	copy(opcua, "HELF")
	openflow := []byte{0x06, 0x01, 0x00, 0x08, 0, 0, 0, 0}

	kafka := make([]byte, 15)
	binary.BigEndian.PutUint32(kafka[:4], uint32(len(kafka)-4))
	binary.BigEndian.PutUint16(kafka[4:6], 1)
	binary.BigEndian.PutUint16(kafka[6:8], 0)
	binary.BigEndian.PutUint16(kafka[12:14], 1)
	kafka[14] = 'c'

	stomp := make([]byte, 27)
	copy(stomp, "STOMP\n")

	pfcp := make([]byte, 13)
	pfcp[0], pfcp[1] = 1, 1
	binary.BigEndian.PutUint16(pfcp[2:4], uint16(len(pfcp)-4))
	dlepUDP := make([]byte, 28)
	copy(dlepUDP, "DLEP")
	dlepTCP := make([]byte, 9)
	binary.BigEndian.PutUint16(dlepTCP[:2], 1)
	binary.BigEndian.PutUint16(dlepTCP[2:4], uint16(len(dlepTCP)-4))

	s7plus := make([]byte, 20)
	s7plus[0], s7plus[1] = 3, 0
	binary.BigEndian.PutUint16(s7plus[2:4], uint16(len(s7plus)))
	s7plus[7], s7plus[len(s7plus)-4] = 0x72, 0x72
	s7 := append([]byte(nil), s7plus...)
	s7[7], s7[8] = 0x32, 2
	s7[16] = 0

	c1222 := make([]byte, 50)
	c1222[0], c1222[1], c1222[2], c1222[4] = 0x60, byte(len(c1222)-2), 0xa2, 0x06

	gearman := make([]byte, 13)
	gearman[0] = 0
	copy(gearman[1:4], "REQ")
	raft := make([]byte, 16)
	binary.LittleEndian.PutUint64(raft[:8], 1)
	binary.LittleEndian.PutUint64(raft[8:16], 0)
	ceph := []byte("ceph v1")
	roughtime := make([]byte, 8)
	binary.LittleEndian.PutUint32(roughtime[:4], 1)
	binary.LittleEndian.PutUint32(roughtime[4:8], 0x00444150)
	kcp := make([]byte, 24)
	kcp[4] = 81

	return []struct {
		name       string
		packet     networkPacket
		app        string
		netifyID   uint16
		detectorID uint16
	}{
		{"BGP", extraTCPPacket(50000, 179, bgp), "BGP", 13, 13},
		{"BFD echo", extraUDPPacket(50000, 3785, bfdEcho), "BFD", 336, 401},
		{"BFD control", extraUDPPacket(50000, 3784, bfdControl), "BFD", 336, 401},
		{"PTPv2", extraUDPPacket(319, 319, ptp), "PTPv2", 363, 358},
		{"RTPS", extraUDPPacket(7400, 7410, rtps), "RTPS", 367, 359},
		{"DICOM", extraTCPPacket(50000, 104, dicom), "DICOM", 430, 438},
		{"OPC UA", extraTCPPacket(50000, 4840, opcua), "OPC UA", 359, 360},
		{"OpenFlow", extraTCPPacket(50000, 6653, openflow), "OpenFlow", 360, 374},
		{"Apache Kafka", extraTCPPacket(50000, 9092, kafka), "Kafka", 334, 377},
		{"STOMP", extraTCPPacket(50000, 61613, stomp), "STOMP", 369, 390},
		{"PFCP", extraUDPPacket(50000, 8805, pfcp), "PFCP", 379, 405},
		{"DLEP UDP", extraUDPPacket(50000, 854, dlepUDP), "DLEP", 341, 400},
		{"DLEP TCP", extraTCPPacket(50000, 854, dlepTCP), "DLEP", 341, 400},
		{"S7commPlus", extraTCPPacket(50000, 102, s7plus), "S7commPlus", 368, 361},
		{"S7comm", extraTCPPacket(50000, 102, s7), "S7comm", 282, 249},
		{"ANSI C12.22", extraUDPPacket(50000, 1153, c1222), "ANSI C12.22", 337, 397},
		{"Gearman", extraTCPPacket(50000, 4730, gearman), "Gearman", 346, 394},
		{"Raft", extraTCPPacket(50000, 5001, raft), "Raft", 365, 392},
		{"Ceph", extraTCPPacket(50000, 3300, ceph), "Ceph", 338, 381},
		{"Roughtime", extraUDPPacket(50000, 2002, roughtime), "Roughtime", 366, 383},
		{"KCP", extraUDPPacket(50000, 5002, kcp), "KCP", 354, 385},
	}
}

func TestNativeDPIIdentifiesAdditionalNDPIV414Protocols(t *testing.T) {
	now := time.Unix(1_800_000_300, 0)
	for _, tc := range extraProtocolFixtures() {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			if !reader.processPacket(tc.packet, now) {
				t.Fatal("processPacket did not accept protocol detection")
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := reader.entries[key]
			if !ok || entry.App != tc.app || entry.ProtocolID != tc.netifyID || entry.MasterID != tc.netifyID {
				t.Fatalf("dpi.map entry=%#v present=%v; want app=%q Netify ID/master=%d", entry, ok, tc.app, tc.netifyID)
			}
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("protocol mapping=%#v known=%v; want nDPI detector ID %d", info, ok, tc.detectorID)
			}
		})
	}
}

func TestNetifyAdditionalProtocolIDsAndPolicySelectors(t *testing.T) {
	for _, tc := range extraProtocolFixtures() {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.netifyID || uint16(info.MasterID) != tc.netifyID || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("Netify/nDPI mapping=%#v present=%v; want Netify=%d nDPI=%d", info, ok, tc.netifyID, tc.detectorID)
			}
			if got, ok := netifyDetectorByProtocolID[netifyProtocolID(tc.netifyID)]; !ok || uint16(got) != tc.detectorID {
				t.Fatalf("reverse mapping for Netify ID %d = %d present=%v; want %d", tc.netifyID, got, ok, tc.detectorID)
			}
			selector := info.Name
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + selector + "=include")
			if err != nil {
				t.Fatalf("parse include selector %q: %v", selector, err)
			}
			if !policy.Allows(tc.app) {
				t.Fatalf("protocol policy selector %q did not enable %q", selector, tc.app)
			}
			policy, err = parseNetifyProtocolPolicy(selector + "=exclude")
			if err != nil {
				t.Fatalf("parse exclude selector %q: %v", selector, err)
			}
			if policy.Allows(tc.app) {
				t.Fatalf("protocol policy selector %q did not disable %q", selector, tc.app)
			}
		})
	}
}

func TestNativeDPISTOMPServerResponseDirection(t *testing.T) {
	reader := newNativeDPIReader("")
	state := &nativeDPIDetectionFlowState{}
	state.tcpSYNSSeen[0] = true // TCP SYN established the client direction.
	response := extraTCPPacket(61613, 50000, append([]byte("CONNECTED"), make([]byte, 100)...))
	response.src, response.dst = response.dst, response.src
	response.srcPort, response.dstPort = response.dstPort, response.srcPort
	if got := reader.detectTCP(response, time.Unix(1_800_000_301, 0), state); got != "STOMP" {
		t.Fatalf("STOMP server response detected as %q, want STOMP", got)
	}
	wrongDirection := response
	wrongDirection.src, wrongDirection.dst = response.dst, response.src
	wrongDirection.srcPort, wrongDirection.dstPort = response.dstPort, response.srcPort
	if got := reader.detectTCP(wrongDirection, time.Unix(1_800_000_301, 0), state); got == "STOMP" {
		t.Fatal("STOMP server response was accepted in the client direction")
	}
}
