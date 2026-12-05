package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go336CAN(version byte) []byte {
	p := make([]byte, 10)
	copy(p, "ISO11898")
	p[8], p[9] = version, 1
	return p
}

func go336KNX(service uint16) []byte {
	p := make([]byte, 10)
	p[0], p[1] = 0x06, 0x10
	binary.BigEndian.PutUint16(p[2:4], service)
	binary.BigEndian.PutUint16(p[4:6], uint16(len(p)))
	return p
}

func go336EtherNetIP() []byte {
	p := make([]byte, 24)
	binary.LittleEndian.PutUint16(p[2:4], 0)
	return p
}

func go336SOMEIP() []byte {
	p := make([]byte, 16)
	binary.BigEndian.PutUint32(p[0:4], 0x00000001)
	binary.BigEndian.PutUint32(p[4:8], 8)
	binary.BigEndian.PutUint32(p[8:12], 0x00000001)
	p[12], p[13], p[14], p[15] = 1, 1, 0, 0
	return p
}

func go336SOMEIPMagicCookie() []byte {
	p := make([]byte, 16)
	binary.BigEndian.PutUint32(p[0:4], 0xffff0000)
	binary.BigEndian.PutUint32(p[4:8], 8)
	binary.BigEndian.PutUint32(p[8:12], 0xdeadbeef)
	p[12], p[13], p[14], p[15] = 1, 1, 1, 0
	return p
}

func go336CIP() []byte {
	p := make([]byte, 12)
	p[0], p[1] = 1, 0
	p[2], p[3] = 0x20, 0x04
	binary.LittleEndian.PutUint16(p[4:6], 6)
	return p
}

func go336PROFINETDCE() []byte {
	p := make([]byte, 80)
	p[0], p[1], p[3], p[4], p[5] = 0x04, 0x00, 0x00, 0x00, 0x00
	binary.BigEndian.PutUint32(p[8:12], 0xdea00000)
	binary.BigEndian.PutUint16(p[12:14], 0x6c97)
	binary.BigEndian.PutUint16(p[14:16], 0x11d1)
	// Connectionless DCE/RPC fragment-length field at bytes 74-75 is zero,
	// making the complete PDU length 80 according to isDCERPCMessage.
	return p
}

func go336ProtocolFixtures() []struct {
	name       string
	packet     networkPacket
	app        string
	netifyID   uint16
	detectorID uint16
	masterID   uint16
} {
	return []struct {
		name       string
		packet     networkPacket
		app        string
		netifyID   uint16
		detectorID uint16
		masterID   uint16
	}{
		{"CAN TCP", extraTCPPacket(50000, 50001, go336CAN(1)), "CAN", 330, 352, 330},
		{"CAN UDP", extraUDPPacket(50000, 50001, go336CAN(1)), "CAN", 330, 352, 330},
		{"CIP UDP", extraUDPPacket(2222, 2222, go336CIP()), "CIP", 339, 393, 339},
		{"KNXnet/IP UDP", extraUDPPacket(50000, 3671, go336KNX(0x0420)), "KNXnet/IP", 384, 410, 384},
		{"KNXnet/IP TCP", extraTCPPacket(50000, 3671, go336KNX(0x0420)), "KNXnet/IP", 384, 410, 384},
		{"EtherNet/IP TCP", extraTCPPacket(50000, 44818, go336EtherNetIP()), "EtherNet/IP", 270, 278, 270},
		{"SOME/IP UDP", extraUDPPacket(50000, 30490, go336SOMEIP()), "SOME/IP", 229, 229, 229},
		{"SOME/IP TCP", extraTCPPacket(50000, 30500, go336SOMEIP()), "SOME/IP", 229, 229, 229},
		{"PROFINET/IO DCE-RPC UDP", extraUDPPacket(34962, 34962, go336PROFINETDCE()), "PROFINET", 362, 371, 127},
	}
}

func TestNativeDPIIdentifiesGo336IndustrialProtocols(t *testing.T) {
	now := time.Unix(1_801_000_200, 0)
	for _, tc := range go336ProtocolFixtures() {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			if !reader.processPacket(tc.packet, now) {
				t.Fatal("processPacket did not accept protocol detection")
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := reader.entries[key]
			if !ok || entry.App != tc.app || entry.ProtocolID != tc.netifyID || entry.MasterID != tc.masterID {
				t.Fatalf("dpi.map entry=%#v present=%v; want app=%q Netify=%d master=%d", entry, ok, tc.app, tc.netifyID, tc.masterID)
			}
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("mapping=%#v known=%v; want detector=%d", info, ok, tc.detectorID)
			}
		})
	}
}

func TestNetifyGo336IndustrialIDsPoliciesAndReverseMap(t *testing.T) {
	for _, tc := range go336ProtocolFixtures() {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.netifyID || uint16(info.MasterID) != tc.masterID || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("mapping=%#v known=%v; want Netify=%d master=%d nDPI=%d", info, ok, tc.netifyID, tc.masterID, tc.detectorID)
			}
			if detector, ok := netifyDetectorByProtocolID[netifyProtocolID(tc.netifyID)]; !ok || uint16(detector) != tc.detectorID {
				t.Fatalf("reverse mapping Netify %d = %d present=%v; want %d", tc.netifyID, detector, ok, tc.detectorID)
			}
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + info.Name + "=include")
			if err != nil || !policy.Allows(tc.app) {
				t.Fatalf("include selector %q: policy=%#v err=%v", info.Name, policy, err)
			}
			policy, err = parseNetifyProtocolPolicy(info.Name + "=exclude")
			if err != nil || policy.Allows(tc.app) {
				t.Fatalf("exclude selector %q: policy=%#v err=%v", info.Name, policy, err)
			}
		})
	}
}

func TestNativeDPIGo336IndustrialPredicatesRejectMalformedFrames(t *testing.T) {
	if matched, malformed := isCANMessage(extraTCPPacket(1, 2, go336CAN(0))); !matched || !malformed {
		t.Fatalf("CAN invalid version result=(%v,%v), want classified with malformed risk", matched, malformed)
	}
	if matched, _ := isCANMessage(extraTCPPacket(1, 2, []byte("ISO1189"))); matched {
		t.Fatal("CAN accepted a short header")
	}
	badKNX := go336KNX(0x041f)
	if isKNXnetIPMessage(extraUDPPacket(1, 3671, badKNX)) {
		t.Fatal("KNXnet/IP accepted an invalid tunneling service code")
	}
	badKNX = go336KNX(0x0420)
	badKNX[5]++
	if isKNXnetIPMessage(extraUDPPacket(1, 3671, badKNX)) {
		t.Fatal("KNXnet/IP accepted a mismatched declared length")
	}
	if isEtherNetIPMessage(extraTCPPacket(1, 44817, go336EtherNetIP())) {
		t.Fatal("EtherNet/IP accepted a non-44818 TCP packet")
	}
	badEIP := go336EtherNetIP()
	badEIP[2] = 1
	if isEtherNetIPMessage(extraTCPPacket(1, 44818, badEIP)) {
		t.Fatal("EtherNet/IP accepted an inconsistent encapsulation length")
	}
	badSOME := go336SOMEIP()
	badSOME[12] = 2
	if isSOMEIPMessage(extraUDPPacket(1, 30490, badSOME)) {
		t.Fatal("SOME/IP accepted an unsupported protocol version")
	}
	badSOME = go336SOMEIP()
	badSOME[14] = 0x7f
	if isSOMEIPMessage(extraUDPPacket(1, 30490, badSOME)) {
		t.Fatal("SOME/IP accepted an unknown message type")
	}
	badCookie := go336SOMEIPMagicCookie()
	badCookie[8] = 0
	if isSOMEIPMessage(extraUDPPacket(1, 30490, badCookie)) {
		t.Fatal("SOME/IP accepted an invalid magic-cookie request ID")
	}
	if isCIPMessage(extraUDPPacket(2222, 2223, go336CIP())) {
		t.Fatal("CIP accepted a packet without both endpoints on UDP/2222")
	}
	if isCIPMessage(extraUDPPacket(2222, 2222, append(go336CIP(), 0))) {
		t.Fatal("CIP accepted trailing bytes outside its item lengths")
	}
	// nDPI's source offset is u_int8_t. This malformed 262-byte item length
	// wraps the offset back to the 12-byte payload length and is accepted by
	// the original C predicate; keep that observable source behavior.
	wrappedCIP := make([]byte, 12)
	wrappedCIP[0], wrappedCIP[1], wrappedCIP[4], wrappedCIP[5] = 1, 0, 0x06, 0x01
	if !isCIPMessage(extraUDPPacket(2222, 2222, wrappedCIP)) {
		t.Fatal("CIP no longer matches nDPI's uint8 item-offset wrap behavior")
	}
	badPN := go336PROFINETDCE()
	badPN[14] ^= 0x01
	if isPROFINETIOMessage(extraUDPPacket(34962, 34962, badPN)) {
		t.Fatal("PROFINET accepted a mismatched DCE/RPC object UUID")
	}
	littleEndianPN := go336PROFINETDCE()
	littleEndianPN[4] = 0x10
	binary.LittleEndian.PutUint32(littleEndianPN[8:12], 0xdea00000)
	binary.LittleEndian.PutUint16(littleEndianPN[12:14], 0x6c97)
	binary.LittleEndian.PutUint16(littleEndianPN[14:16], 0x11d1)
	if !isPROFINETIOMessage(extraUDPPacket(34962, 34962, littleEndianPN)) {
		t.Fatal("PROFINET did not honor little-endian DCE/RPC data representation")
	}
}

func TestNativeDPIGo336PROFINETUsesRPCMaster(t *testing.T) {
	info, ok := netifyProtocolForApp("PROFINET")
	if !ok || info.ID != 362 || info.MasterID != netifyProtoRPC || info.DetectorID != 371 {
		t.Fatalf("PROFINET mapping=%#v known=%v, want app 362/master RPC 127/detector 371", info, ok)
	}
}
