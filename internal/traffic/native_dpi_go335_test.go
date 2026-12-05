package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go335IEC62056Frame() []byte {
	p := []byte{0x7e, 0xa0, 0x07, 0x03, 0x21, 0x93, 0x5a, 0x00, 0x7e, 0x00, 0x00, 0x7e}
	binary.LittleEndian.PutUint16(p[len(p)-3:len(p)-1], crc16X25(p[1:len(p)-3]))
	return p
}

func go335BACnet() []byte {
	return []byte{0x81, 0x0a, 0x00, 0x04}
}

func go335DNP3() []byte {
	return []byte{0x05, 0x64, 0x05, 0xc0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00}
}

func go335IEC104() []byte {
	return []byte{0x68, 0x04, 0x00, 0x00, 0x00, 0x00}
}

func go335HARTIP() []byte {
	return []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08}
}

func go335FINSTCP() []byte {
	p := make([]byte, 20)
	copy(p, "FINS")
	return p
}

func go335FINSUDP() []byte {
	return []byte{0x80, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
}

func go335ProtocolFixtures() []struct {
	name       string
	packet     networkPacket
	app        string
	netifyID   uint16
	detectorID uint16
} {
	return []struct {
		name       string
		packet     networkPacket
		app        string
		netifyID   uint16
		detectorID uint16
	}{
		{"BACnet BVLC", extraUDPPacket(50000, 47808, go335BACnet()), "BACnet", 318, 334},
		{"DNP3 TCP", extraTCPPacket(50000, 20000, go335DNP3()), "DNP3", 268, 244},
		{"IEC 60870-5-104 TCP", extraTCPPacket(50000, 2404, go335IEC104()), "IEC104", 277, 245},
		{"IEC 62056 TCP", extraTCPPacket(50000, 4059, go335IEC62056Frame()), "IEC62056", 350, 379},
		{"IEC 62056 UDP", extraUDPPacket(50000, 4059, go335IEC62056Frame()), "IEC62056", 350, 379},
		{"FINS TCP", extraTCPPacket(50000, 9600, go335FINSTCP()), "FINS", 344, 362},
		{"FINS UDP", extraUDPPacket(50000, 9600, go335FINSUDP()), "FINS", 344, 362},
		{"HART-IP TCP", extraTCPPacket(50000, 5094, go335HARTIP()), "HART-IP", 347, 72},
		{"HART-IP UDP", extraUDPPacket(50000, 5094, go335HARTIP()), "HART-IP", 347, 72},
	}
}

func TestNativeDPIIdentifiesGo335IndustrialProtocols(t *testing.T) {
	now := time.Unix(1_801_000_100, 0)
	for _, tc := range go335ProtocolFixtures() {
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
				t.Fatalf("protocol mapping=%#v present=%v; want nDPI detector ID %d", info, ok, tc.detectorID)
			}
		})
	}
}

func TestNetifyGo335IndustrialProtocolIDsAndPolicies(t *testing.T) {
	for _, tc := range go335ProtocolFixtures() {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.netifyID || uint16(info.MasterID) != tc.netifyID || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("mapping=%#v known=%v; want Netify=%d nDPI=%d", info, ok, tc.netifyID, tc.detectorID)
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

func TestNativeDPIGo335IndustrialPredicatesRejectMalformedFrames(t *testing.T) {
	validBACnet := go335BACnet()
	badBACnet := append([]byte(nil), validBACnet...)
	badBACnet[3]++
	if isBACnetMessage(extraUDPPacket(1, 47808, badBACnet)) || isBACnetMessage(extraTCPPacket(1, 47808, validBACnet)) {
		t.Fatal("BACnet accepted an invalid BVLC length or non-UDP packet")
	}
	if isDNP3Message(extraTCPPacket(1, 20000, []byte{0x05, 0x64, 0, 0, 0, 0, 0, 0, 0})) {
		t.Fatal("DNP3 accepted a payload shorter than ten bytes")
	}
	if isIEC60870Message(extraTCPPacket(1, 2404, []byte{0x68, 0x04, 0, 0, 0})) ||
		isIEC60870Message(extraTCPPacket(1, 2404, []byte{0x67, 0x04, 0, 0, 0, 0})) {
		t.Fatal("IEC60870 accepted malformed start/length")
	}
	validIEC62056 := go335IEC62056Frame()
	badIEC62056 := append([]byte(nil), validIEC62056...)
	badIEC62056[len(badIEC62056)-3] ^= 0xff
	if !isIEC62056Message(extraUDPPacket(1, 4059, validIEC62056)) || isIEC62056Message(extraUDPPacket(1, 4059, badIEC62056)) {
		t.Fatal("IEC62056 CRC validation mismatch")
	}
	badHART := append([]byte(nil), go335HARTIP()...)
	badHART[0] = 3
	if isHARTIPMessage(extraUDPPacket(1, 5094, badHART)) {
		t.Fatal("HART-IP accepted an unsupported version")
	}
	badHART = append([]byte(nil), go335HARTIP()...)
	badHART[7]++
	if isHARTIPMessage(extraUDPPacket(1, 5094, badHART)) {
		t.Fatal("HART-IP accepted a mismatched message length")
	}
	badFINS := append([]byte(nil), go335FINSUDP()...)
	badFINS[2] = 1
	if isFINSMessage(extraUDPPacket(1, 9600, badFINS)) || isFINSMessage(extraTCPPacket(1, 9600, []byte("FIN"))) {
		t.Fatal("FINS accepted an invalid UDP header or undersized TCP frame")
	}
}

func TestNativeDPIGo335ProtocolChecksumsAndLoosePortMatching(t *testing.T) {
	if got := crc16X25([]byte("123456789")); got != 0x906e {
		t.Fatalf("CRC-16/X-25 test vector = 0x%04x, want 0x906e", got)
	}
	// The nDPI dissectors are signature-based and do not gate these six
	// protocols on fixed service ports; keep the Go implementation equivalent.
	packet := extraTCPPacket(40000, 40001, go335DNP3())
	if !isDNP3Message(packet) {
		t.Fatal("DNP3 signature was unexpectedly tied to port 20000")
	}
	packet = extraUDPPacket(40000, 40001, go335BACnet())
	if !isBACnetMessage(packet) {
		t.Fatal("BACnet signature was unexpectedly tied to port 47808")
	}
}
