package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func go337Diameter() []byte {
	p := make([]byte, 20)
	p[0], p[4] = 1, 0x80
	// nDPI 4.14's source shifts both the first and second command octets by 8.
	p[9], p[10] = 1, 15 // command code 271 (AC).
	return p
}

func go337DNSCrypt() []byte {
	p := make([]byte, 64)
	copy(p, "r6fnvWj8")
	return p
}

func go337DNSCryptResolverPing() []byte {
	p := make([]byte, 24)
	copy(p[13:], "2\rdnscrypt")
	return p
}

func go337H323TCP() []byte {
	p := make([]byte, 24)
	p[0], p[1], p[4], p[5] = 3, 0, 0x08, 0x03
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	return p
}

func go337H323UDP() []byte {
	p := make([]byte, 24)
	p[4] = 0x06
	binary.BigEndian.PutUint32(p[5:9], 0x0008914a)
	return p
}

func go337Reverse(packet networkPacket) networkPacket {
	packet.src, packet.dst = packet.dst, packet.src
	packet.srcPort, packet.dstPort = packet.dstPort, packet.srcPort
	packet.seq = 2000
	return packet
}

func go337Socks4Request() []byte {
	return []byte{0x04, 0x01, 0x00, 0x50, 192, 0, 2, 1, 0}
}

func go337Socks4Response(code byte) []byte {
	return []byte{0, code, 0, 0, 0, 0, 0, 0}
}

func go337ZMQFlowHello() []byte {
	return []byte{0, 0, 0, 5, 1, 'f', 'l', 'o', 'w'}
}

func go337ProtocolCases() []struct {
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
		{"Diameter TCP", extraTCPPacket(50000, 3868, go337Diameter()), "Diameter", 237, 237},
		{"DNSCrypt TCP encrypted query", extraTCPPacket(50000, 443, go337DNSCrypt()), "DNSCrypt", 269, 208},
		{"DNSCrypt UDP resolver ping", extraUDPPacket(50000, 5443, go337DNSCryptResolverPing()), "DNSCrypt", 269, 208},
		{"H323 TCP H225", extraTCPPacket(50000, 1720, go337H323TCP()), "H323", 158, 158},
		{"H323 UDP RAS", extraUDPPacket(50000, 1719, go337H323UDP()), "H323", 158, 158},
	}
}

func TestNativeDPIIdentifiesGo337PacketProtocols(t *testing.T) {
	now := time.Unix(1_801_100_000, 0)
	for _, tc := range go337ProtocolCases() {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			if !reader.processPacket(tc.packet, now) {
				t.Fatal("processPacket did not accept protocol detection")
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := reader.entries[key]
			if !ok || entry.App != tc.app || entry.ProtocolID != tc.netifyID {
				t.Fatalf("dpi.map entry=%#v present=%v; want app=%q Netify=%d", entry, ok, tc.app, tc.netifyID)
			}
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("mapping=%#v known=%v; want nDPI detector=%d", info, ok, tc.detectorID)
			}
		})
	}
}

func TestNetifyGo337IDsPoliciesAndReverseMap(t *testing.T) {
	for _, tc := range go337ProtocolCases() {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.netifyID || uint16(info.MasterID) != tc.netifyID || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("mapping=%#v known=%v; want Netify/master=%d nDPI=%d", info, ok, tc.netifyID, tc.detectorID)
			}
			if got, exists := netifyDetectorByProtocolID[netifyProtocolID(tc.netifyID)]; !exists || uint16(got) != tc.detectorID {
				t.Fatalf("reverse mapping Netify %d=(%d,%v), want %d", tc.netifyID, got, exists, tc.detectorID)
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

func TestNativeDPIGo337RejectsMalformedPacketSignatures(t *testing.T) {
	badDiameter := go337Diameter()
	badDiameter[4] = 0x88 // nDPI accepts only one of four single-bit flags.
	if isDiameterMessage(extraTCPPacket(1, 3868, badDiameter)) {
		t.Fatal("Diameter accepted combined flags")
	}
	badDiameter = go337Diameter()
	badDiameter[10] = 0
	if isDiameterMessage(extraTCPPacket(1, 3868, badDiameter)) {
		t.Fatal("Diameter accepted an unsupported command code")
	}
	if isH323Message(extraTCPPacket(1, 1720, append(go337H323TCP(), 0))) {
		t.Fatal("H323 accepted a TPKT length mismatch")
	}
	badH323 := go337H323UDP()
	badH323[8] = 0
	if isH323Message(extraUDPPacket(1719, 50000, badH323)) {
		t.Fatal("H323 accepted an invalid RAS OID")
	}
}

func TestNativeDPIGo337DNSCryptFlowWindow(t *testing.T) {
	now := time.Unix(1_801_100_100, 0)
	client := extraTCPPacket(50000, 443, []byte("not-dnscrypt"))
	reader := newNativeDPIReader("")
	if reader.processPacket(client, now) {
		t.Fatal("unrecognized first DNSCrypt candidate was classified")
	}
	reply := go337Reverse(client)
	reply.payload = []byte("ordinary response")
	if reader.processPacket(reply, now.Add(time.Second)) {
		t.Fatal("unrecognized opposite-direction packet was classified")
	}
	key := nativeDPIDetectionFlowKey(client)
	if !reader.flowStates[key].dnscryptExcluded {
		t.Fatal("DNSCrypt was not excluded after one payload packet in each direction")
	}
	late := go337Reverse(client)
	late.payload = go337DNSCrypt()
	if reader.processPacket(late, now.Add(2*time.Second)) {
		t.Fatal("DNSCrypt was detected after nDPI's bidirectional exclusion")
	}

	reader = newNativeDPIReader("")
	for i := 0; i < 7; i++ {
		packet := client
		packet.seq += uint32(i * 20)
		packet.payload = []byte("unmatched payload")
		if reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatal("DNSCrypt candidate classified before timeout pattern")
		}
	}
	state := reader.flowStates[nativeDPIDetectionFlowKey(client)]
	if state.dnscryptExcluded {
		t.Fatal("DNSCrypt excluded before the eighth payload packet")
	}
	packet8 := client
	packet8.seq += 140
	packet8.payload = []byte("unmatched payload")
	if reader.processPacket(packet8, now.Add(8*time.Millisecond)) {
		t.Fatal("eighth unmatched DNSCrypt packet was classified")
	}
	if !state.dnscryptExcluded {
		t.Fatal("DNSCrypt candidate was not excluded at eight payload packets")
	}
}

func TestNativeDPIGo337SOCKS4AndSOCKS5Handshakes(t *testing.T) {
	now := time.Unix(1_801_100_200, 0)
	t.Run("SOCKS4", func(t *testing.T) {
		reader := newNativeDPIReader("")
		request := extraTCPPacket(50000, 1080, go337Socks4Request())
		if reader.processPacket(request, now) {
			t.Fatal("SOCKS4 request alone classified the flow")
		}
		response := go337Reverse(request)
		response.payload = go337Socks4Response(0x5a)
		if !reader.processPacket(response, now.Add(time.Millisecond)) {
			t.Fatal("valid SOCKS4 response did not complete the handshake")
		}
		key := tupleKey("tcp", response.src.String(), response.dst.String(), int(response.srcPort), int(response.dstPort))
		if got := reader.entries[key].App; got != "SOCKS" {
			t.Fatalf("SOCKS4 map app=%q, want SOCKS", got)
		}
	})
	t.Run("SOCKS5", func(t *testing.T) {
		reader := newNativeDPIReader("")
		request := extraTCPPacket(50000, 1080, []byte{0x05, 0x01, 0x00})
		if reader.processPacket(request, now) {
			t.Fatal("SOCKS5 method request alone classified the flow")
		}
		response := go337Reverse(request)
		response.payload = []byte{0x05, 0x00}
		if !reader.processPacket(response, now.Add(time.Millisecond)) {
			t.Fatal("valid SOCKS5 no-auth response did not complete the handshake")
		}
	})
	t.Run("wrong response resets handshake", func(t *testing.T) {
		reader := newNativeDPIReader("")
		request := extraTCPPacket(50000, 1080, go337Socks4Request())
		reader.processPacket(request, now)
		response := go337Reverse(request)
		response.payload = go337Socks4Response(0x58)
		if reader.processPacket(response, now.Add(time.Millisecond)) {
			t.Fatal("invalid SOCKS4 response classified the flow")
		}
		state := reader.flowStates[nativeDPIDetectionFlowKey(request)]
		if state.socks4Stage != 0 {
			t.Fatalf("invalid SOCKS4 response left stage=%d, want reset", state.socks4Stage)
		}
	})
}

func TestNativeDPIGo337ZeroMQTwoPacketSignatures(t *testing.T) {
	now := time.Unix(1_801_100_300, 0)
	tests := []struct {
		name     string
		first    []byte
		response []byte
	}{
		{"flow greeting", go337ZMQFlowHello(), []byte{0, 0}},
		{"01 02 to 01 01", []byte{0x01, 0x02}, []byte{0x01, 0x01}},
		{"signature pair", []byte{0xff, 0, 0, 0, 0, 0, 0, 0, 1, 0x7f}, []byte{1, 2}},
		{"signature repeat", []byte{0xff, 0, 0, 0, 0, 0, 0, 0, 1, 0x7f}, []byte{0xff, 0, 0, 0, 0, 0, 0, 0, 1, 0x7f}},
		{"flow property repeat", []byte{1, '(', 'f', 'l', 'o', 'w', 0, 0, 0, 0}, []byte{1, '(', 'f', 'l', 'o', 'w', 0, 0, 0, 0}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			first := extraTCPPacket(50000, 5555, tc.first)
			if reader.processPacket(first, now) {
				t.Fatal("first ZeroMQ signature packet classified the flow")
			}
			second := go337Reverse(first)
			second.payload = tc.response
			if !reader.processPacket(second, now.Add(time.Millisecond)) {
				t.Fatal("matching ZeroMQ response packet did not classify the flow")
			}
			key := tupleKey("tcp", second.src.String(), second.dst.String(), int(second.srcPort), int(second.dstPort))
			if got := reader.entries[key].App; got != "ZMQ" {
				t.Fatalf("ZeroMQ map app=%q, want ZMQ", got)
			}
		})
	}
}

func TestNativeDPIGo337SOCKSHandshakeStopsAtTenPackets(t *testing.T) {
	now := time.Unix(1_801_100_400, 0)
	reader := newNativeDPIReader("")
	request := extraTCPPacket(50000, 1080, go337Socks4Request())
	if reader.processPacket(request, now) {
		t.Fatal("SOCKS4 request alone classified the flow")
	}
	for i := 0; i < 9; i++ {
		packet := request
		packet.seq += uint32((i + 1) * 20)
		packet.payload = []byte("unrelated TCP payload")
		reader.processPacket(packet, now.Add(time.Duration(i+1)*time.Millisecond))
	}
	response := go337Reverse(request)
	response.payload = go337Socks4Response(0x5a)
	if reader.processPacket(response, now.Add(20*time.Millisecond)) {
		t.Fatal("SOCKS handshake classified after nDPI's ten-packet exclusion")
	}
}

func TestNativeDPIGo337FlowStateIsBounded(t *testing.T) {
	state := &nativeDPIDetectionFlowState{}
	packet := networkPacket{protocol: ipProtoTCP, src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("192.0.2.2"), payload: go337ZMQFlowHello()}
	if observeZMQMessage(packet, state) {
		t.Fatal("single ZeroMQ packet should only seed state")
	}
	if state.zmqPreviousPacketLength != 9 {
		t.Fatalf("stored ZeroMQ prefix length=%d, want 9", state.zmqPreviousPacketLength)
	}
	state.packets = 11
	if observeZMQMessage(packet, state) {
		t.Fatal("ZeroMQ detector exceeded nDPI's 10-packet window")
	}
}
