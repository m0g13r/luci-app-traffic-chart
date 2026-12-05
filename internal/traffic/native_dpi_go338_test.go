package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func go338RTP(sequence uint16) []byte {
	p := make([]byte, 12)
	p[0], p[1] = 0x80, 0 // RTP v2, static audio payload type 0.
	binary.BigEndian.PutUint16(p[2:4], sequence)
	return p
}

func go338RTCP() []byte {
	// RTCP Sender Report: version 2, packet type 200, length=(1+1)*4 bytes.
	return []byte{0x80, 200, 0, 1, 0, 0, 0, 0}
}

func go338TCPRTPFrame(sequence uint16) []byte {
	p := go338RTP(sequence)
	framed := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(p)))
	copy(framed[2:], p)
	return framed
}

func TestNativeDPIIdentifiesGo338RTPAndRTCP(t *testing.T) {
	now := time.Unix(1_801_200_000, 0)
	t.Run("RTP UDP three packets", func(t *testing.T) {
		reader := newNativeDPIReader("")
		first := extraUDPPacket(50000, 50002, go338RTP(100))
		second := go337Reverse(first)
		second.payload = go338RTP(301)
		third := first
		third.payload = go338RTP(101)
		for i, packet := range []networkPacket{first, second, third} {
			got := reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond))
			if got != (i == 2) {
				t.Fatalf("packet %d classified=%v, want %v", i+1, got, i == 2)
			}
		}
		key := tupleKey("udp", first.src.String(), first.dst.String(), int(first.srcPort), int(first.dstPort))
		entry := reader.entries[key]
		if entry.App != "RTP" || entry.ProtocolID != 87 || entry.MasterID != 87 {
			t.Fatalf("RTP map entry=%#v", entry)
		}
	})

	t.Run("RTCP UDP four packets", func(t *testing.T) {
		reader := newNativeDPIReader("")
		packet := extraUDPPacket(50000, 50002, go338RTCP())
		for i := 0; i < 4; i++ {
			got := reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond))
			if got != (i == 3) {
				t.Fatalf("packet %d classified=%v, want %v", i+1, got, i == 3)
			}
		}
		key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
		entry := reader.entries[key]
		if entry.App != "RTCP" || entry.ProtocolID != 165 || entry.MasterID != 165 {
			t.Fatalf("RTCP map entry=%#v", entry)
		}
	})

	t.Run("RTP over RFC4571 TCP", func(t *testing.T) {
		reader := newNativeDPIReader("")
		first := extraTCPPacket(50000, 50002, go338TCPRTPFrame(77))
		second := go337Reverse(first)
		second.payload = go338TCPRTPFrame(9)
		third := first
		third.payload = go338TCPRTPFrame(78)
		for i, packet := range []networkPacket{first, second, third} {
			got := reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond))
			if got != (i == 2) {
				t.Fatalf("TCP packet %d classified=%v, want %v", i+1, got, i == 2)
			}
		}
	})
}

func TestNativeDPIGo338RTPRejectsInvalidAndExcludedPackets(t *testing.T) {
	t.Run("duplicate sequence in first direction", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{}
		first := extraUDPPacket(50000, 50002, go338RTP(12))
		if got := observeNativeRTP(first, state); got != "" {
			t.Fatalf("first packet app=%q", got)
		}
		second := go337Reverse(first)
		second.payload = go338RTP(80)
		if got := observeNativeRTP(second, state); got != "" {
			t.Fatalf("second packet app=%q", got)
		}
		third := first
		third.payload = go338RTP(12)
		if got := observeNativeRTP(third, state); got != "" || !state.rtpExcluded {
			t.Fatalf("duplicate sequence app=%q excluded=%v", got, state.rtpExcluded)
		}
	})

	t.Run("UDP destination excluded ports", func(t *testing.T) {
		for _, port := range []uint16{53, 5353, 5355, 9600, 30303} {
			state := &nativeDPIDetectionFlowState{}
			packet := extraUDPPacket(50000, port, go338RTP(1))
			if got := observeNativeRTP(packet, state); got != "" || !state.rtpExcluded {
				t.Fatalf("destination port %d app=%q excluded=%v", port, got, state.rtpExcluded)
			}
		}
	})

	t.Run("invalid TCP RFC4571 length", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{}
		packet := extraTCPPacket(50000, 50002, []byte{0, 12, 0x80, 0})
		if got := observeNativeRTP(packet, state); got != "" || !state.rtpExcluded {
			t.Fatalf("invalid frame app=%q excluded=%v", got, state.rtpExcluded)
		}
	})

	t.Run("RTP extension bounds", func(t *testing.T) {
		packet := go338RTP(1)
		packet[0] = 0x90                             // RTP extension bit set.
		binary.BigEndian.PutUint16(packet[10:12], 4) // Claims four 32-bit words, none present.
		if kind, _ := parseNativeRTPOrRTCP(packet); kind != nativeRTPNone {
			t.Fatalf("truncated extension parsed as kind %d", kind)
		}
	})
}

func TestNativeDPIIdentifiesGo338IPPHTTPChild(t *testing.T) {
	now := time.Unix(1_801_200_100, 0)
	request := []byte("POST /ipp/print HTTP/1.1\r\nHost: printer.local\r\nContent-Length: 0\r\n\r\n")
	packet := extraTCPPacket(50000, 80, request)

	t.Run("IPP child mapping", func(t *testing.T) {
		reader := newNativeDPIReader("")
		if !reader.processPacket(packet, now) {
			t.Fatal("IPP request was not classified")
		}
		key := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
		entry := reader.entries[key]
		if entry.App != "IPP" || entry.ProtocolID != 6 || entry.MasterID != 7 {
			t.Fatalf("IPP map entry=%#v", entry)
		}
		if reader.flowStates[nativeDPIDetectionFlowKey(packet)].application != "IPP" {
			t.Fatal("IPP child was not retained as the flow application")
		}
	})

	t.Run("IPP excluded leaves HTTP", func(t *testing.T) {
		reader := newNativeDPIReader("")
		policy, err := parseNetifyProtocolPolicy("IPP=exclude")
		if err != nil {
			t.Fatal(err)
		}
		reader.protocolPolicy = policy
		if !reader.processPacket(packet, now) {
			t.Fatal("HTTP fallback not classified when IPP is excluded")
		}
		key := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
		if got := reader.entries[key].App; got != "HTTP" {
			t.Fatalf("fallback app=%q, want HTTP", got)
		}
	})

	t.Run("HTTP excluded prevents IPP child", func(t *testing.T) {
		reader := newNativeDPIReader("")
		policy, err := parseNetifyProtocolPolicy("ALL=include,HTTP=exclude,IPP=include")
		if err != nil {
			t.Fatal(err)
		}
		reader.protocolPolicy = policy
		if reader.processPacket(packet, now) {
			t.Fatal("IPP child bypassed excluded HTTP master detector")
		}
	})
}

func TestNetifyGo338IPPAndRTPIDsPoliciesAndReverseMap(t *testing.T) {
	cases := []struct {
		app                  string
		id, master, detector uint16
	}{
		{"IPP", 6, 7, 6},
		{"RTP", 87, 87, 87},
		{"RTCP", 165, 165, 165},
	}
	for _, tc := range cases {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.id || uint16(info.MasterID) != tc.master || uint16(info.DetectorID) != tc.detector {
				t.Fatalf("mapping=%#v known=%v, want id/master/detector=%d/%d/%d", info, ok, tc.id, tc.master, tc.detector)
			}
			if detector, exists := netifyDetectorByProtocolID[netifyProtocolID(tc.id)]; !exists || uint16(detector) != tc.detector {
				t.Fatalf("reverse mapping=%d,%v, want %d", detector, exists, tc.detector)
			}
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + info.Name + "=include")
			if err != nil || !policy.Allows(tc.app) {
				t.Fatalf("include policy=%#v err=%v", policy, err)
			}
			policy, err = parseNetifyProtocolPolicy(info.Name + "=exclude")
			if err != nil || policy.Allows(tc.app) {
				t.Fatalf("exclude policy=%#v err=%v", policy, err)
			}
		})
	}
}

func TestNativeDPIIdentifiesGo338RTCPWithCanonicalAddresses(t *testing.T) {
	packet := extraUDPPacket(51000, 51002, go338RTCP())
	packet.src = netip.MustParseAddr("2001:db8::1")
	packet.dst = netip.MustParseAddr("2001:db8::2")
	reader := newNativeDPIReader("")
	now := time.Unix(1_801_200_200, 0)
	for i := 0; i < 4; i++ {
		reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond))
	}
	key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	if got := reader.entries[key].App; got != "RTCP" {
		t.Fatalf("IPv6 RTCP app=%q", got)
	}
}
