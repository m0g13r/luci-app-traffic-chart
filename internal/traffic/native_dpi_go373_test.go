package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func go373UDPPacket(srcPort, dstPort uint16, payload []byte) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr("192.168.1.20"), dst: netip.MustParseAddr("192.168.1.1"),
		protocol: ipProtoUDP, srcPort: srcPort, dstPort: dstPort, payload: payload,
	}
}

func go373TCPPacket(srcPort, dstPort uint16, seq uint32, payload []byte) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: srcPort, dstPort: dstPort, seq: seq, payload: payload,
	}
}

func go373DingTalkPayload() []byte {
	p := make([]byte, 91)
	p[0] = 0x10
	binary.BigEndian.PutUint32(p[2:6], 0x87800100)
	binary.BigEndian.PutUint32(p[6:10], 0x01000200)
	binary.BigEndian.PutUint32(p[10:14], 0x02646b03)
	binary.BigEndian.PutUint16(p[14:16], 0x0020)
	return p
}

func go373Paltalk20Payload() []byte {
	p := make([]byte, 20)
	binary.BigEndian.PutUint32(p[8:12], 0x00020001)
	binary.BigEndian.PutUint32(p[16:20], 0x5afdffff)
	return p
}

func go373Paltalk22Payload() []byte {
	p := make([]byte, 22)
	binary.BigEndian.PutUint32(p[2:6], 0x24c2e80b)
	binary.BigEndian.PutUint32(p[17:21], 0x5b732b00)
	return p
}

func TestNDPI414SonosDissectorSignatureAndExclusion(t *testing.T) {
	cases := []struct {
		name   string
		packet networkPacket
		want   bool
	}{
		{"48 byte query uses either port direction", go373UDPPacket(12301, 49000, make([]byte, 48)), true},
		{"48 byte query accepts destination port", go373UDPPacket(49000, 12301, make([]byte, 48)), true},
		{"7080 short datagram", go373UDPPacket(49000, 7080, make([]byte, 199)), true},
		{"7080 200 byte boundary", go373UDPPacket(49000, 7080, make([]byte, 200)), false},
		{"7080 1000 byte boundary", go373UDPPacket(49000, 7080, make([]byte, 1000)), false},
		{"7080 1001 byte response", go373UDPPacket(49000, 7080, make([]byte, 1001)), true},
		{"7080 1099 byte response", go373UDPPacket(49000, 7080, make([]byte, 1099)), true},
		{"7080 1100 byte boundary", go373UDPPacket(49000, 7080, make([]byte, 1100)), false},
		{"48 bytes without 12301 do not use 7080 fallback", go373UDPPacket(49000, 7080, make([]byte, 48)), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := &nativeDPIDetectionFlowState{}
			if got := isSonosMessage(tc.packet, state); got != tc.want {
				t.Fatalf("Sonos match=%v, want %v", got, tc.want)
			}
			if !state.sonosExcluded {
				t.Fatal("Sonos detector was not excluded after its first eligible packet")
			}
			if isSonosMessage(tc.packet, state) {
				t.Fatal("excluded Sonos detector matched a subsequent packet")
			}
		})
	}

	broadcast := go373UDPPacket(49000, 12301, make([]byte, 48))
	broadcast.dst = netip.MustParseAddr("255.255.255.255")
	if !isSonosMessage(broadcast, &nativeDPIDetectionFlowState{}) {
		t.Fatal("Sonos rejected limited broadcast although it is not a public IPv4 destination")
	}

	public := go373UDPPacket(49000, 12301, make([]byte, 48))
	public.dst = netip.MustParseAddr("8.8.8.8")
	state := &nativeDPIDetectionFlowState{}
	if isSonosMessage(public, state) || !state.sonosExcluded {
		t.Fatal("Sonos did not reject a public IPv4 destination and permanently exclude the detector")
	}
	multicast := go373UDPPacket(49000, 12301, make([]byte, 48))
	multicast.dst = netip.MustParseAddr("239.1.2.3")
	if isSonosMessage(multicast, &nativeDPIDetectionFlowState{}) {
		t.Fatal("Sonos accepted an IPv4 multicast destination")
	}
	ipv6 := go373UDPPacket(49000, 12301, make([]byte, 48))
	ipv6.dst = netip.MustParseAddr("fd00::1")
	if isSonosMessage(ipv6, &nativeDPIDetectionFlowState{}) {
		t.Fatal("IPv4-only Sonos dissector accepted IPv6")
	}
}

func TestNDPI414DingTalkDissectorSignature(t *testing.T) {
	packet := go373TCPPacket(50000, 443, 100, go373DingTalkPayload())
	if !isDingTalkMessage(packet, &nativeDPIDetectionFlowState{}) {
		t.Fatal("valid DingTalk TCP signature was not recognized")
	}
	for _, mutate := range []struct {
		name string
		fn   func([]byte)
	}{
		{"marker", func(p []byte) { p[0] ^= 1 }},
		{"field one", func(p []byte) { p[2] ^= 1 }},
		{"field two", func(p []byte) { p[6] ^= 1 }},
		{"field three", func(p []byte) { p[10] ^= 1 }},
		{"field four", func(p []byte) { p[14] ^= 1 }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			p := go373DingTalkPayload()
			mutate.fn(p)
			state := &nativeDPIDetectionFlowState{}
			if isDingTalkMessage(go373TCPPacket(50000, 443, 100, p), state) || !state.dingTalkExcluded {
				t.Fatal("invalid DingTalk signature was accepted or not excluded")
			}
			if isDingTalkMessage(packet, state) {
				t.Fatal("DingTalk detector ignored its flow-scoped exclusion")
			}
		})
	}
	short := go373DingTalkPayload()[:90]
	if isDingTalkMessage(go373TCPPacket(50000, 443, 100, short), &nativeDPIDetectionFlowState{}) {
		t.Fatal("DingTalk accepted a 90-byte payload; nDPI requires greater than 90")
	}
	udp := packet
	udp.protocol = ipProtoUDP
	if isDingTalkMessage(udp, &nativeDPIDetectionFlowState{}) {
		t.Fatal("DingTalk TCP dissector accepted UDP")
	}
}

func TestNDPI414PaltalkDissectorSignatures(t *testing.T) {
	for name, payload := range map[string][]byte{"20-byte form": go373Paltalk20Payload(), "22-byte form": go373Paltalk22Payload()} {
		t.Run(name, func(t *testing.T) {
			if !isPaltalkMessage(go373TCPPacket(50000, 443, 10, payload), &nativeDPIDetectionFlowState{}) {
				t.Fatal("valid Paltalk TCP signature was not recognized")
			}
		})
	}
	bad := go373Paltalk20Payload()
	bad[8] ^= 1
	state := &nativeDPIDetectionFlowState{}
	if isPaltalkMessage(go373TCPPacket(50000, 443, 10, bad), state) || !state.paltalkExcluded {
		t.Fatal("invalid Paltalk signature was accepted or not excluded")
	}
	if isPaltalkMessage(go373TCPPacket(50000, 443, 10, go373Paltalk20Payload()), state) {
		t.Fatal("Paltalk detector ignored its flow-scoped exclusion")
	}
	wrongLength := append(go373Paltalk20Payload(), 0)
	if isPaltalkMessage(go373TCPPacket(50000, 443, 10, wrongLength), &nativeDPIDetectionFlowState{}) {
		t.Fatal("Paltalk accepted a non-exact payload length")
	}
	udp := go373TCPPacket(50000, 443, 10, go373Paltalk20Payload())
	udp.protocol = ipProtoUDP
	if isPaltalkMessage(udp, &nativeDPIDetectionFlowState{}) {
		t.Fatal("Paltalk TCP dissector accepted UDP")
	}
}

func TestNDPI414TCPRetransmissionFilterIsBoundedAndDirectional(t *testing.T) {
	packet := go373TCPPacket(50000, 443, 100, []byte("paltalk-signature-payload"))
	state := &nativeDPIDetectionFlowState{}
	if nativeDPITCPPayloadIsRetransmission(packet, state) {
		t.Fatal("first TCP payload was incorrectly treated as a retransmission")
	}
	if !nativeDPITCPPayloadIsRetransmission(packet, state) {
		t.Fatal("identical sequence/payload segment was not suppressed")
	}
	changed := packet
	changed.payload = []byte("different-payload-with-same-sequence")
	if nativeDPITCPPayloadIsRetransmission(changed, state) {
		t.Fatal("different payload at the same sequence number was treated as identical")
	}
	reverse := packet
	reverse.src, reverse.dst = packet.dst, packet.src
	reverse.srcPort, reverse.dstPort = packet.dstPort, packet.srcPort
	if nativeDPITCPPayloadIsRetransmission(reverse, state) {
		t.Fatal("first segment in the opposite direction was treated as retransmission")
	}
	if nativeDPITCPPayloadIsRetransmission(packet, nil) {
		t.Fatal("nil flow state should disable retransmission tracking")
	}
}

func TestNDPI414MikroTikMNDPBroadcastSignature(t *testing.T) {
	valid := go373UDPPacket(50000, 5678, make([]byte, 8))
	valid.dst = netip.MustParseAddr("255.255.255.255")
	if !isMikroTikMNDPMessage(valid, &nativeDPIDetectionFlowState{}) {
		t.Fatal("valid IPv4 broadcast MNDP frame was not recognized")
	}
	v6 := valid
	v6.dst = netip.MustParseAddr("ff02::1")
	if !isMikroTikMNDPMessage(v6, &nativeDPIDetectionFlowState{}) {
		t.Fatal("valid IPv6 ff02:: MNDP frame was not recognized")
	}
	short := valid
	short.payload = make([]byte, 7)
	state := &nativeDPIDetectionFlowState{}
	if isMikroTikMNDPMessage(short, state) || !state.mikroTikExcluded {
		t.Fatal("short MNDP frame was accepted or not excluded")
	}
	nonBroadcast := valid
	nonBroadcast.dst = netip.MustParseAddr("192.168.1.255")
	state = &nativeDPIDetectionFlowState{}
	if isMikroTikMNDPMessage(nonBroadcast, state) || !state.mikroTikExcluded {
		t.Fatal("non-broadcast MNDP destination was accepted or not excluded")
	}
	wrongPort := valid
	wrongPort.dstPort = 5679
	state = &nativeDPIDetectionFlowState{}
	if isMikroTikMNDPMessage(wrongPort, state) || state.mikroTikExcluded {
		t.Fatal("broadcast packet on a different port should not match or exclude MNDP")
	}
	tcp := valid
	tcp.protocol = ipProtoTCP
	if isMikroTikMNDPMessage(tcp, &nativeDPIDetectionFlowState{}) {
		t.Fatal("MNDP UDP dissector accepted TCP")
	}
}

func TestNativeDPIClassifiesGo373DissectorsWithNetifyMappings(t *testing.T) {
	now := time.Unix(1_801_700_373, 0)
	cases := []struct {
		name     string
		id       netifyProtocolID
		detector ndpiProtocolID
		packet   networkPacket
	}{
		{"Sonos", netifyProtoSonos, ndpiProtoSonos, go373UDPPacket(12301, 49000, make([]byte, 48))},
		{"MNDP", netifyProtoMNDP, ndpiProtoMikroTik, func() networkPacket {
			p := go373UDPPacket(50000, 5678, make([]byte, 8))
			p.dst = netip.MustParseAddr("255.255.255.255")
			return p
		}()},
		{"DingTalk", netifyProtoDingTalk, ndpiProtoDingTalk, go373TCPPacket(50000, 443, 100, go373DingTalkPayload())},
		{"Paltalk", netifyProtoPaltalk, ndpiProtoPaltalk, go373TCPPacket(50000, 443, 200, go373Paltalk20Payload())},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newNativeDPIReader("")
			if !r.processPacket(tc.packet, now) {
				t.Fatal("valid first packet was not classified")
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := r.entries[key]
			if !ok || entry.App != tc.name || entry.ProtocolID != uint16(tc.id) || entry.MasterID != uint16(tc.id) {
				t.Fatalf("dpi.map entry=%#v present=%v; want app=%q Netify ID/master=%d", entry, ok, tc.name, tc.id)
			}
			info, ok := netifyProtocolForApp(tc.name)
			if !ok || info.DetectorID != tc.detector || info.ID != tc.id || info.MasterID != tc.id {
				t.Fatalf("nDPI/Netify mapping=%#v known=%v; want Netify=%d nDPI=%d", info, ok, tc.id, tc.detector)
			}
			reply := tc.packet
			reply.src, reply.dst = tc.packet.dst, tc.packet.src
			reply.srcPort, reply.dstPort = tc.packet.dstPort, tc.packet.srcPort
			reply.payload = []byte{1, 2, 3, 4, 5, 6, 7, 8}
			if !r.processPacket(reply, now.Add(time.Millisecond)) {
				t.Fatal("validated protocol was not retained on the reverse-direction packet")
			}
			if len(r.entries) != 2 {
				t.Fatalf("after observing both directions, dpi.map contains %d entries; want 2", len(r.entries))
			}
			for key, entry := range r.entries {
				if entry.App != tc.name || entry.ProtocolID != uint16(tc.id) || entry.MasterID != uint16(tc.id) {
					t.Fatalf("flow map entry %q = %#v; want %s/%d", key, entry, tc.name, tc.id)
				}
			}
		})
	}
}

func TestNetifyGo373ProtocolMetadataAndPolicySelectors(t *testing.T) {
	cases := []struct {
		app      string
		id       netifyProtocolID
		detector ndpiProtocolID
		appID    uint32
		tag      string
		appCat   uint32
		protoCat uint32
	}{
		{"Sonos", 426, 430, 10364, "netify.sonos", 33, 9},
		{"DingTalk", 427, 431, 12112, "netify.dingtalk", 5, 24},
		{"Paltalk", 428, 432, 12113, "netify.paltalk", 17, 24},
		{"MNDP", 429, 437, 0, "", 0, 14},
	}
	for _, tc := range cases {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || info.ID != tc.id || info.MasterID != tc.id || info.DetectorID != tc.detector || info.ApplicationID != tc.appID || info.ApplicationTag != tc.tag || info.ApplicationCategoryID != tc.appCat || info.ProtocolCategoryID != tc.protoCat {
				t.Fatalf("Netify metadata=%#v known=%v; want %#v", info, ok, tc)
			}
			if reverse, ok := netifyDetectorByProtocolID[tc.id]; !ok || reverse != tc.detector {
				t.Fatalf("reverse mapping for %d = %d, known=%v; want %d", tc.id, reverse, ok, tc.detector)
			}
			if selector, ok := netifyProtocolSelectorID(info.Name); !ok || selector != tc.id {
				t.Fatalf("selector %q = %d known=%v; want %d", info.Name, selector, ok, tc.id)
			}
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + info.Name + "=include")
			if err != nil || !policy.Allows(tc.app) {
				t.Fatalf("include policy did not allow %s: allowed=%v err=%v", tc.app, policy.Allows(tc.app), err)
			}
			policy, err = parseNetifyProtocolPolicy(info.Name + "=exclude")
			if err != nil || policy.Allows(tc.app) {
				t.Fatalf("exclude policy did not block %s: allowed=%v err=%v", tc.app, policy.Allows(tc.app), err)
			}
		})
	}
}

func TestNativeDPI373FlowEventCarriesApplicationAndProtocolCategories(t *testing.T) {
	cases := []struct {
		app           string
		application   uint32
		protocol      uint16
		appCategory   uint32
		protoCategory uint32
	}{
		{"Sonos", 10364, 426, 33, 9},
		{"DingTalk", 12112, 427, 5, 24},
		{"Paltalk", 12113, 428, 17, 24},
		{"MNDP", 0, 429, 0, 14},
	}
	for _, tc := range cases {
		t.Run(tc.app, func(t *testing.T) {
			a := NewAggregator(Config{Apps: true})
			packet := go373UDPPacket(50000, 50001, []byte{1})
			key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
			a.L().flows[key] = &flowState{app: tc.app, appSrc: "native-dpi", nativeDPIProtocolID: tc.protocol, nativeDPIMasterProtocolID: tc.protocol}
			event := a.buildNetifyFlowEvent(Flow{Protocol: "udp", Src: packet.src, Dst: packet.dst, SrcPort: packet.srcPort, DstPort: packet.dstPort}, key, trafficClass{inOriginal: true}, nil, time.Unix(1_801_700_374, 0), time.Unix(1_801_700_373, 0))
			if event.DetectedApplication != tc.application || event.DetectedProtocol != tc.protocol || event.DetectedMasterProtocol != tc.protocol || event.Category == nil || event.Category.Application != tc.appCategory || event.Category.Protocol != tc.protoCategory {
				t.Fatalf("Netify event lost app/protocol/category metadata: %#v", event)
			}
		})
	}
}

func TestNativeDPI373ProtocolPolicyFiltersNewUDPAndTCPDetectors(t *testing.T) {
	cases := []struct {
		name   string
		app    string
		policy string
		packet networkPacket
		want   bool
	}{
		{"Sonos included", "Sonos", "ALL=exclude,SONOS=include", go373UDPPacket(12301, 49000, make([]byte, 48)), true},
		{"Sonos excluded", "Sonos", "SONOS=exclude", go373UDPPacket(12301, 49000, make([]byte, 48)), false},
		{"MNDP included", "MNDP", "ALL=exclude,MNDP=include", func() networkPacket {
			p := go373UDPPacket(50000, 5678, make([]byte, 8))
			p.dst = netip.MustParseAddr("255.255.255.255")
			return p
		}(), true},
		{"MNDP excluded", "MNDP", "MNDP=exclude", func() networkPacket {
			p := go373UDPPacket(50000, 5678, make([]byte, 8))
			p.dst = netip.MustParseAddr("255.255.255.255")
			return p
		}(), false},
		{"DingTalk included", "DingTalk", "ALL=exclude,DINGTALK=include", go373TCPPacket(50000, 443, 10, go373DingTalkPayload()), true},
		{"DingTalk excluded", "DingTalk", "DINGTALK=exclude", go373TCPPacket(50000, 443, 10, go373DingTalkPayload()), false},
		{"Paltalk included", "Paltalk", "ALL=exclude,PALTALK=include", go373TCPPacket(50000, 443, 10, go373Paltalk20Payload()), true},
		{"Paltalk excluded", "Paltalk", "PALTALK=exclude", go373TCPPacket(50000, 443, 10, go373Paltalk20Payload()), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := parseNetifyProtocolPolicy(tc.policy)
			if err != nil {
				t.Fatal(err)
			}
			r := newNativeDPIReader("")
			r.protocolPolicy = policy
			if got := r.processPacket(tc.packet, time.Unix(1_801_700_375, 0)); got != tc.want {
				t.Fatalf("processPacket=%v, want %v under policy %q", got, tc.want, tc.policy)
			}
		})
	}
}
