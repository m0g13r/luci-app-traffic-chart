package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func go371UDPPacket(srcPort, dstPort uint16, payload []byte) networkPacket {
	return networkPacket{
		src:      netip.MustParseAddr("192.0.2.10"),
		dst:      netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP,
		srcPort:  srcPort,
		dstPort:  dstPort,
		payload:  payload,
	}
}

func go371LagoFastPayload(body []byte) []byte {
	payload := make([]byte, 6+len(body))
	binary.BigEndian.PutUint32(payload[:4], 0x006e5d03)
	binary.BigEndian.PutUint16(payload[4:6], uint16(len(body)))
	copy(payload[6:], body)
	return payload
}

func TestNDPI414LagoFastDissectorSignature(t *testing.T) {
	valid := go371UDPPacket(50000, 50001, go371LagoFastPayload([]byte{1, 2, 3, 4}))
	if !isLagoFastMessage(valid) {
		t.Fatal("valid LagoFast marker and exact encoded length were not recognized")
	}

	wrongMarker := valid
	wrongMarker.payload = append([]byte(nil), valid.payload...)
	wrongMarker.payload[3] ^= 0x01
	if isLagoFastMessage(wrongMarker) {
		t.Fatal("LagoFast accepted a packet with a different four-byte marker")
	}

	wrongLength := valid
	wrongLength.payload = append([]byte(nil), valid.payload...)
	binary.BigEndian.PutUint16(wrongLength.payload[4:6], 3)
	if isLagoFastMessage(wrongLength) {
		t.Fatal("LagoFast accepted an encoded length different from the UDP payload")
	}

	short := valid
	short.payload = []byte{0x00, 0x6e, 0x5d, 0x03, 0, 0}
	if !isLagoFastMessage(short) {
		t.Fatal("zero-length LagoFast data body should match the nDPI six-byte minimum")
	}
	short.payload = short.payload[:5]
	if isLagoFastMessage(short) {
		t.Fatal("LagoFast accepted a packet shorter than its six-byte header")
	}

	tcp := valid
	tcp.protocol = ipProtoTCP
	if isLagoFastMessage(tcp) {
		t.Fatal("LagoFast UDP dissector accepted TCP")
	}
}

func TestNDPI414GearUPBoosterDissectorSignature(t *testing.T) {
	mobile := go371UDPPacket(51000, 9999, []byte{0, 0, 0, 1})
	if !isGearUPBoosterMessage(mobile, &nativeDPIDetectionFlowState{packets: 1}) {
		t.Fatal("valid GearUP mobile packet on the first client-to-server packet was not recognized")
	}

	desktop := go371UDPPacket(51000, 9999, []byte{0, 0, 0, 1, 0x7f, 0, 0, 0})
	if !isGearUPBoosterMessage(desktop, &nativeDPIDetectionFlowState{packets: 1}) {
		t.Fatal("valid GearUP desktop packet was not recognized")
	}

	badCases := []struct {
		name         string
		packet       networkPacket
		state        *nativeDPIDetectionFlowState
		wantExcluded bool
	}{
		{"wrong transport", func() networkPacket { p := mobile; p.protocol = ipProtoTCP; return p }(), &nativeDPIDetectionFlowState{packets: 1}, false},
		{"wrong port", go371UDPPacket(51000, 51001, mobile.payload), &nativeDPIDetectionFlowState{packets: 1}, true},
		{"first packet reversed", go371UDPPacket(9999, 51000, mobile.payload), &nativeDPIDetectionFlowState{packets: 1}, true},
		{"zero mobile identifier", go371UDPPacket(51000, 9999, []byte{0, 0, 0, 0}), &nativeDPIDetectionFlowState{packets: 1}, true},
		{"zero desktop identifier", go371UDPPacket(51000, 9999, []byte{0, 0, 0, 0, 1, 0, 0, 0}), &nativeDPIDetectionFlowState{packets: 1}, true},
		{"desktop reserved byte 5", go371UDPPacket(51000, 9999, []byte{0, 0, 0, 1, 0, 1, 0, 0}), &nativeDPIDetectionFlowState{packets: 1}, true},
		{"desktop reserved byte 6", go371UDPPacket(51000, 9999, []byte{0, 0, 0, 1, 0, 0, 1, 0}), &nativeDPIDetectionFlowState{packets: 1}, true},
		{"desktop reserved byte 7", go371UDPPacket(51000, 9999, []byte{0, 0, 0, 1, 0, 0, 0, 1}), &nativeDPIDetectionFlowState{packets: 1}, true},
		{"unsupported length", go371UDPPacket(51000, 9999, []byte{0, 0, 0, 1, 0, 0}), &nativeDPIDetectionFlowState{packets: 1}, true},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if isGearUPBoosterMessage(tc.packet, tc.state) {
				t.Fatal("invalid GearUP packet was recognized")
			}
			if tc.state != nil && tc.state.gearUPBoosterExcluded != tc.wantExcluded {
				t.Fatalf("excluded=%v, want %v", tc.state.gearUPBoosterExcluded, tc.wantExcluded)
			}
		})
	}

	// The nDPI direction guard is specific to the first payload packet. A
	// server-to-client first packet excludes the detector for the whole flow;
	// a subsequent valid client request must not revive it.
	reversedFirst := &nativeDPIDetectionFlowState{packets: 1}
	response := go371UDPPacket(9999, 51000, mobile.payload)
	if isGearUPBoosterMessage(response, reversedFirst) || !reversedFirst.gearUPBoosterExcluded {
		t.Fatal("reverse-direction first packet did not exclude GearUP for the flow")
	}
	request := go371UDPPacket(51000, 9999, mobile.payload)
	reversedFirst.packets = 2
	if isGearUPBoosterMessage(request, reversedFirst) {
		t.Fatal("GearUP was incorrectly revived after nDPI would have excluded it on the first packet")
	}

	// Once a valid first client packet has classified the flow, a later
	// server-to-client packet is eligible even though it targets an ephemeral
	// port, because the first-packet direction gate has already passed.
	acceptedFirst := &nativeDPIDetectionFlowState{packets: 1}
	if !isGearUPBoosterMessage(mobile, acceptedFirst) {
		t.Fatal("valid first GearUP request was not recognized")
	}
	acceptedFirst.packets = 2
	if !isGearUPBoosterMessage(response, acceptedFirst) {
		t.Fatal("later reverse-direction packet was rejected after valid first-packet detection")
	}
}

func TestNativeDPIClassifiesLagoFastAndGearUPAsNetifyProtocols(t *testing.T) {
	now := time.Unix(1_801_700_371, 0)
	cases := []struct {
		name     string
		app      string
		id       netifyProtocolID
		detector ndpiProtocolID
		packet   networkPacket
	}{
		{
			name: "LagoFast",
			app:  "LagoFast", id: netifyProtoLagoFast, detector: ndpiProtoLagoFast,
			packet: go371UDPPacket(50000, 50001, go371LagoFastPayload([]byte("data"))),
		},
		{
			name: "GearUP",
			app:  "GearUP", id: netifyProtoGearUP, detector: ndpiProtoGearUP,
			packet: go371UDPPacket(50000, 9999, []byte{0, 0, 0, 1}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newNativeDPIReader("")
			if !r.processPacket(tc.packet, now) {
				t.Fatal("valid first packet was not classified")
			}
			if len(r.entries) != 1 {
				t.Fatalf("initial classification wrote %d tuple entries, want the observed direction only: %#v", len(r.entries), r.entries)
			}
			reply := tc.packet
			reply.src, reply.dst = tc.packet.dst, tc.packet.src
			reply.srcPort, reply.dstPort = tc.packet.dstPort, tc.packet.srcPort
			reply.payload = []byte{0x01}
			if !r.processPacket(reply, now.Add(time.Millisecond)) {
				t.Fatal("validated protocol was not retained on the reverse-direction packet")
			}
			if len(r.entries) != 2 {
				t.Fatalf("after observing both directions, flow map has %d entries, want 2: %#v", len(r.entries), r.entries)
			}
			for key, entry := range r.entries {
				if entry.App != tc.app || entry.ProtocolID != uint16(tc.id) || entry.MasterID != uint16(tc.id) {
					t.Fatalf("flow map entry %q = %#v; want app=%q protocol/master=%d", key, entry, tc.app, tc.id)
				}
			}
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || info.DetectorID != tc.detector {
				t.Fatalf("Netify-to-nDPI mapping = %#v, known=%v; want detector %d", info, ok, tc.detector)
			}
		})
	}
}

func TestNativeDPI371ProtocolMetadataAndPolicySelectors(t *testing.T) {
	cases := []struct {
		app      string
		id       netifyProtocolID
		detector ndpiProtocolID
	}{
		{"LagoFast", 434, 444},
		{"GearUP", 435, 445},
	}
	for index, tc := range cases {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			wantApplicationID := uint32(12335 + index)
			wantApplicationTag := "netify.lagofast"
			if tc.app == "GearUP" {
				wantApplicationTag = "netify.gearup"
			}
			if !ok || info.ID != tc.id || info.MasterID != tc.id || info.DetectorID != tc.detector ||
				info.Name != tc.app || info.Master != tc.app || info.ApplicationID != wantApplicationID ||
				info.ApplicationTag != wantApplicationTag || info.ApplicationCategoryID != 12 ||
				info.ProtocolCategoryID != 7 {
				t.Fatalf("Netify protocol metadata = %#v, known=%v; want ID/master=%d detector=%d category=7/games", info, ok, tc.id, tc.detector)
			}
			if reverse, ok := netifyDetectorByProtocolID[tc.id]; !ok || reverse != tc.detector {
				t.Fatalf("reverse mapping for Netify ID %d = %d, known=%v; want nDPI %d", tc.id, reverse, ok, tc.detector)
			}
			if selector, ok := netifyProtocolSelectorID(tc.app); !ok || selector != tc.id {
				t.Fatalf("protocol policy selector %q = %d, known=%v; want %d", tc.app, selector, ok, tc.id)
			}
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + tc.app + "=include")
			if err != nil || !policy.Allows(tc.app) {
				t.Fatalf("explicit protocol include failed: allowed=%v err=%v", policy.Allows(tc.app), err)
			}
			policy, err = parseNetifyProtocolPolicy(tc.app + "=exclude")
			if err != nil || policy.Allows(tc.app) {
				t.Fatalf("protocol exclude failed: allowed=%v err=%v", policy.Allows(tc.app), err)
			}

			// Exercise the real Netify flow-event builder without an external
			// application-signature or category-index file.
			a := NewAggregator(Config{Apps: true})
			packet := go371UDPPacket(50000, 9999, []byte{0, 0, 0, 1})
			key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
			a.L().flows[key] = &flowState{
				app: tc.app, appSrc: "native-dpi",
				nativeDPIProtocolID: uint16(tc.id), nativeDPIMasterProtocolID: uint16(tc.id),
			}
			event := a.buildNetifyFlowEvent(Flow{
				Protocol: "udp", Src: packet.src, Dst: packet.dst, SrcPort: packet.srcPort, DstPort: packet.dstPort,
			}, key, trafficClass{inOriginal: true}, nil, time.Unix(1_801_700_373, 0), time.Unix(1_801_700_371, 0))
			if event.DetectedApplication != wantApplicationID || event.DetectedApplicationName != wantApplicationTag ||
				event.DetectedProtocol != uint16(tc.id) || event.DetectedMasterProtocol != uint16(tc.id) ||
				event.Category == nil || event.Category.Application != 12 || event.Category.Protocol != 7 {
				t.Fatalf("Netify flow event lost protocol/app metadata: %#v", event)
			}
		})
	}

	a := NewAggregator(Config{})
	for _, tc := range []struct {
		app string
		id  uint16
	}{
		{app: "LagoFast", id: uint16(netifyProtoLagoFast)},
		{app: "GearUP", id: uint16(netifyProtoGearUP)},
	} {
		metadata := a.flowCategoryMetadata(tc.app, "", tc.id)
		if metadata.Application != 12 || metadata.Protocol != 7 {
			t.Fatalf("Netify %s category metadata = application=%d protocol=%d, want Games IDs 12/7", tc.app, metadata.Application, metadata.Protocol)
		}
	}
}

func TestNativeDPI371ProtocolPolicyFiltersDetectedUDPFlows(t *testing.T) {
	now := time.Unix(1_801_700_372, 0)
	cases := []struct {
		name      string
		policy    string
		packet    networkPacket
		wantEntry bool
	}{
		{
			name: "include LagoFast by name", policy: "ALL=exclude,LagoFast=include",
			packet: go371UDPPacket(50000, 50001, go371LagoFastPayload([]byte("data"))), wantEntry: true,
		},
		{
			name: "exclude LagoFast by name", policy: "LagoFast=exclude",
			packet: go371UDPPacket(50000, 50001, go371LagoFastPayload([]byte("data"))), wantEntry: false,
		},
		{
			name: "include GearUP by name", policy: "ALL=exclude,GearUP=include",
			packet: go371UDPPacket(50000, 9999, []byte{0, 0, 0, 1}), wantEntry: true,
		},
		{
			name: "exclude GearUP by name", policy: "GearUP=exclude",
			packet: go371UDPPacket(50000, 9999, []byte{0, 0, 0, 1}), wantEntry: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newNativeDPIReaderForCapture(captureConfig{Apps: true, NativeDPIProtocols: tc.policy}, 1)
			r.processPacket(tc.packet, now)
			if got := len(r.entries) > 0; got != tc.wantEntry {
				t.Fatalf("flow-map presence=%v, want %v; entries=%#v", got, tc.wantEntry, r.entries)
			}
		})
	}
}

func TestNDPI414ContentMatchIDsDoNotReceiveInventedNetifyProtocolIDs(t *testing.T) {
	cases := []struct {
		app      string
		detector ndpiProtocolID
	}{
		{"Vivox", ndpiProtoVivox},
		{"DigitalOcean", ndpiProtoDigitalOcean},
		{"RUTUBE", ndpiProtoRUTUBE},
	}
	for _, tc := range cases {
		if info, ok := netifyProtocolForApp(tc.app); ok {
			t.Fatalf("content-match-only protocol %s acquired Netify protocol metadata: %#v", tc.app, info)
		}
		for netifyID, detectorID := range netifyDetectorByProtocolID {
			if detectorID == tc.detector {
				t.Fatalf("nDPI content-match ID %d received fabricated Netify reverse mapping %d", tc.detector, netifyID)
			}
		}
		if _, ok := netifyProtocolInfoByID(uint16(tc.detector)); ok {
			t.Fatalf("nDPI ID %d was incorrectly treated as a Netify protocol ID", tc.detector)
		}
	}
}
