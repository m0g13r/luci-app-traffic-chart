package traffic

import (
	"testing"
	"time"
)

func go360RTP(sequence uint16, payloadType byte) []byte {
	payload := go338RTP(sequence)
	payload[1] = payloadType
	return payload
}

func TestNativeDPIIdentifiesRTPPayloadTypesAndCompletesCallback(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_801_500_000, 0)
	first := extraUDPPacket(50000, 50002, go360RTP(100, 0))
	second := go337Reverse(first)
	second.payload = go360RTP(20, 8)
	third := first
	third.payload = go360RTP(101, 0)
	for i, packet := range []networkPacket{first, second, third} {
		got := reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond))
		if got != (i == 2) {
			t.Fatalf("packet %d classified=%v, want %v", i+1, got, i == 2)
		}
	}

	key := nativeDPIDetectionFlowKey(first)
	state := reader.flowStates[key]
	if state.application != "RTP" || !state.extraPacketsPending || state.detectionComplete {
		t.Fatalf("initial RTP callback state=%#v", state)
	}
	firstDirection := nativeDPITCPDirection(first)
	if !state.rtpPayloadDetected[firstDirection] || state.rtpPayloadType[firstDirection] != 0 ||
		!state.rtpAudioFlow {
		t.Fatalf("first RTP payload metadata=%#v", state)
	}

	extra := second
	extra.payload = go360RTP(21, 8)
	if !reader.processPacket(extra, now.Add(3*time.Millisecond)) {
		t.Fatal("RTP extra packet lost the classified flow")
	}
	secondDirection := nativeDPITCPDirection(extra)
	if !state.rtpPayloadDetected[secondDirection] || state.rtpPayloadType[secondDirection] != 8 ||
		state.extraPacketsPending || !state.detectionComplete || state.rtpExtraPacketsSeen != 1 {
		t.Fatalf("completed RTP callback state=%#v", state)
	}
}

func TestNativeDPIRTPMediaTypeAndEVSMetadata(t *testing.T) {
	payload := append(go360RTP(1, 126), make([]byte, 7)...)
	payload[12] = 0x05
	state := &nativeDPIDetectionFlowState{}
	observeNativeRTPInfo(payload, state, 0)
	if !state.rtpPayloadDetected[0] || state.rtpPayloadType[0] != 126 ||
		!state.rtpAudioFlow || !state.rtpUnknownMediaFlow ||
		!state.rtpEVSSubtypeSet[0] || state.rtpEVSSubtype[0] != 5 {
		t.Fatalf("EVS metadata=%#v", state)
	}

	observeNativeRTPInfo(go360RTP(2, 25), state, 0)
	if state.rtpPayloadType[0] != 126 || state.rtpVideoFlow {
		t.Fatalf("payload type was overwritten after first detection: %#v", state)
	}
}

func TestNativeDPIRTPExtraCallbackUses32PacketLimit(t *testing.T) {
	reader := newNativeDPIReader("")
	state := &nativeDPIDetectionFlowState{
		application:         "RTP",
		rtpStage:            2,
		rtpPayloadDetected:  [2]bool{true, false},
		extraPacketsPending: true,
	}
	packet := extraUDPPacket(50000, 50002, go359STUNPacket(0x0005, 0))
	for i := 0; i < nativeDPIRTPExtraPacketLimit; i++ {
		if !reader.processRTPExtraPacket(packet, state) {
			t.Fatalf("extra packet %d lost RTP application", i+1)
		}
	}
	if state.rtpExtraPacketsSeen != nativeDPIRTPExtraPacketLimit ||
		state.extraPacketsPending || !state.detectionComplete {
		t.Fatalf("RTP callback limit state=%#v", state)
	}
}
