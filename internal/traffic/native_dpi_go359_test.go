package traffic

import (
	"encoding/binary"
	"testing"
)

func go359STUNPacket(messageType uint16, cookie uint32) []byte {
	payload := make([]byte, nativeSTUNHeaderLength)
	binary.BigEndian.PutUint16(payload[:2], messageType)
	binary.BigEndian.PutUint32(payload[4:8], cookie)
	return payload
}

func TestNativeDPIGo359STUNDetectionResult(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		want    int
	}{
		{"recognized modern STUN", go359STUNPacket(0x0001, 0x2112a442), 1},
		{"non-STUN message", go359STUNPacket(0x0005, 0), 0},
		{"invalid message type", go359STUNPacket(0, 0x2112a442), -1},
		{"short packet", []byte{1, 2, 3}, -1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packet := extraUDPPacket(50000, 50002, test.payload)
			if got := nativeSTUNDetectionResult(packet); got != test.want {
				t.Fatalf("STUN result=%d, want %d", got, test.want)
			}
		})
	}
}

func TestNativeDPIGo359DTLSRecord(t *testing.T) {
	valid := make([]byte, 14)
	valid[0], valid[1], valid[2] = 0x16, 0xfe, 0xfd
	binary.BigEndian.PutUint16(valid[11:13], 1)
	if !isNativeDTLSRecord(valid) {
		t.Fatal("valid DTLS record was not recognized")
	}
	invalidLength := append([]byte(nil), valid...)
	binary.BigEndian.PutUint16(invalidLength[11:13], 2)
	if isNativeDTLSRecord(invalidLength) {
		t.Fatal("truncated DTLS record was recognized")
	}
	invalidVersion := append([]byte(nil), valid...)
	invalidVersion[2] = 0xfa
	if isNativeDTLSRecord(invalidVersion) {
		t.Fatal("invalid DTLS version was recognized")
	}
}

func TestNativeDPIGo359RTPResetSemantics(t *testing.T) {
	state := &nativeDPIDetectionFlowState{
		packets:        2,
		rtpStage:       1,
		rtpSequenceSet: [2]bool{true, false},
	}
	packet := extraUDPPacket(50000, 50002, go359STUNPacket(0x0005, 0))
	if got := observeNativeRTP(packet, state); got != "" || state.rtpStage != 1 || state.rtpExcluded {
		t.Fatalf("non-STUN result reset RTP state: app=%q stage=%d excluded=%v", got, state.rtpStage, state.rtpExcluded)
	}

	dtls := make([]byte, 14)
	dtls[0], dtls[1], dtls[2] = 0x16, 0xfe, 0xfd
	binary.BigEndian.PutUint16(dtls[11:13], 1)
	packet.payload = dtls
	if got := observeNativeRTP(packet, state); got != "" || state.rtpStage != 1 || state.rtpExcluded {
		t.Fatalf("DTLS reset RTP state: app=%q stage=%d excluded=%v", got, state.rtpStage, state.rtpExcluded)
	}

	packet.payload = go359STUNPacket(0x0001, 0x2112a442)
	if got := observeNativeRTP(packet, state); got != "" || state.rtpStage != 0 || !state.rtpExcluded {
		t.Fatalf("STUN did not exclude RTP: app=%q stage=%d excluded=%v", got, state.rtpStage, state.rtpExcluded)
	}
}
