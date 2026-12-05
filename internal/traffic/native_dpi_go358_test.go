package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go358EpicGamesPacket(word uint32) []byte {
	payload := make([]byte, 34)
	binary.BigEndian.PutUint32(payload[:4], word)
	return payload
}

func TestNativeDPIGo358EpicGamesHandshakeState(t *testing.T) {
	t.Run("valid opposite-direction confirmation", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{packets: 1}
		first := extraUDPPacket(50000, 50002, go358EpicGamesPacket(0x10203040))
		if observeNativeEpicGames(first, state) || state.epicGamesStage == 0 || state.epicGamesWord != 0x10203040 {
			t.Fatalf("first stage=%d word=%08x", state.epicGamesStage, state.epicGamesWord)
		}
		second := go337Reverse(first)
		second.payload = go358EpicGamesPacket(0x10203048)
		state.packets = 2
		if !observeNativeEpicGames(second, state) || !state.epicGamesMatched || state.epicGamesExcluded {
			t.Fatalf("matched=%v excluded=%v", state.epicGamesMatched, state.epicGamesExcluded)
		}
	})

	t.Run("invalid first packet excludes detector", func(t *testing.T) {
		payload := go358EpicGamesPacket(0x10203048)
		state := &nativeDPIDetectionFlowState{packets: 1}
		if observeNativeEpicGames(extraUDPPacket(50000, 50002, payload), state) || !state.epicGamesExcluded {
			t.Fatalf("excluded=%v", state.epicGamesExcluded)
		}
	})

	t.Run("wrong confirmation excludes detector", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{packets: 1}
		first := extraUDPPacket(50000, 50002, go358EpicGamesPacket(0x10203040))
		observeNativeEpicGames(first, state)
		second := go337Reverse(first)
		second.payload = go358EpicGamesPacket(0x10203049)
		state.packets = 2
		if observeNativeEpicGames(second, state) || !state.epicGamesExcluded {
			t.Fatalf("excluded=%v", state.epicGamesExcluded)
		}
	})
}

func TestNativeDPIGo358EpicGamesDefersRTP(t *testing.T) {
	state := &nativeDPIDetectionFlowState{
		packets:        3,
		rtpStage:       2,
		epicGamesStage: 1,
		rtpSequence:    [2]uint16{10, 20},
		rtpSequenceSet: [2]bool{true, true},
	}
	packet := extraUDPPacket(50000, 50002, go338RTP(30))
	if got := observeNativeRTP(packet, state); got != "" || state.rtpStage != 2 || state.rtpExcluded {
		t.Fatalf("RTP app=%q stage=%d excluded=%v", got, state.rtpStage, state.rtpExcluded)
	}
}

func TestNativeDPIProcessPacketKeepsEpicGamesOutOfRTP(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_801_400_000, 0)
	first := extraUDPPacket(50000, 50002, go358EpicGamesPacket(0x10203040))
	second := go337Reverse(first)
	second.payload = go358EpicGamesPacket(0x10203048)
	for i := 0; i < 2; i++ {
		packet := first
		if i == 1 {
			packet = second
		}
		if reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("EpicGames handshake packet %d emitted a protocol", i+1)
		}
	}

	for i, sequence := range []uint16{40, 41, 42} {
		packet := first
		packet.payload = go338RTP(sequence)
		if reader.processPacket(packet, now.Add(time.Duration(i+2)*time.Millisecond)) {
			t.Fatalf("RTP packet %d emitted a protocol after EpicGames handshake", i+1)
		}
	}
	key := nativeDPIDetectionFlowKey(first)
	if !reader.flowStates[key].epicGamesMatched {
		t.Fatal("EpicGames handshake was not retained")
	}
}

func TestNativeDPIExcludedDefaultSkipsEpicGamesRTPDeferral(t *testing.T) {
	reader := newNativeDPIReader("")
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,RTP=include")
	if err != nil {
		t.Fatal(err)
	}
	reader.protocolPolicy = policy
	packet := extraUDPPacket(50000, 50002, go358EpicGamesPacket(0x10203040))
	reader.processPacket(packet, time.Unix(1_801_400_100, 0))
	state := reader.flowStates[nativeDPIDetectionFlowKey(packet)]
	if state.epicGamesStage != 0 || state.epicGamesMatched {
		t.Fatalf("excluded EpicGames detector changed state: %#v", state)
	}
}
