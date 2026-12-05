package traffic

import (
	"testing"
	"time"
)

func go357LinePacket(srcPort, dstPort uint16, number byte) networkPacket {
	payload := make([]byte, 11)
	payload[3] = number
	return extraUDPPacket(srcPort, dstPort, payload)
}

func TestNativeDPIIdentifiesGo357LineCall(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_801_300_000, 0)
	packets := []networkPacket{
		go357LinePacket(50000, 50002, 10),
		go337Reverse(go357LinePacket(50000, 50002, 50)),
		go357LinePacket(50000, 50002, 11),
		go337Reverse(go357LinePacket(50000, 50002, 51)),
		go357LinePacket(50000, 50002, 12),
		go337Reverse(go357LinePacket(50000, 50002, 52)),
		go357LinePacket(50000, 50002, 13),
		go337Reverse(go357LinePacket(50000, 50002, 53)),
	}
	for i, packet := range packets {
		got := reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond))
		if got != (i == len(packets)-1) {
			t.Fatalf("packet %d classified=%v, want %v", i+1, got, i == len(packets)-1)
		}
	}
	packet := packets[len(packets)-1]
	key := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	entry := reader.entries[key]
	if entry.App != "LineCall" || entry.ProtocolID != 310 || entry.MasterID != 310 {
		t.Fatalf("LINE Call map entry=%#v", entry)
	}
}

func TestNativeDPIGo357LineCallRTPDeferralAndExclusion(t *testing.T) {
	t.Run("RTP confirmation waits for LINE", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{
			packets:     3,
			rtpStage:    2,
			linePackets: [2]uint8{2, 2},
		}
		packet := extraUDPPacket(50000, 50002, go338RTP(99))
		if got := observeNativeRTP(packet, state); got != "" || state.rtpStage != 2 || state.rtpExcluded {
			t.Fatalf("RTP app=%q stage=%d excluded=%v", got, state.rtpStage, state.rtpExcluded)
		}
	})

	t.Run("equal bases exclude LINE", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{}
		for i := 0; i < 4; i++ {
			packet := go357LinePacket(50000, 50002, byte(10+i))
			if got := observeNativeLineCall(packet, state); got != "" {
				t.Fatalf("forward packet %d app=%q", i+1, got)
			}
		}
		for i := 0; i < 4; i++ {
			packet := go357LinePacket(50002, 50000, byte(10+i))
			if got := observeNativeLineCall(packet, state); got != "" {
				t.Fatalf("reverse packet %d app=%q", i+1, got)
			}
		}
		if !state.lineExcluded {
			t.Fatal("equal directional bases did not exclude LINE Call")
		}
	})
}

func TestNetifyGo357LineCallMapping(t *testing.T) {
	info, ok := netifyProtocolForApp("LineCall")
	if !ok || uint16(info.ID) != 310 || uint16(info.MasterID) != 310 || uint16(info.DetectorID) != 316 ||
		info.Name != "LINE_CALL" || info.Master != "LINE_CALL" {
		t.Fatalf("mapping=%#v known=%v", info, ok)
	}
	if detector, exists := netifyDetectorByProtocolID[netifyProtoLineCall]; !exists || detector != ndpiProtoLineCall {
		t.Fatalf("reverse mapping=%d,%v", detector, exists)
	}
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,LINE_CALL=include")
	if err != nil || !policy.Allows("LineCall") {
		t.Fatalf("include policy=%#v err=%v", policy, err)
	}
	policy, err = parseNetifyProtocolPolicy("LINE_CALL=exclude")
	if err != nil || policy.Allows("LineCall") {
		t.Fatalf("exclude policy=%#v err=%v", policy, err)
	}
}
