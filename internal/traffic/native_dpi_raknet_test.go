package traffic

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// --- packet builders (layouts from raknet.c / the RakNet protocol) ---------

func rakNetZero(op byte, n int) []byte {
	b := make([]byte, n)
	b[0] = op
	return b
}

func rakNetOpenReply1(mtu uint16, encryption byte) []byte {
	b := rakNetZero(0x06, 28)
	b[25] = encryption
	binary.BigEndian.PutUint16(b[26:], mtu)
	return b
}

func rakNetOpenRequest2(ipv6 bool, mtu uint16) []byte {
	if ipv6 {
		b := rakNetZero(0x07, 46)
		b[17] = 0x06
		binary.BigEndian.PutUint16(b[36:], mtu)
		return b
	}
	b := rakNetZero(0x07, 34)
	b[17] = 0x04
	binary.BigEndian.PutUint16(b[24:], mtu)
	return b
}

func rakNetOpenReply2(ipv6 bool, mtu uint16) []byte {
	if ipv6 {
		b := rakNetZero(0x08, 47)
		b[25] = 0x06
		binary.BigEndian.PutUint16(b[44:], mtu)
		return b
	}
	b := rakNetZero(0x08, 35)
	b[25] = 0x04
	binary.BigEndian.PutUint16(b[32:], mtu)
	return b
}

func rakNetUnconnectedPong(motd int) []byte {
	b := rakNetZero(0x1c, 35+motd)
	binary.BigEndian.PutUint16(b[33:], uint16(motd))
	return b
}

// rakNetFrameSetPacket builds one unreliable frame carrying n payload bytes.
func rakNetFrameSetPacket(op byte, n int) []byte {
	b := rakNetZero(op, 4+3+n)
	b[4] = 0x00 // unreliable, not fragmented
	binary.BigEndian.PutUint16(b[5:], uint16(n*8))
	return b
}

func rakNetAck(op byte, records ...byte) []byte {
	b := []byte{op, 0, byte(len(records))}
	for _, r := range records {
		if r == 0x00 {
			b = append(b, 0x00, 0, 0, 1, 0, 0, 2)
		} else {
			b = append(b, 0x01, 0, 0, 1)
		}
	}
	return b
}

// rakNetFeed runs the detector like the reader does: the payload-packet
// counter is incremented before each call.
func rakNetFeed(state *nativeDPIDetectionFlowState, payloads ...[]byte) (detected bool) {
	for _, p := range payloads {
		state.packets++
		if isRakNetMessage(extraUDPPacket(50000, 19132, p), state) {
			return true
		}
	}
	return false
}

func TestRakNetRegistryMatchesPublishedCatalog(t *testing.T) {
	// Netify catalog: RakNet ID 291, category Games (7); nDPI 4.14: 286.
	info, ok := netifyProtocolForApp("RakNet")
	if !ok {
		t.Fatal("RakNet is not registered")
	}
	if info.ID != 291 || info.MasterID != 291 || info.DetectorID != 286 ||
		info.ProtocolCategoryID != 7 {
		t.Fatalf("RakNet registry = %+v", info)
	}
	if got := netifyDetectorByProtocolID[291]; got != 286 {
		t.Fatalf("reverse mapping 291 -> %d, want 286", got)
	}
	for id, app := range map[netifyProtocolID]string{37: "BitTorrent", 356: "Mumble"} {
		if other, _ := netifyProtocolInfoByID(uint16(id)); other.ID == 291 {
			t.Fatalf("Netify ID 291 collides with %s", app)
		}
	}
}

func TestRakNetImmediateClassifications(t *testing.T) {
	cases := map[string][]byte{
		"frame set 0x84":          rakNetFrameSetPacket(0x84, 5),
		"frame set 0x80":          rakNetFrameSetPacket(0x80, 1),
		"frame set 0x8d":          rakNetFrameSetPacket(0x8d, 20),
		"ack single":              rakNetAck(0xc0, 1),
		"ack range":               rakNetAck(0xc0, 0),
		"nack single":             rakNetAck(0xa0, 1),
		"ack two records":         rakNetAck(0xc0, 1, 0),
		"open request 2 ipv4":     rakNetOpenRequest2(false, 1400),
		"open request 2 ipv4 mtu": rakNetOpenRequest2(false, 1500),
		"unconnected pong":        rakNetUnconnectedPong(10),
	}
	for name, p := range cases {
		state := &nativeDPIDetectionFlowState{}
		// Types that wait for the default three payload packets are fed three
		// times; immediate ones must classify on the first packet.
		immediate := name != "open request 2 ipv4" && name != "open request 2 ipv4 mtu" && name != "unconnected pong"
		if immediate {
			if !rakNetFeed(state, p) {
				t.Errorf("%s: not classified on the first packet", name)
			}
			continue
		}
		if rakNetFeed(state, p) || rakNetFeed(state, p) {
			t.Errorf("%s: classified before the third packet", name)
		}
		if !rakNetFeed(state, p) {
			t.Errorf("%s: not classified on the third packet", name)
		}
	}
}

func TestRakNetPacketCounterRequirements(t *testing.T) {
	cases := []struct {
		name     string
		payload  []byte
		required uint32
	}{
		{"connected ping", rakNetZero(0x00, 8), 6},
		{"unconnected ping 0x01", rakNetZero(0x01, 32), 6},
		{"unconnected ping 0x02", rakNetZero(0x02, 32), 6},
		{"connected pong", rakNetZero(0x03, 16), 6},
		{"open request 1", func() []byte { b := rakNetZero(0x05, 24); b[17] = 10; return b }(), 6},
		{"open reply 1", rakNetOpenReply1(1400, 1), 4},
		{"open reply 2 ipv6", rakNetOpenReply2(true, 1200), 3},
		{"connection request", rakNetZero(0x09, 16), 6},
		{"disconnect", rakNetZero(0x15, 7), 8},
		{"incompatible protocol", func() []byte { b := rakNetZero(0x19, 25); b[17] = 10; return b }(), 3},
		{"game packet", rakNetZero(0xfe, 9), 8},
		{"new incoming connection", rakNetZero(0x13, 50), 3},
		{"connection request accepted", rakNetZero(0x10, 52), 3},
	}
	for _, tc := range cases {
		state := &nativeDPIDetectionFlowState{}
		for i := uint32(1); i < tc.required; i++ {
			if rakNetFeed(state, tc.payload) {
				t.Errorf("%s: classified after only %d packets (need %d)", tc.name, i, tc.required)
				break
			}
			if state.go406IsExcluded(go406ExcludeRakNet) {
				t.Errorf("%s: valid packet excluded the detector", tc.name)
				break
			}
		}
		if !rakNetFeed(state, tc.payload) {
			t.Errorf("%s: not classified at packet %d", tc.name, tc.required)
		}
	}
}

func TestRakNetInvalidPacketsExcludeTheFlow(t *testing.T) {
	invalid := map[string][]byte{
		"short":                       {0x84, 0, 0, 0, 0, 0},
		"six byte disconnect":         rakNetZero(0x15, 6),
		"unknown opcode":              rakNetZero(0x77, 20),
		"connected ping wrong len":    rakNetZero(0x00, 9),
		"unconnected ping wrong len":  rakNetZero(0x01, 33),
		"connected pong wrong len":    rakNetZero(0x03, 15),
		"open request 1 too short":    rakNetZero(0x05, 17),
		"open request 1 bad version":  func() []byte { b := rakNetZero(0x05, 24); b[17] = 11; return b }(),
		"open reply 1 wrong len":      rakNetZero(0x06, 27),
		"open reply 1 bad encryption": rakNetOpenReply1(1400, 2),
		"open reply 1 mtu too big":    rakNetOpenReply1(1501, 0),
		"open request 2 no ip marker": rakNetZero(0x07, 34),
		"open request 2 ipv4 bad len": append(rakNetOpenRequest2(false, 1400), 0),
		"open request 2 ipv6 bad len": rakNetOpenRequest2(true, 1400)[:45],
		"open request 2 mtu too big":  rakNetOpenRequest2(false, 1501),
		"open reply 2 mtu too big":    rakNetOpenReply2(false, 1501),
		"open reply 2 no ip marker":   rakNetZero(0x08, 35),
		"connection request wrong":    rakNetZero(0x09, 17),
		"accepted wrong length":       rakNetZero(0x10, 51),
		"incoming wrong length":       rakNetZero(0x13, 49),
		"incompatible wrong length":   rakNetZero(0x19, 24),
		"incompatible bad version":    func() []byte { b := rakNetZero(0x19, 25); b[17] = 11; return b }(),
		"pong too short":              rakNetZero(0x1c, 34),
		"pong empty motd":             func() []byte { b := rakNetZero(0x1c, 35); return b }(),
		"pong motd length mismatch":   func() []byte { b := rakNetUnconnectedPong(4); return append(b, 0) }(),
		"frame set reserved flags":    func() []byte { b := rakNetFrameSetPacket(0x84, 5); b[4] = 0x01; return b }(),
		"frame set zero size":         func() []byte { b := rakNetFrameSetPacket(0x84, 5); b[5], b[6] = 0, 0; return b }(),
		"frame set overruns":          func() []byte { b := rakNetFrameSetPacket(0x84, 5); return b[:len(b)-1] }(),
		"frame set trailing byte":     func() []byte { b := rakNetFrameSetPacket(0x84, 5); return append(b, 0) }(),
		"ack bad record type":         {0xc0, 0, 1, 0x02, 0, 0, 1},
		"ack zero records":            {0xc0, 0, 0, 0x01, 0, 0, 1},
		"ack count mismatch":          {0xc0, 0, 2, 0x01, 0, 0, 1},
		"ack trailing bytes":          append(rakNetAck(0xc0, 1), 0),
	}
	for name, p := range invalid {
		state := &nativeDPIDetectionFlowState{}
		if rakNetFeed(state, p) {
			t.Errorf("%s: classified", name)
		}
		if !state.go406IsExcluded(go406ExcludeRakNet) {
			t.Errorf("%s: did not exclude the detector", name)
		}
		// Once excluded, even a perfectly valid datagram cannot classify.
		if rakNetFeed(state, rakNetFrameSetPacket(0x84, 5)) {
			t.Errorf("%s: classified after exclusion", name)
		}
	}
}

// A seven-byte datagram is the shortest one nDPI inspects; a six-byte one is
// rejected even for opcodes that carry no other length constraint.
func TestRakNetMinimumLength(t *testing.T) {
	if !rakNetFeed(&nativeDPIDetectionFlowState{packets: 7}, rakNetZero(0x15, 7)) {
		t.Fatal("seven-byte disconnect not classified at the eighth packet")
	}
	state := &nativeDPIDetectionFlowState{packets: 20}
	if rakNetFeed(state, rakNetZero(0x15, 6)) || !state.go406IsExcluded(go406ExcludeRakNet) {
		t.Fatal("six-byte datagram must exclude the detector")
	}
}

func TestRakNetFrameSetFieldWalk(t *testing.T) {
	// reliable (2) +3, sequenced (1) +3, ordered (3) +4, fragmented +10.
	build := func(flags byte, extra int, body int) []byte {
		b := rakNetZero(0x84, 4+3+extra+body)
		b[4] = flags
		binary.BigEndian.PutUint16(b[5:], uint16(body*8))
		return b
	}
	cases := []struct {
		name  string
		flags byte
		extra int
	}{
		{"reliable", 2 << 5, 3},
		{"reliable sequenced", 4 << 5, 6},
		{"sequenced", 1 << 5, 3},
		{"reliable ordered", 3 << 5, 7},
		{"ordered", 7 << 5, 4},
		{"fragmented unreliable", 0x10, 10},
		{"fragmented reliable ordered", 3<<5 | 0x10, 17},
	}
	for _, tc := range cases {
		state := &nativeDPIDetectionFlowState{}
		if !rakNetFeed(state, build(tc.flags, tc.extra, 6)) {
			t.Errorf("%s: frame walk did not cover the datagram", tc.name)
		}
		state = &nativeDPIDetectionFlowState{}
		if rakNetFeed(state, build(tc.flags, tc.extra+1, 6)) {
			t.Errorf("%s: a stray byte was accepted", tc.name)
		}
	}
	// Two frames back to back are walked to the end of the datagram.
	two := rakNetZero(0x84, 4+(3+4)+(3+9))
	binary.BigEndian.PutUint16(two[5:], 4*8)
	two[11] = 0x00
	binary.BigEndian.PutUint16(two[12:], 9*8)
	if !rakNetFeed(&nativeDPIDetectionFlowState{}, two) {
		t.Error("two-frame datagram not classified")
	}
}

func TestRakNetCustomVariant(t *testing.T) {
	custom := func(offset int) []byte {
		b := bytes.Repeat([]byte{0x41}, 1200)
		copy(b[offset:], rakNetMagic)
		return b
	}
	for _, offset := range []int{1, 9, 17, 32} {
		if !rakNetCustomVersion(custom(offset)) {
			t.Errorf("magic at offset %d not recognised", offset)
		}
	}
	if rakNetCustomVersion(custom(1)[:1199]) {
		t.Error("a datagram shorter than 1200 bytes must not be custom")
	}
	if rakNetCustomVersion(custom(40)) {
		t.Error("magic at an unlisted offset recognised")
	}

	// First packet custom, then a packet that would exclude: classified.
	state := &nativeDPIDetectionFlowState{}
	if rakNetFeed(state, custom(9)[:1199]) == true {
		t.Fatal("setup: short packet unexpectedly classified")
	}
	state = &nativeDPIDetectionFlowState{}
	first := custom(9)
	first[0] = 0x77 // unknown opcode but custom flag set => classified at once
	if !rakNetFeed(state, first) {
		t.Fatal("custom first packet with an invalid opcode was not classified as RakNet")
	}
	if state.go406IsExcluded(go406ExcludeRakNet) {
		t.Fatal("custom flow must classify, not exclude")
	}
	// The flag is only taken from the first payload packet.
	state = &nativeDPIDetectionFlowState{}
	rakNetFeed(state, rakNetZero(0x00, 8)) // packet 1: valid, not custom, waits
	late := custom(9)
	late[0] = 0x77
	if rakNetFeed(state, late) {
		t.Fatal("magic on a later packet must not enable the custom variant")
	}
	if !state.go406IsExcluded(go406ExcludeRakNet) {
		t.Fatal("later invalid packet should exclude the detector")
	}
	// Custom flag with a frame set that cannot be walked still classifies.
	state = &nativeDPIDetectionFlowState{}
	bad := custom(9)
	bad[0] = 0x84
	bad[4] = 0x01
	if !rakNetFeed(state, bad) {
		t.Fatal("custom flow with a malformed frame set must classify")
	}
}

func TestRakNetDefersToRTP(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rtp, rtcp    uint8
		wantDetected bool
	}{
		{"no RTP state", 0, 0, true},
		{"RTP stage set", 1, 0, false},
		{"RTCP stage set", 0, 1, false},
	} {
		for kind, p := range map[string][]byte{"frame set": rakNetFrameSetPacket(0x84, 5), "ack": rakNetAck(0xc0, 1)} {
			state := &nativeDPIDetectionFlowState{rtpStage: tc.rtp, rtcpStage: tc.rtcp}
			if got := rakNetFeed(state, p); got != tc.wantDetected {
				t.Errorf("%s/%s: detected=%v want %v", tc.name, kind, got, tc.wantDetected)
			}
			if state.go406IsExcluded(go406ExcludeRakNet) {
				t.Errorf("%s/%s: deferring to RTP must not exclude RakNet", tc.name, kind)
			}
		}
	}
}

func TestRakNetIgnoresTCPAndNilState(t *testing.T) {
	p := rakNetFrameSetPacket(0x84, 5)
	if isRakNetMessage(extraTCPPacket(50000, 19132, p), &nativeDPIDetectionFlowState{packets: 1}) {
		t.Fatal("TCP payload classified as RakNet")
	}
	if isRakNetMessage(extraUDPPacket(50000, 19132, p), nil) {
		t.Fatal("nil state classified")
	}
	if isRakNetMessage(extraUDPPacket(50000, 19132, nil), &nativeDPIDetectionFlowState{packets: 1}) {
		t.Fatal("empty payload classified")
	}
}

func TestRakNetEndToEndThroughReader(t *testing.T) {
	now := time.Unix(1_801_500_000, 0)
	reader := newNativeDPIReader("")
	// Game Packet (0xfe) needs eight payload packets on the flow.
	client := extraUDPPacket(50000, 19132, rakNetZero(0xfe, 12))
	for i := 0; i < 7; i++ {
		reader.processPacket(client, now)
	}
	key := tupleKey("udp", client.src.String(), client.dst.String(), int(client.srcPort), int(client.dstPort))
	if _, ok := reader.entries[key]; ok {
		t.Fatal("classified before the eighth packet")
	}
	reader.processPacket(client, now)
	entry, ok := reader.entries[key]
	if !ok || entry.App != "RakNet" || entry.ProtocolID != 291 || entry.MasterID != 291 {
		t.Fatalf("entry=%+v present=%v, want RakNet 291/291", entry, ok)
	}
}

func TestRakNetFollowsProtocolPolicy(t *testing.T) {
	now := time.Unix(1_801_500_100, 0)
	for _, spec := range []string{"RakNet=exclude", "ALL=exclude", "ALL=exclude,DNS=include"} {
		policy, err := parseNetifyProtocolPolicy(spec)
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		reader := newNativeDPIReader("")
		reader.protocolPolicy = policy
		packet := extraUDPPacket(50000, 19132, rakNetAck(0xc0, 1))
		reader.processPacket(packet, now)
		for _, entry := range reader.entries {
			if entry.App == "RakNet" {
				t.Fatalf("%s still recorded RakNet", spec)
			}
		}
	}
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,RakNet=include")
	if err != nil {
		t.Fatal(err)
	}
	reader := newNativeDPIReader("")
	reader.protocolPolicy = policy
	packet := extraUDPPacket(50000, 19132, rakNetAck(0xc0, 1))
	reader.processPacket(packet, now)
	found := false
	for _, entry := range reader.entries {
		found = found || entry.App == "RakNet"
	}
	if !found {
		t.Fatal("RakNet=include did not enable RakNet")
	}
}

func TestRakNetNeverPanicsOnArbitraryInput(t *testing.T) {
	rng := uint32(0x2545f491)
	next := func() byte {
		rng = rng*1664525 + 1013904223
		return byte(rng >> 24)
	}
	ops := []byte{0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 0x13, 0x15, 0x19, 0x1c,
		0x80, 0x84, 0x8d, 0x8e, 0xa0, 0xc0, 0xfe, 0xff}
	for _, op := range ops {
		for length := 0; length <= 1300; length += 1 + int(next()%7) {
			for round := 0; round < 6; round++ {
				p := make([]byte, length)
				for i := range p {
					p[i] = next()
				}
				if length > 0 {
					p[0] = op
				}
				if round%2 == 0 && length > 17 {
					p[17] = 0x04 + 2*(next()&1)
					if length > 25 {
						p[25] = 0x04 + 2*(next()&1)
					}
				}
				if round == 5 && length >= 1200 {
					copy(p[1+8*int(next()%2):], rakNetMagic)
				}
				state := &nativeDPIDetectionFlowState{packets: uint32(1 + next()%9), rtpStage: next() % 2}
				_ = isRakNetMessage(extraUDPPacket(50000, 19132, p), state)
			}
		}
	}
}
