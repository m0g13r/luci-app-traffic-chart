package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestGo407WorldOfWarcraftAndBlizzardTCP(t *testing.T) {
	wow := extraTCPPacket(50000, 3724, append(append([]byte(nil), blizzardWorldOfWarcraftSignature...), 0x00, 0x01))
	if got := go406Detect(t, wow); got != "WorldOfWarcraft" {
		t.Fatalf("WoW login signature classified as %q", got)
	}

	hearthstone := make([]byte, 12)
	binary.LittleEndian.PutUint32(hearthstone[4:8], uint32(len(hearthstone)-8))
	if got := go406Detect(t, extraTCPPacket(50000, 443, hearthstone)); got != "Blizzard" {
		t.Fatalf("Hearthstone framing classified as %q", got)
	}

	for _, payload := range [][]byte{blizzardOverwatchClientSignature, blizzardOverwatchServerSignature} {
		if got := go406Detect(t, extraTCPPacket(50000, 443, append([]byte(nil), payload...))); got != "Blizzard" {
			t.Fatalf("Overwatch2 signature %q classified as %q", payload, got)
		}
	}
}

func TestGo407BlizzardTCPFlowExclusion(t *testing.T) {
	state := &nativeDPIDetectionFlowState{}
	packet := extraTCPPacket(50000, 3724, []byte("not a Blizzard protocol payload"))
	if got := isBlizzardTCPMessage(packet, state); got != "" || !state.go406IsExcluded(go406ExcludeBlizzard) {
		t.Fatal("non-Blizzard TCP payload was accepted or did not exclude the detector")
	}
	packet.payload = append([]byte(nil), blizzardWorldOfWarcraftSignature...)
	if got := isBlizzardTCPMessage(packet, state); got != "" {
		t.Fatalf("excluded detector later matched %q", got)
	}
	packet.protocol = ipProtoUDP
	if got := isBlizzardTCPMessage(packet, &nativeDPIDetectionFlowState{}); got != "" {
		t.Fatalf("TCP detector accepted UDP payload as %q", got)
	}
}

func TestGo407BlizzardWarcraftRumbleUDP(t *testing.T) {
	client := make([]byte, 18)
	binary.LittleEndian.PutUint32(client[14:18], 1)
	server := make([]byte, 15)
	server[14] = 1
	for name, payload := range map[string][]byte{
		"client sequence":        client,
		"server sequence":        server,
		"client fixed signature": append([]byte(nil), blizzardWarcraftRumbleSignature...),
	} {
		t.Run(name, func(t *testing.T) {
			if got := go406Detect(t, extraUDPPacket(50000, 1119, payload)); got != "Blizzard" {
				t.Fatalf("Warcraft Rumble payload classified as %q", got)
			}
		})
	}

	state := &nativeDPIDetectionFlowState{}
	bad := extraUDPPacket(50000, 1119, []byte("ordinary UDP payload"))
	if got := isBlizzardUDPMessage(bad, state); got != "" || !state.go406IsExcluded(go406ExcludeBlizzard) {
		t.Fatal("non-Blizzard UDP payload was accepted or did not exclude the detector")
	}
	if got := isBlizzardUDPMessage(extraUDPPacket(50000, 1119, client), state); got != "" {
		t.Fatalf("excluded UDP detector later matched %q", got)
	}
}

func TestGo407BlizzardPolicyAliasesShareOneDetector(t *testing.T) {
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,BLIZZARD=include")
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Allows("Blizzard") || !policy.Allows("WorldOfWarcraft") {
		t.Fatal("Blizzard selector should enable the shared nDPI detector for both Netify labels")
	}
	policy, err = parseNetifyProtocolPolicy("ALL=exclude,WORLDOFWARCRAFT=include")
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Allows("Blizzard") || !policy.Allows("WorldOfWarcraft") {
		t.Fatal("WorldOfWarcraft selector should enable the shared nDPI detector for both Netify labels")
	}

	reader := newNativeDPIReader("")
	reader.protocolPolicy = policy
	packet := extraTCPPacket(50000, 3724, append([]byte(nil), blizzardWorldOfWarcraftSignature...))
	reader.processPacket(packet, time.Unix(1, 0))
	key := tupleKey(protocolName(packet.protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	if got := reader.entries[key].App; got != "WorldOfWarcraft" {
		t.Fatalf("enabled policy classified WoW as %q", got)
	}
}

func TestGo409BlizzardTCPHeuristicDoesNotOverrideOpenFlow(t *testing.T) {
	// This valid 8-byte OpenFlow header also satisfies the broad Hearthstone
	// length-field arithmetic. Specific protocol recognition must win first.
	openflow := []byte{0x06, 0x01, 0x00, 0x08, 0, 0, 0, 0}
	if got := go406Detect(t, extraTCPPacket(50000, 6653, openflow)); got != "OpenFlow" {
		t.Fatalf("OpenFlow header was classified as %q", got)
	}
}
