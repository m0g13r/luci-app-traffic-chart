package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestGo416DiscordCallUsesVerifiedNetifyProtocolAndApplicationIDs(t *testing.T) {
	info, ok := netifyProtocolForApp("Discord Call")
	if !ok {
		t.Fatal("Discord Call is missing its verified Netify protocol mapping")
	}
	if info.ID != 448 || info.DetectorID != 489 || info.MasterID != netifyProtoDiscordCall {
		t.Fatalf("Discord Call protocol mapping = %+v, want Netify 448 / nDPI 489", info)
	}
	if info.ApplicationID != 10287 || info.ApplicationTag != "netify.discord" {
		t.Fatalf("Discord Call application mapping = %+v, want Netify Discord app 10287", info)
	}
	if nativeNameOnlyApplications["Discord Call"] {
		t.Fatal("Discord Call still incorrectly requires name-only protocol publication")
	}
	metadata, ok := netifyApplicationMetadataForLabel("Discord")
	if !ok || metadata.ID != 10287 || metadata.Tag != "netify.discord" || metadata.ApplicationCategoryID != 17 {
		t.Fatalf("Discord application metadata = %+v, known=%t", metadata, ok)
	}
	github, ok := netifyApplicationMetadataForLabel("Github")
	if !ok || github.ID != 10002 || github.Tag != "netify.github" || github.ApplicationCategoryID != 27 {
		t.Fatalf("GitHub application metadata = %+v, known=%t", github, ok)
	}
	freeFire, ok := netifyApplicationMetadataForLabel("Free Fire")
	if !ok || freeFire.ID != 12213 || freeFire.Tag != "netify.free-fire" || freeFire.ApplicationCategoryID != 12 {
		t.Fatalf("Free Fire application metadata = %+v, known=%t", freeFire, ok)
	}
	if !nativeNameOnlyApplications["Free Fire"] {
		t.Fatal("Free Fire must remain name-only at the protocol layer until a Netify protocol ID is verified")
	}
}

func TestGo416DiscordHostSNIUsesVerifiedSuffixes(t *testing.T) {
	for _, host := range []string{"discord.gg", "invite.discord.gg", "discord.media", "cdn.discord.media"} {
		if got := nativeTLSApplicationForHost(host); got != "Discord" {
			t.Errorf("nativeTLSApplicationForHost(%q) = %q, want Discord", host, got)
		}
	}
	for _, host := range []string{"github.com", "api.github.com", "github.io", "usercontent.github.com", "githubusercontent.com", "github.dev", "assets.githubassets.com"} {
		if got := nativeTLSApplicationForHost(host); got != "Github" {
			t.Errorf("nativeTLSApplicationForHost(%q) = %q, want Github", host, got)
		}
	}
	if got := nativeTLSApplicationForHost("objects.githubusercontent.com"); got != "GithubActions" {
		t.Fatalf("GitHub Actions host mapping = %q, want GithubActions", got)
	}
	for _, host := range []string{"notdiscord.gg", "discord.gg.attacker.test", "discord.media.example.test", "notgithub.com", "github.com.attacker.test", "githubassets.com.example.test"} {
		if got := nativeTLSApplicationForHost(host); got == "Discord" || got == "Github" {
			t.Errorf("host %q incorrectly matched %s", host, got)
		}
	}
}

func TestGo416FreeFireUDPDetectorUsesPortAndPayloadSignature(t *testing.T) {
	valid := networkPacket{protocol: ipProtoUDP, srcPort: 51000, dstPort: 10011, payload: []byte{0x01, 0x02, 0xa0, 0x00, 0, 0, 0, 0}}
	if !isNativeFreeFireUDP(valid) {
		t.Fatal("valid Free Fire gameplay UDP signature was not detected")
	}
	valid.dstPort = 10015
	valid.payload[2] = 0xa7
	if !isNativeFreeFireUDP(valid) {
		t.Fatal("Free Fire upper gameplay port / alternate marker was not detected")
	}
	for _, invalid := range []networkPacket{
		{protocol: ipProtoUDP, srcPort: 51000, dstPort: 10010, payload: []byte{1, 2, 0xa0, 0, 0, 0, 0, 0}},
		{protocol: ipProtoUDP, srcPort: 51000, dstPort: 10016, payload: []byte{1, 2, 0xa5, 0, 0, 0, 0, 0}},
		{protocol: ipProtoUDP, srcPort: 51000, dstPort: 10011, payload: []byte{1, 2, 0xa1, 0, 0, 0, 0, 0}},
		{protocol: ipProtoUDP, srcPort: 51000, dstPort: 10011, payload: []byte{1, 2, 0xa0}},
		{protocol: ipProtoTCP, srcPort: 51000, dstPort: 10011, payload: []byte{1, 2, 0xa0, 0, 0, 0, 0, 0}},
	} {
		if isNativeFreeFireUDP(invalid) {
			t.Errorf("invalid Free Fire UDP packet was detected: %+v", invalid)
		}
	}
}

func TestGo416FreeFireTCPDetectorMirrorsHandshakeAndMidstreamRules(t *testing.T) {
	client := netip.MustParseAddr("192.0.2.11")
	server := netip.MustParseAddr("198.51.100.11")
	packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 51000, dstPort: 443, payload: []byte("freefiremobile")}

	t.Run("midstream marker", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{}
		if !observeNativeFreeFireTCP(packet, state) {
			t.Fatal("midstream Free Fire marker was not detected")
		}
	})

	t.Run("keepalive marker", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{}
		keepalive := []byte{0xa0, 0, 0, 0, 0, 'v', 'j', '7', '3', 'p'}
		packet.payload = keepalive
		if !observeNativeFreeFireTCP(packet, state) {
			t.Fatal("Free Fire 10-byte TCP keepalive was not detected")
		}
	})

	t.Run("complete handshake validates first client payload before later marker", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{
			tcpSYNSSeen:              [2]bool{true, true},
			tcpHandshakeACK:          time.Unix(1_800_000_500, 0),
			radminClientDirection:    0,
			radminClientDirectionSet: true,
		}
		setup := make([]byte, nativeFreeFireTCPSetupSize)
		if observeNativeFreeFireTCP(networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 51000, dstPort: 443, payload: setup}, state) {
			t.Fatal("TCP setup frame alone should not classify Free Fire")
		}
		if !state.freeFireTCPSetupSeen {
			t.Fatal("valid initial Free Fire TCP setup frame was not remembered")
		}
		if !observeNativeFreeFireTCP(packet, state) {
			t.Fatal("valid Free Fire TCP marker after setup was not detected")
		}
	})

	t.Run("invalid first client packet excludes a flow-start capture", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{
			tcpSYNSSeen:              [2]bool{true, true},
			tcpHandshakeACK:          time.Unix(1_800_000_500, 0),
			radminClientDirection:    0,
			radminClientDirectionSet: true,
		}
		badSetup := make([]byte, nativeFreeFireTCPSetupSize-1)
		if observeNativeFreeFireTCP(networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 51000, dstPort: 443, payload: badSetup}, state) {
			t.Fatal("invalid setup frame was classified")
		}
		if !state.freeFireExcluded {
			t.Fatal("invalid first client payload did not exclude the flow-start detector")
		}
		if observeNativeFreeFireTCP(packet, state) {
			t.Fatal("excluded Free Fire detector accepted a later marker")
		}
	})

	t.Run("retransmitted payload is ignored", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{}
		packet.payload = []byte("ordinary data")
		packet.seq = 77
		if observeNativeFreeFireTCP(packet, state) {
			t.Fatal("ordinary first packet unexpectedly classified as Free Fire")
		}
		for i := 0; i < nativeFreeFireTCPPacketLimit+1; i++ {
			if observeNativeFreeFireTCP(packet, state) {
				t.Fatal("retransmission unexpectedly classified as Free Fire")
			}
		}
		if state.freeFireTCPPayloadPackets != 1 || state.freeFireExcluded {
			t.Fatalf("retransmission handling advanced/excluded detector: packets=%d excluded=%t", state.freeFireTCPPayloadPackets, state.freeFireExcluded)
		}
	})

	t.Run("four payload packets bound the TCP detector", func(t *testing.T) {
		state := &nativeDPIDetectionFlowState{}
		packet.payload = []byte("ordinary data")
		for i := 0; i < nativeFreeFireTCPPacketLimit; i++ {
			packet.seq = uint32(i * len(packet.payload))
			if observeNativeFreeFireTCP(packet, state) {
				t.Fatal("ordinary payload unexpectedly classified as Free Fire")
			}
		}
		if !state.freeFireExcluded {
			t.Fatal("Free Fire TCP detector did not stop after its four-packet window")
		}
	})
}

func TestGo416FreeFireUDPIsDispatchedAndPublishedToReverseFlow(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_801_700_416, 0)
	client := netip.MustParseAddr("192.0.2.41")
	server := netip.MustParseAddr("198.51.100.41")
	reader := newNativeDPIReader(dir)
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52041, dstPort: 10011,
		payload: []byte{0x01, 0x02, 0xa0, 0, 0, 0, 0, 0},
	}
	if !reader.processPacket(packet, now) {
		t.Fatal("Free Fire UDP packet was not dispatched through the native DPI pipeline")
	}
	if err := reader.flush(now, true); err != nil {
		t.Fatalf("publish Free Fire flow: %v", err)
	}

	aggregator := NewAggregator(Config{Apps: true, OutputDir: dir, Interval: time.Second})
	aggregator.loadNativeDPIMapAtEpoch(now.Unix())
	flow := Flow{Protocol: "udp", Src: client, Dst: server, SrcPort: 52041, DstPort: 10011}
	if got, ok := aggregator.lookupFlowNativeDPI(flow, now.Unix()); !ok || got != "Free Fire" {
		t.Fatalf("Free Fire client flow lookup=(%q,%v), want Free Fire", got, ok)
	}
	reverse := Flow{Protocol: "udp", Src: server, Dst: client, SrcPort: 10011, DstPort: 52041}
	if got, ok := aggregator.lookupFlowNativeDPI(reverse, now.Unix()); !ok || got != "Free Fire" {
		t.Fatalf("Free Fire reverse flow lookup=(%q,%v), want Free Fire", got, ok)
	}
}
