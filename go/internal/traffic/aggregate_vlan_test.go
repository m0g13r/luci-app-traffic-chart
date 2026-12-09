package traffic

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestVLANAmbiguityDoesNotResetConntrackBaseline(t *testing.T) {
	out := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	cfg := Config{
		OutputDir:   out,
		Interval:    time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800 zone=1")
	if err != nil {
		t.Fatal(err)
	}

	tracker := &nativeVLANTracker{
		captureGeneration: "audit",
		sequence:          1,
		flows:             make(map[nativeVLANFlowKey]*nativeVLANFlowState),
	}
	tuple := nativeVLANFlowKey{protocol: ipProtoTCP, src: flow.Src, dst: flow.Dst, srcPort: flow.SrcPort, dstPort: flow.DstPort}
	tracker.flows[tuple] = &nativeVLANFlowState{vlanID: 37, expires: now.Add(nativeVLANMapTTL)}
	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, nil, tracker, nil)
	a.SetCaptureMetadataStore(store)

	poll := func(at time.Time) {
		a.PollWithWiFiAtEpoch([]Flow{flow}, nil, false, at, at.Unix())
	}
	poll(now) // warm baseline
	flow.Bytes[0] += 100
	flow.Bytes[1] += 100
	flow.Packets[0]++
	flow.Packets[1]++
	poll(now.Add(time.Second))

	gotAfterTraffic := a.apps["HTTPS"].InBytes + a.apps["HTTPS"].OutBytes
	if gotAfterTraffic != 200 {
		t.Fatalf("initial byte delta=%d, want 200", gotAfterTraffic)
	}

	// A second conntrack zone can legitimately carry the same five-tuple on
	// another VLAN. The capture tracker cannot disambiguate by conntrack zone,
	// so it withdraws the VLAN join. The first conntrack flow is still active.
	withVLAN := flow
	withVLAN.VLANID, withVLAN.HasVLANID = 37, true
	withoutVLAN := flow
	withoutVLAN.VLANID, withoutVLAN.HasVLANID = 0, false
	if withVLAN.Key() == withoutVLAN.Key() {
		t.Fatal("fixture did not exercise the capture-enriched identity change")
	}
	if withVLAN.accountingKey() != withoutVLAN.accountingKey() {
		t.Fatal("accounting identity changed when optional VLAN metadata disappeared")
	}
	tracker.observeKey(tuple, 42, now.Add(2*time.Second+nativeVLANMapTTL))
	tracker.sequence++ // publication version advanced by the producer's flush
	second, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=0 bytes=0 zone=2")
	if err != nil {
		t.Fatal(err)
	}
	atAmbiguity := now.Add(2 * time.Second)
	store.publishFrom(atAmbiguity, nil, nil, nil, tracker, nil)
	a.PollWithWiFiAtEpoch([]Flow{flow, second}, nil, false, atAmbiguity, atAmbiguity.Unix())

	gotAfterAmbiguity := a.apps["HTTPS"].InBytes + a.apps["HTTPS"].OutBytes
	if gotAfterAmbiguity != 200 {
		t.Fatalf("VLAN ambiguity re-counted cumulative conntrack bytes of the still-active flow: total=%d, want 200", gotAfterAmbiguity)
	}
}

func TestNetifyVLANDigestTransitionPurgesOldIdentity(t *testing.T) {
	out := t.TempDir()
	now := time.Unix(1_800_000_100, 0)
	cfg := Config{
		OutputDir:         out,
		Interval:          time.Second,
		NetifyLocalSocket: "/tmp/netify-vlan-identity-test.sock",
		LANPrefixes:       []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	server := &NetifyLocalSocketServer{
		subscribers: make(map[net.Conn]chan []byte),
		connections: make(map[net.Conn]struct{}),
	}
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	queue := make(chan []byte, 8)
	server.subscribers[client] = queue
	a.netifySocket = server

	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800 zone=1")
	if err != nil {
		t.Fatal(err)
	}
	tracker := &nativeVLANTracker{
		captureGeneration: "audit",
		sequence:          1,
		flows:             make(map[nativeVLANFlowKey]*nativeVLANFlowState),
	}
	tuple := nativeVLANFlowKey{protocol: ipProtoTCP, src: flow.Src, dst: flow.Dst, srcPort: flow.SrcPort, dstPort: flow.DstPort}
	tracker.flows[tuple] = &nativeVLANFlowState{vlanID: 37, expires: now.Add(nativeVLANMapTTL)}
	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, nil, tracker, nil)
	a.SetCaptureMetadataStore(store)

	a.PollWithWiFiAtEpoch([]Flow{flow}, nil, false, now, now.Unix())
	firstPayload := <-queue
	firstDigest := netifyFlowDigest(func() string {
		withVLAN := flow
		withVLAN.VLANID, withVLAN.HasVLANID = 37, true
		return withVLAN.Key()
	}())
	if !strings.Contains(string(firstPayload), `"type":"flow","established":true,"digest":"`+firstDigest+`"`) {
		t.Fatalf("initial Netify event did not use the VLAN-aware digest %s: %s", firstDigest, firstPayload)
	}

	// The second zone makes this capture tuple ambiguous. The active flow's
	// stable aggregator state must survive, while the old external digest is
	// explicitly retired and replaced with the untagged/unknown identity.
	tracker.observeKey(tuple, 42, now.Add(2*time.Second+nativeVLANMapTTL))
	tracker.sequence++
	second, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=0 bytes=0 zone=2")
	if err != nil {
		t.Fatal(err)
	}
	atAmbiguity := now.Add(2 * time.Second)
	store.publishFrom(atAmbiguity, nil, nil, nil, tracker, nil)
	a.PollWithWiFiAtEpoch([]Flow{flow, second}, nil, false, atAmbiguity, atAmbiguity.Unix())
	transitionPayload := <-queue
	if !strings.Contains(string(transitionPayload), `"type":"purge","digest":"`+firstDigest+`"`) {
		t.Fatalf("Netify identity transition failed to purge old digest %s: %s", firstDigest, transitionPayload)
	}
	withoutVLAN := flow
	withoutVLAN.VLANID, withoutVLAN.HasVLANID = 0, false
	newDigest := netifyFlowDigest(withoutVLAN.Key())
	if !strings.Contains(string(transitionPayload), `"type":"flow","established":true,"digest":"`+newDigest+`"`) {
		t.Fatalf("Netify identity transition did not publish new digest %s: %s", newDigest, transitionPayload)
	}
}
