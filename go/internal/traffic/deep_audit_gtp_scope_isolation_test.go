package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func deepAuditGTPMetadata(outerSrc, outerDst string, teid uint32) *gtpPacketMetadata {
	return &gtpPacketMetadata{
		Version: 1, OuterIPVersion: 4,
		OuterSrc: netip.MustParseAddr(outerSrc),
		OuterDst: netip.MustParseAddr(outerDst),
		TEID:     teid,
	}
}

func deepAuditGTPDNSPacket(src, dst string, srcPort, dstPort uint16, metadata *gtpPacketMetadata, message dnsWireResult) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr(src), dst: netip.MustParseAddr(dst),
		protocol: ipProtoUDP, srcPort: srcPort, dstPort: dstPort,
		vlanID: 42, vlanKnown: true,
		gtp:        metadata,
		dnsDecoded: &message, dnsDecodeDone: true, dnsDecodeValid: true,
	}
}

func TestDeepAuditGTPAmbiguousInnerTupleDoesNotPairDNSAcrossTunnels(t *testing.T) {
	now := time.Unix(1_801_000_100, 0)
	observer := newDNSObserver(t.TempDir(), "", 3600, nil)
	reader := newNativeDPIReader("")
	reader.appsEnabled = false // GTP metadata remains active with application DPI disabled.
	client := "10.10.0.10"
	observer.putWithVLAN(client, "198.51.100.50", "retained-on-vlan-42.example.test", now.Add(time.Hour).Unix(), 42, true)
	observer.putWithVLAN(client, "198.51.100.50", "retained-on-vlan-42.example.test", now.Add(time.Hour).Unix(), 43, true)
	observer.put(client, "198.51.100.51", "legacy-unscoped.example.test", now.Add(time.Hour).Unix())
	observer.setAlias(client, "alias.example.test", "canonical.example.test", now.Add(time.Hour).Unix())

	queryWire := testDNSQuery(0x5151, "tunnel-a.example.test", 1)
	responseWire := testDNSAResponse(0x5151, "tunnel-a.example.test", "198.51.100.51", 300)
	query, err := decodeDNSMessage(queryWire)
	if err != nil {
		t.Fatal(err)
	}
	response, err := decodeDNSMessage(responseWire)
	if err != nil {
		t.Fatal(err)
	}

	firstTunnelQuery := deepAuditGTPDNSPacket(
		"10.10.0.10", "10.10.0.53", 53000, 53,
		deepAuditGTPMetadata("198.51.100.1", "198.51.100.2", 0x11111111), query,
	)
	reader.observeGTPFlow(&firstTunnelQuery, now)
	reader.processPacket(firstTunnelQuery, now)
	processNativeCapturePacket(observer, nil, nil, firstTunnelQuery, now, nil, nil, false)
	if len(observer.pending) != 1 {
		t.Fatalf("initial tunnel query did not create one pending DNS request: %d", len(observer.pending))
	}

	// The reverse inner tuple is observed through a different GTP tunnel. The
	// GTP sidecar already recognizes the conflict before DNS consumption, but
	// Stage 08 does not propagate that ambiguity to tuple-keyed DNS state.
	secondTunnelResponse := deepAuditGTPDNSPacket(
		"10.10.0.53", "10.10.0.10", 53, 53000,
		deepAuditGTPMetadata("203.0.113.2", "203.0.113.1", 0x22222222), response,
	)
	reader.observeGTPFlow(&secondTunnelResponse, now.Add(time.Second))
	if !secondTunnelResponse.gtpAmbiguous {
		t.Fatal("conflicting outer tunnel did not mark the packet GTP-ambiguous")
	}
	reader.processPacket(secondTunnelResponse, now.Add(time.Second))
	flowKey := nativeDPIDetectionFlowKey(secondTunnelResponse)
	if state := reader.gtpFlows[flowKey]; state == nil || !state.ambiguous {
		t.Fatal("control setup failed: GTP flow was not marked ambiguous")
	}
	processNativeCapturePacket(observer, nil, nil, secondTunnelResponse, now.Add(time.Second), nil, nil, false)

	if len(observer.pending) != 0 {
		t.Fatalf("pending DNS request survived a GTP tunnel collision: %+v", observer.pending)
	}
	for _, entry := range observer.entries {
		if entry.Host == "tunnel-a.example.test" {
			t.Fatalf("DNS response from a colliding GTP tunnel completed another tunnel's request: %+v", entry)
		}
	}
	retainedKey := dnsEntryKey(client, "198.51.100.50", "retained-on-vlan-42.example.test")
	retained, ok := observer.entries[retainedKey]
	if !ok || len(retained.VLANIDs) != 1 || retained.VLANIDs[0] != 43 {
		t.Fatalf("DNS row for unaffected VLAN 43 was not retained: %+v, exists=%v", retained, ok)
	}
	if _, ok := observer.entries[dnsEntryKey(client, "198.51.100.51", "legacy-unscoped.example.test")]; ok {
		t.Fatal("legacy unscoped DNS row survived an ambiguous GTP DNS tuple")
	}
	if _, ok := observer.aliases[client]; ok || observer.aliasCount != 0 {
		t.Fatalf("DNS alias state survived an ambiguous GTP DNS tuple: aliases=%+v count=%d", observer.aliases[client], observer.aliasCount)
	}
	store := NewCaptureMetadataStore()
	store.publishFrom(now.Add(2*time.Second), observer, nil, nil, nil, nil)
	snapshot := store.current()
	if snapshot == nil || !snapshot.DNSLivePublished || len(snapshot.DNSLiveRows) != 1 ||
		len(snapshot.DNSLiveRows[0].VLANIDs) != 1 || snapshot.DNSLiveRows[0].VLANIDs[0] != 43 {
		t.Fatalf("capture metadata snapshot retained invalid GTP-scoped DNS rows: %+v", snapshot)
	}
}

func TestDeepAuditGTPAmbiguousInnerTupleDoesNotReassembleDNSAcrossTunnels(t *testing.T) {
	now := time.Unix(1_801_000_200, 0)
	reader := newNativeDPIReader("")
	reader.appsEnabled = false
	assembler := newDNSTCPAssembler()
	query := dnsTCPFrame(testDNSQuery(0x5252, "split-tunnel.example.test", 1))
	split := len(query) / 2
	if split < 3 || split >= len(query) {
		t.Fatalf("invalid DNS/TCP split point %d for %d-byte frame", split, len(query))
	}

	firstTunnel := networkPacket{
		src: netip.MustParseAddr("10.20.0.10"), dst: netip.MustParseAddr("10.20.0.53"),
		protocol: ipProtoTCP, srcPort: 54000, dstPort: 53,
		seq: 7000, tcpFlags: 0x02, payload: query[:split],
		vlanID: 42, vlanKnown: true,
		gtp: deepAuditGTPMetadata("198.51.100.11", "198.51.100.12", 0x33333333),
	}
	reader.observeGTPFlow(&firstTunnel, now)
	reader.processPacket(firstTunnel, now)
	if messages := assembler.pushDecoded(firstTunnel, now); len(messages) != 0 {
		t.Fatalf("partial DNS/TCP frame unexpectedly completed: %d messages", len(messages))
	}
	if len(assembler.streams) != 1 {
		t.Fatalf("initial tunnel stream count = %d, want 1", len(assembler.streams))
	}

	// This continuation has the same inner 5-tuple/VLAN and sequence space,
	// but belongs to another outer tunnel. Stage 08 lets it complete the first
	// tunnel's DNS message because the GTP ambiguity is only recorded in gtp.map.
	secondTunnel := firstTunnel
	secondTunnel.seq = firstTunnel.seq + 1 + uint32(split)
	secondTunnel.tcpFlags = 0x18
	secondTunnel.payload = query[split:]
	secondTunnel.gtp = deepAuditGTPMetadata("203.0.113.11", "203.0.113.12", 0x44444444)
	reader.observeGTPFlow(&secondTunnel, now.Add(time.Second))
	if !secondTunnel.gtpAmbiguous {
		t.Fatal("conflicting outer tunnel did not mark the packet GTP-ambiguous")
	}
	reader.processPacket(secondTunnel, now.Add(time.Second))
	flowKey := nativeDPIDetectionFlowKey(secondTunnel)
	if state := reader.gtpFlows[flowKey]; state == nil || !state.ambiguous {
		t.Fatal("control setup failed: GTP flow was not marked ambiguous")
	}
	if messages := assembler.pushDecoded(secondTunnel, now.Add(time.Second)); len(messages) != 0 {
		t.Fatalf("DNS/TCP message was assembled from two distinct GTP tunnels: %d messages", len(messages))
	}
}

func TestDeepAuditGTPAmbiguityTombstoneSurvivesTupleConsumersUntilIdleTimeout(t *testing.T) {
	now := time.Unix(1_801_000_300, 0)
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("10.30.0.10"), dst: netip.MustParseAddr("10.30.0.53"),
		protocol: ipProtoUDP, srcPort: 55000, dstPort: 53,
		gtp: deepAuditGTPMetadata("198.51.100.21", "198.51.100.22", 0x55555555),
	}
	otherTunnel := packet
	otherTunnel.gtp = deepAuditGTPMetadata("203.0.113.21", "203.0.113.22", 0x66666666)
	reader.observeGTPFlow(&packet, now)
	reader.observeGTPFlow(&otherTunnel, now.Add(time.Second))
	if !otherTunnel.gtpAmbiguous {
		t.Fatal("second tunnel did not mark the shared inner tuple ambiguous")
	}

	flowKey := nativeDPIDetectionFlowKey(packet)
	forward := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reader.entries[forward] = nativeDPIEntry{App: "DNS", ExpiryUnix: now.Add(time.Hour).Unix()}
	reader.flowStates[flowKey] = &nativeDPIDetectionFlowState{firstSeen: now, lastSeen: now}
	reader.processPacket(otherTunnel, now.Add(2*time.Second))
	if _, exists := reader.entries[forward]; exists {
		t.Fatal("tuple-only DPI map entry survived a GTP tunnel collision")
	}
	if _, exists := reader.flowStates[flowKey]; exists {
		t.Fatal("tuple-only DPI flow state survived a GTP tunnel collision")
	}
	if state := reader.gtpFlows[flowKey]; state == nil || !state.ambiguous {
		t.Fatal("Native DPI cleanup removed the GTP ambiguity tombstone")
	}

	continuation := packet
	reader.observeGTPFlow(&continuation, now.Add(3*time.Second))
	if !continuation.gtpAmbiguous {
		t.Fatal("activity from only one tunnel cleared ambiguity before the idle timeout")
	}

	newIncarnation := packet
	reader.observeGTPFlow(&newIncarnation, now.Add(nativeDPIStateTTL+4*time.Second))
	if newIncarnation.gtpAmbiguous {
		t.Fatal("GTP ambiguity survived beyond the full inner-flow idle timeout")
	}
}

func TestDeepAuditGTPAmbiguousNewTCPSynDoesNotReplaceTunnelState(t *testing.T) {
	now := time.Unix(1_801_000_400, 0)
	reader := newNativeDPIReader("")
	firstTunnel := networkPacket{
		src: netip.MustParseAddr("10.40.0.10"), dst: netip.MustParseAddr("10.40.0.53"),
		protocol: ipProtoTCP, srcPort: 56000, dstPort: 53,
		tcpFlags: 0x02, seq: 1000,
		vlanID: 42, vlanKnown: true,
		gtp: deepAuditGTPMetadata("198.51.100.31", "198.51.100.32", 0x77777777),
	}
	secondTunnel := firstTunnel
	secondTunnel.seq = 9000
	secondTunnel.gtp = deepAuditGTPMetadata("203.0.113.31", "203.0.113.32", 0x88888888)

	reader.observeGTPFlow(&firstTunnel, now)
	reader.observeGTPFlow(&secondTunnel, now.Add(time.Second))
	if !secondTunnel.gtpAmbiguous {
		t.Fatal("new TCP SYN from a different outer GTP tunnel replaced the prior tunnel state instead of marking the shared inner tuple ambiguous")
	}
	flowKey := nativeDPIDetectionFlowKey(secondTunnel)
	if state := reader.gtpFlows[flowKey]; state == nil || !state.ambiguous {
		t.Fatal("different-tunnel TCP SYN did not retain an ambiguity tombstone")
	}

	// A later new SYN from the original tunnel must not clear the collision
	// tombstone while the shared inner tuple is still active.
	lateFirstTunnelSYN := firstTunnel
	lateFirstTunnelSYN.seq = 12000
	reader.observeGTPFlow(&lateFirstTunnelSYN, now.Add(2*time.Second))
	if !lateFirstTunnelSYN.gtpAmbiguous {
		t.Fatal("new TCP SYN from one colliding tunnel cleared the GTP ambiguity tombstone")
	}
}

func TestDeepAuditGTPNewTCPSynResetsOnlyWithinSameTunnel(t *testing.T) {
	now := time.Unix(1_801_000_500, 0)
	first := networkPacket{
		src: netip.MustParseAddr("10.50.0.10"), dst: netip.MustParseAddr("10.50.0.53"),
		protocol: ipProtoTCP, srcPort: 57000, dstPort: 53,
		tcpFlags: 0x02, seq: 1000,
		vlanID: 42, vlanKnown: true,
		gtp: deepAuditGTPMetadata("198.51.100.41", "198.51.100.42", 0x99999999),
	}
	reader := newNativeDPIReader("")
	reader.observeGTPFlow(&first, now)

	// A changed SYN sequence on the same outer tunnel and same directional
	// TEID is a genuine TCP tuple reuse and should retain the old behavior.
	reused := first
	reused.seq = 9000
	reader.observeGTPFlow(&reused, now.Add(time.Second))
	if reused.gtpAmbiguous {
		t.Fatal("same-tunnel TCP tuple reuse was incorrectly marked GTP-ambiguous")
	}
	flowKey := nativeDPIDetectionFlowKey(reused)
	state := reader.gtpFlows[flowKey]
	if state == nil || state.ambiguous || state.tcpSYNSeq[nativeDPITCPDirection(reused)] != reused.seq {
		t.Fatalf("same-tunnel TCP tuple reuse did not create a fresh GTP flow state: %+v", state)
	}

	// A different TEID on the same outer endpoint pair is a different tunnel,
	// even when the TCP SYN sequence also changes.
	otherTEID := reused
	otherTEID.seq += 1000
	otherTEID.gtp = deepAuditGTPMetadata("198.51.100.41", "198.51.100.42", 0xaaaaaaaa)
	reader.observeGTPFlow(&otherTEID, now.Add(2*time.Second))
	if !otherTEID.gtpAmbiguous {
		t.Fatal("different TEID on the same outer endpoints replaced the tunnel state instead of marking ambiguity")
	}
}

func TestDeepAuditGTPTrackerCapacityDoesNotForgetActiveTunnelIdentity(t *testing.T) {
	now := time.Unix(1_801_100_000, 0)
	reader := newNativeDPIReader("")
	reader.appsEnabled = false
	firstTunnel := networkPacket{
		src: netip.MustParseAddr("10.30.0.10"), dst: netip.MustParseAddr("10.30.0.53"),
		protocol: ipProtoUDP, srcPort: 55000, dstPort: 53,
		vlanID: 42, vlanKnown: true,
		gtp: deepAuditGTPMetadata("198.51.100.31", "198.51.100.32", 0x51515151),
	}
	reader.observeGTPFlow(&firstTunnel, now)
	targetKey := nativeDPIDetectionFlowKey(firstTunnel)
	if reader.gtpFlows[targetKey] == nil {
		t.Fatal("control setup failed: first GTP tunnel was not tracked")
	}

	// Fill the bounded table with more recently observed active tuples. The
	// first tunnel is still inside its ten-minute observation TTL, but it is
	// the oldest entry and would currently be selected for eviction.
	for i := 1; i < nativeDPIMaxFlowStates; i++ {
		a := netip.AddrFrom4([4]byte{10, 31, byte(i >> 8), byte(i)})
		b := netip.AddrFrom4([4]byte{10, 32, byte(i >> 8), byte(i)})
		key := nativeDPIFlowKey{
			protocol: ipProtoUDP, leftAddr: a, rightAddr: b,
			leftPort: uint16(10000 + i), rightPort: 53,
		}
		if key == targetKey {
			t.Fatalf("test setup generated duplicate target key at index %d", i)
		}
		reader.gtpFlows[key] = &nativeDPIGTPFlowState{lastSeen: now.Add(time.Second), packets: 1}
	}
	if got := len(reader.gtpFlows); got != nativeDPIMaxFlowStates {
		t.Fatalf("GTP tracker setup size = %d, want %d", got, nativeDPIMaxFlowStates)
	}

	unrelated := networkPacket{
		src: netip.MustParseAddr("10.40.0.10"), dst: netip.MustParseAddr("10.40.0.53"),
		protocol: ipProtoUDP, srcPort: 56000, dstPort: 53,
		vlanID: 42, vlanKnown: true,
		gtp: deepAuditGTPMetadata("198.51.100.41", "198.51.100.42", 0x61616161),
	}
	reader.observeGTPFlow(&unrelated, now.Add(2*time.Second))
	if reader.gtpFlows[targetKey] == nil {
		t.Fatal("capacity pressure evicted a still-active GTP tunnel identity")
	}
	if !unrelated.gtpAmbiguous {
		t.Fatal("new GTP tuple was not marked ambiguous when the tracker was saturated")
	}

	secondTunnel := firstTunnel
	secondTunnel.gtp = deepAuditGTPMetadata("203.0.113.31", "203.0.113.32", 0x71717171)
	reader.observeGTPFlow(&secondTunnel, now.Add(3*time.Second))
	if !secondTunnel.gtpAmbiguous {
		t.Fatal("active tunnel identity was forgotten at capacity; second tunnel was not marked ambiguous")
	}

	// The direct Native-DPI path also sees packets that did not pass through
	// the capture observer. At saturation it must reject the untracked tuple
	// before allocating a tuple-keyed application detection state.
	reader.appsEnabled = true
	directPacket := networkPacket{
		src: netip.MustParseAddr("10.50.0.10"), dst: netip.MustParseAddr("10.50.0.53"),
		protocol: ipProtoUDP, srcPort: 57000, dstPort: 53,
		gtp: deepAuditGTPMetadata("198.51.100.51", "198.51.100.52", 0x81818181),
	}
	if reader.processPacket(directPacket, now.Add(4*time.Second)) {
		t.Fatal("direct Native-DPI path accepted an untracked GTP tuple while the tracker was saturated")
	}
	if len(reader.flowStates) != 0 {
		t.Fatalf("direct Native-DPI path allocated %d tuple detection states for an untracked GTP flow", len(reader.flowStates))
	}
	if got := len(reader.gtpFlows); got != nativeDPIMaxFlowStates {
		t.Fatalf("direct Native-DPI path changed active GTP tracker size to %d, want %d", got, nativeDPIMaxFlowStates)
	}

	// Once the full table is genuinely expired, a new tuple must be admitted
	// normally rather than remaining blocked by a stale saturation condition.
	recovered := unrelated
	recovered.gtpAmbiguous = false
	reader.observeGTPFlow(&recovered, now.Add(nativeDPIStateTTL+10*time.Second))
	if recovered.gtpAmbiguous {
		t.Fatal("expired GTP tracker entries were not reclaimed for a new tuple")
	}
	if got := len(reader.gtpFlows); got != 1 {
		t.Fatalf("GTP tracker size after expired-entry reclamation = %d, want 1", got)
	}
}
