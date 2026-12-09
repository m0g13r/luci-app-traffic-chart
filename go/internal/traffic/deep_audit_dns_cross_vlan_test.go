package traffic

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDeepAuditDNSMappingDoesNotCrossVLAN(t *testing.T) {
	const now = int64(1_800_000_000)
	const client = "192.0.2.10"
	const remote = "198.51.100.20"

	store := NewCaptureMetadataStore()
	store.snapshot = &captureMetadataSnapshot{
		Generation:       1,
		DNSLivePublished: true,
		DNSLiveVersion:   "dns-memory-vlan-1",
		DNSLiveRows: []dnsMapEntry{{
			Client: client, IP: remote, Host: "zone-a.example.com", App: "ZoneAApp",
			Expiry: now + 600, ExpiryAWK: float64(now + 600),
			Keep: now + 3600, KeepAWK: float64(now + 3600), VLANIDs: []uint16{10},
		}},
	}

	a := NewAggregator(Config{DNSMap: "", DNSOldMap: ""})
	a.SetCaptureMetadataStore(store)
	at := time.Unix(now, 0)
	a.loadDNSMaps(at)

	baseFlow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr(client), Dst: netip.MustParseAddr(remote),
		SrcPort: 51000, DstPort: 443,
	}
	class := trafficClass{remote: remote, remoteKey: remote}

	flowOnOtherVLAN := baseFlow
	flowOnOtherVLAN.Zone = "20"
	flowOnOtherVLAN.VLANID = 20
	flowOnOtherVLAN.HasVLANID = true
	state := a.resolveLabels(flowOnOtherVLAN, flowOnOtherVLAN.accountingKey(), class, client, at)
	if state.host != "" || state.hostSrc == "dns" || state.app == "ZoneAApp" || state.appSrc == "dns" {
		t.Fatalf("DNS attribution from VLAN 10 leaked into VLAN 20: host=%q hostSrc=%q app=%q appSrc=%q", state.host, state.hostSrc, state.app, state.appSrc)
	}

	flowOnSameVLAN := baseFlow
	flowOnSameVLAN.Zone = "10"
	flowOnSameVLAN.VLANID = 10
	flowOnSameVLAN.HasVLANID = true
	state = a.resolveLabels(flowOnSameVLAN, flowOnSameVLAN.accountingKey(), class, client, at)
	if state.host != "zone-a.example.com" || state.hostSrc != "dns" || state.app != "ZoneAApp" || state.appSrc != "dns" {
		t.Fatalf("DNS attribution for the matching VLAN was lost: host=%q hostSrc=%q app=%q appSrc=%q", state.host, state.hostSrc, state.app, state.appSrc)
	}

	// A known VLAN must not fall back to a legacy unscoped dns.map row when
	// the in-memory capture snapshot has no answer for that VLAN.
	legacyFlow := baseFlow
	legacyFlow.Zone = "30"
	legacyFlow.HasVLANID = false
	state = a.resolveLabels(legacyFlow, legacyFlow.accountingKey(), class, client, at)
	if state.host == "zone-a.example.com" || state.app == "ZoneAApp" {
		t.Fatalf("VLAN-scoped DNS entry leaked to a flow without a matching VLAN: host=%q app=%q", state.host, state.app)
	}
}

func TestDeepAuditDNSPendingRequestsAreSeparatedByVLAN(t *testing.T) {
	observer := newDNSObserver(t.TempDir(), "", 0, nil)
	at := time.Unix(1_800_000_100, 0)
	const client = "192.0.2.40"
	const resolver = "192.0.2.1"
	const remote = "198.51.100.40"
	const clientPort = uint16(53000)
	const id = uint16(77)

	query10 := dnsWireResult{id: id, question: dnsWireQuestion{name: "vlan10.example.com", typeName: "A"}}
	query20 := dnsWireResult{id: id, question: dnsWireQuestion{name: "vlan20.example.com", typeName: "A"}}
	response := func(owner string) dnsWireResult {
		return dnsWireResult{id: id, response: true, answers: []dnsAnswer{{Owner: owner, Type: "A", Value: remote, TTL: 300}}}
	}

	observer.processDNSMessageDecodedWithVLAN(client, resolver, clientPort, 53, "udp", 48, query10, 10, true, false, at)
	observer.processDNSMessageDecodedWithVLAN(client, resolver, clientPort, 53, "udp", 48, query20, 20, true, false, at.Add(time.Millisecond))
	if len(observer.pending) != 2 {
		t.Fatalf("same DNS ID on separate VLANs collapsed to %d pending requests", len(observer.pending))
	}

	observer.processDNSMessageDecodedWithVLAN(resolver, client, 53, clientPort, "udp", 64, response("vlan20.example.com"), 20, true, false, at.Add(2*time.Millisecond))
	observer.processDNSMessageDecodedWithVLAN(resolver, client, 53, clientPort, "udp", 64, response("vlan10.example.com"), 10, true, false, at.Add(3*time.Millisecond))
	if len(observer.pending) != 0 {
		t.Fatalf("matched VLAN-scoped requests were not consumed: %d pending", len(observer.pending))
	}
	entries := observer.entries
	vlan10, ok10 := entries[dnsEntryKey(client, remote, "vlan10.example.com")]
	vlan20, ok20 := entries[dnsEntryKey(client, remote, "vlan20.example.com")]
	if !ok10 || !ok20 {
		t.Fatalf("expected both VLAN-scoped DNS answers, found vlan10=%v vlan20=%v", ok10, ok20)
	}
	if len(vlan10.VLANIDs) != 1 || vlan10.VLANIDs[0] != 10 || len(vlan20.VLANIDs) != 1 || vlan20.VLANIDs[0] != 20 {
		t.Fatalf("DNS answers were assigned to the wrong VLANs: vlan10=%v vlan20=%v", vlan10.VLANIDs, vlan20.VLANIDs)
	}
}

func TestDeepAuditDNSLegacyUnscopedRowSurvivesFirstScopedObservation(t *testing.T) {
	const now = int64(1_800_000_200)
	const client = "192.0.2.50"
	const remote = "198.51.100.50"
	observer := newDNSObserver(t.TempDir(), "", 3600, nil)
	observer.lastNow = now
	observer.put(client, remote, "legacy.example.com", now+300)
	observer.putWithVLAN(client, remote, "legacy.example.com", now+300, 10, true)

	entry := observer.entries[dnsEntryKey(client, remote, "legacy.example.com")]
	if !entry.Unscoped || len(entry.VLANIDs) != 1 || entry.VLANIDs[0] != 10 {
		t.Fatalf("legacy scope was not preserved alongside new VLAN scope: %+v", entry)
	}
	resolved := resolveDNSMapEntriesWithMAC([]dnsMapEntry{entry}, now, true, false, false, nil)
	if _, ok := resolved[client+"|"+remote]; !ok {
		t.Fatal("existing unscoped DNS lookup stopped working for flows without VLAN metadata")
	}
	if _, ok := resolved[dnsVLANPrefix(10)+client+"|"+remote]; !ok {
		t.Fatal("new VLAN-specific DNS lookup was not published")
	}
	if _, ok := resolved[dnsVLANPrefix(20)+client+"|"+remote]; ok {
		t.Fatal("DNS mapping unexpectedly became visible on an unobserved VLAN")
	}
}

func TestDeepAuditDNSScopedMACAliasesRemainVLANSpecific(t *testing.T) {
	const now = int64(1_800_000_300)
	entry := dnsMapEntry{
		Client: "192.0.2.60", IP: "198.51.100.60", Host: "mac-scope.example.com",
		Expiry: now + 300, ExpiryAWK: float64(now + 300),
		Keep: now + 3600, KeepAWK: float64(now + 3600), VLANIDs: []uint16{10},
	}
	mac := "02:00:00:00:00:10"
	clientMACs := map[string]string{dnsClientVLANKey(entry.Client, 10): mac}
	resolved := resolveDNSMapEntriesWithMAC([]dnsMapEntry{entry}, now, true, false, false, clientMACs)
	if _, ok := resolved[dnsVLANPrefix(10)+mac+"|"+entry.IP]; !ok {
		t.Fatal("same-VLAN MAC alias was not published")
	}
	if _, ok := resolved[dnsVLANPrefix(20)+mac+"|"+entry.IP]; ok {
		t.Fatal("MAC alias from VLAN 10 leaked into VLAN 20")
	}
	if _, ok := resolved[mac+"|"+entry.IP]; ok {
		t.Fatal("VLAN-scoped MAC alias was also published as unscoped")
	}
}

func TestDeepAuditDNSUnscopedResponseDoesNotChooseAmongMultiplePendingScopes(t *testing.T) {
	observer := newDNSObserver(t.TempDir(), "", 0, nil)
	const transport = "udp"
	const client = "192.0.2.70"
	const port, id = uint16(53070), uint16(70)
	base := dnsPendingKey(transport, client, port, id)
	observer.pending[base] = dnsPending{Name: "legacy.example.com", Client: client, Transport: transport}
	vlanKey := dnsPendingVLANKey(transport, client, port, id, 10, true)
	observer.pending[vlanKey] = dnsPending{Name: "vlan10.example.com", Client: client, Transport: transport, VLANID: 10, VLANKnown: true}

	if _, _, ok, conflict := observer.findPendingDNSResponse(transport, client, port, id, 0, false); ok || !conflict {
		t.Fatalf("unscoped response incorrectly selected one of two requests: ok=%v conflict=%v", ok, conflict)
	}
	if _, _, ok, conflict := observer.findPendingDNSResponse(transport, client, port, id, 20, true); ok || !conflict {
		t.Fatalf("VLAN 20 response incorrectly completed a request from another scope: ok=%v conflict=%v", ok, conflict)
	}
	if pending, key, ok, conflict := observer.findPendingDNSResponse(transport, client, port, id, 10, true); !ok || conflict || key != vlanKey || pending.Name != "vlan10.example.com" {
		t.Fatalf("exact VLAN response did not select its request: pending=%+v key=%q ok=%v conflict=%v", pending, key, ok, conflict)
	}
}

func TestDeepAuditDNSMapDiskFormatRemainsSevenColumns(t *testing.T) {
	out := t.TempDir()
	observer := newDNSObserver(out, "", 3600, nil)
	entry := dnsMapEntry{
		Client: "192.0.2.80", IP: "198.51.100.80", Host: "format.example.com", App: "HTTPS",
		Expiry: 1_800_000_400, ExpiryAWK: 1_800_000_400,
		Keep: 1_800_003_000, KeepAWK: 1_800_003_000,
		VLANIDs: []uint16{10, 20}, Unscoped: true,
	}
	if err := observer.writeMap("dns.map", "dns.map.ver", []dnsMapEntry{entry}, 1_800_000_000); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(out + "/dns.map")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(content))
	if got := len(strings.Split(line, "\t")); got != 7 {
		t.Fatalf("legacy dns.map format changed: got %d columns in %q", got, line)
	}
	if strings.Contains(line, "vlan=") || strings.Contains(line, "Unscoped") {
		t.Fatalf("in-memory VLAN metadata leaked into legacy dns.map format: %q", line)
	}
}

func TestDeepAuditDNSScopeGenerationPublishesInMemoryScopeChanges(t *testing.T) {
	const now = int64(1_800_000_500)
	observer := newDNSObserver(t.TempDir(), "", 3600, nil)
	observer.liveVersion = "legacy-capture-version"
	observer.lastNow = now
	observer.put("192.0.2.90", "198.51.100.90", "generation.example.com", now+300)
	store := NewCaptureMetadataStore()
	store.publishFrom(time.Unix(now, 0), observer, nil, nil, nil, nil)
	before := store.current()
	if before == nil || !before.DNSLivePublished || len(before.DNSLiveRows) != 1 {
		t.Fatalf("initial DNS snapshot was not published: %#v", before)
	}
	beforeVersion := before.DNSLiveVersion

	observer.putWithVLAN("192.0.2.90", "198.51.100.90", "generation.example.com", now+300, 10, true)
	store.publishFrom(time.Unix(now+1, 0), observer, nil, nil, nil, nil)
	after := store.current()
	if after == nil || after.DNSLiveVersion == beforeVersion || len(after.DNSLiveRows) != 1 || len(after.DNSLiveRows[0].VLANIDs) != 1 || after.DNSLiveRows[0].VLANIDs[0] != 10 {
		t.Fatalf("in-memory DNS scope change was not republished: before=%+v after=%+v", before, after)
	}
}

func TestDeepAuditDNSVLANScopesSurviveDaemonRestartWithoutChangingLegacyMap(t *testing.T) {
	const now = int64(1_800_000_600)
	out := t.TempDir()
	observer := newDNSObserver(out, "", 3600, nil)
	observer.lastNow = now
	observer.put("192.0.2.100", "198.51.100.100", "persisted.example.com", now+300)
	if err := observer.flush(now, true); err != nil {
		t.Fatal(err)
	}

	// A scope-only update must be durable even though the seven-column
	// dns.map text does not change and therefore its map version stays put.
	observer.putWithVLAN("192.0.2.100", "198.51.100.100", "persisted.example.com", now+300, 37, true)
	mapBefore, err := os.ReadFile(out + "/dns.map")
	if err != nil {
		t.Fatal(err)
	}
	versionBefore, err := os.ReadFile(out + "/dns.map.ver")
	if err != nil {
		t.Fatal(err)
	}
	if err := observer.flush(now+2, false); err != nil {
		t.Fatal(err)
	}
	mapAfter, err := os.ReadFile(out + "/dns.map")
	if err != nil {
		t.Fatal(err)
	}
	versionAfter, err := os.ReadFile(out + "/dns.map.ver")
	if err != nil {
		t.Fatal(err)
	}
	if string(mapBefore) != string(mapAfter) || string(versionBefore) != string(versionAfter) {
		t.Fatal("scope-only persistence unexpectedly changed the legacy DNS map or its version")
	}
	if _, err := os.Stat(out + "/dns.map.scope"); err != nil {
		t.Fatalf("VLAN scope sidecar was not written: %v", err)
	}

	restarted := newDNSObserver(out, "", 3600, nil)
	entry, ok := restarted.entries[dnsEntryKey("192.0.2.100", "198.51.100.100", "persisted.example.com")]
	if !ok || !entry.Unscoped || len(entry.VLANIDs) != 1 || entry.VLANIDs[0] != 37 {
		t.Fatalf("VLAN scope was not restored after daemon restart: ok=%v entry=%+v", ok, entry)
	}
}

func TestDeepAuditDNSMismatchedScopeSidecarFailsClosed(t *testing.T) {
	const now = int64(1_800_000_700)
	out := t.TempDir()
	observer := newDNSObserver(out, "", 3600, nil)
	observer.lastNow = now
	observer.putWithVLAN("192.0.2.110", "198.51.100.110", "guarded.example.com", now+300, 10, true)
	if err := observer.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out+"/dns.map.ver", []byte("wrong-generation\n"), 0600); err != nil {
		t.Fatal(err)
	}
	restarted := newDNSObserver(out, "", 3600, nil)
	if len(restarted.entries) != 0 {
		t.Fatalf("mismatched scope metadata was reinterpreted as global DNS rows: %+v", restarted.entries)
	}
	if !restarted.mapDirty || !restarted.scopeDirty {
		t.Fatalf("invalid scope metadata did not schedule a safe rebuild: mapDirty=%v scopeDirty=%v", restarted.mapDirty, restarted.scopeDirty)
	}
}

func TestDeepAuditDNSVLANScopeFlowsThroughNativeCaptureDispatch(t *testing.T) {
	observer := newDNSObserver(t.TempDir(), "", 3600, nil)
	at := time.Unix(1_800_000_800, 0)
	const client = "192.0.2.120"
	const resolver = "192.0.2.1"
	const remote = "198.51.100.120"
	const port, id = uint16(53120), uint16(120)
	dnsTCP := newDNSTCPAssembler()
	makePacket := func(src, dst string, srcPort, dstPort uint16, payload []byte, vlanID uint16) networkPacket {
		t.Helper()
		packet, ok := parseNetworkPacket(makeIPv4UDP(src, dst, srcPort, dstPort, payload))
		if !ok {
			t.Fatal("could not decode synthetic DNS UDP packet")
		}
		packet.vlanID, packet.vlanKnown = vlanID, true
		return packet
	}
	query10 := testDNSQuery(id, "native-vlan10.example.com", 1)
	query20 := testDNSQuery(id, "native-vlan20.example.com", 1)
	response10 := testDNSAResponse(id, "native-vlan10.example.com", remote, 300)
	response20 := testDNSAResponse(id, "native-vlan20.example.com", remote, 300)

	processNativeCapturePacket(observer, nil, dnsTCP, makePacket(client, resolver, port, 53, query10, 10), at, nil, nil, false)
	processNativeCapturePacket(observer, nil, dnsTCP, makePacket(client, resolver, port, 53, query20, 20), at.Add(time.Millisecond), nil, nil, false)
	processNativeCapturePacket(observer, nil, dnsTCP, makePacket(resolver, client, 53, port, response20, 20), at.Add(2*time.Millisecond), nil, nil, false)
	processNativeCapturePacket(observer, nil, dnsTCP, makePacket(resolver, client, 53, port, response10, 10), at.Add(3*time.Millisecond), nil, nil, false)

	for host, wantVLAN := range map[string]uint16{
		"native-vlan10.example.com": 10,
		"native-vlan20.example.com": 20,
	} {
		entry, ok := observer.entries[dnsEntryKey(client, remote, host)]
		if !ok || len(entry.VLANIDs) != 1 || entry.VLANIDs[0] != wantVLAN {
			t.Fatalf("native capture dispatch lost VLAN scope for %s: ok=%v entry=%+v", host, ok, entry)
		}
	}
}

func TestDeepAuditDNSRetainedVLANScopeSurvivesRestart(t *testing.T) {
	const now = int64(1_800_000_900)
	out := t.TempDir()
	observer := newDNSObserver(out, "", 3600, nil)
	observer.lastNow = now - 20
	observer.putWithVLAN("192.0.2.130", "198.51.100.130", "retained-vlan.example.com", now-10, 55, true)
	if err := observer.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out + "/dns.old.scope"); err != nil {
		t.Fatalf("retained DNS scope sidecar was not written: %v", err)
	}
	restarted := newDNSObserver(out, "", 3600, nil)
	entry, ok := restarted.entries[dnsEntryKey("192.0.2.130", "198.51.100.130", "retained-vlan.example.com")]
	if !ok || len(entry.VLANIDs) != 1 || entry.VLANIDs[0] != 55 {
		t.Fatalf("retained DNS VLAN scope was not restored: ok=%v entry=%+v", ok, entry)
	}
}
