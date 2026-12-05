package traffic

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func fastPathTestFlow() Flow {
	return Flow{
		Protocol: "tcp", State: "ESTABLISHED",
		Src: netip.MustParseAddr("192.168.1.22"), Dst: netip.MustParseAddr("8.8.8.8"),
		ReplySrc: netip.MustParseAddr("8.8.8.8"), ReplyDst: netip.MustParseAddr("192.168.1.22"),
		SrcPort: 53000, DstPort: 443, ReplySPort: 443, ReplyDPort: 53000,
	}
}

func fastPathTestConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		FastPath: true, OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
}

func TestAggregatorFastPathSkipsStableIdleFlowAndRefreshesPresence(t *testing.T) {
	a := NewAggregator(fastPathTestConfig(t))
	f := fastPathTestFlow()
	base := time.Now().Add(2 * time.Second)

	// The warm baseline is parsed normally and makes the flow eligible only
	// after a later poll confirms it is idle.
	a.Poll([]Flow{f}, base)
	f.Bytes = [2]uint64{400, 600}
	f.Packets = [2]uint64{4, 6}
	a.Poll([]Flow{f}, base.Add(time.Second)) // active: not eligible
	if len(a.fastEligible) != 0 {
		t.Fatalf("active flow became FASTPATH-eligible: %#v", a.fastEligible)
	}
	a.Poll([]Flow{f}, base.Add(2*time.Second)) // unchanged counters: idle parse
	key := f.Key()
	if _, ok := a.fastEligible[key]; !ok {
		t.Fatalf("idle flow not made eligible: %#v", a.fastEligible)
	}
	before := a.previous[key]
	appsBefore := *a.apps["HTTPS"]
	devicesBefore := *a.devices["192.168.1.22"]

	f.snapshotUnchanged = true // set only by the ctnetlink snapshot reader
	now := base.Add(3 * time.Second)
	a.Poll([]Flow{f}, now)
	skipped, eligible := a.AggregateFastPathStats()
	if skipped != 1 || eligible != 1 {
		t.Fatalf("aggregate FASTPATH stats skipped=%d eligible=%d, want 1/1", skipped, eligible)
	}
	if got := a.previous[key]; !got.LastSeen.Equal(now) {
		t.Fatalf("fast hit did not refresh LastSeen: %v want %v", got.LastSeen, now)
	}
	got := a.previous[key]
	if math.Abs(got.RateIn-before.RateIn*0.5) > 1e-9 || math.Abs(got.RateOut-before.RateOut*0.5) > 1e-9 {
		t.Fatalf("fast hit rate decay=(%.3f, %.3f), want half of (%.3f, %.3f)", got.RateIn, got.RateOut, before.RateIn, before.RateOut)
	}
	if got.Bytes != before.Bytes || got.Packets != before.Packets {
		t.Fatalf("fast hit changed counter baseline: before=%#v after=%#v", before, got)
	}
	appsAfter := a.apps["HTTPS"]
	if appsAfter.InBytes != appsBefore.InBytes || appsAfter.OutBytes != appsBefore.OutBytes ||
		appsAfter.InPackets != appsBefore.InPackets || appsAfter.OutPackets != appsBefore.OutPackets {
		t.Fatalf("fast hit changed app totals: before=%#v after=%#v", appsBefore, *appsAfter)
	}
	devicesAfter := a.devices["192.168.1.22"]
	if devicesAfter.InBytes != devicesBefore.InBytes || devicesAfter.OutBytes != devicesBefore.OutBytes ||
		devicesAfter.InPackets != devicesBefore.InPackets || devicesAfter.OutPackets != devicesBefore.OutPackets {
		t.Fatalf("fast hit changed device totals: before=%#v after=%#v", devicesBefore, *devicesAfter)
	}
	if a.active != 1 {
		t.Fatalf("fast hit active count=%d, want 1", a.active)
	}
}

func TestAggregatorFastPathRetriesWhenResolverGenerationChanges(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	if err := os.WriteFile(appsMap, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appsMap+".ver", []byte("apps-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := fastPathTestConfig(t)
	cfg.AppsMap = appsMap
	a := NewAggregator(cfg)
	f := fastPathTestFlow()
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{f}, base)
	key := f.Key()
	if a.L().flows[key] == nil || a.L().flows[key].checkedAppsVersion != "apps-v1" {
		t.Fatalf("flow did not record initial apps.map version: %#v", a.L().flows[key])
	}
	if _, ok := a.fastEligible[key]; !ok {
		t.Fatal("flow not eligible after idle baseline")
	}
	if err := os.WriteFile(appsMap+".ver", []byte("apps-v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.snapshotUnchanged = true
	a.Poll([]Flow{f}, base.Add(time.Second))
	if skipped, _ := a.AggregateFastPathStats(); skipped != 0 {
		t.Fatalf("flow skipped despite apps.map generation change: skipped=%d", skipped)
	}
	if got := a.L().flows[key].checkedAppsVersion; got != "apps-v2" {
		t.Fatalf("flow did not recheck new apps.map version: %q", got)
	}
}

func TestAggregatorFastPathDoesNotSkipPendingFlow(t *testing.T) {
	a := NewAggregator(fastPathTestConfig(t))
	f := fastPathTestFlow()
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{f}, base)
	key := f.Key()
	if _, ok := a.fastEligible[key]; !ok {
		t.Fatal("flow not eligible after initial idle poll")
	}
	a.L().pending[key] = &pendingFlow{first: base}
	f.snapshotUnchanged = true
	a.Poll([]Flow{f}, base.Add(time.Second))
	if skipped, _ := a.AggregateFastPathStats(); skipped != 0 {
		t.Fatalf("pending flow was skipped: %d", skipped)
	}
}

func TestAggregatorFastPathAdvancesPublicSkipBaselineWithoutRecounting(t *testing.T) {
	a := NewAggregator(fastPathTestConfig(t))
	base := time.Now().Add(2 * time.Second)
	a.Poll(nil, base) // leave warm-up
	f := publicFlow("198.51.100.10", "203.0.113.10", [2]uint64{40, 60})
	a.Poll([]Flow{f}, base.Add(time.Second))
	wantBytes := a.skipBytes
	key := skipFlowKey(f)
	if wantBytes != 100 {
		t.Fatalf("initial skip bytes=%d, want 100", wantBytes)
	}
	f.snapshotUnchanged = true
	now := base.Add(2 * time.Second)
	a.Poll([]Flow{f}, now)
	if skipped, _ := a.AggregateFastPathStats(); skipped != 1 {
		t.Fatalf("public skip flow not fast-skipped: %d", skipped)
	}
	if a.skipBytes != wantBytes {
		t.Fatalf("public skip flow was recounted: before=%d after=%d", wantBytes, a.skipBytes)
	}
	if got := a.skipBaselines[key].lastSeen; got != a.skipPollSequence {
		t.Fatalf("public skip baseline not refreshed: lastSeen=%d poll=%d", got, a.skipPollSequence)
	}
}

func TestAggregatorFastPathCountsZeroCounterEstablishedRowsLikeAWKZ(t *testing.T) {
	a := NewAggregator(fastPathTestConfig(t))
	f := fastPathTestFlow() // ESTABLISHED with no packets/bytes is AWK kind Z.
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{f}, base)
	if a.noCount != 1 {
		t.Fatalf("initial noCount=%d, want 1", a.noCount)
	}
	if _, ok := a.fastEligible[f.Key()]; !ok {
		t.Fatal("zero-counter established flow was not cached")
	}
	f.snapshotUnchanged = true
	a.Poll([]Flow{f}, base.Add(time.Second))
	if a.noCount != 1 {
		t.Fatalf("FASTPATH Z hit noCount=%d, want 1", a.noCount)
	}
	if skipped, _ := a.AggregateFastPathStats(); skipped != 1 {
		t.Fatalf("FASTPATH Z hit skipped=%d, want 1", skipped)
	}
}

func TestAggregatorFastPathSkipsReplyTupleNonHostAsAWKI(t *testing.T) {
	a := NewAggregator(fastPathTestConfig(t))
	f := Flow{
		Protocol: "tcp", State: "ESTABLISHED",
		Src: netip.MustParseAddr("203.0.113.9"), Dst: netip.MustParseAddr("198.51.100.20"),
		ReplySrc: netip.MustParseAddr("127.0.0.1"), ReplyDst: netip.MustParseAddr("203.0.113.9"),
		SrcPort: 51000, DstPort: 443, ReplySPort: 443, ReplyDPort: 51000,
		Bytes: [2]uint64{100, 80}, Packets: [2]uint64{1, 1},
	}
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{f}, base)
	if a.active != 0 || len(a.previous) != 0 || a.skipBytes != 0 {
		t.Fatalf("non-host reply source was counted: active=%d previous=%d skip=%d", a.active, len(a.previous), a.skipBytes)
	}
	if got := a.fastEligible[f.Key()].kind; got != aggregateFastIgnore {
		t.Fatalf("non-host reply source cache kind=%d, want ignore", got)
	}
	f.snapshotUnchanged = true
	a.Poll([]Flow{f}, base.Add(time.Second))
	if skipped, eligible := a.AggregateFastPathStats(); skipped != 1 || eligible != 1 {
		t.Fatalf("non-host I hit stats skipped=%d eligible=%d, want 1/1", skipped, eligible)
	}
}

func TestAggregatorFastPathMatchesDisabledPathForIdleRows(t *testing.T) {
	fastCfg := fastPathTestConfig(t)
	slowCfg := fastPathTestConfig(t)
	slowCfg.FastPath = false
	fast := NewAggregator(fastCfg)
	slow := NewAggregator(slowCfg)
	base := time.Now().Add(2 * time.Second)

	flows := []Flow{
		fastPathTestFlow(),
		publicFlow("198.51.100.10", "203.0.113.10", [2]uint64{40, 60}),
		{Protocol: "tcp", State: "ESTABLISHED", Src: netip.MustParseAddr("127.0.0.1"), Dst: netip.MustParseAddr("203.0.113.50")},
		{Protocol: "tcp", State: "ESTABLISHED", Src: netip.MustParseAddr("192.168.1.22"), Dst: netip.MustParseAddr("192.168.1.1"), SrcPort: 50000, DstPort: 53, ReplySrc: netip.MustParseAddr("192.168.1.1"), ReplyDst: netip.MustParseAddr("192.168.1.22"), ReplySPort: 53, ReplyDPort: 50000},
	}
	// First complete poll is the baseline. The second identical snapshot
	// carries hints only into the FASTPATH-enabled aggregator.
	fast.Poll(flows, base)
	slow.Poll(flows, base)
	fastFlows := append([]Flow(nil), flows...)
	for i := range fastFlows {
		fastFlows[i].snapshotUnchanged = true
	}
	now := base.Add(time.Second)
	fast.Poll(fastFlows, now)
	slow.Poll(flows, now)

	fastSnapshot, err := json.Marshal(fast.BuildSnapshot(now, 0))
	if err != nil {
		t.Fatal(err)
	}
	slowSnapshot, err := json.Marshal(slow.BuildSnapshot(now, 0))
	if err != nil {
		t.Fatal(err)
	}
	// BuildSnapshot's process-uptime field is anchored to each Aggregator's
	// constructor wall-clock and is intentionally outside the poll semantics.
	var fastObject, slowObject map[string]any
	if err := json.Unmarshal(fastSnapshot, &fastObject); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(slowSnapshot, &slowObject); err != nil {
		t.Fatal(err)
	}
	delete(fastObject, "up")
	delete(slowObject, "up")
	fastSnapshot, _ = json.Marshal(fastObject)
	slowSnapshot, _ = json.Marshal(slowObject)
	if !reflect.DeepEqual(fastSnapshot, slowSnapshot) {
		t.Fatalf("FASTPATH snapshot differs from normal path\nfast: %s\nslow: %s", fastSnapshot, slowSnapshot)
	}
	if skipped, eligible := fast.AggregateFastPathStats(); skipped != 4 || eligible != 4 {
		t.Fatalf("FASTPATH aggregate stats skipped=%d eligible=%d, want 4/4", skipped, eligible)
	}
}

func TestAggregatorOwnedFlowPathMatchesCopyingPath(t *testing.T) {
	copying := NewAggregator(fastPathTestConfig(t))
	owned := NewAggregator(fastPathTestConfig(t))
	now := time.Now().Add(2 * time.Second)
	flows := []Flow{
		fastPathTestFlow(),
		publicFlow("198.51.100.10", "203.0.113.10", [2]uint64{40, 60}),
	}
	ownedFlows := append([]Flow(nil), flows...)
	copying.PollWithWiFiAtEpoch(flows, nil, false, now, now.Unix())
	owned.PollWithWiFiAtEpochOwned(ownedFlows, nil, false, now, now.Unix())

	copyingJSON, err := json.Marshal(copying.BuildSnapshot(now, 0))
	if err != nil {
		t.Fatal(err)
	}
	ownedJSON, err := json.Marshal(owned.BuildSnapshot(now, 0))
	if err != nil {
		t.Fatal(err)
	}
	var copyingObject, ownedObject map[string]any
	if err := json.Unmarshal(copyingJSON, &copyingObject); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(ownedJSON, &ownedObject); err != nil {
		t.Fatal(err)
	}
	delete(copyingObject, "up")
	delete(ownedObject, "up")
	copyingJSON, _ = json.Marshal(copyingObject)
	ownedJSON, _ = json.Marshal(ownedObject)
	if !reflect.DeepEqual(copyingJSON, ownedJSON) {
		t.Fatalf("owned-flow poll differs from copying poll\ncopying: %s\nowned: %s", copyingJSON, ownedJSON)
	}
}

func TestAggregatorFastPathDisabledIgnoresSnapshotHint(t *testing.T) {
	cfg := fastPathTestConfig(t)
	cfg.FastPath = false
	a := NewAggregator(cfg)
	f := fastPathTestFlow()
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{f}, base)
	f.snapshotUnchanged = true
	a.Poll([]Flow{f}, base.Add(time.Second))
	if skipped, eligible := a.AggregateFastPathStats(); skipped != 0 || eligible != 0 {
		t.Fatalf("disabled FASTPATH stats skipped=%d eligible=%d", skipped, eligible)
	}
}

func TestAggregatorFastPathRechecksMarkerlessAppsMapWhenContentChanges(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	flow := fastPathTestFlow()
	key := flow.Key()
	write := func(app string) {
		t.Helper()
		row := key + "\t" + app + "\t" + app + ".example\tflow\n"
		if err := os.WriteFile(appsMap, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("FirstApp")
	cfg := fastPathTestConfig(t)
	cfg.AppsMap = appsMap // intentionally no .ver: exercise legacy poll-reload mode
	a := NewAggregator(cfg)
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{flow}, base)
	if got := a.L().flows[key].app; got != "FirstApp" {
		t.Fatalf("initial markerless app label = %q, want FirstApp", got)
	}

	write("SecondApp")
	flow.snapshotUnchanged = true
	a.Poll([]Flow{flow}, base.Add(time.Second))
	if got := a.L().flows[key].app; got != "SecondApp" {
		t.Fatalf("FASTPATH hid changed markerless apps.map content: app=%q skipped=%d", got, a.fastPathSkipped)
	}
}

func TestAggregatorFastPathRechecksMarkerlessDNSMapWhenContentChanges(t *testing.T) {
	dir := t.TempDir()
	dnsMap := filepath.Join(dir, "dns.map")
	flow := fastPathTestFlow()
	write := func(host, app string) {
		t.Helper()
		expiry := time.Now().Add(time.Hour).Unix()
		row := fmt.Sprintf("%s\t%s\t%s\t%s\t%d\t\t%d\n", flow.Src, flow.Dst, host, app, expiry, expiry)
		if err := os.WriteFile(dnsMap, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(dnsMap, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := fastPathTestConfig(t)
	cfg.DNSMap = dnsMap // markerless legacy writer
	cfg.DNSOldMap = filepath.Join(dir, "dns.old")
	a := NewAggregator(cfg)
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{flow}, base)
	write("video.example.com", "VideoApp")
	flow.snapshotUnchanged = true
	a.Poll([]Flow{flow}, base.Add(time.Second))
	st := a.L().flows[flow.Key()]
	if st == nil || st.app != "VideoApp" || st.host != "video.example.com" {
		t.Fatalf("FASTPATH hid changed markerless dns.map content: state=%#v skipped=%d", st, a.fastPathSkipped)
	}
}

func TestAggregatorFastPathRechecksMarkerlessSNIMapWhenContentChanges(t *testing.T) {
	dir := t.TempDir()
	sniMap := filepath.Join(dir, "sni.map")
	flow := fastPathTestFlow()
	if err := os.WriteFile(sniMap, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := fastPathTestConfig(t)
	cfg.SNIMap = sniMap // markerless legacy writer
	a := NewAggregator(cfg)
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{flow}, base)
	expiry := base.Add(time.Hour).Unix()
	row := fmt.Sprintf("%s\t%s\t%d\t%d\tmedia.example.com\t%d\n", flow.Src, flow.Dst, flow.SrcPort, flow.DstPort, expiry)
	if err := os.WriteFile(sniMap, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	flow.snapshotUnchanged = true
	a.Poll([]Flow{flow}, base.Add(time.Second))
	st := a.L().flows[flow.Key()]
	if st == nil || st.host != "media.example.com" || st.hostSrc != "sni" {
		t.Fatalf("FASTPATH hid changed markerless sni.map content: state=%#v skipped=%d", st, a.fastPathSkipped)
	}
}

func TestAggregatorFastPathRechecksEmptyMarkerRDNSMapWhenContentChanges(t *testing.T) {
	dir := t.TempDir()
	rdnsMap := filepath.Join(dir, "rdns.map")
	if err := os.WriteFile(rdnsMap, nil, 0600); err != nil {
		t.Fatal(err)
	}
	// A present but empty version marker is AWK's poll-reload mode; it differs
	// from a missing marker, which is represented by the stable "-" sentinel.
	if err := os.WriteFile(rdnsMap+".ver", []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := fastPathTestConfig(t)
	cfg.OutputDir = dir
	cfg.RDNSNames = true
	a := NewAggregator(cfg)
	flow := fastPathTestFlow()
	base := time.Now().Add(2 * time.Second)
	a.Poll([]Flow{flow}, base)
	row := fmt.Sprintf("%s\tresolver.example.net\t%d\n", flow.Dst, base.Add(time.Hour).Unix())
	if err := os.WriteFile(rdnsMap, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	flow.snapshotUnchanged = true
	a.Poll([]Flow{flow}, base.Add(time.Second))
	st := a.L().flows[flow.Key()]
	if st == nil || st.host != "resolver.example.net" || st.hostSrc != "rdns" {
		t.Fatalf("FASTPATH hid changed empty-marker rdns.map content: state=%#v skipped=%d", st, a.fastPathSkipped)
	}
}

func TestAggregateFastPathRevalidatesNativeDPIFlowLabels(t *testing.T) {
	a := NewAggregator(Config{FastPath: true, Apps: true, Interval: time.Second})
	key := "native-dpi-fast-path"
	a.previous[key] = flowBaseline{}
	a.fastEligible[key] = aggregateFastEntry{kind: aggregateFastCounted}
	a.L().flows[key] = &flowState{app: "HTTPS", appSrc: "native-dpi",
		nativeDPIProtocolID:       uint16(netifyProtoHTTPS),
		nativeDPIMasterProtocolID: uint16(netifyProtoTLS)}
	if a.aggregateFastCanSkip(key) {
		t.Fatal("fast path skipped native DPI flow; expiring dpi.map label would not be revalidated")
	}
}
