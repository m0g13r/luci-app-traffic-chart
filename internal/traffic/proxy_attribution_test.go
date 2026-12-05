package traffic

import (
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppMaxUsesAccountingKeyForRouterProxyPoolsButNotTopFlows(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	content := "tcp|192.168.1.1|203.0.113.9|50000|443\tYouTube\twww.youtube.com\tflow\n" +
		"tcp|192.168.1.1|203.0.113.10|50001|443\tNetflix\twww.netflix.com\tflow\n"
	if err := os.WriteFile(appsMap, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, AppsMap: appsMap, Interval: time.Second,
		AppMax: 1, AppMaxSet: true, AttrTotals: true,
		AttrMinBytes: 1, AttrMinShare: 0, AttrTolerance: 0.6,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	first, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.1 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.10 sport=50001 dport=443 packets=10 bytes=500 src=203.0.113.10 dst=192.168.1.1 sport=443 dport=50001 packets=8 bytes=400")
	if err != nil {
		t.Fatal(err)
	}
	flows := []Flow{first, second}
	t0 := time.Unix(1_800_000_300, 0)
	a.Poll(flows, t0)
	if !a.attrOrderState().rt.Contains("YouTube") || !a.attrOrderState().rt.Contains("(other)") {
		t.Fatalf("zero-delta router acct() calls did not create rti keys: %v", a.attrOrderState().rt.Keys())
	}
	flows[0].Bytes[1] += 200
	flows[0].Packets[1]++
	flows[1].Bytes[1] += 100
	flows[1].Packets[1]++
	a.Poll(flows, t0.Add(time.Second))

	if a.apps["YouTube"] == nil || a.apps["(other)"] == nil || a.apps["Netflix"] != nil {
		t.Fatalf("APP_MAX app accounting = %#v, want YouTube + (other)", a.apps)
	}
	if got := len(a.proxyRouter[0]["YouTube"]); got != 1 {
		t.Fatalf("YouTube router proxy samples = %d, want 1 (pool=%#v)", got, a.proxyRouter[0])
	}
	if got := len(a.proxyRouter[0]["(other)"]); got != 1 {
		t.Fatalf("capped router proxy samples = %d, want 1 (pool=%#v)", got, a.proxyRouter[0])
	}
	if _, ok := a.proxyRouter[0]["Netflix"]; ok {
		t.Fatalf("router proxy pool retained uncapped Netflix key: %#v", a.proxyRouter[0])
	}
	visible := make(map[string]bool)
	for _, row := range a.flows {
		visible[row.App] = true
	}
	if len(visible) != 2 || !visible["YouTube"] || !visible["Netflix"] {
		t.Fatalf("top_flows labels were capped with accounting names: %#v", a.flows)
	}
}

func TestProxyWiredCreditUsesAWKHalfByteThresholds(t *testing.T) {
	tests := []struct {
		name        string
		total       float64
		wifiCovered float64
		deviceTotal float64
		want        float64
		wantCount   uint64
	}{
		{name: "wifi remainder below half byte", total: 1, wifiCovered: 3, deviceTotal: 5, want: 0, wantCount: 0},
		{name: "wifi below half byte", total: 1, wifiCovered: 2, deviceTotal: 5, want: 1, wantCount: 1},
		{name: "wired remainder above half byte", total: 3, wifiCovered: 4, deviceTotal: 5, want: 0.6, wantCount: 1},
		{name: "all wifi", total: 4, wifiCovered: 5, deviceTotal: 5, want: 0, wantCount: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := proxyWiredCredit(tt.total, tt.wifiCovered, tt.deviceTotal)
			if math.Abs(got-tt.want) > 1e-12 {
				t.Fatalf("proxyWiredCredit(%v,%v,%v)=%v want %v", tt.total, tt.wifiCovered, tt.deviceTotal, got, tt.want)
			}
			if gotCount := roundedProxyCount(got); gotCount != tt.wantCount {
				t.Fatalf("rounded proxy wired count=%d want %d from exact=%v", gotCount, tt.wantCount, got)
			}
		})
	}
}

func TestConsumeProxySamplesPreservesPollMixProportionally(t *testing.T) {
	samples := []*proxySample{
		{bytes: 100, packets: 10},
		{bytes: 300, packets: 30},
	}

	consumeProxySamples(samples, 100)

	if samples[0].bytes != 75 || samples[1].bytes != 225 {
		t.Fatalf("remaining bytes = [%v %v], want proportional [75 225]", samples[0].bytes, samples[1].bytes)
	}
	if samples[0].packets+samples[1].packets != 40 {
		t.Fatalf("remaining packets = %v, want 40", samples[0].packets+samples[1].packets)
	}
	if samples[0].packets != 10 || samples[1].packets != 30 {
		t.Fatalf("qv byte-only consumption changed packet metadata = [%v %v], want unchanged [10 30]", samples[0].packets, samples[1].packets)
	}
}

func TestConsumeProxyPairReassignsBytesAcrossSourcePollsProportionally(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true})
	a.proxyPoll = 3
	a.devices["router"] = &DeviceRow{Name: "Router", Counts: Counts{InBytes: 400, InPackets: 40}, Top: []any{}}
	a.rateSnapshots = []rateSnapshot{
		{poll: 1, devices: map[string]rateCounters{"router": {in: 100}}},
		{poll: 2, devices: map[string]rateCounters{"router": {in: 400}}},
	}
	a.proxyRouter[0]["HTTPS"] = []*proxySample{
		{at: now, poll: 1, app: "HTTPS", remote: "203.0.113.10", bytes: 100, initialBytes: 100, packets: 10},
		{at: now, poll: 2, app: "HTTPS", remote: "203.0.113.10", bytes: 300, initialBytes: 300, packets: 30},
	}
	a.proxyDevices[0]["client"] = []*proxySample{
		{at: now, poll: 1, deviceKey: "client", deviceName: "Client", bytes: 100, packets: 10},
		{at: now, poll: 2, deviceKey: "client", deviceName: "Client", bytes: 300, packets: 30},
	}

	a.consumeProxyPair(0, "HTTPS", "client", 100, 100, now)

	if got := a.devices["router"].InBytes; got != 300 {
		t.Fatalf("router bytes = %d, want 300", got)
	}
	if got := a.devices["client"].InBytes; got != 100 {
		t.Fatalf("client bytes = %d, want 100", got)
	}
	if got := a.rateSnapshots[0].devices["router"].in; got != 75 {
		t.Fatalf("poll 1 router baseline = %d, want 75", got)
	}
	if got := a.rateSnapshots[0].devices["client"].in; got != 25 {
		t.Fatalf("poll 1 client baseline = %d, want 25", got)
	}
	if got := a.rateSnapshots[1].devices["router"].in; got != 300 {
		t.Fatalf("poll 2 router baseline = %d, want 300", got)
	}
	if got := a.rateSnapshots[1].devices["client"].in; got != 100 {
		t.Fatalf("poll 2 client baseline = %d, want 100", got)
	}

	remaining := a.proxyRouter[0]["HTTPS"]
	if len(remaining) != 2 || remaining[0].bytes != 75 || remaining[1].bytes != 225 {
		t.Fatalf("remaining router poll samples = %#v, want [75 225]", remaining)
	}
	deviceRemaining := a.proxyDevices[0]["client"]
	if len(deviceRemaining) != 2 || deviceRemaining[0].bytes != 75 || deviceRemaining[1].bytes != 225 {
		t.Fatalf("remaining client poll samples = %#v, want [75 225]", deviceRemaining)
	}
}

func TestProxyPoolsKeepAWKFractionalResidualsAfterPartialCredit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true})
	a.proxyPoll = 3
	a.devices["router"] = &DeviceRow{Name: "Router", Counts: Counts{InBytes: 400, InPackets: 40}, Top: []any{}}
	a.proxyRouter[0]["HTTPS"] = []*proxySample{
		{poll: 1, app: "HTTPS", bytes: 100, initialBytes: 100, packets: 10},
		{poll: 2, app: "HTTPS", bytes: 300, initialBytes: 300, packets: 30},
	}
	a.proxyDevices[0]["client"] = []*proxySample{{poll: 3, deviceKey: "client", deviceName: "Client", bytes: 1}}

	a.consumeProxyPair(0, "HTTPS", "client", 1, 1, now)
	remaining := a.proxyRouter[0]["HTTPS"]
	if len(remaining) != 2 {
		t.Fatalf("fractional router samples were dropped: %#v", remaining)
	}
	if math.Abs(remaining[0].bytes-99.75) > 1e-9 || math.Abs(remaining[1].bytes-299.25) > 1e-9 {
		t.Fatalf("router residuals = [%v %v], want [99.75 299.25]", remaining[0].bytes, remaining[1].bytes)
	}
	if math.Abs(remaining[0].packets-9.975) > 1e-9 || math.Abs(remaining[1].packets-29.925) > 1e-9 {
		t.Fatalf("packet residuals = [%v %v], want [9.975 29.925]", remaining[0].packets, remaining[1].packets)
	}
	if _, ok := a.proxyDevices[0]["client"]; ok {
		t.Fatal("fully credited qv pool must be removed")
	}
}

func TestProportionalSharesAreExactAndDeterministic(t *testing.T) {
	got := proportionalShares(7, []uint64{10, 10, 10})
	want := []uint64{3, 2, 2}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("shares = %v, want %v", got, want)
		}
	}
	var sum uint64
	for _, share := range got {
		sum += share
	}
	if sum != 7 {
		t.Fatalf("shares sum = %d, want 7", sum)
	}
}

func TestProxyPairKeepsWiFiCoverageProportionalAcrossPollSamples(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrMinBytes: 1, AttrMinShare: 0, AttrTolerance: 0.25,
	})
	a.proxyPoll = 3
	a.devices["router"] = &DeviceRow{Name: "Router", Counts: Counts{InBytes: 300, InPackets: 30}, Top: []any{}}
	tokenShort, tokenHour, tokenDay := a.histRelations, a.histHour, a.histDay
	a.proxyRouter[0]["HTTPS"] = []*proxySample{
		{at: now, poll: 1, app: "HTTPS", bytes: 100, initialBytes: 100, packets: 10, shortToken: tokenShort, hourToken: tokenHour, dayToken: tokenDay},
		{at: now, poll: 2, app: "HTTPS", bytes: 200, initialBytes: 200, packets: 20, shortToken: tokenShort, hourToken: tokenHour, dayToken: tokenDay},
	}
	a.proxyDevices[0]["client"] = []*proxySample{
		{at: now, poll: 1, deviceKey: "client", deviceName: "Client", bytes: 100, packets: 10, wifi: true, shortToken: tokenShort, hourToken: tokenHour, dayToken: tokenDay},
		{at: now, poll: 2, deviceKey: "client", deviceName: "Client", bytes: 300, packets: 30, wifi: false, shortToken: tokenShort, hourToken: tokenHour, dayToken: tokenDay},
	}

	a.matchProxyDirection(0, now, 1)

	if got := a.devices["client"].InBytes; got != 225 {
		t.Fatalf("wired client bytes = %d, want 225 (300 matched bytes less 75 Wi-Fi-covered bytes)", got)
	}
	remaining := a.proxyDevices[0]["client"]
	if len(remaining) != 2 || remaining[0].bytes != 25 || remaining[1].bytes != 75 {
		t.Fatalf("remaining client poll samples = %#v, want [25 75]", remaining)
	}
	if !remaining[0].wifi || remaining[1].wifi {
		t.Fatalf("remaining Wi-Fi coverage flags changed: %#v", remaining)
	}
	if got := remaining[0].bytes * 100 / (remaining[0].bytes + remaining[1].bytes); got != 25 {
		t.Fatalf("remaining Wi-Fi share = %v%%, want 25%%", got)
	}
}

func TestRouterProxyAttributionIncludesLegacyFallbackApplication(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:51"
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrPorts: []uint16{3128}, AttrMinBytes: 100, AttrMinShare: 0.25,
		AttrTolerance: 0.6,
		LANPrefixes:   []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:     map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.51"] = mac
	a.macName[mac] = "unclassified-client"

	// Port 50000 has no friendly fallback name. The AWK fbname() rule
	// deliberately collapses unregistered ports >= 32768 to [tcp]; that
	// non-empty fallback must remain eligible for volume-based attribution.
	if got := fbname("tcp|50000", "tcp"); got != "[tcp]" {
		t.Fatalf("high-port fallback=%q, want [tcp] like legacy fbname()", got)
	}
	routerWAN, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.51 sport=50001 dport=50000 packets=0 bytes=0 src=203.0.113.51 dst=192.168.1.1 sport=50000 dport=50001 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}
	clientProxy, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.51 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.51 sport=3128 dport=51000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Unix(1_800_000_100, 0)
	a.Poll([]Flow{routerWAN, clientProxy}, t0)
	routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
	clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second))

	if got := a.devices[mac]; got == nil || got.InBytes != 950 {
		t.Fatalf("fallback application traffic was not attributed to client: %#v", got)
	}
	if got := a.devices["router"]; got == nil || got.InBytes != 50 {
		t.Fatalf("router remainder after fallback attribution = %#v, want 50 bytes", got)
	}
}

func TestProxyAttributionPairsMultipleConcurrentClientsAndApps(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrTopApps: true, Tooltips: true,
		AttrMinBytes: 1, AttrMinShare: 0, AttrTolerance: 0.1,
	})
	a.proxyPoll = 2
	a.devices["router"] = &DeviceRow{Name: "Router", Counts: Counts{InBytes: 3000}, Top: []any{}}

	// Two simultaneously active upstream apps and two LAN clients have close,
	// but distinct, volume signatures. The greedy 1:1 matcher must pair the
	// nearest volume and must not attribute either client twice.
	a.proxyRouter[0]["QUIC"] = []*proxySample{{
		at: now, poll: 1, app: "QUIC", remote: "203.0.113.61",
		bytes: 2000, initialBytes: 2000, packets: 20,
	}}
	a.proxyRouter[0]["HTTPS"] = []*proxySample{{
		at: now, poll: 1, app: "HTTPS", remote: "203.0.113.62",
		bytes: 1000, initialBytes: 1000, packets: 10,
	}}
	a.proxyDevices[0]["client-a"] = []*proxySample{{
		at: now, poll: 1, deviceKey: "client-a", deviceName: "Client A", bytes: 1980, packets: 20,
	}}
	a.proxyDevices[0]["client-b"] = []*proxySample{{
		at: now, poll: 1, deviceKey: "client-b", deviceName: "Client B", bytes: 990, packets: 10,
	}}

	a.matchProxyDirection(0, now, 1)

	if got := a.devices["client-a"]; got == nil || got.InBytes != 1980 {
		t.Fatalf("client-a bytes = %#v, want 1980", got)
	}
	if got := a.devices["client-b"]; got == nil || got.InBytes != 990 {
		t.Fatalf("client-b bytes = %#v, want 990", got)
	}
	if got := a.devices["router"]; got.InBytes != 30 {
		t.Fatalf("router remainder = %d, want 30", got.InBytes)
	}
	if got := a.liveRelations.deviceApps["client-a"][historyKey("QUIC")]; got == nil || got.InBytes != 1980 {
		t.Fatalf("client-a application mapping = %#v, want QUIC/1980", got)
	}
	if got := a.liveRelations.deviceApps["client-b"][historyKey("HTTPS")]; got == nil || got.InBytes != 990 {
		t.Fatalf("client-b application mapping = %#v, want HTTPS/990", got)
	}
	if got := a.liveRelations.deviceApps["client-a"][historyKey("HTTPS")]; got != nil {
		t.Fatalf("client-a received cross-attributed HTTPS traffic: %#v", got)
	}
	if got := a.liveRelations.deviceApps["client-b"][historyKey("QUIC")]; got != nil {
		t.Fatalf("client-b received cross-attributed QUIC traffic: %#v", got)
	}
}

func TestProxyPoolsDoNotExpireOnIncompleteConntrackPoll(t *testing.T) {
	now := time.Unix(1_800_000_700, 0)
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrWindow: 2 * time.Second, AttrMinBytes: 1, AttrMinShare: 0,
		AttrTolerance: 0.6,
	})
	if a.cfg.AttrPolls != 3 {
		t.Fatalf("ATTR_POLLS=%d want 3", a.cfg.AttrPolls)
	}
	a.devices["router"] = &DeviceRow{Name: "Router", Counts: Counts{InBytes: 1000}, Top: []any{}}
	a.proxyPoll = 1
	a.proxyRouter[0]["HTTPS"] = []*proxySample{{
		at: now, poll: 1, app: "HTTPS", remote: "203.0.113.70",
		bytes: 1000, initialBytes: 1000, packets: 10,
	}}

	// Three incomplete reads advance n beyond ATTR_POLLS, but the reference
	// returns from parse_pass() before router_attribute()/attr_expire().
	for i := 0; i < 3; i++ {
		a.PollIncomplete(nil, false, now.Add(time.Duration(i+1)*time.Second))
	}
	if got := len(a.proxyRouter[0]["HTTPS"]); got != 1 {
		t.Fatalf("incomplete ctnetlink reads expired the router pool: samples=%d", got)
	}

	// The next complete parse still gets its matching attempt before the
	// overdue sample is expired. This is the reference's return-after-short-read
	// behavior, not a wall-clock TTL.
	a.proxyDevices[0]["client"] = []*proxySample{{
		at: now.Add(4 * time.Second), poll: a.proxyPoll + 1,
		deviceKey: "client", deviceName: "Client", bytes: 950, packets: 10,
	}}
	a.PollWithWiFi(nil, nil, false, now.Add(4*time.Second))
	if got := a.devices["client"]; got == nil || got.InBytes != 950 {
		t.Fatalf("first complete poll after incomplete reads did not match overdue sample: %#v", got)
	}
	if len(a.proxyRouter[0]["HTTPS"]) != 0 {
		t.Fatalf("leftover router pool should expire after the complete poll's match: %#v", a.proxyRouter[0]["HTTPS"])
	}
}

func TestConntrackTupleReuseKeepsPendingProxyPoolSamples(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true})
	a.proxyPoll = 7
	router := &proxySample{poll: 6, app: "HTTPS", bytes: 400, packets: 4}
	device := &proxySample{poll: 6, deviceKey: "client", bytes: 400, packets: 4}
	a.proxyRouter[0]["HTTPS"] = []*proxySample{router}
	a.proxyDevices[0]["client"] = []*proxySample{device}
	a.previous["same-tuple"] = flowBaseline{}

	a.invalidateConntrackFlowAt("same-tuple", time.Unix(1_800_000_000, 0))

	if router.bytes != 400 || device.bytes != 400 {
		t.Fatalf("tuple reuse discarded accounted pool bytes: router=%v device=%v", router.bytes, device.bytes)
	}
	if got := len(a.proxyRouter[0]["HTTPS"]); got != 1 {
		t.Fatalf("router pool sample count=%d, want 1", got)
	}
	if got := len(a.proxyDevices[0]["client"]); got != 1 {
		t.Fatalf("device pool sample count=%d, want 1", got)
	}
}

func TestConfirmedConntrackFlushPreservesAndAgesAWKProxyPools(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true})
	a.proxyPoll = 11
	router := &proxySample{poll: 10, app: "HTTPS", bytes: 600, packets: 6}
	device := &proxySample{poll: 10, deviceKey: "client", bytes: 600, packets: 6}
	a.proxyRouter[1]["HTTPS"] = []*proxySample{router}
	a.proxyDevices[1]["client"] = []*proxySample{device}

	a.resetConntrackGenerationAt(time.Unix(1_800_000_000, 0))

	if a.proxyPoll != 11 {
		t.Fatalf("proxy poll sequence reset to %d, want 11", a.proxyPoll)
	}
	if router.bytes != 600 || device.bytes != 600 {
		t.Fatalf("confirmed conntrack flush discarded pending bytes: router=%v device=%v", router.bytes, device.bytes)
	}
	if got := len(a.proxyRouter[1]["HTTPS"]); got != 1 {
		t.Fatalf("router pool sample count=%d, want 1", got)
	}
	if got := len(a.proxyDevices[1]["client"]); got != 1 {
		t.Fatalf("device pool sample count=%d, want 1", got)
	}
}

func TestProxyPoolFractionalCreditsRoundOnlyAtPublishedCounters(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true})
	a.proxyPoll = 2
	a.devices["router"] = &DeviceRow{Name: "Router", Counts: Counts{InBytes: 2, InPackets: 2}, Top: []any{}}
	a.proxyRouter[0]["HTTPS"] = []*proxySample{{
		at: now, poll: 1, app: "HTTPS", remote: "203.0.113.8",
		bytes: 2, initialBytes: 2, packets: 2,
	}}
	a.proxyDevices[0]["client"] = []*proxySample{{
		at: now, poll: 1, deviceKey: "client", deviceName: "Client", bytes: 2, packets: 2,
	}}

	// Four 0.4-byte credits must be accumulated as 1.6, not rounded to
	// one byte at each poll. The AWK reference only applies %.0f at JSON emit.
	for i := 0; i < 4; i++ {
		a.consumeProxyPair(0, "HTTPS", "client", 0.4, 0.4, now.Add(time.Duration(i)*time.Second))
	}
	if got := a.devices["router"]; got == nil || got.InBytes != 0 || got.InPackets != 0 {
		t.Fatalf("router counters rounded each fractional debit instead of total 0.4: %#v", got)
	}
	if got := a.devices["client"]; got == nil || got.InBytes != 2 || got.InPackets != 2 {
		t.Fatalf("client counters did not round accumulated 1.6 to 2: %#v", got)
	}
	if len(a.proxyRouter[0]["HTTPS"]) != 0 || len(a.proxyDevices[0]["client"]) != 0 {
		t.Fatalf("sub-half residual pools should be discarded after matching: router=%#v client=%#v", a.proxyRouter[0]["HTTPS"], a.proxyDevices[0]["client"])
	}
}

func TestGoneSweepPendingRouterFlowIsNotAddedToProxyPool(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		AttrTotals: true, AttrPolls: 5,
	})
	a.lastPoll = now.Add(-time.Second)
	// Model a flow whose generation is old enough for the AWK GONE_SWEEP
	// guard (n - gen[key] > 3), in addition to the elapsed-time threshold.
	a.awkPoll = 5

	const key = "pending-router-flow"
	a.previous[key] = flowBaseline{LastSeen: now.Add(-a.goneGraceWindow - time.Second), LastSeenPoll: 1}
	a.L().flows[key] = &flowState{sv: "tcp|443"}
	a.L().pending[key] = &pendingFlow{
		class: trafficClass{deviceKey: "router", deviceName: "Router", remote: "203.0.113.7"},
		inB:   950, inP: 10, first: now.Add(-10 * time.Second),
		remote: "203.0.113.7", proto: "tcp", isRouterWAN: true,
	}

	// PollWithWiFi runs matchProxyAttribution() before the missing-flow sweep,
	// exactly as parse_pass() runs router_attribute() before GONE_SWEEP.
	a.PollWithWiFi(nil, nil, false, now)

	if got := a.apps["HTTPS"]; got == nil || got.InBytes != 950 || got.InPackets != 10 {
		t.Fatalf("late pending release was not retained in app totals: %#v", got)
	}
	if len(a.proxyRouter[0]) != 0 || len(a.proxyRouter[1]) != 0 {
		t.Fatalf("GONE_SWEEP incorrectly re-entered router attribution pools: down=%#v up=%#v", a.proxyRouter[0], a.proxyRouter[1])
	}
	if _, ok := a.L().pending[key]; ok {
		t.Fatal("gone flow remained pending after GONE_SWEEP")
	}
	if _, ok := a.previous[key]; ok {
		t.Fatal("gone flow retained its conntrack baseline")
	}
}

func TestPendingRouterFlowResolvedDuringParseEntersCurrentProxyPool(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		AttrTotals: true, AttrPolls: 5,
	})
	// Model the current AWK n after the poll counters have advanced. A Netify
	// resolution inside parse_pass() calls acct() before router_attribute().
	a.proxyPoll, a.awkPoll, a.awkPollOffset = 5, 11, 6
	a.lastPoll = now
	const key = "pending-router-flow"
	a.L().flows[key] = &flowState{sv: "tcp|443"}
	a.L().pending[key] = &pendingFlow{
		class: trafficClass{deviceKey: "router", deviceName: "Router", remote: "203.0.113.7"},
		inB:   950, inP: 10, first: now.Add(-time.Second),
		remote: "203.0.113.7", proto: "tcp", isRouterWAN: true,
	}

	a.releasePending(key, a.L().flows[key])
	a.matchProxyAttribution(now, 1)

	st := a.attrOrderState()
	poolKey := awkAttrKey(0, 11, "HTTPS")
	if !st.qr.Contains(poolKey) {
		t.Fatalf("in-parse Netify release did not enter current qr key %q; qr order=%v", poolKey, st.qr.Keys())
	}
	if got := st.qrVal[poolKey]; got != 950 {
		t.Fatalf("current qr byte pool=%v, want 950", got)
	}
	if got := st.qrpVal[poolKey]; got != 10 {
		t.Fatalf("current qrp packet pool=%v, want 10", got)
	}
}

func TestPendingRouterFlowResolutionDoesNotDoubleCountCurrentPollSample(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	// A nonmatching entry keeps the Netify map active while the router flow is
	// initially unresolved. The target tuple is published in the third poll.
	initialMap := "tcp|192.168.1.9|203.0.113.99|50999|443\tOtherApp\tother.example.net\tflow\n"
	if err := os.WriteFile(appsMap, []byte(initialMap), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, AppsMap: appsMap, Interval: time.Second,
		AttrTotals: true, AttrMinBytes: 1, AttrMinShare: 0,
		AttrTolerance: 0.6,
		LANPrefixes:   []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:     map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.1 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	flows := []Flow{flow}
	t0 := time.Unix(1_800_000_400, 0)
	a.Poll(flows, t0) // warm baseline; no traffic is accounted yet

	flows[0].Bytes[1] += 100
	flows[0].Packets[1]++
	a.Poll(flows, t0.Add(time.Second)) // first live delta creates pending state
	if _, ok := a.L().pending[flow.Key()]; !ok {
		t.Fatalf("unmatched router flow did not enter Netify pending state: apps=%d idxLines=%d appMap=%#v flowKey=%q flows=%#v", len(a.appMap), a.L().idx.lines, a.appMap, flow.Key(), a.L().flows)
	}

	resolvedMap := initialMap + "tcp|192.168.1.1|203.0.113.9|50000|443\tYouTube\twww.youtube.com\tflow\n"
	if err := os.WriteFile(appsMap, []byte(resolvedMap), 0600); err != nil {
		t.Fatal(err)
	}
	flows[0].Bytes[1] += 100
	flows[0].Packets[1]++
	a.Poll(flows, t0.Add(2*time.Second)) // prior + current deltas are released once

	if _, ok := a.L().pending[flow.Key()]; ok {
		t.Fatal("resolved router flow remained pending")
	}
	samples := a.proxyRouter[0]["YouTube"]
	if len(samples) != 1 {
		t.Fatalf("resolved router pool samples = %#v, want one cumulative sample", samples)
	}
	if got := samples[0].bytes; got != 200 {
		t.Fatalf("resolved router sample bytes = %.0f, want cumulative 200 (current poll must not be booked twice)", got)
	}
	if got := samples[0].packets; got != 2 {
		t.Fatalf("resolved router sample packets = %.0f, want cumulative 2", got)
	}
}
