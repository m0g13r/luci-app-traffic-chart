package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPollUsesNetifyLabelsForAppAndHostAttribution(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	line := "tcp|192.168.1.22|203.0.113.9|50000|443\tYouTube\twww.youtube.com\tflow\n"
	if err := os.WriteFile(appsMap, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, AppsMap: appsMap, Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{f}, t0) // warm baseline
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	f.Packets[0]++
	f.Packets[1]++
	a.Poll([]Flow{f}, t0.Add(time.Second))

	app := a.apps["YouTube"]
	if app == nil || app.OutBytes != 200 || app.InBytes != 100 {
		t.Fatalf("Netify app totals not attributed: %#v; all apps=%#v", app, a.apps)
	}
	host := a.hosts["youtube.com"]
	if host == nil || host.OutBytes != 200 || host.InBytes != 100 {
		t.Fatalf("registrable host totals not attributed: %#v; all hosts=%#v", host, a.hosts)
	}
	device := a.devices["192.168.1.22"]
	if device == nil || device.OutBytes != 200 || device.InBytes != 100 {
		t.Fatalf("device totals missing or double-counted: %#v", device)
	}
	if len(a.flows) != 1 || a.flows[0].App != "YouTube" || a.flows[0].Host != "www.youtube.com" {
		t.Fatalf("top-flow labels not exposed: %#v", a.flows)
	}
}

func TestInboundFallbackUsesOriginalTupleDestinationPort(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=10 bytes=1000 src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	class, ok := a.classify(f)
	if !ok || class.port != 443 {
		t.Fatalf("inbound service port=%d, ok=%t; want 443", class.port, ok)
	}
	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{f}, t0)
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	a.Poll([]Flow{f}, t0.Add(time.Second))
	// The awk reference's fbname() and top_flows.port both use dport from
	// the ORIGINAL conntrack tuple. Here that is 50000 (ephemeral), not
	// 443 from the reply tuple's destination/service port.
	if got := a.apps["[tcp]"]; got == nil || got.InBytes != 200 || got.OutBytes != 100 {
		t.Fatalf("inbound fallback app attribution incorrect: %#v", got)
	}
	if len(a.flows) == 0 || a.flows[0].Port != "50000" {
		t.Fatalf("inbound top-flow port=%v; want original tuple dport 50000", a.flows)
	}
}

func TestPollUsesDNSMapForLabelsAndAlertGroups(t *testing.T) {
	dir := t.TempDir()
	dnsMap := filepath.Join(dir, "dns.map")
	expiry := time.Unix(1800003600, 0).Unix()
	line := "192.168.1.22\t203.0.113.9\tvideo.example.com\tVideoApp\t" +
		fmt.Sprint(expiry) + "\tcategory-porn\t" + fmt.Sprint(expiry) + "\n"
	if err := os.WriteFile(dnsMap, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, DNSMap: dnsMap, DNSOldMap: filepath.Join(dir, "dns.old"),
		Interval: time.Second, AlertGroups: []string{"category-porn"},
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{f}, t0)
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	a.Poll([]Flow{f}, t0.Add(time.Second))

	app := a.apps[withWarningMarker("VideoApp")]
	if app == nil || app.OutBytes != 200 || app.InBytes != 100 || !app.Warn {
		t.Fatalf("DNS app/group attribution incorrect: %#v; all apps=%#v", app, a.apps)
	}
	host := a.hosts[withWarningMarker("example.com")]
	if host == nil || host.OutBytes != 200 || host.InBytes != 100 || !host.Warn {
		t.Fatalf("DNS host/group attribution incorrect: %#v; all hosts=%#v", host, a.hosts)
	}
	device := a.devices["192.168.1.22"]
	if device == nil || !device.Warn {
		t.Fatalf("device warning marker not propagated: %#v", device)
	}
}

func TestPollUsesRouterScopedDNSForProxyUpstreamFlow(t *testing.T) {
	dir := t.TempDir()
	dnsMap := filepath.Join(dir, "dns.map")
	expiry := time.Unix(1800003600, 0).Unix()
	line := "192.168.1.1\t203.0.113.77\tstream.example.net\tStreamApp\t" +
		fmt.Sprint(expiry) + "\tcategory-video\t" + fmt.Sprint(expiry) + "\n"
	if err := os.WriteFile(dnsMap, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, DNSMap: dnsMap, DNSOldMap: filepath.Join(dir, "dns.old"),
		Interval: time.Second, AlertGroups: []string{"category-video"}, DNSAnyClient: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.77 sport=51000 dport=443 packets=10 bytes=1000 src=203.0.113.77 dst=192.168.1.1 sport=443 dport=51000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{f}, t0) // warm baseline
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	f.Packets[0]++
	f.Packets[1]++
	a.Poll([]Flow{f}, t0.Add(time.Second))

	app := a.apps[withWarningMarker("StreamApp")]
	if app == nil || app.OutBytes != 200 || app.InBytes != 100 || !app.Warn {
		t.Fatalf("router-scoped DNS app/group attribution incorrect: %#v; all apps=%#v", app, a.apps)
	}
	host := a.hosts[withWarningMarker("example.net")]
	if host == nil || host.OutBytes != 200 || host.InBytes != 100 || !host.Warn {
		t.Fatalf("router-scoped DNS host/group attribution incorrect: %#v; all hosts=%#v", host, a.hosts)
	}
	device := a.devices["router"]
	if device == nil || device.OutBytes != 200 || device.InBytes != 100 || !device.Warn {
		t.Fatalf("router device totals/warning incorrect: %#v", device)
	}
}

func TestPollUsesReverseDNSWhenNoStrongerHostLabelExists(t *testing.T) {
	dir := t.TempDir()
	expiry := time.Unix(1800003600, 0).Unix()
	rdns := "203.0.113.9\tcdn.example.com\t" + fmt.Sprint(expiry) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "rdns.map"), []byte(rdns), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rdns.map.ver"), []byte("test.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, Interval: time.Second, RDNSNames: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{f}, t0)
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if got := a.hosts["example.com"]; got == nil || got.OutBytes != 200 || got.InBytes != 100 {
		t.Fatalf("reverse-DNS host attribution incorrect: %#v; all hosts=%#v", got, a.hosts)
	}
}

func TestRDNSMapReloadFollowsPublishedVersionMarker(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "rdns.map")
	verPath := filepath.Join(dir, "rdns.map.ver")
	now := time.Unix(1800000000, 0)
	expiry := now.Add(time.Hour).Unix()
	writeMap := func(host string) {
		t.Helper()
		line := fmt.Sprintf("203.0.113.9\t%s\t%d\n", host, expiry)
		if err := os.WriteFile(mapPath, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeVersion := func(version string) {
		t.Helper()
		if err := os.WriteFile(verPath, []byte(version+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	a := NewAggregator(Config{OutputDir: dir, RDNSNames: true})
	writeMap("one.example")
	writeVersion("boot.1")
	a.loadRDNS(now)
	if got := a.L().rmap["203.0.113.9"]; got != "one.example" {
		t.Fatalf("initial RDNS map = %q, want one.example", got)
	}

	// The original helper's version file is the commit marker. A map write
	// without a version bump must not be observed, even with equal-size rows.
	writeMap("two.example")
	a.loadRDNS(now.Add(time.Second))
	if got := a.L().rmap["203.0.113.9"]; got != "one.example" {
		t.Fatalf("RDNS map changed without version bump: got %q", got)
	}

	writeVersion("boot.2")
	a.loadRDNS(now.Add(2 * time.Second))
	if got := a.L().rmap["203.0.113.9"]; got != "two.example" {
		t.Fatalf("RDNS map after version bump = %q, want two.example", got)
	}

	// Losing the version marker invalidates the cache exactly once. Keeping
	// a map file around without its commit marker must not resurrect stale data.
	if err := os.Remove(verPath); err != nil {
		t.Fatal(err)
	}
	a.loadRDNS(now.Add(3 * time.Second))
	if len(a.L().rmap) != 0 || a.L().rmapVer != "-" {
		t.Fatalf("missing version did not invalidate RDNS cache: map=%v version=%q", a.L().rmap, a.L().rmapVer)
	}
	writeMap("tri.example")
	a.loadRDNS(now.Add(4 * time.Second))
	if len(a.L().rmap) != 0 {
		t.Fatalf("RDNS map loaded without a version marker: %v", a.L().rmap)
	}
	writeVersion("boot.3")
	a.loadRDNS(now.Add(5 * time.Second))
	if got := a.L().rmap["203.0.113.9"]; got != "tri.example" {
		t.Fatalf("RDNS map after marker restoration = %q, want tri.example", got)
	}
}

func TestExistingNetifyLabelIsRefinedWhenAppsMapChanges(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	write := func(app, version string) {
		t.Helper()
		line := "tcp|192.168.1.22|203.0.113.9|50000|443\t" + app + "\twww.example.com\tflow\n"
		if err := os.WriteFile(appsMap, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(appsMap+".ver", []byte(version+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("YouTube", "generation-1")

	cfg := Config{
		OutputDir: dir, AppsMap: appsMap, Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{f}, t0) // warm baseline
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	f.Packets[0]++
	f.Packets[1]++
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if len(a.flows) != 1 || a.flows[0].App != "YouTube" {
		t.Fatalf("initial Netify label = %#v; want YouTube", a.flows)
	}

	// Netify emits a new apps.map generation when DPI refines an existing
	// flow. There are no new bytes in this poll, but the live label must change.
	write("Twitch", "generation-2")
	a.Poll([]Flow{f}, t0.Add(2*time.Second))
	if len(a.flows) != 1 || a.flows[0].App != "Twitch" {
		t.Fatalf("Netify label was not refined after apps.map changed: %#v", a.flows)
	}

	f.Bytes[0] += 50
	f.Bytes[1] += 25
	f.Packets[0]++
	f.Packets[1]++
	a.Poll([]Flow{f}, t0.Add(3*time.Second))
	if got := a.apps["Twitch"]; got == nil || got.OutBytes != 50 || got.InBytes != 25 {
		t.Fatalf("new deltas were not attributed to refined Netify app: %#v; all apps=%#v", got, a.apps)
	}
}

func TestFlowLabelsFollowPublishedDNSAndSNIGenerations(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		OutputDir: dir, Interval: time.Second,
		AlertGroups: []string{"blocked"},
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	// Both map sources have committed, versioned snapshots. Per-flow lookups
	// must not observe replacement data until the producer advances its token.
	a.dnsMapVersion, a.dnsOldMapVersion, a.dnsLookupGeneration = "dns-1", "old-1", 10
	a.sniMapVersion, a.sniMapGeneration = "sni-1", 20

	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	class, ok := a.classify(f)
	if !ok {
		t.Fatal("test flow was not classified")
	}
	now := time.Unix(1_800_000_000, 0)
	client, remote := f.Src.String(), class.remote
	dnsKey := client + "|" + remote
	a.dnsMap[dnsKey] = dnsResolved{
		Host: "dns-one.example.com", App: "DNS App One", Groups: "blocked",
		Expiry: now.Add(time.Hour).Unix(), Keep: now.Add(2 * time.Hour).Unix(),
	}

	state := a.resolveLabels(f, f.Key(), class, client, now)
	if state.app != "DNS App One" || state.host != "dns-one.example.com" || !state.groupHit {
		t.Fatalf("initial DNS labels = %#v, want DNS App One/dns-one/blocked", state)
	}

	// Replacing file contents without a new .ver token must not change a
	// flow's already-resolved DNS label or group result. The SNI map likewise
	// remains invisible until its own committed generation advances.
	a.dnsMap[dnsKey] = dnsResolved{
		Host: "dns-two.example.net", App: "DNS App Two", Groups: "allowed",
		Expiry: now.Add(time.Hour).Unix(), Keep: now.Add(2 * time.Hour).Unix(),
	}
	sniKey := sniTupleKey(client, remote, f.SrcPort, f.DstPort)
	a.sniMap[sniKey] = sniMapEntry{Host: "sni.example.org", Expiry: now.Add(time.Hour)}
	state = a.resolveLabels(f, f.Key(), class, client, now.Add(time.Second))
	if state.app != "DNS App One" || state.host != "dns-one.example.com" || !state.groupHit {
		t.Fatalf("uncommitted map contents leaked into flow labels: %#v", state)
	}

	// Advancing both publication tokens makes the new DNS application and
	// exact SNI hostname visible. A first-known DNS host is provisional to
	// SNI, so the more precise handshake hostname may replace it.
	a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
	a.dnsMapVersion = "dns-2"
	a.sniMapGeneration = nextMapGeneration(a.sniMapGeneration)
	a.sniMapVersion = "sni-2"
	state = a.resolveLabels(f, f.Key(), class, client, now.Add(2*time.Second))
	if state.app != "DNS App Two" {
		t.Fatalf("DNS application after map publication = %q, want DNS App Two", state.app)
	}
	if state.host != "sni.example.org" || state.hostSrc != "sni" {
		t.Fatalf("SNI host after map publication = %q (%s), want sni.example.org (sni)", state.host, state.hostSrc)
	}
	if state.groupHit {
		t.Fatal("DNS alert-group state was not refreshed for the new map generation")
	}
}

func TestFlowSNIRechecksOnlyAfterPublishedGeneration(t *testing.T) {
	dir := t.TempDir()
	a := NewAggregator(Config{OutputDir: dir, Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}})
	a.dnsMapVersion, a.dnsOldMapVersion, a.dnsLookupGeneration = "dns-1", "old-1", 1
	a.sniMapVersion, a.sniMapGeneration = "sni-1", 7
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	class, ok := a.classify(f)
	if !ok {
		t.Fatal("test flow was not classified")
	}
	now := time.Unix(1_800_000_100, 0)
	client, remote := f.Src.String(), class.remote
	state := a.resolveLabels(f, f.Key(), class, client, now)
	if state.host != "" || state.checkedSNIGen != 7 {
		t.Fatalf("initial SNI check did not record generation: %#v", state)
	}

	key := sniTupleKey(client, remote, f.SrcPort, f.DstPort)
	a.sniMap[key] = sniMapEntry{Host: "late-sni.example.net", Expiry: now.Add(time.Hour)}
	state = a.resolveLabels(f, f.Key(), class, client, now.Add(time.Second))
	if state.host != "" {
		t.Fatalf("unpublished SNI row was observed: %q", state.host)
	}

	a.sniMapGeneration = nextMapGeneration(a.sniMapGeneration)
	a.sniMapVersion = "sni-2"
	state = a.resolveLabels(f, f.Key(), class, client, now.Add(2*time.Second))
	if state.host != "late-sni.example.net" || state.hostSrc != "sni" {
		t.Fatalf("SNI row was not observed after publication: %#v", state)
	}
}

func TestFlowLabelLookupsKeepLegacyMarkerlessReloadBehavior(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}})
	// Empty version tokens deliberately mean legacy poll-reload mode, even
	// when an in-memory generation counter did not change.
	a.dnsMapVersion, a.dnsOldMapVersion = "", ""
	a.sniMapVersion = ""
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	class, ok := a.classify(f)
	if !ok {
		t.Fatal("test flow was not classified")
	}
	now := time.Unix(1_800_000_200, 0)
	client, remote := f.Src.String(), class.remote
	dnsKey := client + "|" + remote
	a.dnsMap[dnsKey] = dnsResolved{App: "Legacy One", Expiry: now.Add(time.Hour).Unix()}
	state := a.resolveLabels(f, f.Key(), class, client, now)
	if state.app != "Legacy One" {
		t.Fatalf("initial markerless DNS label = %q", state.app)
	}

	a.dnsMap[dnsKey] = dnsResolved{App: "Legacy Two", Expiry: now.Add(time.Hour).Unix()}
	state = a.resolveLabels(f, f.Key(), class, client, now.Add(time.Second))
	if state.app != "Legacy Two" {
		t.Fatalf("markerless DNS map was not rechecked: got %q, want Legacy Two", state.app)
	}
	sniKey := sniTupleKey(client, remote, f.SrcPort, f.DstPort)
	a.sniMap[sniKey] = sniMapEntry{Host: "legacy-sni.example.net", Expiry: now.Add(time.Hour)}
	state = a.resolveLabels(f, f.Key(), class, client, now.Add(2*time.Second))
	if state.host != "legacy-sni.example.net" || state.hostSrc != "sni" {
		t.Fatalf("markerless SNI map was not rechecked: %#v", state)
	}
}

func TestAppMaxAppliesToAccountingButNotTopFlows(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	content := "tcp|192.168.1.22|203.0.113.9|50000|443\tYouTube\twww.youtube.com\tflow\n" +
		"tcp|192.168.1.23|203.0.113.10|50001|443\tNetflix\twww.netflix.com\tflow\n"
	if err := os.WriteFile(appsMap, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, AppsMap: appsMap, Interval: time.Second,
		AppMax: 1, AppMaxSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	first, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.23 dst=203.0.113.10 sport=50001 dport=443 packets=10 bytes=500 src=203.0.113.10 dst=192.168.1.23 sport=443 dport=50001 packets=8 bytes=400")
	if err != nil {
		t.Fatal(err)
	}
	flows := []Flow{first, second}
	t0 := time.Unix(1_800_000_000, 0)
	// The warm baseline poll runs app_account() in resolve_only mode, which
	// returns before acct()/app_name(): no APP_MAX slot is taken yet. The
	// shipped trafficchart-agg shows apps={} after this poll and
	// {YouTube, (other)} after the first poll with deltas.
	a.Poll(flows, t0)
	if keys := a.appAWKOrder.Keys(); len(keys) != 0 {
		t.Fatalf("warm baseline must not take APP_MAX slots: aseen=%v", keys)
	}

	flows[0].Bytes[0] += 200
	flows[0].Bytes[1] += 100
	flows[0].Packets[0]++
	flows[0].Packets[1]++
	flows[1].Bytes[0] += 100
	flows[1].Bytes[1] += 50
	flows[1].Packets[0]++
	flows[1].Packets[1]++
	a.Poll(flows, t0.Add(time.Second))

	if a.apps["YouTube"] == nil || a.apps["(other)"] == nil || a.apps["Netflix"] != nil {
		t.Fatalf("APP_MAX accounting buckets differ from app_name(): %#v", a.apps)
	}
	visible := make(map[string]bool)
	for _, row := range a.flows {
		visible[row.App] = true
	}
	if len(visible) != 2 || !visible["YouTube"] || !visible["Netflix"] {
		t.Fatalf("top_flows must use unbounded app_disp() labels, got %#v", a.flows)
	}
}

func TestResolveLabelsClearsReservedZeroApplication(t *testing.T) {
	a := NewAggregator(Config{Apps: true})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=198.51.100.20 sport=51000 dport=443 packets=10 bytes=1000 src=198.51.100.20 dst=192.0.2.10 sport=443 dport=51000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	key := f.Key()
	a.L().flows[key] = &flowState{app: "0", appSrc: "dns", giveUp: true}
	class := trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}
	state := a.resolveLabels(f, key, class, f.Src.String(), time.Unix(1_800_000_000, 0))
	if state.app == "0" || isZeroAppLabel(state.app) {
		t.Fatalf("reserved zero application survived label resolution: %#v", state)
	}
	if app, _, _ := a.flowDisplay(key, f); app == "0" || isZeroAppLabel(app) {
		t.Fatalf("reserved zero application survived live display: %q", app)
	}
}
