package traffic

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const netifyAppSignatureFixture = `# Netify Agent application-signature fixture
app:100:netify.example-service
app:200:netify.video-service
app:300:netify.duplicate-tag
app:301:netify.duplicate-tag
app:0x64:netify.duplicate-id
app:0:0
app:400:0

dom:0:zero.invalid
dom:100:example.test
dom:200:video.example.test
dom:200:test
dom:300:rewritten.test
net:0:203.0.113.0/24
net:100:10.0.0.0/8
net:200:10.10.0.0/16
net:100:2001:db8::/32
net:200:2001:db8:1234::/48
net:200:198.51.100.42
xfm:^mobile-(.*)$:$1
nsd:100:6:aXAucHJvdG8gPT0gNg==
unknown:ignored
`

func TestFirstRegularNetifyAppsFilePrefersConfiguredAndFindsAgentCommunityPath(t *testing.T) {
	dir := t.TempDir()
	configured := filepath.Join(dir, "custom-netify-apps.conf")
	community := filepath.Join(dir, "netify-apps.dat")
	fallback := filepath.Join(dir, "legacy-netify-apps.conf")
	if err := os.WriteFile(community, []byte("app:1:netify.community\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := firstRegularNetifyAppsFile(configured, []string{community, fallback}); got != community {
		t.Fatalf("missing configured path resolved to %q, want existing Agent community file %q", got, community)
	}
	if err := os.WriteFile(configured, []byte("app:2:netify.custom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := firstRegularNetifyAppsFile(configured, []string{community, fallback}); got != configured {
		t.Fatalf("configured signature file resolved to %q, want %q", got, configured)
	}
	if got := firstRegularNetifyAppsFile(configured+".missing", []string{fallback}); got != configured+".missing" {
		t.Fatalf("when no candidate exists, configured path = %q", got)
	}
}

func TestParseNetifyApplicationSignatures(t *testing.T) {
	db, stats, err := parseNetifyApplicationSignatures(strings.NewReader(netifyAppSignatureFixture))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Apps != 3 || stats.Domains != 4 || stats.Networks != 5 || stats.Transforms != 1 || stats.SoftDissectors != 1 {
		t.Fatalf("signature counters = %#v", stats)
	}
	if got, ok := db.LookupID(100); !ok || got != "netify.example-service" {
		t.Fatalf("LookupID(100) = %q, %v", got, ok)
	}
	if got, ok := db.LookupTag("netify.video-service"); !ok || got != 200 {
		t.Fatalf("LookupTag(video) = %d, %v", got, ok)
	}
	if _, ok := db.LookupID(301); ok {
		t.Fatal("duplicate application tag unexpectedly created a second app")
	}
	if _, ok := db.LookupID(0); ok {
		t.Fatal("reserved unknown application ID zero unexpectedly entered the catalog")
	}
	if _, ok := db.LookupTag("0"); ok {
		t.Fatal("literal zero unexpectedly entered the application-tag index")
	}
	if _, ok := db.FindDomain("zero.invalid"); ok {
		t.Fatal("domain record with reserved application ID zero was accepted")
	}
	if _, ok := db.FindIP(netip.MustParseAddr("203.0.113.10")); ok {
		t.Fatal("network record with reserved application ID zero was accepted")
	}
	if got := db.soft[0]; got.ApplicationID != 100 || got.ProtocolID != 6 || got.Expression != "ip.proto == 6" {
		t.Fatalf("decoded soft-dissector record = %#v", got)
	}
}

func TestNetifyApplicationDomainLookupAndTransforms(t *testing.T) {
	db, _, err := parseNetifyApplicationSignatures(strings.NewReader(netifyAppSignatureFixture))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host string
		want uint32
		ok   bool
	}{
		{"api.example.test", 100, true},
		{"video.example.test", 200, true},
		{"edge.video.example.test", 200, true},
		{"mobile-rewritten.test", 300, true},
		{"not-registered.invalid", 0, false},
		{"test", 200, true}, // A bare suffix is usable only because it was declared as a TLD.
		{"unknown", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			got, ok := db.FindDomain(tc.host)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("FindDomain(%q) = %d, %v; want %d, %v", tc.host, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestNetifyApplicationEmptyTransformFallsBackToOriginalHostname(t *testing.T) {
	input := "app:1:netify.original\ndom:1:blocked-example.test\n" +
		"xfm:^blocked-(.*)$:\n"
	db, _, err := parseNetifyApplicationSignatures(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := db.FindDomain("blocked-example.test"); !ok || got != 1 {
		t.Fatalf("original hostname fallback = %d, %v; want 1, true", got, ok)
	}
}

func TestNetifyApplicationIPLookupUsesLongestPrefix(t *testing.T) {
	db, _, err := parseNetifyApplicationSignatures(strings.NewReader(netifyAppSignatureFixture))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		addr string
		want uint32
		ok   bool
	}{
		{"10.20.1.1", 100, true},
		{"10.10.1.1", 200, true},
		{"10.10.0.0", 200, true},
		{"2001:db8:ffff::1", 100, true},
		{"2001:db8:1234:1::1", 200, true},
		{"198.51.100.42", 200, true},
		{"198.51.100.43", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.addr, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			got, ok := db.FindIP(addr)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("FindIP(%s) = %d, %v; want %d, %v", tc.addr, got, ok, tc.want, tc.ok)
			}
		})
	}
	mapped := netip.MustParseAddr("::ffff:10.10.4.5")
	if got, ok := db.FindIP(mapped); !ok || got != 200 {
		t.Fatalf("FindIP(mapped IPv4) = %d, %v; want 200, true", got, ok)
	}
}

func TestParseNetifyApplicationSignaturesRejectsEmptyCatalogAndOversizedLine(t *testing.T) {
	if _, _, err := parseNetifyApplicationSignatures(strings.NewReader("# empty\ndom:1:example.test\n")); err == nil {
		t.Fatal("signature file without app records was accepted")
	}
	large := "app:1:" + strings.Repeat("x", netifyAppSignatureMaxLine+1) + "\n"
	if _, _, err := parseNetifyApplicationSignatures(strings.NewReader(large)); err == nil {
		t.Fatal("oversized signature row was accepted")
	}
}

func TestNetifyApplicationSignatureStoreReloadsAtomicGenerations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netify-apps.sig")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("app:100:netify.first\ndom:100:first.example.test\n")
	store := &netifyApplicationSignatureStore{}
	now := time.Unix(1_800_000_000, 0)
	store.refresh(path, now)
	if store.generation != 1 {
		t.Fatalf("initial generation = %d, want 1 (error=%q)", store.generation, store.lastError)
	}
	if got, ok := store.findDomain("api.first.example.test"); !ok || got != "first" {
		t.Fatalf("initial store lookup = %q, %v", got, ok)
	}

	// A failed replacement retains the last complete generation.
	write("dom:200:broken.example.test\n")
	store.refresh(path, now.Add(4*time.Second))
	if store.generation != 1 {
		t.Fatalf("invalid replacement advanced generation to %d", store.generation)
	}
	if got, ok := store.findDomain("api.first.example.test"); !ok || got != "first" {
		t.Fatalf("invalid replacement discarded live database: %q, %v", got, ok)
	}

	write("app:200:netify.second\ndom:200:second.example.test\n")
	store.refresh(path, now.Add(8*time.Second))
	if store.generation != 2 {
		t.Fatalf("valid replacement generation = %d, want 2 (error=%q)", store.generation, store.lastError)
	}
	if _, ok := store.findDomain("api.first.example.test"); ok {
		t.Fatal("removed hostname remained in the replacement database")
	}
	if got, ok := store.findDomain("api.second.example.test"); !ok || got != "second" {
		t.Fatalf("replacement lookup = %q, %v", got, ok)
	}
}

func TestNetifyApplicationSignatureStoreDetectsContentChangeWithSameMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netify-apps.sig")
	first := "app:100:netify.first\ndom:100:first.example.test\n"
	second := "app:100:netify.other\ndom:100:other.example.test\n"
	if len(first) != len(second) {
		t.Fatal("test signature generations must have equal lengths")
	}
	if err := os.WriteFile(path, []byte(first), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	store := &netifyApplicationSignatureStore{}
	now := time.Unix(1_800_000_000, 0)
	store.refresh(path, now)
	if store.generation != 1 {
		t.Fatalf("initial generation = %d (error=%q)", store.generation, store.lastError)
	}

	if err := os.WriteFile(path, []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("test did not preserve file metadata: before=%v after=%v", before, after)
	}

	store.refresh(path, now.Add(4*time.Second))
	if store.generation != 2 {
		t.Fatalf("same-metadata content change was not reloaded: generation=%d error=%q", store.generation, store.lastError)
	}
	if _, ok := store.findDomain("first.example.test"); ok {
		t.Fatal("previous signature generation remained after content change")
	}
	if got, ok := store.findDomain("other.example.test"); !ok || got != "other" {
		t.Fatalf("new signature generation lookup = %q, %v", got, ok)
	}
}

func TestNetifyApplicationSignatureStoreNoticesPathChangeImmediately(t *testing.T) {
	dir := t.TempDir()
	firstPath := filepath.Join(dir, "first.sig")
	secondPath := filepath.Join(dir, "second.sig")
	if err := os.WriteFile(firstPath, []byte("app:1:netify.first\ndom:1:first.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondPath, []byte("app:2:netify.second\ndom:2:second.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store := &netifyApplicationSignatureStore{}
	now := time.Unix(1_800_000_000, 0)
	store.refresh(firstPath, now)
	store.refresh(secondPath, now.Add(time.Second)) // less than the 3s file poll interval
	if got, ok := store.findDomain("api.second.example.test"); !ok || got != "second" {
		t.Fatalf("lookup after immediate path change = %q, %v", got, ok)
	}
	if _, ok := store.findDomain("api.first.example.test"); ok {
		t.Fatal("previous file's app mappings survived a configured path change")
	}
}

func TestResolveLabelsUsesNetifyApplicationSignatures(t *testing.T) {
	dir := t.TempDir()
	signatures := filepath.Join(dir, "netify-apps.sig")
	body := "app:701:netify.signature-app\ndom:701:signature.example.test\nnet:701:203.0.113.0/24\n"
	if err := os.WriteFile(signatures, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{
		OutputDir: dir, Interval: time.Second, Apps: true,
		NetifyAppsFile: signatures,
		LANPrefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	class := trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}
	now := time.Unix(1_800_000_000, 0)

	// The same host->app result as a Netify DNS/SNI observation should resolve
	// through the signature DB without a pre-seeded apps.map entry.
	key := f.Key()
	a.L().flows[key] = &flowState{host: "api.signature.example.test", hostSrc: "sni"}
	state := a.resolveLabels(f, key, class, f.Src.String(), now)
	if state.app != "signature-app" || state.appSrc != "netify-signature" {
		t.Fatalf("domain signature label = %q (%s), want signature-app (netify-signature)", state.app, state.appSrc)
	}

	// A new flow with no hostname falls back to the destination CIDR.
	key = "cidr-flow"
	state = a.resolveLabels(f, key, class, f.Src.String(), now.Add(time.Second))
	if state.app != "signature-app" || state.appSrc != "netify-signature" {
		t.Fatalf("CIDR signature label = %q (%s), want signature-app (netify-signature)", state.app, state.appSrc)
	}
}

func TestResolveLabelsDoesNotOverrideSpecificExistingApplication(t *testing.T) {
	dir := t.TempDir()
	signatures := filepath.Join(dir, "netify-apps.sig")
	if err := os.WriteFile(signatures, []byte("app:701:netify.signature-app\ndom:701:signature.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{OutputDir: dir, Interval: time.Second, Apps: true, NetifyAppsFile: signatures})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	key := f.Key()
	a.L().flows[key] = &flowState{app: "Existing Specific App", appSrc: "netify", host: "api.signature.example.test", hostSrc: "sni"}
	state := a.resolveLabels(f, key, trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}, f.Src.String(), time.Unix(1_800_000_000, 0))
	if state.app != "Existing Specific App" || state.appSrc != "netify" {
		t.Fatalf("specific existing app was overwritten: %q (%s)", state.app, state.appSrc)
	}
}

func TestResolveLabelsRefreshesNetifySignatureGeneration(t *testing.T) {
	dir := t.TempDir()
	signatures := filepath.Join(dir, "netify-apps.sig")
	write := func(tag string) {
		t.Helper()
		body := "app:701:netify." + tag + "\ndom:701:signature.example.test\n"
		if err := os.WriteFile(signatures, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("first-app")
	a := NewAggregator(Config{OutputDir: dir, Interval: time.Second, Apps: true, NetifyAppsFile: signatures})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	key := f.Key()
	a.L().flows[key] = &flowState{host: "api.signature.example.test", hostSrc: "sni"}
	class := trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}
	now := time.Unix(1_800_000_000, 0)
	state := a.resolveLabels(f, key, class, f.Src.String(), now)
	if state.app != "first-app" {
		t.Fatalf("initial signature app = %q, want first-app", state.app)
	}

	write("replacement-app-with-different-size")
	state = a.resolveLabels(f, key, class, f.Src.String(), now.Add(4*time.Second))
	if state.app != "replacement-app-with-different-size" || state.appSrc != "netify-signature" {
		t.Fatalf("app after signature generation replacement = %q (%s)", state.app, state.appSrc)
	}
}
