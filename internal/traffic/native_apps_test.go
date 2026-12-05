package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeAppRulesUseSharedV2FlyPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "domains")
	contents := "~api\tKeyword App\t\n" +
		"example.com\tExample App\t\n" +
		"sub.example.com\tSpecific Domain App\t\n" +
		"=api.sub.example.com\tExact App\t\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}

	rules := &nativeAppRules{}
	now := time.Unix(1_800_000_000, 0)
	rules.refresh(path, now)
	if !rules.loaded {
		t.Fatal("V2Fly application rules were not loaded")
	}

	for _, tc := range []struct{ host, want string }{
		{"api.sub.example.com", "Exact App"},
		// The shared DNS classifier lets the most specific domain suffix
		// override a keyword match.
		{"api.www.sub.example.com", "Specific Domain App"},
		{"api.other.test", "Keyword App"},
		{"www.example.com", "Example App"},
		{"unmatched.test", ""},
	} {
		if got := rules.classify(tc.host); got != tc.want {
			t.Errorf("classify(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestNativeAppRulesRefreshAtomicallyAfterDomainDatabaseUpdate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "domains")
	if err := os.WriteFile(path, []byte("old.example\tOld App\t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rules := &nativeAppRules{}
	now := time.Unix(1_800_000_000, 0)
	rules.refresh(path, now)
	if got := rules.classify("old.example"); got != "Old App" {
		t.Fatalf("initial classification = %q, want Old App", got)
	}

	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte("new.example\tNew App\t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	generation := rules.generation
	rules.refresh(path, now.Add(4*time.Second))
	if rules.generation != generation+1 {
		t.Fatalf("rule generation = %d, want %d", rules.generation, generation+1)
	}
	if got := rules.classify("new.example"); got != "New App" {
		t.Fatalf("updated classification = %q, want New App", got)
	}
	if got := rules.classify("old.example"); got != "" {
		t.Fatalf("old rule remained after atomic replacement: %q", got)
	}
}

func TestPollUsesNativeDomainRulesForSNIAppWithoutNetify(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "domains")
	if err := os.WriteFile(rulesPath, []byte("youtube.com\tYouTube\t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sniMap := filepath.Join(dir, "sni.map")
	now := time.Unix(1_800_000_000, 0)
	row := fmt.Sprintf("192.168.1.22\t203.0.113.9\t50000\t443\twww.youtube.com\t%d\t%d\n", now.Add(time.Hour).Unix(), now.Unix())
	if err := os.WriteFile(sniMap, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sniMap+".ver", []byte("sni-native-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Apps: true, DomainRulesFile: rulesPath,
		OutputDir: dir, AppsMap: filepath.Join(dir, "apps.map"),
		DNSMap: filepath.Join(dir, "dns.map"), DNSOldMap: filepath.Join(dir, "dns.old"), SNIMap: sniMap,
		Interval:    time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{f}, now)
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	f.Packets[0]++
	f.Packets[1]++
	a.Poll([]Flow{f}, now.Add(time.Second))

	app := a.apps["YouTube"]
	if app == nil || app.OutBytes != 200 || app.InBytes != 100 {
		t.Fatalf("native SNI/domain app totals = %#v; apps=%#v", app, a.apps)
	}
	host := a.hosts["youtube.com"]
	if host == nil || host.OutBytes != 200 || host.InBytes != 100 {
		t.Fatalf("native SNI host totals = %#v; hosts=%#v", host, a.hosts)
	}
	if len(a.flows) != 1 || a.flows[0].App != "YouTube" || a.flows[0].Host != "www.youtube.com" {
		t.Fatalf("native SNI top-flow labels = %#v", a.flows)
	}
	state := a.L().flows[f.Key()]
	if state == nil || state.appSrc != "native" || state.hostSrc != "sni" {
		t.Fatalf("native label provenance = %#v; want appSrc=native hostSrc=sni", state)
	}
}

func TestNetifySpecificDPIAppStillOverridesNativeDomainRule(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "domains")
	if err := os.WriteFile(rulesPath, []byte("youtube.com\tYouTube\t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	appsMap := filepath.Join(dir, "apps.map")
	if err := os.WriteFile(appsMap, []byte("tcp|192.168.1.22|203.0.113.9|50000|443\tNetify Specific App\twww.youtube.com\tflow\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sniMap := filepath.Join(dir, "sni.map")
	now := time.Unix(1_800_000_000, 0)
	row := fmt.Sprintf("192.168.1.22\t203.0.113.9\t50000\t443\twww.youtube.com\t%d\n", now.Add(time.Hour).Unix())
	if err := os.WriteFile(sniMap, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Apps: true, DomainRulesFile: rulesPath, OutputDir: dir, AppsMap: appsMap,
		DNSMap: filepath.Join(dir, "dns.map"), DNSOldMap: filepath.Join(dir, "dns.old"), SNIMap: sniMap,
		Interval: time.Second, LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{f}, now)
	f.Bytes[0] += 100
	f.Bytes[1] += 50
	a.Poll([]Flow{f}, now.Add(time.Second))
	if got := a.apps["Netify Specific App"]; got == nil || got.OutBytes != 100 || got.InBytes != 50 {
		t.Fatalf("Netify DPI label did not retain priority: %#v; apps=%#v", got, a.apps)
	}
	if got := a.apps["YouTube"]; got != nil {
		t.Fatalf("native domain rule replaced concrete Netify DPI label: %#v", got)
	}
}
