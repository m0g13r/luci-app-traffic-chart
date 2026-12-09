package traffic

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestFacebookContentMatchUsesHostnameBoundaries(t *testing.T) {
	for _, host := range []string{"facebook.com", "m.facebook.com", "fb.com", "fbcdn.net", "a.fbcdn.net", "fbsbx.com", "messenger.com"} {
		match, ok := ndpi414ContentMatch(host, netip.Addr{})
		if !ok || match.Application != "Facebook" || match.DetectorID != 0 {
			t.Errorf("ndpi414ContentMatch(%q) = %#v, %v; want Facebook without fabricated detector ID", host, match, ok)
		}
	}
	for _, host := range []string{"notfacebook.com", "facebook.com.example.org", "fake-fbcdn.net"} {
		if match, ok := ndpi414ContentMatch(host, netip.Addr{}); ok && match.Application == "Facebook" {
			t.Errorf("hostname %q incorrectly matched Facebook", host)
		}
	}
}

func TestNDPI414ContentMatchHostnameSemantics(t *testing.T) {
	cases := []struct {
		host     string
		want     string
		detector ndpiProtocolID
	}{
		{"digitalocean.com", "DigitalOcean", ndpiProtoDigitalOcean},
		{"api.digitalocean.com", "DigitalOcean", ndpiProtoDigitalOcean},
		{"DIGITALOCEAN.COM.", "DigitalOcean", ndpiProtoDigitalOcean},
		{"mozilla.com", "Mozilla", ndpiProtoMozilla},
		{"cdn.mozilla.net", "Mozilla", ndpiProtoMozilla},
		{"www.mozilla.org", "Mozilla", ndpiProtoMozilla},
		{"assets.mozgcp.net", "Mozilla", ndpiProtoMozilla},
		{"vivox.com", "Vivox", ndpiProtoVivox},
		{"voice.vivox.com", "Vivox", ndpiProtoVivox},
		{"rutube.ru", "RUTUBE", ndpiProtoRUTUBE},
		{"video.rutube.ru", "RUTUBE", ndpiProtoRUTUBE},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			match, ok := ndpi414ContentMatch(tc.host, netip.Addr{})
			if !ok || match.Application != tc.want || match.DetectorID != tc.detector {
				t.Fatalf("content match = %#v, known=%v; want %q detector %d", match, ok, tc.want, tc.detector)
			}
		})
	}

	for _, host := range []string{
		"notdigitalocean.com", "digitalocean.com.attacker.test",
		"mozilla.org.attacker.test", "evilmozilla.org", "notvivox.com",
		"rutube.ru.attacker.test", "example.test",
	} {
		if match, ok := ndpi414ContentMatch(host, netip.Addr{}); ok {
			t.Errorf("unexpected match for %q: %#v", host, match)
		}
	}
}

func TestNDPI414ContentMatchIPv4Ranges(t *testing.T) {
	cases := []struct {
		ip       string
		want     string
		detector ndpiProtocolID
	}{
		{"5.101.96.1", "DigitalOcean", ndpiProtoDigitalOcean},
		{"5.101.107.255", "DigitalOcean", ndpiProtoDigitalOcean},
		{"24.144.74.1", "DigitalOcean", ndpiProtoDigitalOcean},
		{"45.55.255.255", "DigitalOcean", ndpiProtoDigitalOcean},
		{"209.97.191.255", "DigitalOcean", ndpiProtoDigitalOcean},
		{"85.236.96.1", "Vivox", ndpiProtoVivox},
		{"85.236.103.255", "Vivox", ndpiProtoVivox},
		{"188.42.95.10", "Vivox", ndpiProtoVivox},
		{"188.42.147.10", "Vivox", ndpiProtoVivox},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			match, ok := ndpi414ContentMatch("", netip.MustParseAddr(tc.ip))
			if !ok || match.Application != tc.want || match.DetectorID != tc.detector {
				t.Fatalf("content match = %#v, known=%v; want %q detector %d", match, ok, tc.want, tc.detector)
			}
		})
	}
	for _, ip := range []string{"5.101.108.1", "24.144.72.1", "85.236.104.1", "188.42.96.1", "2001:db8::1"} {
		if match, ok := ndpi414ContentMatch("", netip.MustParseAddr(ip)); ok {
			t.Errorf("unexpected IP match for %s: %#v", ip, match)
		}
	}
}

func mustKnownApplicationMetadata(metadata netifyApplicationMetadata, ok bool, id uint32, tag string, category uint32) bool {
	return ok && metadata.ID == id && metadata.Tag == tag && metadata.ApplicationCategoryID == category
}

func TestNDPI414ContentMatchUsesNetifyApplicationMetadataWithoutProtocolIDs(t *testing.T) {
	cases := []struct {
		app, tag     string
		id, category uint32
	}{
		{"DigitalOcean", "netify.digitalocean", 10316, 36},
		{"Mozilla", "netify.mozilla", 12023, 5},
		{"Discord", "netify.discord", 10287, 17},
		{"Github", "netify.github", 10002, 27},
	}
	for _, tc := range cases {
		metadata, ok := netifyApplicationMetadataForLabel(tc.app)
		if !ok || metadata.ID != tc.id || metadata.Tag != tc.tag || metadata.ApplicationCategoryID != tc.category {
			t.Fatalf("%s app metadata = %#v, known=%v", tc.app, metadata, ok)
		}
		if got := netifySoftApplicationID(nil, tc.app); got != tc.id {
			t.Fatalf("netifySoftApplicationID(%q) = %d, want %d", tc.app, got, tc.id)
		}
		if got, gotOK := netifyApplicationMetadataForLabel(tc.app + warningMarker); !mustKnownApplicationMetadata(got, gotOK, tc.id, tc.tag, tc.category) {
			t.Fatalf("warning-marked %s metadata lookup = %#v", tc.app, got)
		}
		if got := (&Aggregator{}).flowCategoryMetadata(tc.app, "", 0); got.Application != tc.category {
			t.Fatalf("%s category metadata = %#v, want application category %d", tc.app, got, tc.category)
		}
	}
	for _, app := range []string{"Vivox", "RUTUBE"} {
		if _, ok := netifyApplicationMetadataForLabel(app); ok {
			t.Errorf("%s unexpectedly has a synthetic Netify application ID", app)
		}
	}
}

func TestResolveLabelsAppliesNDPI414ContentMatches(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name, host, dst, want, hostSrc string
		detector                       ndpiProtocolID
	}{
		{"facebook SNI", "www.facebook.com", "203.0.113.6", "Facebook", "sni", 0},
		{"facebook CDN SNI", "scontent.xx.fbcdn.net", "203.0.113.6", "Facebook", "sni", 0},
		{"messenger SNI", "edge-mqtt.messenger.com", "203.0.113.6", "Facebook", "sni", 0},
		{"digitalocean SNI", "api.digitalocean.com", "203.0.113.7", "DigitalOcean", "sni", ndpiProtoDigitalOcean},
		{"mozilla SNI", "download.mozilla.org", "203.0.113.8", "Mozilla", "sni", ndpiProtoMozilla},
		{"vivox SNI", "voice.vivox.com", "203.0.113.9", "Vivox", "sni", ndpiProtoVivox},
		{"rutube DNS host", "video.rutube.ru", "203.0.113.10", "RUTUBE", "dns", ndpiProtoRUTUBE},
		{"digitalocean network", "", "5.101.96.10", "DigitalOcean", "", ndpiProtoDigitalOcean},
		{"vivox network", "", "85.236.97.10", "Vivox", "", ndpiProtoVivox},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAggregator(Config{OutputDir: filepath.Join(dir, tc.name), Interval: time.Second, Apps: true})
			f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=" + tc.dst + " sport=50000 dport=443 packets=10 bytes=1000 src=" + tc.dst + " dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
			if err != nil {
				t.Fatal(err)
			}
			key := f.Key() + string(rune('a'+i))
			state := &flowState{}
			if tc.host != "" {
				state.host, state.hostSrc = tc.host, tc.hostSrc
			}
			a.L().flows[key] = state
			class := trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}
			got := a.resolveLabels(f, key, class, f.Src.String(), time.Unix(1_801_700_373, 0))
			if got.app != tc.want || got.appSrc != "ndpi-content" || got.ndpiContentDetectorID != tc.detector {
				t.Fatalf("resolved app = %q (%s), nDPI content detector=%d; want %q (ndpi-content, detector %d)", got.app, got.appSrc, got.ndpiContentDetectorID, tc.want, tc.detector)
			}
		})
	}
}

func TestNDPI414ContentMatchNetifyFlowEventMetadata(t *testing.T) {
	a := NewAggregator(Config{Apps: true})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=5.101.96.10 sport=50000 dport=443 packets=10 bytes=1000 src=5.101.96.10 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	key := f.Key()
	a.L().flows[key] = &flowState{app: "DigitalOcean", appSrc: "ndpi-content"}
	event := a.buildNetifyFlowEvent(f, key, trafficClass{inOriginal: true}, nil, time.Unix(1_801_700_373, 0), time.Unix(1_801_700_371, 0))
	if event.DetectedApplication != 10316 || event.DetectedApplicationName != "netify.digitalocean" {
		t.Fatalf("application metadata = id %d tag %q, want 10316 netify.digitalocean", event.DetectedApplication, event.DetectedApplicationName)
	}
	if event.DetectedProtocol != 0 || event.DetectedMasterProtocol != 0 {
		t.Fatalf("content match invented a Netify protocol mapping: %#v", event)
	}
	if event.Category == nil || event.Category.Application != 36 {
		t.Fatalf("DigitalOcean category metadata = %#v, want Hosting category 36", event.Category)
	}
}

func TestNDPI414DigitalOceanIPv4RangeTableIsSortedAndDisjoint(t *testing.T) {
	if got := len(ndpi414DigitalOceanIPv4Ranges); got != 94 {
		t.Fatalf("DigitalOcean range count = %d, want the 94-range coalesced nDPI 4.14 table", got)
	}
	for i, current := range ndpi414DigitalOceanIPv4Ranges {
		if current.first > current.last {
			t.Fatalf("range %d has inverted bounds: %#v", i, current)
		}
		if i > 0 && ndpi414DigitalOceanIPv4Ranges[i-1].last >= current.first {
			t.Fatalf("ranges %d and %d overlap or are not sorted: %#v %#v", i-1, i, ndpi414DigitalOceanIPv4Ranges[i-1], current)
		}
	}
}

func TestResolveLabelsReevaluatesNDPIContentAndPreservesSpecificApps(t *testing.T) {
	a := NewAggregator(Config{Apps: true})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.7 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.7 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	key := f.Key()
	class := trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}
	now := time.Unix(1_801_700_373, 0)

	state := &flowState{host: "api.digitalocean.com", hostSrc: "sni"}
	a.L().flows[key] = state
	if got := a.resolveLabels(f, key, class, f.Src.String(), now); got.app != "DigitalOcean" {
		t.Fatalf("initial content match = %q, want DigitalOcean", got.app)
	}
	state.host = "unrelated.example.test"
	state.hostSrc = "sni"
	if got := a.resolveLabels(f, key, class, f.Src.String(), now.Add(time.Second)); got.app == "DigitalOcean" || got.appSrc == "ndpi-content" {
		t.Fatalf("stale content match was retained after host change: %q (%s)", got.app, got.appSrc)
	}

	state.app, state.appSrc = "A Specific Netify App", "netify"
	state.host, state.hostSrc = "api.digitalocean.com", "sni"
	if got := a.resolveLabels(f, key, class, f.Src.String(), now.Add(2*time.Second)); got.app != "A Specific Netify App" || got.appSrc != "netify" {
		t.Fatalf("content match overrode a specific Netify app: %q (%s)", got.app, got.appSrc)
	}
}

func TestNDPI414UnmappedContentNamesDoNotInventNetifyIDs(t *testing.T) {
	for _, tc := range []struct {
		host, want string
		detector   ndpiProtocolID
	}{
		{"voice.vivox.com", "Vivox", ndpiProtoVivox},
		{"video.rutube.ru", "RUTUBE", ndpiProtoRUTUBE},
	} {
		t.Run(tc.want, func(t *testing.T) {
			a := NewAggregator(Config{Apps: true})
			f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
			if err != nil {
				t.Fatal(err)
			}
			key := f.Key()
			a.L().flows[key] = &flowState{host: tc.host, hostSrc: "sni"}
			state := a.resolveLabels(f, key, trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}, f.Src.String(), time.Unix(1_801_700_373, 0))
			if state.ndpiContentDetectorID != tc.detector {
				t.Fatalf("stored nDPI detector = %d, want %d", state.ndpiContentDetectorID, tc.detector)
			}
			event := a.buildNetifyFlowEvent(f, key, trafficClass{inOriginal: true}, nil, time.Unix(1_801_700_373, 0), time.Unix(1_801_700_371, 0))
			if event.DetectedApplicationName != tc.want || event.DetectedApplication != 0 || event.DetectedProtocol != 0 || event.DetectedMasterProtocol != 0 {
				t.Fatalf("unmapped %s metadata was fabricated: %#v", tc.want, event)
			}
		})
	}
}

func TestResolveLabelsDoesNotUseReverseDNSAsNDPIContentMatch(t *testing.T) {
	a := NewAggregator(Config{Apps: true})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.7 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.7 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	key := f.Key()
	a.L().flows[key] = &flowState{host: "api.digitalocean.com", hostSrc: "rdns"}
	state := a.resolveLabels(f, key, trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}, f.Src.String(), time.Unix(1_801_700_373, 0))
	if state.appSrc == "ndpi-content" || state.ndpiContentDetectorID != 0 {
		t.Fatalf("reverse-DNS name became an nDPI content match: %q (%s), detector %d", state.app, state.appSrc, state.ndpiContentDetectorID)
	}
}
