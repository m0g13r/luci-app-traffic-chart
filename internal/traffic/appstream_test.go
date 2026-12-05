package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppStreamWritesCanonicalTupleAndHostname(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.map")
	s := newAppStream(path)
	now := time.Now()
	record := `{
		"type":"flow_dpi_update",
		"last_seen_at":1760000000000,
		"flow": {
			"ip_protocol":6,
			"local_ip":"2001:db8::2",
			"other_ip":"2606:4700:4700::1111",
			"local_port":52111,
			"other_port":443,
			"detected_application_name":"Example Video",
			"detected_protocol_name":"TLS",
			"host_server_name":"2606:4700:4700::1111",
			"client_sni":"Video.Example.COM.",
			"digest":"flow-1"
		}
	}`
	if err := s.process([]byte(record), now); err != nil {
		t.Fatal(err)
	}
	if err := s.flush(now.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "tcp|2001:0db8:0000:0000:0000:0000:0000:0002|2606:4700:4700:0000:0000:0000:0000:1111|52111|443\tExample Video\tvideo.example.com\ta\n"
	if string(b) != want {
		t.Fatalf("apps.map mismatch\n got: %q\nwant: %q", b, want)
	}
	if _, err := os.Stat(path + ".ver"); err != nil {
		t.Fatalf("version stamp missing: %v", err)
	}
}

func TestAppStreamOnlyFallsBackForExactUnknownApplicationName(t *testing.T) {
	for _, app := range []string{"unknown", " Unknown "} {
		t.Run(app, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "apps.map")
			s := newAppStream(path)
			now := time.Now()
			record := fmt.Sprintf(`{"type":"flow","ip_protocol":6,"local_ip":"192.0.2.5","other_ip":"198.51.100.9","local_port":51000,"other_port":443,"detected_application_name":%q,"detected_protocol_name":"TLS","digest":"flow-unknown-case"}`, app)
			if err := s.process([]byte(record), now); err != nil {
				t.Fatal(err)
			}
			if err := s.flush(now.Add(time.Second), true); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			expected := app
			if app == " Unknown " {
				expected = "Unknown"
			}
			if !strings.HasSuffix(string(got), "\t"+expected+"\t\ta\n") {
				t.Fatalf("application name fell back to protocol unexpectedly: got %q; want app %q", got, expected)
			}
		})
	}
}

func TestAppStreamRejectsZeroApplicationLabelAndFallsBackToProtocol(t *testing.T) {
	for _, tc := range []struct {
		name, app, protocol, wantApp string
	}{
		{name: "zero uses detected protocol", app: "0", protocol: "TLS", wantApp: "TLS"},
		{name: "netify zero uses detected protocol", app: "netify.0", protocol: "TLS", wantApp: "TLS"},
		{name: "zero protocol becomes unknown", app: "0", protocol: "0", wantApp: "Unknown"},
		{name: "no protocol becomes unknown", app: "0", wantApp: "Unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "apps.map")
			s := newAppStream(path)
			now := time.Now()
			record := fmt.Sprintf(`{"type":"flow","ip_protocol":6,"local_ip":"192.0.2.5","other_ip":"198.51.100.9","local_port":51000,"other_port":443,"detected_application_name":%q,"detected_protocol_name":%q,"digest":"flow-zero-label"}`, tc.app, tc.protocol)
			if err := s.process([]byte(record), now); err != nil {
				t.Fatal(err)
			}
			if err := s.flush(now.Add(time.Second), true); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(string(got), "\t"+tc.wantApp+"\t\tp\n") {
				t.Fatalf("zero application label was not rejected: got %q; want app %q, kind p", got, tc.wantApp)
			}
		})
	}
}

func TestCleanAppLabelMapsZeroSentinelToUnknown(t *testing.T) {
	for _, raw := range []string{"0", " netify.0 ", "0" + warningMarker} {
		if got := cleanAppLabel(raw); got != "Unknown" {
			t.Errorf("cleanAppLabel(%q) = %q, want Unknown", raw, got)
		}
	}
}

func TestLoadAppsMapTreatsZeroLabelAsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.map")
	key := "tcp|192.0.2.5|198.51.100.9|51000|443"
	if err := os.WriteFile(path, []byte(key+"\t0\tzero.example\ta\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{OutputDir: t.TempDir(), AppsMap: path, Interval: time.Second})
	a.loadAppsMap()
	entry, ok := a.appMap[key]
	if !ok || entry.App != "Unknown" {
		t.Fatalf("legacy app-map zero label = %#v, present=%v; want Unknown", entry, ok)
	}
	if len(a.appMapRows) != 1 || a.appMapRows[0].App != "Unknown" {
		t.Fatalf("app-map index row was not sanitized: %#v", a.appMapRows)
	}
}

func TestAppNameMatchesIPv4MappedIPv6TupleLikeShippedAWK(t *testing.T) {
	src := netip.MustParseAddr("::ffff:192.0.2.1")
	dst := netip.MustParseAddr("::ffff:198.51.100.2")
	key := "tcp|0000:0000:0000:0000:0000:ffff:c000:0201|0000:0000:0000:0000:0000:ffff:c633:6402|51000|443"
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, HistoryKeep: 10})
	a.appMap[key] = appTupleValue{App: "Mapped IPv6 App", Host: "mapped.example", Kind: "a"}
	gotApp, gotHost := a.appName(Flow{Protocol: "tcp", Src: src, Dst: dst, SrcPort: 51000, DstPort: 443}, 443)
	if gotApp != "Mapped IPv6 App" || gotHost != "mapped.example" {
		t.Fatalf("mapped IPv6 tuple missed its Netify app map entry: app=%q host=%q", gotApp, gotHost)
	}
}

func TestAppStreamTupleAddressNormalizationMatchesShippedBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	appsSource, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-apps"))
	if err != nil {
		t.Fatal(err)
	}
	appsV6, err := extractAWKFunction(string(appsSource), "v6full")
	if err != nil {
		t.Fatalf("extract trafficchart-apps v6full(): %v", err)
	}
	// trafficchart-apps defines BEGIN between v6full() and flush(). It is not
	// part of the function's transformation and would otherwise run date(1).
	if begin := strings.Index(appsV6, "\n    BEGIN {"); begin >= 0 {
		appsV6 = appsV6[:begin] + "\n"
	}

	cases := [][2]string{
		{"::ffff:192.0.2.1", "::ffff:198.51.100.2"},
		{"::ffff:c000:201", "::ffff:c633:6402"},
		{"2001:db8::1", "2606:4700:4700::1111"},
		{"fe80::1%ETH0", "fe80::2%br-lan"},
		{"2001:::1", "not-an-ip:but-text"},
		{"192.0.2.1", "198.51.100.2"},
	}
	var awk strings.Builder
	awk.WriteString(appsV6)
	awk.WriteString("BEGIN {\n")
	for _, pair := range cases {
		fmt.Fprintf(&awk, "  print v6full(%q) \"\t\" v6full(%q)\n", pair[0], pair[1])
	}
	awk.WriteString("}\n")
	want := runBusyBoxAWK(t, awk.String())
	if len(want) != len(cases) {
		t.Fatalf("BusyBox v6full returned %d rows, want %d: %q", len(want), len(cases), want)
	}
	for i, pair := range cases {
		fields := strings.Split(want[i], "\t")
		if len(fields) != 2 {
			t.Fatalf("malformed BusyBox v6full row %q", want[i])
		}
		got := tupleKey("tcp", pair[0], pair[1], 51000, 443)
		expected := fmt.Sprintf("tcp|%s|%s|51000|443", fields[0], fields[1])
		if got != expected {
			t.Errorf("tuple address normalization for %q / %q: Go=%q BusyBox=%q", pair[0], pair[1], got, expected)
		}
	}
}

func TestLoadAppsMapUsesAggregatorV6FullAndAcceptsMappedIPv6(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	aggV6, err := extractAWKFunction(string(reference), "v6full")
	if err != nil {
		t.Fatalf("extract trafficchart-agg v6full(): %v", err)
	}
	cases := [][2]string{
		{"0000:0000:0000:0000:0000:ffff:c000:0201", "0000:0000:0000:0000:0000:ffff:c633:6402"},
		{"fe80:0000:0000:0000:0000:0000:0000:0001%eth0", "2001:0db8:0000:0000:0000:0000:0000:0002"},
	}
	var awk strings.Builder
	awk.WriteString(aggV6)
	awk.WriteString("BEGIN {\n")
	for _, pair := range cases {
		fmt.Fprintf(&awk, "  print v6full(%q) \"\t\" v6full(%q)\n", pair[0], pair[1])
	}
	awk.WriteString("}\n")
	want := runBusyBoxAWK(t, awk.String())
	if len(want) != len(cases) {
		t.Fatalf("BusyBox aggregator v6full returned %d rows, want %d", len(want), len(cases))
	}

	mapPath := filepath.Join(t.TempDir(), "apps.map")
	var contents strings.Builder
	expectedKeys := make([]string, 0, len(cases))
	for i := range cases {
		fields := strings.Split(want[i], "\t")
		if len(fields) != 2 {
			t.Fatalf("malformed BusyBox aggregator v6full row %q", want[i])
		}
		key := fmt.Sprintf("tcp|%s|%s|70000|443", fields[0], fields[1])
		fmt.Fprintf(&contents, "%s\tMapped App %d\tmapped.example\ta\n", key, i)
		expectedKeys = append(expectedKeys, key)
	}
	if err := os.WriteFile(mapPath, []byte(contents.String()), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{AppsMap: mapPath, OutputDir: t.TempDir(), Interval: time.Second, HistoryKeep: 10})
	a.loadAppsMap()
	for i, key := range expectedKeys {
		entry, ok := a.appMap[key]
		if !ok || entry.App != fmt.Sprintf("Mapped App %d", i) || entry.Host != "mapped.example" {
			t.Errorf("apps.map key %q missing or changed: entry=%#v exists=%v", key, entry, ok)
		}
	}
}

func TestAppStreamMapWalkMatchesBusyBoxAWK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.map")
	s := newAppStream(path)
	keys := []string{
		"tcp|192.0.2.10|198.51.100.20|50000|443",
		"udp|192.0.2.11|198.51.100.21|50001|53",
		"tcp|2001:0db8:0000:0000:0000:0000:0000:0001|2001:0db8:0000:0000:0000:0000:0000:0002|50002|8443",
		"udp|192.0.2.12|198.51.100.22|50003|443",
		"tcp|192.0.2.13|198.51.100.23|50004|993",
		"udp|192.0.2.14|198.51.100.24|50005|53",
	}
	var awk strings.Builder
	awk.WriteString("BEGIN {\n")
	for i, key := range keys {
		fmt.Fprintf(&awk, "  map[%q] = %d\n", key, i+1)
		s.values[key] = appTupleValue{App: fmt.Sprintf("App %d", i+1), Host: "example.com", Kind: "a"}
		s.valueOrder.Insert(key)
	}
	awk.WriteString("  for (k in map) print k\n}\n")
	want := runBusyBoxAWK(t, awk.String())
	if len(want) != len(keys) {
		t.Fatalf("BusyBox app.map walk has %d keys, want %d", len(want), len(keys))
	}
	if err := s.flush(time.Unix(1_800_000_000, 0), true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		fields := strings.SplitN(line, "\t", 2)
		if len(fields) != 2 {
			t.Fatalf("malformed apps.map row %q", line)
		}
		got = append(got, fields[0])
	}
	if len(got) != len(want) {
		t.Fatalf("Go apps.map has %d rows, AWK has %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("apps.map row %d = %q, BusyBox AWK = %q", i, got[i], want[i])
		}
	}
}

func TestAppStreamDigestReferenceTransferAndPurgeGrace(t *testing.T) {
	s := newAppStream(filepath.Join(t.TempDir(), "apps.map"))
	now := time.Now()
	first := `{"type":"flow","last_seen_at":1760000000000,"ip_protocol":17,"local_ip":"192.0.2.10","other_ip":"198.51.100.20","local_port":12345,"other_port":443,"detected_application_name":"App A","digest_prev":["digest-x","old-digest"]}`
	if err := s.process([]byte(first), now); err != nil {
		t.Fatal(err)
	}
	key1 := "udp|192.0.2.10|198.51.100.20|12345|443"
	if s.keyRefs[key1] != 1 || s.digestKeys["digest-x"] != key1 {
		t.Fatalf("digest not referenced: %#v %#v", s.keyRefs, s.digestKeys)
	}
	second := `{"type":"flow_dpi_update","last_seen_at":1760000001000,"ip_protocol":17,"local_ip":"192.0.2.11","other_ip":"198.51.100.20","local_port":12346,"other_port":443,"detected_application_name":"App A","digest_prev":["digest-x"]}`
	if err := s.process([]byte(second), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	key2 := "udp|192.0.2.11|198.51.100.20|12346|443"
	if _, ok := s.values[key1]; !ok || !s.dead[key1].Equal(time.UnixMilli(1760000001000)) || s.keyRefs[key2] != 1 || s.digestKeys["digest-x"] != key2 {
		t.Fatalf("digest transfer/grace failed: values=%#v refs=%#v dead=%#v", s.values, s.keyRefs, s.dead)
	}
	purge := `{"type":"flow_purge","last_seen_at":1760000002000,"digest_prev":["digest-x"]}`
	if err := s.process([]byte(purge), now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.values[key2]; !ok {
		t.Fatal("purge removed tuple before grace period")
	}
	if err := s.flush(now.Add(33*time.Second), true); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.values[key2]; ok {
		t.Fatal("purged tuple survived the grace period")
	}
}

func TestAppStreamProtocolOnlyAndDNSDoNotClaimHostname(t *testing.T) {
	s := newAppStream(filepath.Join(t.TempDir(), "apps.map"))
	now := time.Now()
	records := []string{
		`{"type":"flow","ip_protocol":6,"local_ip":"192.0.2.5","other_ip":"192.0.2.53","local_port":50000,"other_port":53,"detected_application_name":"Unknown","detected_protocol_name":"DNS","host_server_name":"query.example"}`,
		`{"type":"flow","ip_protocol":6,"local_ip":"192.0.2.5","other_ip":"198.51.100.9","local_port":50001,"other_port":22,"detected_application_name":"Unknown","detected_protocol_name":"SSH","host_server_name":"ssh.example"}`,
	}
	for _, raw := range records {
		if err := s.process([]byte(raw), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.flush(now.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if strings.Contains(text, "query.example") {
		t.Fatalf("DNS query name must not be attributed as destination host: %s", text)
	}
	if !strings.Contains(text, "\tSSH\tssh.example\tp\n") {
		t.Fatalf("protocol-only metadata missing or host was lost: %s", text)
	}
}

func TestLoadAppsMapCanonicalizesIPv6AndPreservesHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.map")
	contents := "tcp|2001:db8::1|2001:db8::2|40000|443\tVideo App\tvideo.example\ta\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{AppsMap: path, OutputDir: t.TempDir(), Interval: time.Second, HistoryKeep: 10}
	a := NewAggregator(cfg)
	a.loadAppsMap()
	key := "tcp|2001:0db8:0000:0000:0000:0000:0000:0001|2001:0db8:0000:0000:0000:0000:0000:0002|40000|443"
	got, ok := a.appMap[key]
	if !ok || got.App != "Video App" || got.Host != "video.example" || got.Kind != "a" {
		t.Fatalf("unexpected app map entry: %#v, exists=%v", got, ok)
	}
}

func TestAppStreamUsesFirstTextualOccurrenceInNestedNetifyRecord(t *testing.T) {
	s := newAppStream(filepath.Join(t.TempDir(), "apps.map"))
	now := time.Now()
	record := `{
		"type":"flow",
		"flow": {
			"ip_protocol":6,
			"local_ip":"192.0.2.10",
			"other_ip":"198.51.100.10",
			"local_port":50100,
			"other_port":443,
			"detected_application_name":"Video Service",
			"host_server_name":"video.example",
			"digest_prev":["digest-flow-first"]
		},
		"conntrack": {
			"ip_protocol":17,
			"local_ip":"192.0.2.99",
			"other_ip":"198.51.100.99",
			"local_port":50999,
			"other_port":53,
			"digest_prev":["digest-conntrack-second"]
		}
	}`
	if err := s.process([]byte(record), now); err != nil {
		t.Fatal(err)
	}
	key := "tcp|192.0.2.10|198.51.100.10|50100|443"
	if got, ok := s.values[key]; !ok || got.App != "Video Service" || got.Host != "video.example" {
		t.Fatalf("first textual flow fields were not selected: value=%#v exists=%v all=%#v", got, ok, s.values)
	}
	if got := s.digestKeys["digest-flow-first"]; got != key {
		t.Fatalf("first textual digest maps to %q, want %q", got, key)
	}
	if _, ok := s.digestKeys["digest-conntrack-second"]; ok {
		t.Fatal("later nested digest unexpectedly replaced the first textual digest")
	}
}

func TestOrderedJSONLookupUsesFirstDuplicateMember(t *testing.T) {
	root, err := decodeOrderedJSON([]byte(`{"outer":{"name":"first"},"later":{"name":"second"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := jsonString(root, "name"); got != "first" {
		t.Fatalf("first textual member = %q, want first", got)
	}
}

func TestCleanAppLabelRemovesOnlyNetifyPrefix(t *testing.T) {
	got := cleanAppLabel("netify.Video.netify.cloud")
	if got != "Video.netify.cloud" {
		t.Fatalf("cleanAppLabel removed an internal substring: %q", got)
	}
}

func TestAppStreamTypedFieldsSkipWrongTypeOccurrencesLikeShellReader(t *testing.T) {
	s := newAppStream(filepath.Join(t.TempDir(), "apps.map"))
	now := time.Now()
	record := `{
		"type": null,
		"ip_protocol": "not-a-number",
		"last_seen_at": "not-a-timestamp",
		"detected_application_name": 17,
		"detected_protocol_name": false,
		"local_ip": null,
		"other_ip": 23,
		"local_port": -1,
		"other_port": "443",
		"digest_prev": {"invalid": true},
		"flow": {
			"type": "flow",
			"ip_protocol": 6,
			"last_seen_at": 1760000000000,
			"local_ip": "192.0.2.10",
			"other_ip": "198.51.100.10",
			"local_port": 50100,
			"other_port": 443,
			"detected_application_name": "Video Service",
			"host_server_name": "video.example",
			"digest_prev": ["flow-digest"]
		}
	}`
	if err := s.process([]byte(record), now); err != nil {
		t.Fatal(err)
	}
	key := "tcp|192.0.2.10|198.51.100.10|50100|443"
	if got, ok := s.values[key]; !ok || got.App != "Video Service" || got.Host != "video.example" {
		t.Fatalf("typed lookup did not skip wrong-type first occurrences: value=%#v exists=%v all=%#v", got, ok, s.values)
	}
	if got := s.digestKeys["flow-digest"]; got != key {
		t.Fatalf("digest_prev lookup = %q, want %q", got, key)
	}
}

func TestAppStreamDigestPrevSkipsInvalidOccurrencesBeforeValidArray(t *testing.T) {
	root, err := decodeOrderedJSON([]byte(`{
		"digest_prev": "not-an-array",
		"nested": {"digest_prev": ["first-valid-digest"]},
		"digest": "fallback-digest"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := flowDigest(root); got != "first-valid-digest" {
		t.Fatalf("flowDigest = %q, want first valid digest_prev", got)
	}
}

func TestNetifyNumberLookupMatchesNonNegativeIntegerPrefix(t *testing.T) {
	root, err := decodeOrderedJSON([]byte(`{
		"ip_protocol": -1,
		"nested": {"ip_protocol": "17", "reply_port": 443.8},
		"later": {"ip_protocol": 6, "reply_port": 8443}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := jsonNumber(root, "ip_protocol"); got != 6 {
		t.Fatalf("ip_protocol = %v, want 6 after skipping negative/string values", got)
	}
	if got := jsonNumber(root, "reply_port"); got != 443 {
		t.Fatalf("reply_port = %v, want leading integer prefix 443", got)
	}
}

func TestNetifyTypedJSONAccessorsSkipWrongTypesInSourceOrder(t *testing.T) {
	root, err := decodeOrderedJSON([]byte(`{
		"name": 12,
		"nested": {"name": "first-string"},
		"later": {"name": "second-string"},
		"count": null,
		"numbers": {"count": "not-numeric", "count": 7},
		"digest_prev": false,
		"digests": {"digest_prev": ["first-digest"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := jsonString(root, "name"); got != "first-string" {
		t.Fatalf("jsonString = %q, want first valid string occurrence", got)
	}
	if got := jsonNumber(root, "count"); got != 7 {
		t.Fatalf("jsonNumber = %v, want first valid number occurrence", got)
	}
	if got := flowDigest(root); got != "first-digest" {
		t.Fatalf("flowDigest = %q, want first valid digest_prev occurrence", got)
	}
}

func TestAppStreamFlowUsesLastFlushWhenLastSeenMissing(t *testing.T) {
	s := newAppStream(filepath.Join(t.TempDir(), "apps.map"))
	lastFlush := time.Unix(1_760_000_000, 0)
	s.lastFlush = lastFlush
	record := `{"type":"flow","timestamp":1760000001,"ip_protocol":6,"local_ip":"192.0.2.10","other_ip":"198.51.100.10","local_port":50100,"other_port":443,"detected_application_name":"Video"}`
	if err := s.process([]byte(record), time.Unix(1_760_000_010, 0)); err != nil {
		t.Fatal(err)
	}
	key := "tcp|192.0.2.10|198.51.100.10|50100|443"
	if got := s.noDigest[key]; !got.Equal(lastFlush) {
		t.Fatalf("flow without last_seen_at used %v, want lastflush %v", got, lastFlush)
	}
}

func TestAppStreamAgentStatusTimestampUsesSeconds(t *testing.T) {
	s := newAppStream(filepath.Join(t.TempDir(), "apps.map"))
	s.lastFlush = time.Unix(1_760_000_000, 0)
	s.dirty = true
	wall := time.Unix(1_700_000_000, 0)
	record := `{"type":"agent_status","timestamp":1760000001}`
	if err := s.process([]byte(record), wall); err != nil {
		t.Fatal(err)
	}
	want := time.Unix(1_760_000_001, 0)
	if !s.lastFlush.Equal(want) {
		t.Fatalf("agent_status lastFlush = %v, want %v (timestamp is seconds)", s.lastFlush, want)
	}
}

func TestAppStreamFlushWaitsForConfiguredInterval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.map")
	s := newAppStreamWithFlushInterval(path, 2*time.Second)
	base := time.Unix(1_760_000_000, 0)
	s.lastFlush = base
	first := `{"type":"flow","last_seen_at":1760000001500,"ip_protocol":6,"local_ip":"192.0.2.10","other_ip":"198.51.100.20","local_port":50000,"other_port":443,"detected_application_name":"Example"}`
	if err := s.process([]byte(first), base); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".ver"); !os.IsNotExist(err) {
		t.Fatalf("apps.map flushed before configured interval: stat err=%v", err)
	}
	second := `{"type":"flow_dpi_update","last_seen_at":1760000002000,"ip_protocol":6,"local_ip":"192.0.2.10","other_ip":"198.51.100.20","local_port":50000,"other_port":443,"detected_application_name":"Example"}`
	if err := s.process([]byte(second), base); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".ver"); err != nil {
		t.Fatalf("apps.map was not flushed at configured interval: %v", err)
	}
}

func TestAppsMapVersionMarkerUsesSingleExactAWKGetline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.map")
	key := "tcp|192.0.2.10|198.51.100.20|50000|443"
	writeMap := func(app string) {
		t.Helper()
		row := key + "\t" + app + "\thost.example\ta\n"
		if err := os.WriteFile(path, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeVersion := func(value string) {
		t.Helper()
		if err := os.WriteFile(path+".ver", []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}

	writeMap("FirstApp")
	writeVersion("generation-1 \n")
	a := NewAggregator(Config{AppsMap: path})
	a.loadAppsMap()
	if got := a.appMap[key].App; got != "FirstApp" {
		t.Fatalf("initial map app = %q, want FirstApp", got)
	}

	// AWK getline removes only LF. The trailing space is part of the commit
	// token, so removing it is a new generation even though TrimSpace() would
	// collapse the two marker values to the same string.
	generation := a.appMapGeneration
	writeMap("SecondApp")
	writeVersion("generation-1\n")
	a.loadAppsMap()
	if got := a.appMap[key].App; got != "SecondApp" {
		t.Fatalf("apps.map was not reloaded after exact first-line marker change: %q", got)
	}
	if a.appMapGeneration != generation+1 {
		t.Fatalf("map generation = %d, want %d", a.appMapGeneration, generation+1)
	}

	// Only the first record is used by the shell's single getline. Changes on
	// later marker lines must not force an otherwise unchanged map to reload.
	generation = a.appMapGeneration
	writeMap("ThirdApp")
	writeVersion("generation-2\nold-extra-line\n")
	a.loadAppsMap()
	if got := a.appMap[key].App; got != "ThirdApp" {
		t.Fatalf("first changed marker line was not observed: %q", got)
	}
	generation = a.appMapGeneration
	writeMap("FourthApp")
	writeVersion("generation-2\nnew-extra-line\n")
	a.loadAppsMap()
	if got := a.appMap[key].App; got != "ThirdApp" {
		t.Fatalf("later marker lines incorrectly triggered reload: %q", got)
	}
	if a.appMapGeneration != generation {
		t.Fatalf("generation changed due only to later marker records: %d -> %d", generation, a.appMapGeneration)
	}
}

func TestLoadAppsMapPreservesAWKRowsDuplicatesAndInvalidTupleEvidence(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	v6full, err := extractAWKFunction(source, "v6full")
	if err != nil {
		t.Fatalf("extract original v6full(): %v", err)
	}
	loadMap, err := extractAWKFunction(source, "load_map")
	if err != nil {
		t.Fatalf("extract original load_map(): %v", err)
	}

	mapPath := filepath.Join(t.TempDir(), "apps.map")
	versionPath := mapPath + ".ver"
	canonical := "tcp|192.0.2.10|198.51.100.20|50000|443"
	rows := strings.Join([]string{
		canonical + "\tFirstApp\tfirst.example\ta",
		// A duplicate row with an empty application is not discarded by AWK:
		// it marks pair_app_incomplete while leaving the prior ahost value.
		canonical + "\t\t\ta",
		// host_app_add() runs before tuple validation, so this malformed tuple
		// still contributes a host -> application association.
		"malformed|tuple\tMalformed Tuple App\tmalformed.example\ta",
		// namap increments even if the key has no pipe and amap is not assigned.
		"untupled\tCounted Row App\tcounted.example\ta",
		// A non-TCP/UDP protocol is stored in amap, but never pair_observed.
		"icmp|192.0.2.10|198.51.100.20|0|0\tICMP App\ticmp.example\ta",
		// Leading-zero numeric ports are normalized by awk's +0 expression.
		"udp|192.0.2.10|198.51.100.53|00053|00053\tDNS App\tdns.example\ta",
		"\tempty-key-must-not-count\tIgnored App\tignored.example\ta",
	}, "\n") + "\n"
	if err := os.WriteFile(mapPath, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("generation-rows\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join([]string{
		v6full,
		"function clean_host(h) { return h }",
		"function app_generic(a) { return 0 }",
		"function host_app_add(h, a, k) { host_calls++ }",
		"function pair_observe(p, c, r, a, h, k) { pair_calls++ }",
		loadMap,
		fmt.Sprintf(`BEGIN {
  MAPFILE = %s
  MAPVER = %s
  map_ver = ""
  load_map()
  printf "META\t%%d\t%%d\t%%d\t%%s\t%%s\n", namap, host_calls, pair_calls, amap[%s], ahost[%s]
  printf "BADKEY\t%%s\n", amap[%s]
  printf "NOSEP\t%%s\n", ("untupled" in amap) ? amap["untupled"] : "<absent>"
  printf "ICMP\t%%s\n", amap["icmp|192.0.2.10|198.51.100.20|0|0"]
}`, awkString(mapPath), awkString(versionPath), awkString(canonical), awkString(canonical), awkString("malformed|tuple")),
	}, "\n")
	want := runBusyBoxAWK(t, awkProgram)
	if len(want) != 4 {
		t.Fatalf("unexpected BusyBox load_map() output: %#v", want)
	}
	meta := strings.Split(want[0], "\t")
	if len(meta) != 6 || meta[0] != "META" || meta[1] != "6" || meta[2] != "5" || meta[3] != "6" || meta[4] != "" || meta[5] != "first.example" {
		t.Fatalf("original AWK row accounting / duplicate behavior changed: %#v", meta)
	}
	if want[1] != "BADKEY\tMalformed Tuple App" || want[2] != "NOSEP\t<absent>" || want[3] != "ICMP\tICMP App" {
		t.Fatalf("original AWK key-retention behavior changed: %#v", want[1:])
	}

	a := NewAggregator(Config{AppsMap: mapPath})
	a.loadAppsMap()
	a.rebuildNetifyIndex()
	idx := a.L().idx
	if idx.lines != 6 {
		t.Fatalf("Go namap/index row count = %d, BusyBox AWK namap = 6", idx.lines)
	}
	if idx.hostApp["malformed.example"] != "Malformed Tuple App" {
		t.Fatalf("host_app_add evidence from invalid tuple was lost: %#v", idx.hostApp)
	}
	if idx.hostApp["counted.example"] != "Counted Row App" {
		t.Fatalf("host_app_add evidence from key without tuple separator was lost: %#v", idx.hostApp)
	}
	if idx.pairApp[pairKey("tcp", "192.0.2.10", "198.51.100.20")] != "FirstApp" {
		t.Fatalf("duplicate row discarded the first non-empty pair app: %#v", idx.pairApp)
	}
	if !idx.pairAppInc[pairKey("tcp", "192.0.2.10", "198.51.100.20")] {
		t.Fatalf("empty duplicate label did not mark pair incomplete: %#v", idx.pairAppInc)
	}
	if got := a.appMap[canonical]; got.App != "" || got.Host != "first.example" {
		t.Fatalf("AWK's separate amap/ahost duplicate semantics not retained: %#v", got)
	}
	if got := a.appMap["malformed|tuple"]; got.App != "Malformed Tuple App" {
		t.Fatalf("malformed-but-pipe-containing key not retained in amap: %#v", got)
	}
	if _, ok := a.appMap["untupled"]; ok {
		t.Fatal("AWK key without a pipe was incorrectly added to amap")
	}
	if got := a.appMap["icmp|192.0.2.10|198.51.100.20|0|0"]; got.App != "ICMP App" {
		t.Fatalf("non-TCP/UDP pipe key not retained in amap: %#v", got)
	}
	if got := a.appMap["udp|192.0.2.10|198.51.100.53|53|53"]; got.App != "DNS App" {
		t.Fatalf("AWK numeric port normalization for leading zeroes failed: %#v", got)
	}

	// Change only an earlier duplicate row while retaining the same last
	// amap[key]/ahost[key] values. The AWK pair-observation evidence changes,
	// so Go must advance its generation even though the final tuple map does
	// not change.
	generation := a.appMapGeneration
	changedRows := strings.Replace(rows, "FirstApp", "Unknown", 1)
	if err := os.WriteFile(mapPath, []byte(changedRows), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("generation-rows-2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a.loadAppsMap()
	if a.appMapGeneration != generation+1 {
		t.Fatalf("duplicate-row evidence change did not advance generation: %d -> %d", generation, a.appMapGeneration)
	}
	if got := a.appMap[canonical]; got.App != "" || got.Host != "first.example" {
		t.Fatalf("duplicate-row evidence change unexpectedly altered final amap/ahost value: %#v", got)
	}
	a.rebuildNetifyIndex()
	if _, ok := a.L().idx.pairApp[pairKey("tcp", "192.0.2.10", "198.51.100.20")]; ok {
		t.Fatalf("updated pair evidence retained stale first app: %#v", a.L().idx.pairApp)
	}
}

func TestLoadAppsMapAcceptsRecordsBeyondScannerLimitLikeOriginalBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	v6full, err := extractAWKFunction(string(reference), "v6full")
	if err != nil {
		t.Fatalf("extract original v6full(): %v", err)
	}
	loadMap, err := extractAWKFunction(string(reference), "load_map")
	if err != nil {
		t.Fatalf("extract original load_map(): %v", err)
	}

	mapPath := filepath.Join(t.TempDir(), "apps.map")
	versionPath := mapPath + ".ver"
	key := "tcp|192.0.2.10|198.51.100.20|50000|443"
	// The suffix is an extra tuple component ignored by load_map() after the
	// first five fields. It makes one otherwise-valid row exceed Scanner's
	// historical 1-MiB ceiling without changing its published map key.
	rowKey := key + "|" + strings.Repeat("x", 1024*1024)
	row := rowKey + "\tExample Video\t\t\n"
	if len(row) <= 1024*1024 {
		t.Fatal("fixture does not exceed the old Scanner limit")
	}
	if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("generation-long-record\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join([]string{
		v6full,
		"function clean_host(s) { return s }",
		"function app_generic(s) { return 0 }",
		"function host_app_add(h, a, k) {}",
		"function pair_observe(p, s, d, a, h) {}",
		loadMap,
		fmt.Sprintf(`BEGIN {
  MAPFILE = %s
  MAPVER = %s
  map_ver = ""
  load_map()
  printf "COUNT\t%%d\n", namap
  printf "APP\t%%s\n", amap[%s]
}`, awkString(mapPath), awkString(versionPath), awkString(key)),
	}, "\n")
	want := runBusyBoxAWK(t, awkProgram)
	if len(want) != 2 || want[0] != "COUNT\t1" || want[1] != "APP\tExample Video" {
		t.Fatalf("original BusyBox load_map() result for long record: %#v", want)
	}

	a := NewAggregator(Config{AppsMap: mapPath})
	a.loadAppsMap()
	entry, ok := a.appMap[key]
	if !ok || entry.App != "Example Video" {
		t.Fatalf("Go loadAppsMap() did not retain the valid long record: present=%v entry=%#v", ok, entry)
	}
}
