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

func TestDNSIPv6AAAAAndCNAMEChain(t *testing.T) {
	dir := t.TempDir()
	observer := newDNSObserver(dir, filepath.Join(dir, "missing-rules"), 3600, nil)
	answers := []dnsAnswer{
		{Owner: "www.example.com", Type: "CNAME", Value: "edge.cdn.example", TTL: 120},
		{Owner: "edge.cdn.example", Type: "AAAA", Value: "2001:db8::42", TTL: 300},
	}
	observer.lastNow = 1700000000
	observer.processAnswers("2001:db8::10", "www.example.com", "AAAA", answers, 1700000000)
	if len(observer.entries) != 1 {
		t.Fatalf("expected one IPv6 mapping, got %d", len(observer.entries))
	}
	for _, entry := range observer.entries {
		if entry.Client != "2001:0db8:0000:0000:0000:0000:0000:0010" || entry.IP != "2001:0db8:0000:0000:0000:0000:0000:0042" || entry.Host != "www.example.com" || entry.Expiry != 1700000120 {
			t.Fatalf("unexpected IPv6 CNAME mapping: %#v", entry)
		}
	}
}

func TestDNSRulesExactSuffixKeywordAndGroupFiltering(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "domains")
	content := strings.Join([]string{
		"example.com\tExample\tcategory-porn,other",
		"=special.example.com\tSpecial\tcategory-porn",
		"~video\tVideoApp\tcategory-porn",
		"r:^ads[0-9]+\\.example\\.net$\t\tcategory-porn",
	}, "\n")
	if err := os.WriteFile(rules, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	observer := newDNSObserver(dir, rules, 3600, []string{"category-porn"})
	if !observer.rulesOK {
		t.Fatal("expected rules to load")
	}
	if app, groups := observer.classifyDomain("special.example.com"); app != "Special" || groups != "category-porn" {
		t.Fatalf("exact rule mismatch: app=%q groups=%q", app, groups)
	}
	if app, groups := observer.classifyDomain("x.example.com"); app != "Example" || groups != "category-porn" {
		t.Fatalf("suffix rule mismatch: app=%q groups=%q", app, groups)
	}
	if app, groups := observer.classifyDomain("video-cdn.invalid"); app != "VideoApp" || groups != "category-porn" {
		t.Fatalf("keyword rule mismatch: app=%q groups=%q", app, groups)
	}
	if _, groups := observer.classifyDomain("ads12.example.net"); groups != "category-porn" {
		t.Fatalf("regex group mismatch: groups=%q", groups)
	}
}

func TestDNSMapAndOldMapFlush(t *testing.T) {
	dir := t.TempDir()
	observer := newDNSObserver(dir, filepath.Join(dir, "missing-rules"), 3600, nil)
	observer.lastNow = 1000
	observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.4", "edge.example.com")] = dnsMapEntry{
		Client: "192.0.2.10", IP: "198.51.100.4", Host: "edge.example.com", Expiry: 900, Keep: 1800,
	}
	observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.5", "live.example.com")] = dnsMapEntry{
		Client: "192.0.2.10", IP: "198.51.100.5", Host: "live.example.com", Expiry: 1500, Keep: 2400,
	}
	if err := observer.flush(1000, true); err != nil {
		t.Fatal(err)
	}
	live, err := os.ReadFile(filepath.Join(dir, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(filepath.Join(dir, "dns.old"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(live), "live.example.com") || strings.Contains(string(live), "edge.example.com") {
		t.Fatalf("unexpected live map: %s", live)
	}
	if !strings.Contains(string(old), "edge.example.com") {
		t.Fatalf("unexpected old map: %s", old)
	}
	if _, err := os.Stat(filepath.Join(dir, "dns.map.ver")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dns.old.ver")); err != nil {
		t.Fatal(err)
	}
}

func TestDNSOldMapFlushMatchesLegacyMinuteCadence(t *testing.T) {
	dir := t.TempDir()
	observer := newDNSObserver(dir, filepath.Join(dir, "missing-rules"), 3600, nil)
	now := int64(1_700_000_000)
	first := dnsMapEntry{
		Client: "192.0.2.10", IP: "198.51.100.4", Host: "first.example.com",
		Expiry: now - 10, Keep: now + 3600,
	}
	observer.entries[dnsEntryKey(first.Client, first.IP, first.Host)] = first
	if err := observer.flush(now, true); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(dir, "dns.old")
	oldVersionPath := filepath.Join(dir, "dns.old.ver")
	before, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeVersion, err := os.ReadFile(oldVersionPath)
	if err != nil {
		t.Fatal(err)
	}

	second := dnsMapEntry{
		Client: "192.0.2.11", IP: "198.51.100.5", Host: "second.example.com",
		Expiry: now - 5, Keep: now + 3600,
	}
	observer.entries[dnsEntryKey(second.Client, second.IP, second.Host)] = second
	if err := observer.flush(now+59, false); err != nil {
		t.Fatal(err)
	}
	if err := observer.flushOldOnCapturePacket(now + 59); err != nil {
		t.Fatal(err)
	}
	unchanged, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	unchangedVersion, err := os.ReadFile(oldVersionPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged) != string(before) || string(unchangedVersion) != string(beforeVersion) {
		t.Fatalf("dns.old changed before the 60-second flush: map=%q version=%q", unchanged, unchangedVersion)
	}

	if err := observer.flush(now+60, false); err != nil {
		t.Fatal(err)
	}
	if err := observer.flushOldOnCapturePacket(now + 60); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "second.example.com") {
		t.Fatalf("dns.old did not refresh at the 60-second boundary: %q", updated)
	}
}

func TestDNSCacheEvictionAndFlushOrderMatchBusyBoxAWK(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	const oldCount = 512
	const initial = dnsMaxMappings
	oldExpiry, oldKeep := now.Unix()-60, now.Unix()+3600
	liveExpiry, liveKeep := now.Unix()+3600, now.Unix()+7200
	var source strings.Builder
	for i := 0; i < initial; i++ {
		client := fmt.Sprintf("198.18.%d.%d", i/256, i%256)
		expiry, keep := liveExpiry, liveKeep
		if i < oldCount {
			expiry, keep = oldExpiry, oldKeep
		}
		fmt.Fprintf(&source, "%s\t203.0.113.10\thost-%d.example.com\t\t%d\t\t%d\n", client, i, expiry, keep)
	}
	mapPath := filepath.Join(dir, "dns.map")
	if err := os.WriteFile(mapPath, []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}

	observer := newDNSObserver(dir, filepath.Join(dir, "missing-domains"), 3600, nil)
	observer.lastNow = now.Unix()
	if len(observer.entries) != initial {
		t.Fatalf("loaded DNS entries=%d want %d", len(observer.entries), initial)
	}

	extraClient, extraIP, extraHost := "198.51.100.250", "203.0.113.20", "new-host.example.com"
	extraAWKKey := dnsAWKArrayKey(extraClient, extraIP, extraHost)
	extraExpiry := liveExpiry + 100
	flushTime := now.Unix() + 1
	awkProgram := `BEGIN {
  while ((getline line < MAP) > 0) {
    n = split(line, f, "\t")
    if (n >= 7) {
      key = f[1] SUBSEP f[2] SUBSEP f[3]
      map_exp[key] = f[5] + 0
      map_keep[key] = f[7] + 0
      nmap++
    }
  }
  close(MAP)
  extra = EXTRA
  if (!(extra in map_exp)) {
    if (nmap >= 8192) {
      minexp = 0
      for (victim in map_exp) if (minexp == 0 || map_exp[victim] < minexp) minexp = map_exp[victim]
      for (victim in map_exp) if (map_exp[victim] == minexp) { delete map_exp[victim]; delete map_keep[victim]; nmap--; break }
    }
    nmap++
  }
  map_exp[extra] = NEWEXP
  map_keep[extra] = NEWKEEP
  printf "V\t%s\n", victim
  for (k in map_exp) {
    if (map_exp[k] > FLUSH) printf "L\t%s\n", k
    else if (map_keep[k] > FLUSH) printf "O\t%s\n", k
  }
}`
	cmd := referenceAWKCommand(t, "-v", "MAP="+mapPath,
		"-v", "EXTRA="+extraAWKKey,
		"-v", "NEWEXP="+fmt.Sprint(extraExpiry),
		"-v", "NEWKEEP="+fmt.Sprint(extraExpiry+3600),
		"-v", "FLUSH="+fmt.Sprint(flushTime), awkProgram)
	wantBytes, err := cmd.Output()
	if err != nil {
		t.Fatalf("run BusyBox AWK DNS-cache reference: %v", err)
	}
	var wantVictim string
	var wantLive, wantOld []string
	for _, row := range strings.Split(strings.TrimSpace(string(wantBytes)), "\n") {
		fields := strings.SplitN(row, "\t", 2)
		if len(fields) != 2 {
			t.Fatalf("malformed AWK DNS order row %q", row)
		}
		switch fields[0] {
		case "V":
			wantVictim = fields[1]
		case "L":
			wantLive = append(wantLive, fields[1])
		case "O":
			wantOld = append(wantOld, fields[1])
		default:
			t.Fatalf("unexpected AWK DNS order kind %q", fields[0])
		}
	}
	if wantVictim == "" || len(wantLive) != initial-oldCount+1 || len(wantOld) != oldCount-1 {
		t.Fatalf("unexpected AWK reference victim=%q live=%d old=%d", wantVictim, len(wantLive), len(wantOld))
	}

	victimFields := strings.Split(wantVictim, awkSubsep)
	if len(victimFields) != 3 {
		t.Fatalf("invalid AWK DNS victim key %q", wantVictim)
	}
	victimGoKey := dnsEntryKey(victimFields[0], victimFields[1], victimFields[2])
	observer.put(extraClient, extraIP, extraHost, extraExpiry)
	if _, exists := observer.entries[victimGoKey]; exists {
		t.Fatalf("Go eviction retained BusyBox's first victim %q", wantVictim)
	}
	if _, exists := observer.entries[dnsEntryKey(extraClient, extraIP, extraHost)]; !exists {
		t.Fatal("new DNS mapping was not retained after eviction")
	}
	if err := observer.flush(flushTime, true); err != nil {
		t.Fatalf("flush DNS maps: %v", err)
	}
	readKeys := func(name string) []string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var keys []string
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			fields := strings.Split(line, "\t")
			if len(fields) < 5 {
				t.Fatalf("malformed %s row %q", name, line)
			}
			keys = append(keys, dnsAWKArrayKey(fields[0], fields[1], fields[2]))
		}
		return keys
	}
	gotLive, gotOld := readKeys("dns.map"), readKeys("dns.old")
	if strings.Join(gotLive, "\n") != strings.Join(wantLive, "\n") {
		for i := range gotLive {
			if i >= len(wantLive) || gotLive[i] != wantLive[i] {
				t.Fatalf("dns.map BusyBox order differs at %d: Go=%q AWK=%q", i, gotLive[i], wantLive[i])
			}
		}
		t.Fatalf("dns.map row count Go=%d AWK=%d", len(gotLive), len(wantLive))
	}
	if strings.Join(gotOld, "\n") != strings.Join(wantOld, "\n") {
		for i := range gotOld {
			if i >= len(wantOld) || gotOld[i] != wantOld[i] {
				t.Fatalf("dns.old BusyBox order differs at %d: Go=%q AWK=%q", i, gotOld[i], wantOld[i])
			}
		}
		t.Fatalf("dns.old row count Go=%d AWK=%d", len(gotOld), len(wantOld))
	}
}

func TestAggregatorLoadsClientScopedDNSAndRejectsCrossDomainAmbiguity(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "dns.map")
	old := filepath.Join(dir, "dns.old")
	rows := strings.Join([]string{
		"192.0.2.10\t198.51.100.20\ta.www.example.com\tExampleApp\t2000\tcategory-porn\t3000",
		"192.0.2.10\t198.51.100.20\tb.example.com\tExampleApp\t1900\tcategory-porn\t3000",
		"192.0.2.10\t198.51.100.22\tother.invalid\tOtherApp\t2000\t\t3000",
		"192.0.2.10\t198.51.100.22\tsecond.example.net\tSecondApp\t2000\t\t3000",
		"192.0.2.11\t198.51.100.20\tseparate.invalid\tOtherApp\t2000\t\t3000",
	}, "\n")
	if err := os.WriteFile(live, []byte(rows+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("192.0.2.10\t198.51.100.21\told.example.com\tOldApp\t900\t\t3000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old+".ver", []byte("old-generation-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{DNSMap: live, DNSOldMap: old})
	a.ipMAC["192.0.2.10"] = "aa:bb:cc:dd:ee:ff"
	a.loadDNSMaps(time.Unix(1500, 0))
	got := a.resolveDNS("192.0.2.10", "198.51.100.20", time.Unix(1500, 0))
	if got.Host != "example.com" || got.App != "ExampleApp" {
		t.Fatalf("expected registrable domain fallback, got %#v", got)
	}
	if byMAC := a.resolveDNS("192.0.2.10", "198.51.100.20", time.Unix(1500, 0)); byMAC.Host != got.Host {
		t.Fatalf("MAC scope lookup mismatch: %#v", byMAC)
	}
	ambiguous := a.resolveDNS("192.0.2.10", "198.51.100.22", time.Unix(1500, 0))
	if ambiguous.Host != "" {
		t.Fatalf("cross-domain CDN mapping must stay ambiguous, got %#v", ambiguous)
	}
	separateClient := a.resolveDNS("192.0.2.11", "198.51.100.20", time.Unix(1500, 0))
	if separateClient.Host != "separate.invalid" {
		t.Fatalf("unexpected separate client mapping: %#v", separateClient)
	}
	oldResult := a.resolveDNS("192.0.2.10", "198.51.100.21", time.Unix(1500, 0))
	if oldResult.Host != "old.example.com" {
		t.Fatalf("expected retained old DNS mapping, got %#v", oldResult)
	}
}

func TestAggregatorMarksConfiguredDNSGroupAsDestinationAlert(t *testing.T) {
	dir := t.TempDir()
	dnsPath := filepath.Join(dir, "dns.map")
	row := "192.168.1.22\t203.0.113.9\tblocked.example\tExampleApp\t2000000000\tcategory-porn\t2000003600\n"
	if err := os.WriteFile(dnsPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, Interval: time.Second, DNSMap: dnsPath,
		DNSOldMap: filepath.Join(dir, "dns.old"), DNSAnyClient: false,
		AlertGroups: []string{"category-porn"},
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	a.Poll([]Flow{flow}, t0)
	flow.Bytes[0] += 200
	flow.Bytes[1] += 100
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	if len(a.flows) != 1 || a.flows[0].DestAlert != 1 || a.flows[0].Host != "blocked.example" || a.flows[0].App != "ExampleApp ⚠" {
		t.Fatalf("DNS map not reflected in flow attribution: %#v", a.flows)
	}
}

func TestDNSOwnerlessCNAMEFallsBackToQueriedName(t *testing.T) {
	observer := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	observer.lastNow = 1700000000
	answers := []dnsAnswer{
		{Type: "CNAME", Value: "edge.example.net", TTL: 120},
		{Owner: "edge.example.net", Type: "A", Value: "198.51.100.30", TTL: 300},
	}
	observer.processAnswers("192.0.2.10", "www.example.com", "A", answers, 1700000000)
	entry, ok := observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.30", "www.example.com")]
	if !ok {
		t.Fatal("ownerless CNAME did not produce a queried-name mapping")
	}
	if entry.Expiry != 1700000120 {
		t.Fatalf("CNAME TTL should cap the answer TTL, got expiry %d", entry.Expiry)
	}
}

func TestDNSRulesRefreshDetectsAtomicSameSizeSameMtimeReplacement(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "domains")
	initial := []byte("example.com\tOldApp\t\n")
	replacement := []byte("example.com\tNewApp\t\n")
	if len(initial) != len(replacement) {
		t.Fatal("test rules must have equal lengths")
	}
	fixedTime := time.Unix(1_700_000_000, 0)
	if err := os.WriteFile(rules, initial, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(rules, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	observer := newDNSObserver(dir, rules, 3600, nil)
	if app, _ := observer.classifyDomain("www.example.com"); app != "OldApp" {
		t.Fatalf("initial rules classify as %q, want OldApp", app)
	}

	tmp := filepath.Join(dir, "domains.new")
	if err := os.WriteFile(tmp, replacement, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, rules); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(rules)
	if err != nil {
		t.Fatal(err)
	}
	if !stat.ModTime().Equal(observer.rulesModTime) || stat.Size() != observer.rulesSize {
		t.Fatalf("replacement did not preserve mtime/size: mod=%v size=%d; old mod=%v size=%d", stat.ModTime(), stat.Size(), observer.rulesModTime, observer.rulesSize)
	}
	if observer.rulesFileInfo == nil || os.SameFile(stat, observer.rulesFileInfo) {
		t.Fatal("test did not create a distinct replacement file")
	}

	observer.refreshRules(100)
	if app, _ := observer.classifyDomain("www.example.com"); app != "NewApp" {
		t.Fatalf("atomic same-metadata replacement was not loaded, classification = %q", app)
	}
}

func TestDNSRulesEmptyFileIsLoadedAndClearsStaleClassifications(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "domains")
	if err := os.WriteFile(rules, nil, 0600); err != nil {
		t.Fatal(err)
	}
	observer := newDNSObserver(dir, rules, 3600, nil)
	if !observer.rulesOK {
		t.Fatal("an existing empty rules file is a valid loaded ruleset")
	}
	if app, groups := observer.classifyDomain("www.example.com"); app != "" || groups != "" {
		t.Fatalf("empty rule set should classify nothing, got %q / %q", app, groups)
	}
}

func TestDNSNameValidationMatchesOriginalShellGrammar(t *testing.T) {
	for _, name := range []string{"a_b.example", "foo_bar.example", "123.example", "example._tcp", "bad..name"} {
		if !validDNSName(name) {
			t.Errorf("expected source-compatible name %q to be accepted", name)
		}
	}
	for _, name := range []string{"_sip.example", "bad-name-", "white space.example"} {
		if validDNSName(name) {
			t.Errorf("expected source-compatible name %q to be rejected", name)
		}
	}
}

func TestDNSAliasLimitIsGlobalAcrossClients(t *testing.T) {
	observer := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	for i := 0; i < dnsMaxMappings+1; i++ {
		observer.setAlias(fmt.Sprintf("192.0.2.%d", i%254+1), fmt.Sprintf("alias-%d.example", i), "target.example", 1700001000)
	}
	if observer.aliasCount != dnsMaxMappings {
		t.Fatalf("global alias count = %d, want %d", observer.aliasCount, dnsMaxMappings)
	}
}

func TestDNSQueryTypeControlsHTTPSHints(t *testing.T) {
	answers := []dnsAnswer{
		{Owner: "www.example.com", Type: "A", Value: "198.51.100.50", TTL: 300},
		{Owner: "www.example.com", Type: "HTTPS", Value: "198.51.100.51", TTL: 300},
	}
	observerA := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	observerA.processAnswers("192.0.2.10", "www.example.com", "A", answers, 1700000000)
	if _, ok := observerA.entries[dnsEntryKey("192.0.2.10", "198.51.100.51", "www.example.com")]; ok {
		t.Fatal("A query must not use additional-section HTTPS hints")
	}
	observerHTTPS := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	observerHTTPS.processAnswers("192.0.2.10", "www.example.com", "HTTPS", answers, 1700000000)
	if _, ok := observerHTTPS.entries[dnsEntryKey("192.0.2.10", "198.51.100.50", "www.example.com")]; !ok {
		t.Fatal("HTTPS query should still accept related A/AAAA answer records")
	}
	if _, ok := observerHTTPS.entries[dnsEntryKey("192.0.2.10", "198.51.100.51", "www.example.com")]; !ok {
		t.Fatal("HTTPS query should accept HTTPS address hints")
	}
}

func TestDNSRegistrableDomainMatchesAggregatorHeuristic(t *testing.T) {
	cases := map[string]string{
		"a.b.example.co.uk":   "example.co.uk",
		"a.b.example.co.za":   "example.co.za",
		"a.b.example.com.tr":  "example.com.tr",
		"a.b.googlevideo.com": "googlevideo.com",
		"192.0.2.5":           "192.0.2.5",
	}
	for host, want := range cases {
		if got := dnsRegistrableDomain(host); got != want {
			t.Errorf("dnsRegistrableDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestDNSOnlyFirstOwnerlessAliasUsesQueryAsOwner(t *testing.T) {
	observer := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	observer.processAnswers("192.0.2.10", "www.example.com", "A", []dnsAnswer{
		{Owner: "unrelated.example", Type: "CNAME", Value: "edge.invalid", TTL: 300},
		{Type: "CNAME", Value: "wrong-target.invalid", TTL: 300},
		{Owner: "edge.invalid", Type: "A", Value: "198.51.100.60", TTL: 300},
	}, 1700000000)
	if _, ok := observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.60", "www.example.com")]; ok {
		t.Fatal("an ownerless second CNAME must not be attached to the query name")
	}
}

func TestDNSMapVersionsOnlyAdvanceWhenSnapshotChanges(t *testing.T) {
	dir := t.TempDir()
	observer := newDNSObserver(dir, filepath.Join(dir, "missing-rules"), 3600, nil)
	observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.70", "www.example.com")] = dnsMapEntry{
		Client: "192.0.2.10", IP: "198.51.100.70", Host: "www.example.com", Expiry: 1700000300, Keep: 1700003900,
	}
	if err := observer.flush(1700000000, true); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(dir, "dns.map.ver"))
	if err != nil {
		t.Fatal(err)
	}
	if err := observer.flush(1700000001, false); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join(dir, "dns.map.ver"))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("unchanged DNS map advanced version: %q -> %q", first, second)
	}
	entryKey := dnsEntryKey("192.0.2.10", "198.51.100.70", "www.example.com")
	entry := observer.entries[entryKey]
	entry.Expiry++
	observer.entries[entryKey] = entry
	// This test mutates the internal map directly, bypassing put()'s dirty
	// tracking as the production packet path does not.
	observer.mapDirty = true
	if err := observer.flush(1700000002, false); err != nil {
		t.Fatal(err)
	}
	third, err := os.ReadFile(filepath.Join(dir, "dns.map.ver"))
	if err != nil {
		t.Fatal(err)
	}
	if string(third) == string(second) {
		t.Fatal("changed DNS map did not advance version")
	}
}

func TestDNSFindPreservesLegacyFallbackPrecedence(t *testing.T) {
	const nowUnix = int64(1500)
	const client = "192.0.2.10"
	const remote = "198.51.100.20"
	const mac = "aa:bb:cc:dd:ee:ff"
	const resolver1 = "192.0.2.1"
	const resolver2 = "192.0.2.2"
	key := func(scope string) string { return scope + "|" + remote }
	live := func(host string, expiry int64) dnsResolved {
		return dnsResolved{Host: host, Expiry: expiry, Keep: expiry + 3600}
	}
	old := func(host string, keep int64) dnsResolved {
		return dnsResolved{Host: host, Expiry: nowUnix - 100, Keep: keep}
	}

	t.Run("client live precedes every fallback", func(t *testing.T) {
		a := NewAggregator(Config{DNSAnyClient: true, DNSResolvers: []string{resolver1}})
		a.ipMAC[client] = mac
		a.dnsMap[key(client)] = live("client-live.example", 1800)
		a.dnsMap[key(mac)] = live("mac-live.example", 1900)
		a.dnsMap[key(resolver1)] = live("resolver-live.example", 2000)
		a.dnsOldMap[key(client)] = old("client-old.example", 3000)
		a.dnsMap[key("*")] = live("any-live.example", 2500)
		if got, ok := a.dnsFind(client, remote, nowUnix); !ok || got.Host != "client-live.example" {
			t.Fatalf("client live should win, got %#v (found=%v)", got, ok)
		}
	})

	t.Run("MAC live precedes resolver live", func(t *testing.T) {
		a := NewAggregator(Config{DNSAnyClient: true, DNSResolvers: []string{resolver1}})
		a.ipMAC[client] = mac
		a.dnsMap[key(mac)] = live("mac-live.example", 1800)
		a.dnsMap[key(resolver1)] = live("resolver-live.example", 2000)
		if got, ok := a.dnsFind(client, remote, nowUnix); !ok || got.Host != "mac-live.example" {
			t.Fatalf("MAC live should win, got %#v (found=%v)", got, ok)
		}
	})

	t.Run("freshest configured resolver wins", func(t *testing.T) {
		a := NewAggregator(Config{DNSResolvers: []string{resolver1, resolver2}})
		a.dnsMap[key(resolver1)] = live("first-resolver.example", 1800)
		a.dnsMap[key(resolver2)] = live("fresh-resolver.example", 2200)
		if got, ok := a.dnsFind(client, remote, nowUnix); !ok || got.Host != "fresh-resolver.example" {
			t.Fatalf("resolver with latest expiry should win, got %#v (found=%v)", got, ok)
		}
	})

	t.Run("retained client answer precedes any-client live", func(t *testing.T) {
		a := NewAggregator(Config{DNSAnyClient: true})
		a.dnsOldMap[key(client)] = old("client-retained.example", 3000)
		a.dnsMap[key("*")] = live("other-client.example", 2500)
		if got, ok := a.dnsFind(client, remote, nowUnix); !ok || got.Host != "client-retained.example" {
			t.Fatalf("client-specific retained answer should win, got %#v (found=%v)", got, ok)
		}
	})

	t.Run("any-client live precedes resolver retained", func(t *testing.T) {
		a := NewAggregator(Config{DNSAnyClient: true, DNSResolvers: []string{resolver1}})
		a.dnsMap[key("*")] = live("any-live.example", 2500)
		a.dnsOldMap[key(resolver1)] = old("resolver-old.example", 3000)
		if got, ok := a.dnsFind(client, remote, nowUnix); !ok || got.Host != "any-live.example" {
			t.Fatalf("any-client live should precede resolver old, got %#v (found=%v)", got, ok)
		}
	})

	t.Run("resolver retained precedes any-client retained", func(t *testing.T) {
		a := NewAggregator(Config{DNSAnyClient: true, DNSResolvers: []string{resolver1, resolver2}})
		a.dnsOldMap[key(resolver1)] = old("first-resolver-old.example", 3000)
		a.dnsOldMap[key(resolver2)] = old("second-resolver-old.example", 4000)
		a.dnsOldMap[key("*")] = old("any-old.example", 5000)
		if got, ok := a.dnsFind(client, remote, nowUnix); !ok || got.Host != "first-resolver-old.example" {
			t.Fatalf("first configured retained resolver should win, got %#v (found=%v)", got, ok)
		}
	})
}

func TestDNSKeepHoursMatchesShellValidation(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want int64
	}{
		{name: "unset uses default", raw: "", want: 48 * 3600},
		{name: "zero disables old map", raw: "0", want: 0},
		{name: "normal value", raw: "72", want: 72 * 3600},
		{name: "maximum", raw: "720", want: 720 * 3600},
		{name: "over maximum capped", raw: "721", want: 720 * 3600},
		{name: "too many digits capped", raw: "10000", want: 720 * 3600},
		{name: "negative resets to default", raw: "-1", want: 48 * 3600},
		{name: "non-numeric resets to default", raw: "none", want: 48 * 3600},
		{name: "leading zero accepted", raw: "0000", want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := dnsKeepSeconds(tc.raw); got != tc.want {
				t.Fatalf("dnsKeepSeconds(%q) = %d, want %d", tc.raw, got, tc.want)
			}
		})
	}
}

func TestDNSMapsUseVersionMarkersButReevaluateTTLAndMACAliases(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(livePath, "192.0.2.10\t198.51.100.20\tlive.example.com\tLiveApp\t1010\t\t1200\n")
	write(livePath+".ver", "generation-1\n")
	write(oldPath, "192.0.2.10\t198.51.100.20\tretained.example.com\tOldApp\t900\t\t1200\n")
	write(oldPath+".ver", "old-generation-1\n")

	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: oldPath, DNSAnyClient: true})
	t0 := time.Unix(1000, 0)
	a.loadDNSMaps(t0)
	firstGeneration := a.dnsLookupGeneration
	if firstGeneration == 0 {
		t.Fatal("initial DNS snapshots did not advance the lookup generation")
	}
	if got := a.resolveDNS("192.0.2.10", "198.51.100.20", t0); got.Host != "live.example.com" {
		t.Fatalf("initial live map = %#v", got)
	}

	// A map replacement is not committed until the producer advances .ver.
	// The changed content is intentionally present behind the old token.
	write(livePath, "192.0.2.10\t198.51.100.20\tchanged.example.com\tNewApp\t1010\t\t1200\n")
	a.loadDNSMaps(t0.Add(time.Second))
	if a.dnsLookupGeneration != firstGeneration {
		t.Fatalf("unchanged DNS commit markers advanced lookup generation: %d -> %d", firstGeneration, a.dnsLookupGeneration)
	}
	if got := a.resolveDNS("192.0.2.10", "198.51.100.20", t0.Add(time.Second)); got.Host != "live.example.com" {
		t.Fatalf("map changed without commit marker: %#v", got)
	}

	write(livePath+".ver", "generation-2\n")
	a.loadDNSMaps(t0.Add(2 * time.Second))
	if a.dnsLookupGeneration == firstGeneration {
		t.Fatal("new DNS commit marker did not advance lookup generation")
	}
	if got := a.resolveDNS("192.0.2.10", "198.51.100.20", t0.Add(2*time.Second)); got.Host != "changed.example.com" {
		t.Fatalf("map did not reload after commit marker: %#v", got)
	}

	// MAC aliases are derived from the cached IP-scoped rows every poll. A
	// neighbour update therefore takes effect without rereading dns.map.
	a.ipMAC["192.0.2.11"] = "aa:bb:cc:dd:ee:ff"
	a.loadDNSMaps(t0.Add(3 * time.Second))
	if got := a.resolveDNS("192.0.2.11", "198.51.100.20", t0.Add(3*time.Second)); got.Host != "changed.example.com" {
		t.Fatalf("new IP->MAC mapping did not reuse cached DNS row: %#v", got)
	}

	// The committed dns.map candidate remains the first retained fallback
	// after its TTL expires, just like AWK's dns_old_key() second branch. A
	// conflicting dns.old row for the same scope must not replace it.
	a.loadDNSMaps(time.Unix(1011, 0))
	if got := a.resolveDNS("192.0.2.10", "198.51.100.20", time.Unix(1011, 0)); got.Host != "changed.example.com" {
		t.Fatalf("expired live-map answer did not retain precedence over dns.old: %#v", got)
	}
}

func TestDNSMACAliasesAreRebuiltWhenNeighbourIdentityChanges(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	row := "192.0.2.10\t198.51.100.20\tclient.example.com\tClientApp\t2000\t\t3000\n"
	if err := os.WriteFile(livePath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(livePath+".ver", []byte("generation-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: filepath.Join(dir, "dns.old")})
	client := "192.0.2.10"
	mac1 := "aa:bb:cc:dd:ee:01"
	mac2 := "aa:bb:cc:dd:ee:02"
	now := time.Unix(1500, 0)
	a.ipMAC[client] = mac1
	a.loadDNSMaps(now)
	if _, ok := a.dnsMap[mac1+"|198.51.100.20"]; !ok {
		t.Fatal("first neighbour identity did not receive a DNS alias")
	}

	a.ipMAC[client] = mac2
	a.loadDNSMaps(now.Add(time.Second))
	if _, ok := a.dnsMap[mac1+"|198.51.100.20"]; ok {
		t.Fatal("stale MAC alias survived after the neighbour identity changed")
	}
	if _, ok := a.dnsMap[mac2+"|198.51.100.20"]; !ok {
		t.Fatal("new neighbour identity did not receive the cached DNS alias")
	}
	if a.dnsLiveScopes[mac1+"|198.51.100.20"] || !a.dnsLiveScopes[mac2+"|198.51.100.20"] {
		t.Fatal("live-scope aliases do not follow the current neighbour identity")
	}
}

func TestDNSMACScopeCombinesCandidatesAcrossClientIPs(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	const remote = "198.51.100.20"
	const sharedMAC = "aa:bb:cc:dd:ee:ff"
	live := strings.Join([]string{
		"192.0.2.11\t" + remote + "\talpha.example.com\tAlpha\t2000\t\t3000",
		"192.0.2.12\t" + remote + "\tbeta.other.net\tBeta\t2100\t\t3000",
	}, "\n") + "\n"
	if err := os.WriteFile(livePath, []byte(live), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(livePath+".ver", []byte("live-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := "192.0.2.11\t" + remote + "\tstale.example.org\tStale\t900\t\t3000\n"
	if err := os.WriteFile(oldPath, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath+".ver", []byte("old-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: oldPath, DNSAnyClient: false})
	a.ipMAC["192.0.2.10"] = sharedMAC
	a.ipMAC["192.0.2.11"] = sharedMAC
	a.ipMAC["192.0.2.12"] = sharedMAC
	now := time.Unix(1500, 0)
	a.loadDNSMaps(now)

	if _, ok := a.dnsMap[sharedMAC+"|"+remote]; ok {
		t.Fatal("MAC scope spanning different registrable domains must be ambiguous")
	}
	if !a.dnsLiveScopes[sharedMAC+"|"+remote] {
		t.Fatal("ambiguous MAC scope was not marked live")
	}
	if got, ok := a.dnsFind("192.0.2.10", remote, now.Unix()); ok {
		t.Fatalf("a third address sharing the MAC must not inherit a stale DNS name from an ambiguous MAC scope: %#v", got)
	}

	// Removing one IP->MAC association changes the effective MAC bucket. The
	// helper snapshot invalidates both DNS map generations even if .ver did
	// not change, matching refresh_hosts() in the AWK aggregator.
	delete(a.ipMAC, "192.0.2.12")
	a.loadDNSMaps(now.Add(time.Second))
	if got, ok := a.dnsFind("192.0.2.10", remote, now.Add(time.Second).Unix()); !ok || got.Host != "alpha.example.com" || got.App != "Alpha" {
		t.Fatalf("MAC scope did not resolve after one conflicting neighbour was removed: %#v (found=%v)", got, ok)
	}
}

func TestDNSDuplicateHostnameUsesMaxKeepAndBestExpiryIndependently(t *testing.T) {
	entries := []dnsMapEntry{
		{Client: "192.0.2.10", IP: "198.51.100.20", Host: "cdn.example.com", App: "FirstApp", Groups: "first", Expiry: 2000, Keep: 2500},
		{Client: "192.0.2.10", IP: "198.51.100.20", Host: "cdn.example.com", App: "LaterApp", Groups: "later", Expiry: 1800, Keep: 3000},
	}
	resolved := resolveDNSMapEntries(entries, 1500, true, false, false)
	got, ok := resolved["192.0.2.10|198.51.100.20"]
	if !ok {
		t.Fatal("duplicate hostname scope was not resolved")
	}
	if got.App != "FirstApp" || got.Groups != "first" || got.Expiry != 2000 || got.Keep != 3000 {
		t.Fatalf("candidate app/expiry and keep-until must be selected independently, got %#v", got)
	}
}

func TestLiveAmbiguousDNSScopesSuppressRetainedFallback(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const client = "192.0.2.10"
	const mac = "aa:bb:cc:dd:ee:ff"
	const remote = "198.51.100.20"
	write(livePath, strings.Join([]string{
		client + "\t" + remote + "\talpha.example.com\tAlpha\t2000\t\t4000",
		client + "\t" + remote + "\tbrand.other.net\tOther\t1900\t\t4000",
	}, "\n")+"\n")
	write(livePath+".ver", "live-generation-1\n")
	write(oldPath, client+"\t"+remote+"\tstale.example.org\tStale\t900\t\t3000\n")
	write(oldPath+".ver", "old-generation-1\n")

	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: oldPath, DNSAnyClient: true})
	a.ipMAC[client] = mac
	now := time.Unix(1500, 0)
	a.loadDNSMaps(now)

	for _, scope := range []string{client + "|" + remote, mac + "|" + remote, "*|" + remote} {
		if !a.dnsLiveScopes[scope] {
			t.Errorf("live scope %q was not retained even though its names are ambiguous", scope)
		}
	}
	for _, scope := range []string{client + "|" + remote, "*|" + remote} {
		if _, ok := a.dnsMap[scope]; ok {
			t.Errorf("ambiguous scope %q unexpectedly resolved to a live DNS name", scope)
		}
	}
	if got, ok := a.dnsFind(client, remote, now.Unix()); ok {
		t.Fatalf("stale dns.old answer must not override ambiguous live client/any-client scopes: %#v", got)
	}

	// A new committed dns.map generation removes the ambiguous live rows.
	// Once the producer withdraws those rows, the retained dns.old answer is
	// eligible again, matching AWK's generation-scoped dlive array.
	write(livePath, "")
	write(livePath+".ver", "live-generation-2\n")
	a.loadDNSMaps(now.Add(time.Second))
	if a.dnsLiveScopes[client+"|"+remote] || a.dnsLiveScopes[mac+"|"+remote] || a.dnsLiveScopes["*|"+remote] {
		t.Fatal("new map generation retained live-scope suppression after all live rows were removed")
	}
	if got, ok := a.dnsFind(client, remote, now.Add(time.Second).Unix()); !ok || got.Host != "stale.example.org" {
		t.Fatalf("retained answer should become eligible after live scope withdrawal, got %#v (found=%v)", got, ok)
	}
}

func TestAmbiguousConfiguredResolverScopeSuppressesRetainedFallback(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	const resolver = "192.0.2.1"
	const remote = "198.51.100.20"
	live := strings.Join([]string{
		resolver + "\t" + remote + "\talpha.example.com\tAlpha\t2000\t\t3000",
		resolver + "\t" + remote + "\tbeta.other.net\tBeta\t2100\t\t3000",
	}, "\n") + "\n"
	if err := os.WriteFile(livePath, []byte(live), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(livePath+".ver", []byte("live-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := resolver + "\t" + remote + "\tstale.example.org\tStale\t900\t\t3000\n"
	if err := os.WriteFile(oldPath, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath+".ver", []byte("old-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	a := NewAggregator(Config{
		DNSMap: livePath, DNSOldMap: oldPath,
		DNSResolvers: []string{resolver}, DNSAnyClient: false,
	})
	now := time.Unix(1500, 0)
	a.loadDNSMaps(now)
	if _, ok := a.dnsMap[resolver+"|"+remote]; ok {
		t.Fatal("configured resolver with multiple registrable domains must be ambiguous")
	}
	if !a.dnsLiveScopes[resolver+"|"+remote] {
		t.Fatal("ambiguous configured-resolver scope was not marked live")
	}
	if got, ok := a.dnsFind("192.0.2.10", remote, now.Unix()); ok {
		t.Fatalf("ambiguous current resolver scope must suppress stale resolver dns.old fallback: %#v", got)
	}
}

func TestDNSMapAmbiguityIsStableUntilCommittedGenerationChanges(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const client = "192.0.2.10"
	const remote = "198.51.100.20"
	write(livePath, strings.Join([]string{
		client + "\t" + remote + "\talpha.example.com\tAlpha\t1600\t\t3000",
		client + "\t" + remote + "\tbrand.other.net\tOther\t1900\t\t3000",
	}, "\n")+"\n")
	write(livePath+".ver", "generation-1\n")
	write(oldPath, client+"\t"+remote+"\tstale.example.org\tStale\t900\t\t3000\n")
	write(oldPath+".ver", "old-generation-1\n")

	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: oldPath, DNSAnyClient: false})
	beforeExpiry := time.Unix(1500, 0)
	a.loadDNSMaps(beforeExpiry)
	if _, ok := a.dnsMap[client+"|"+remote]; ok {
		t.Fatal("different registrable domains in one committed scope must be ambiguous")
	}
	if _, ok := a.dnsFind(client, remote, beforeExpiry.Unix()); ok {
		t.Fatal("ambiguous live scope must not fall back to dns.old")
	}

	// One conflicting answer expires, but the map version is unchanged. The
	// AWK candidate/ambiguity tables remain the same for this committed map.
	afterOneExpiry := time.Unix(1700, 0)
	a.loadDNSMaps(afterOneExpiry)
	if _, ok := a.dnsMap[client+"|"+remote]; ok {
		t.Fatal("scope became spuriously unambiguous before a new map generation")
	}
	if _, ok := a.dnsFind(client, remote, afterOneExpiry.Unix()); ok {
		t.Fatal("dns.old must remain suppressed while the committed live scope is ambiguous")
	}

	// Republishing the map causes AWK and Go to rebuild candidate groups using
	// the rows that are live at the new generation's load time.
	write(livePath, client+"\t"+remote+"\tbrand.other.net\tOther\t1900\t\t3000\n")
	write(livePath+".ver", "generation-2\n")
	a.loadDNSMaps(afterOneExpiry.Add(time.Second))
	if got, ok := a.dnsFind(client, remote, afterOneExpiry.Add(time.Second).Unix()); !ok || got.Host != "brand.other.net" || got.App != "Other" {
		t.Fatalf("new map generation did not resolve the remaining live answer: %#v (found=%v)", got, ok)
	}
}

func TestDNSMapEqualExpiryUsesFirstFileCandidate(t *testing.T) {
	const now = int64(1500)
	entries := []dnsMapEntry{
		{Client: "192.0.2.10", IP: "198.51.100.20", Host: "alpha.example.com", App: "FirstApp", Expiry: 2000, Keep: 3000},
		{Client: "192.0.2.10", IP: "198.51.100.20", Host: "beta.example.com", App: "SecondApp", Expiry: 2000, Keep: 3000},
	}
	for i := 0; i < 25; i++ {
		resolved := resolveDNSMapEntries(entries, now, true, false, false)
		got, ok := resolved["192.0.2.10|198.51.100.20"]
		if !ok || got.Host != "example.com" || got.App != "FirstApp" {
			t.Fatalf("equal-expiry candidates must preserve first file order, got %#v (found=%v)", got, ok)
		}
	}
}

func TestDNSMapWithoutVersionMarkerKeepsLegacyPollReload(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	write := func(host string) {
		t.Helper()
		row := "192.0.2.10\t198.51.100.20\t" + host + "\tApp\t2000\t\t3000\n"
		if err := os.WriteFile(livePath, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("first.example.com")
	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: filepath.Join(dir, "dns.old")})
	now := time.Unix(1500, 0)
	a.loadDNSMaps(now)
	if got := a.resolveDNS("192.0.2.10", "198.51.100.20", now); got.Host != "first.example.com" {
		t.Fatalf("legacy initial map = %#v", got)
	}
	write("second.example.com")
	a.loadDNSMaps(now.Add(time.Second))
	if got := a.resolveDNS("192.0.2.10", "198.51.100.20", now.Add(time.Second)); got.Host != "second.example.com" {
		t.Fatalf("unversioned map was not reread: %#v", got)
	}
}

func TestExpiredLiveDNSRowRemainsFallbackUntilDNSOldPublication(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	if err := os.WriteFile(livePath, []byte("192.0.2.10\t198.51.100.20\tstill-kept.example.com\tKeptApp\t1000\t\t1200\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(livePath+".ver", []byte("live-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath+".ver", []byte("old-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: oldPath})
	learned := time.Unix(999, 0)
	a.loadDNSMaps(learned)
	if _, ok := a.dnsMap["192.0.2.10|198.51.100.20"]; !ok {
		t.Fatal("DNS row that was live at map publication was not loaded")
	}
	afterTTL := time.Unix(1001, 0)
	a.loadDNSMaps(afterTTL)
	if got := a.resolveDNS("192.0.2.10", "198.51.100.20", afterTTL); got.Host != "still-kept.example.com" || got.App != "KeptApp" {
		t.Fatalf("expired-but-kept live DNS row was not used as fallback: %#v", got)
	}
}

func TestDNSObserverRejectsPublicationFromOldCaptureGeneration(t *testing.T) {
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "capture.generation"), []byte("4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	o := newDNSObserver(out, filepath.Join(out, "missing-rules"), 3600, nil)
	o.captureGeneration = "3"
	entry := dnsMapEntry{Client: "192.0.2.10", IP: "198.51.100.20", Host: "stale.example.net", App: "HTTPS", Expiry: 1_800_001_000, Keep: 1_800_002_000}
	if err := o.writeMap("dns.map", "dns.map.ver", []dnsMapEntry{entry}, 1_800_000_900); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "dns.map")); !os.IsNotExist(err) {
		t.Fatalf("old DNS reader unexpectedly published map (stat err=%v)", err)
	}
}

func TestDNSHTTPSAliasDoesNotAffectAddressQuestion(t *testing.T) {
	now := int64(1_700_000_000)
	observer := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	answers := []dnsAnswer{
		{Owner: "www.example.com", Type: "HTTPS-ALIAS", Value: "edge.example.net", TTL: 30},
		{Owner: "www.example.com", Type: "A", Value: "198.51.100.70", TTL: 300},
		{Owner: "edge.example.net", Type: "A", Value: "198.51.100.71", TTL: 300},
	}

	observer.processAnswers("192.0.2.10", "www.example.com", "A", answers, now)

	if _, ok := observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.70", "www.example.com")]; !ok {
		t.Fatal("queried owner's A record was not retained")
	}
	if _, ok := observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.71", "www.example.com")]; ok {
		t.Fatal("additional-section address reached through irrelevant HTTPS alias")
	}
	if _, ok := observer.aliases["192.0.2.10"]["www.example.com"]; ok {
		t.Fatal("A query must not publish an HTTPS alias relationship")
	}
}

func TestDNSHTTPSAliasStillAppliesToHTTPSQuestion(t *testing.T) {
	now := int64(1_700_000_000)
	observer := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	answers := []dnsAnswer{
		{Owner: "www.example.com", Type: "HTTPS-ALIAS", Value: "edge.example.net", TTL: 30},
		{Owner: "edge.example.net", Type: "A", Value: "198.51.100.72", TTL: 300},
	}

	observer.processAnswers("192.0.2.10", "www.example.com", "HTTPS", answers, now)

	entry, ok := observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.72", "www.example.com")]
	if !ok {
		t.Fatal("HTTPS alias target address was not attributed to the queried name")
	}
	if entry.Expiry != now+30 {
		t.Fatalf("HTTPS alias TTL should cap address expiry: got %d want %d", entry.Expiry, now+30)
	}
	if got := observer.aliases["192.0.2.10"]["www.example.com"]; got != now+30 {
		t.Fatalf("HTTPS alias expiry = %d, want %d", got, now+30)
	}
}

func TestDNSReverseAliasFanoutMatchesLegacyLimit(t *testing.T) {
	now := int64(1_700_000_000)
	client := "192.0.2.10"
	observer := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	for i := 0; i < dnsMaxReverseAliasesPerTarget+1; i++ {
		observer.setAlias(client, fmt.Sprintf("parent-%02d.example", i), "target.example", now+300)
	}
	observer.propagateAliases(client, "198.51.100.90", "target.example", now+200, now)

	for i := 0; i < dnsMaxReverseAliasesPerTarget; i++ {
		host := fmt.Sprintf("parent-%02d.example", i)
		if _, ok := observer.entries[dnsEntryKey(client, "198.51.100.90", host)]; !ok {
			t.Fatalf("reverse alias %s was not propagated", host)
		}
	}
	last := fmt.Sprintf("parent-%02d.example", dnsMaxReverseAliasesPerTarget)
	if _, ok := observer.entries[dnsEntryKey(client, "198.51.100.90", last)]; ok {
		t.Fatalf("reverse fan-out exceeded the legacy limit for %s", last)
	}
}

func TestDNSReverseAliasIndexTracksReplacementAndDeletion(t *testing.T) {
	now := int64(1_700_000_000)
	client := "192.0.2.10"
	observer := newDNSObserver(t.TempDir(), filepath.Join(t.TempDir(), "missing-rules"), 3600, nil)
	observer.setAlias(client, "parent.example", "old-target.example", now+300)
	observer.setAlias(client, "parent.example", "new-target.example", now+300)

	observer.propagateAliases(client, "198.51.100.91", "old-target.example", now+200, now)
	if _, ok := observer.entries[dnsEntryKey(client, "198.51.100.91", "parent.example")]; ok {
		t.Fatal("replaced alias remained attached to its old target")
	}
	observer.propagateAliases(client, "198.51.100.92", "new-target.example", now+200, now)
	if _, ok := observer.entries[dnsEntryKey(client, "198.51.100.92", "parent.example")]; !ok {
		t.Fatal("replacement alias was not indexed under its new target")
	}

	observer.deleteAlias(client, "parent.example")
	observer.propagateAliases(client, "198.51.100.93", "new-target.example", now+200, now)
	if _, ok := observer.entries[dnsEntryKey(client, "198.51.100.93", "parent.example")]; ok {
		t.Fatal("deleted alias remained in reverse index")
	}
}

func TestDNSOldMapRequiresPublishedVersionMarker(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const oldRow = "192.0.2.10\t198.51.100.20\tretained.example.net\tRetained\t900\t\t3000\n"
	write(livePath, "")
	write(livePath+".ver", "live-1\n")
	write(oldPath, oldRow) // Deliberately no dns.old.ver yet.

	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: oldPath})
	now := time.Unix(1500, 0)
	a.loadDNSMaps(now)
	if a.dnsOldMapVersion != "-" {
		t.Fatalf("missing dns.old marker version = %q, want AWK sentinel '-'", a.dnsOldMapVersion)
	}
	if got, ok := a.dnsFind("192.0.2.10", "198.51.100.20", now.Unix()); ok {
		t.Fatalf("unpublished dns.old row was loaded: %#v", got)
	}

	write(oldPath+".ver", "old-1\n")
	a.loadDNSMaps(now.Add(time.Second))
	if got, ok := a.dnsFind("192.0.2.10", "198.51.100.20", now.Add(time.Second).Unix()); !ok || got.Host != "retained.example.net" {
		t.Fatalf("committed dns.old row was not loaded: %#v (found=%v)", got, ok)
	}

	if err := os.Remove(oldPath + ".ver"); err != nil {
		t.Fatal(err)
	}
	a.loadDNSMaps(now.Add(2 * time.Second))
	if a.dnsOldMapVersion != "-" || len(a.dnsOldMap) != 0 {
		t.Fatalf("withdrawn dns.old commit was not cleared: version=%q map=%#v", a.dnsOldMapVersion, a.dnsOldMap)
	}
}

func TestDNSMapsClearPreviousGenerationBeforeUnreadableReplacement(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const liveRow = "192.0.2.10\t198.51.100.20\tlive.example.net\tLive\t3000\t\t4000\n"
	const oldRow = "192.0.2.10\t198.51.100.21\told.example.net\tOld\t900\t\t3000\n"
	write(livePath, liveRow)
	write(livePath+".ver", "live-1\n")
	write(oldPath, oldRow)
	write(oldPath+".ver", "old-1\n")

	a := NewAggregator(Config{DNSMap: livePath, DNSOldMap: oldPath})
	now := time.Unix(1500, 0)
	a.loadDNSMaps(now)
	if len(a.dnsMap) == 0 || len(a.dnsOldMap) == 0 {
		t.Fatalf("initial DNS snapshots were not loaded: live=%#v old=%#v", a.dnsMap, a.dnsOldMap)
	}

	// A directory at the map path makes Open succeed but Scan fail on Linux;
	// the AWK getline loop would have cleared the old arrays before reading.
	if err := os.Remove(livePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(livePath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(oldPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(oldPath, 0700); err != nil {
		t.Fatal(err)
	}
	write(livePath+".ver", "live-2\n")
	write(oldPath+".ver", "old-2\n")
	a.loadDNSMaps(now.Add(time.Second))
	if a.dnsMapVersion != "live-2" || len(a.dnsMap) != 0 || len(a.dnsLiveScopes) != 0 {
		t.Fatalf("unreadable live replacement retained previous generation: version=%q map=%#v scopes=%#v", a.dnsMapVersion, a.dnsMap, a.dnsLiveScopes)
	}
	if a.dnsOldMapVersion != "old-2" || len(a.dnsOldMap) != 0 {
		t.Fatalf("unreadable old replacement retained previous generation: version=%q map=%#v", a.dnsOldMapVersion, a.dnsOldMap)
	}
}

func TestDNSLiveMapFlushUsesLegacyDirtyAndTwoSecondCadence(t *testing.T) {
	dir := t.TempDir()
	observer := newDNSObserver(dir, filepath.Join(dir, "missing-rules"), 3600, nil)
	base := int64(1_700_000_000)
	observer.lastNow = base
	observer.put("192.0.2.10", "198.51.100.10", "app.example.com", base+300)
	if !observer.mapDirty {
		t.Fatal("new DNS mapping did not mark live map dirty")
	}
	if err := observer.flush(base, false); err != nil {
		t.Fatal(err)
	}
	firstVersion, err := os.ReadFile(filepath.Join(dir, "dns.map.ver"))
	if err != nil {
		t.Fatal(err)
	}
	if observer.mapDirty {
		t.Fatal("successful live-map flush did not clear dirty state")
	}

	// A small TTL extension is kept in memory but does not rewrite dns.map;
	// trafficchart-dns compares the new expiry to the last written +30s.
	observer.lastNow = base + 1
	observer.put("192.0.2.10", "198.51.100.10", "app.example.com", base+301)
	if observer.mapDirty {
		t.Fatal("one-second TTL extension should not mark map dirty")
	}
	if err := observer.flush(base+3, false); err != nil {
		t.Fatal(err)
	}
	versionAfterSmallRefresh, err := os.ReadFile(filepath.Join(dir, "dns.map.ver"))
	if err != nil {
		t.Fatal(err)
	}
	if string(versionAfterSmallRefresh) != string(firstVersion) {
		t.Fatalf("small TTL refresh rewrote dns.map: %q -> %q", firstVersion, versionAfterSmallRefresh)
	}

	// More than 30 seconds beyond the persisted expiry makes the map dirty;
	// the normal 2-second throttle is already satisfied here.
	observer.lastNow = base + 2
	observer.put("192.0.2.10", "198.51.100.10", "app.example.com", base+331)
	if !observer.mapDirty {
		t.Fatal("TTL extension beyond persisted +30s did not mark map dirty")
	}
	if err := observer.flush(base+4, false); err != nil {
		t.Fatal(err)
	}
	versionAfterLargeRefresh, err := os.ReadFile(filepath.Join(dir, "dns.map.ver"))
	if err != nil {
		t.Fatal(err)
	}
	if string(versionAfterLargeRefresh) == string(firstVersion) {
		t.Fatal("large TTL refresh did not rewrite dns.map")
	}
}

func TestDNSOldPacketFlushChecksMinuteCadenceBeforeWalkingEntries(t *testing.T) {
	dir := t.TempDir()
	observer := newDNSObserver(dir, filepath.Join(dir, "missing-rules"), 3600, nil)
	now := int64(1_700_000_000)
	entry := dnsMapEntry{Client: "192.0.2.10", IP: "198.51.100.20", Host: "old.example.com", Expiry: now - 10, Keep: now + 3600}
	observer.entries[dnsEntryKey(entry.Client, entry.IP, entry.Host)] = entry
	if err := observer.flushOld(now, true); err != nil {
		t.Fatal(err)
	}
	if observer.entryOrder.count != 1 {
		t.Fatalf("initial old-map flush did not repair seeded order: count=%d", observer.entryOrder.count)
	}

	// Simulate a newly added map entry without touching the production order
	// index. A packet within the 60-second quiet window must return before
	// retainedEntries()/ensureEntryOrder() walks the full map.
	another := dnsMapEntry{Client: "192.0.2.11", IP: "198.51.100.21", Host: "new.example.com", Expiry: now - 5, Keep: now + 3600}
	observer.entries[dnsEntryKey(another.Client, another.IP, another.Host)] = another
	if err := observer.flushOldOnCapturePacket(now + 1); err != nil {
		t.Fatal(err)
	}
	if observer.entryOrder.count != 1 {
		t.Fatalf("minute-cadence early return unexpectedly walked/repaired entries: count=%d", observer.entryOrder.count)
	}
}

func TestDNSRestoreSeedsWrittenExpiryAndRuleChangesMarkDirty(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "domains")
	if err := os.WriteFile(rules, []byte("example.com\tNewApp\n"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	expiry := now + 600
	keep := now + 3600
	row := fmt.Sprintf("192.0.2.10\t198.51.100.10\twww.example.com\tOldApp\t%d\t\t%d\n", expiry, keep)
	mapPath := filepath.Join(dir, "dns.map")
	if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath+".ver", []byte("generation-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	observer := newDNSObserver(dir, rules, 3600, nil)
	key := dnsEntryKey("192.0.2.10", "198.51.100.10", "www.example.com")
	entry, ok := observer.entries[key]
	if !ok {
		t.Fatal("restored DNS entry is missing")
	}
	if entry.WrittenExpiryAWK != float64(expiry) {
		t.Fatalf("restored written expiry = %.0f, want %d", entry.WrittenExpiryAWK, expiry)
	}
	if !observer.mapDirty {
		t.Fatal("changed restored app classification did not mark dns.map dirty")
	}
	if err := observer.flush(now+1, true); err != nil {
		t.Fatal(err)
	}
	entry = observer.entries[key]
	if entry.WrittenExpiryAWK != float64(expiry) {
		t.Fatalf("post-flush written expiry = %.0f, want %d", entry.WrittenExpiryAWK, expiry)
	}

	observer.mapDirty = false
	observer.lastNow = now + 2
	observer.put("192.0.2.10", "198.51.100.10", "www.example.com", expiry+20)
	if observer.mapDirty {
		t.Fatal("small TTL refresh after restore should not mark dns.map dirty")
	}
	observer.lastNow = now + 3
	observer.put("192.0.2.10", "198.51.100.10", "www.example.com", expiry+31)
	if !observer.mapDirty {
		t.Fatal("TTL refresh beyond restored file expiry +30s did not mark dns.map dirty")
	}
}
