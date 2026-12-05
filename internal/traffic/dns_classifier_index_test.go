package traffic

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func classifyDNSDomainLinearReference(rules []dnsRule, host string) dnsDomainClassification {
	app := classifyDomainApp(rules, host)
	groups := make([]string, 0, 4)
	for i := range rules {
		rule := &rules[i]
		match := false
		switch {
		case strings.HasPrefix(rule.key, "="):
			match = host == strings.TrimPrefix(rule.key, "=")
		case strings.HasPrefix(rule.key, "~"):
			match = strings.Contains(host, strings.TrimPrefix(rule.key, "~"))
		case strings.HasPrefix(rule.key, "r:"):
			match = rule.rx != nil && rule.rx.MatchString(host)
		default:
			match = host == rule.key || strings.HasSuffix(host, "."+rule.key)
		}
		if match {
			groups = appendUniqueStrings(groups, rule.groups...)
		}
	}
	return dnsDomainClassification{app: app, groups: strings.Join(groups, ",")}
}

func TestDNSIndexedClassifierMatchesLinearReference(t *testing.T) {
	compile := func(pattern string) *regexp.Regexp {
		t.Helper()
		rx, err := regexp.Compile(pattern)
		if err != nil {
			t.Fatal(err)
		}
		return rx
	}
	rules := []dnsRule{
		{key: "com", app: "TLD", groups: []string{"g-tld", "shared"}},
		{key: "cdn.example.com", app: "CDN-first", groups: []string{"g-cdn-first", "shared"}},
		{key: "example.com", app: "Example", groups: []string{"g-example"}},
		{key: "cdn.example.com", app: "CDN-second", groups: []string{"g-cdn-second"}},
		{key: "=special.example.com", app: "Exact-first", groups: []string{"g-exact-first"}},
		{key: "~video", app: "Video", groups: []string{"g-video"}},
		{key: "~video-cdn", app: "VideoCDN", groups: []string{"g-video-cdn"}},
		{key: "=special.example.com", app: "Exact-last", groups: []string{"g-exact-last", "shared"}},
		{key: "r:^ads[0-9]+\\.example\\.net$", groups: []string{"g-regex"}, rx: compile(`^ads[0-9]+\.example\.net$`)},
		{key: "=empty.example.com", app: "", groups: []string{"g-empty-exact"}},
	}
	index := buildDNSRuleIndex(rules)
	hosts := []string{
		"special.example.com",
		"x.cdn.example.com",
		"video-cdn.invalid",
		"ads12.example.net",
		"empty.example.com",
		"not-matched.invalid",
		"cdn.example.com",
	}
	for _, host := range hosts {
		want := classifyDNSDomainLinearReference(rules, host)
		got := classifyDNSDomain(rules, index, host)
		if got != want {
			t.Errorf("host %q: indexed=%#v linear=%#v", host, got, want)
		}
	}
}

func TestDNSObserverClassificationCacheIsBoundedAndRuleRefreshInvalidates(t *testing.T) {
	rulesPath := t.TempDir() + "/domains"
	if err := writeFileForTest(rulesPath, "example.com\tOldApp\tcategory-old\n"); err != nil {
		t.Fatal(err)
	}
	observer := newDNSObserver(t.TempDir(), rulesPath, 3600, []string{"category-old", "category-new"})
	if app, groups := observer.classifyDomain("www.example.com"); app != "OldApp" || groups != "category-old" {
		t.Fatalf("initial classification = %q / %q", app, groups)
	}
	if len(observer.classifyCache) != 1 {
		t.Fatalf("cache size = %d, want 1", len(observer.classifyCache))
	}
	if err := writeFileForTest(rulesPath, "example.com\tNewApp\tcategory-new\n"); err != nil {
		t.Fatal(err)
	}
	observer.nextRuleStat = 0
	observer.refreshRules(1_800_000_000)
	if app, groups := observer.classifyDomain("www.example.com"); app != "NewApp" || groups != "category-new" {
		t.Fatalf("classification after rule refresh = %q / %q", app, groups)
	}
	for i := 0; i < dnsDomainClassifyCacheLimit+100; i++ {
		observer.classifyDomain(fmt.Sprintf("host-%d.unmatched.invalid", i))
	}
	if len(observer.classifyCache) > dnsDomainClassifyCacheLimit {
		t.Fatalf("cache grew to %d entries, limit is %d", len(observer.classifyCache), dnsDomainClassifyCacheLimit)
	}
}

func writeFileForTest(path, contents string) error {
	return os.WriteFile(path, []byte(contents), 0600)
}

func makeLargeDNSRuleFixture(count int) []dnsRule {
	rules := make([]dnsRule, 0, count+4)
	for i := 0; i < count; i++ {
		rules = append(rules, dnsRule{
			key:    fmt.Sprintf("domain-%06d.example.invalid", i),
			app:    fmt.Sprintf("App%d", i),
			groups: []string{"category-test"},
		})
	}
	rules = append(rules,
		dnsRule{key: "example.invalid", app: "Example", groups: []string{"category-example"}},
		dnsRule{key: "~video", app: "Video", groups: []string{"category-video"}},
		dnsRule{key: "r:^ads[0-9]+\\.example\\.invalid$", groups: []string{"category-ads"}, rx: regexp.MustCompile(`^ads[0-9]+\.example\.invalid$`)},
	)
	return rules
}

func BenchmarkDNSClassifierLargeRuleSet(b *testing.B) {
	const ruleCount = 50000
	rules := makeLargeDNSRuleFixture(ruleCount)
	index := buildDNSRuleIndex(rules)
	host := "cdn.example.invalid"
	b.Run("indexed", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchmarkDNSClassificationSink = classifyDNSDomain(rules, index, host)
		}
	})
	b.Run("linear", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchmarkDNSClassificationSink = classifyDNSDomainLinearReference(rules, host)
		}
	})
}

var benchmarkDNSClassificationSink dnsDomainClassification

func TestDNSExistingMapRestoreUsesIndexedClassifierAndHostCache(t *testing.T) {
	dir := t.TempDir()
	rulesPath := dir + "/domains"
	if err := writeFileForTest(rulesPath, strings.Join([]string{
		"example.com\tExampleApp\tcategory-video",
		"=exact.example.com\tExactApp\tcategory-messaging,category-video",
	}, "\n")+"\n"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	row := func(client string) string {
		return fmt.Sprintf("%s\t198.51.100.10\texact.example.com\tStoredApp\t%d\tstored-group\t%d",
			client, now+3600, now+7200)
	}
	contents := row("192.0.2.10") + "\n" + row("192.0.2.11") + "\n"
	if err := writeFileForTest(dir+"/dns.map", contents); err != nil {
		t.Fatal(err)
	}
	observer := newDNSObserver(dir, rulesPath, 3600, []string{"category-video"})
	for _, client := range []string{"192.0.2.10", "192.0.2.11"} {
		entry, ok := observer.entries[dnsEntryKey(client, "198.51.100.10", "exact.example.com")]
		if !ok {
			t.Fatalf("restored entry for client %s missing", client)
		}
		if entry.App != "ExactApp" || entry.Groups != "category-video" {
			t.Errorf("restored classification for %s = %q / %q, want ExactApp / category-video", client, entry.App, entry.Groups)
		}
	}
	if got := len(observer.classifyCache); got != 1 {
		t.Fatalf("same restored hostname should be classified once and cached; cache size=%d", got)
	}
}
