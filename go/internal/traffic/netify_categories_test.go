package traffic

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadNetifyAddressGroupsDirUsesDocumentedFilesAndMergesRuntimeGroups(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("20-staff.conf", "2001:db8:20::/48\n00:11:22:33:44:55\n")
	write("10-staff.conf", "192.0.2.0/24\n198.51.100.8\n")
	write("staff.conf", "203.0.113.1\n")        // no numeric priority prefix
	write("10-UPPERCASE.conf", "203.0.113.2\n") // tags must be lowercase
	write("10-ignored.txt", "203.0.113.3\n")
	if err := os.Mkdir(filepath.Join(dir, "30-directory.conf"), 0o700); err != nil {
		t.Fatal(err)
	}

	a := &Aggregator{}
	if err := a.SetNetifyAddressGroups(map[string][]string{"staff": {"203.0.113.9"}, "runtime": {"203.0.113.10"}}); err != nil {
		t.Fatalf("set stateless groups: %v", err)
	}
	if err := a.ReloadNetifyAddressGroupsDir(dir); err != nil {
		t.Fatalf("reload stateful directory: %v", err)
	}
	groups := a.netifyAddressGroupsSnapshot()
	for _, raw := range []string{"192.0.2.42", "198.51.100.8", "2001:db8:20::99", "203.0.113.9"} {
		if !groups.ContainsIP("staff", netip.MustParseAddr(raw)) {
			t.Errorf("stateful/stateless staff group does not contain %s", raw)
		}
	}
	if !groups.ContainsMAC("staff", "00:11:22:33:44:55") {
		t.Fatal("stateful MAC member missing")
	}
	if !groups.ContainsIP("runtime", netip.MustParseAddr("203.0.113.10")) {
		t.Fatal("runtime-only stateless group was lost on directory reload")
	}
	if !groups.ContainsIP("uppercase", netip.MustParseAddr("203.0.113.2")) {
		t.Fatal("address group tag from uppercase filename was not normalized")
	}
	if groups.ContainsIP("staff", netip.MustParseAddr("203.0.113.1")) ||
		groups.ContainsIP("staff", netip.MustParseAddr("203.0.113.3")) {
		t.Fatal("non-conforming filenames were unexpectedly loaded")
	}
}

func TestReloadNetifyAddressGroupsDirIsAtomicAndClearKeepsStateless(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "10-staff.conf")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &Aggregator{}
	if err := a.SetNetifyAddressGroups(map[string][]string{"runtime": {"198.51.100.2"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.ReloadNetifyAddressGroupsDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not-an-address\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.ReloadNetifyAddressGroupsDir(dir); err == nil {
		t.Fatal("invalid address-group generation unexpectedly loaded")
	}
	groups := a.netifyAddressGroupsSnapshot()
	if !groups.ContainsIP("staff", netip.MustParseAddr("192.0.2.1")) ||
		!groups.ContainsIP("runtime", netip.MustParseAddr("198.51.100.2")) {
		t.Fatal("failed reload displaced a previous generation")
	}
	if err := a.ReloadNetifyAddressGroupsDir(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("missing directory should be an empty stateful generation: %v", err)
	}
	groups = a.netifyAddressGroupsSnapshot()
	if groups.ContainsIP("staff", netip.MustParseAddr("192.0.2.1")) ||
		!groups.ContainsIP("runtime", netip.MustParseAddr("198.51.100.2")) {
		t.Fatal("stateful clear removed stateless groups or retained old stateful entries")
	}
}

func TestStripNetifyJSONCommentsPreservesQuotedCommentMarkers(t *testing.T) {
	input := []byte("{\n // line comment\n \"url\": \"https://example.invalid/a//b\", /* block */\n \"path\": \"a/*b*/c\"\n}\n")
	stripped, err := stripNetifyJSONComments(input)
	if err != nil {
		t.Fatalf("strip JSON comments: %v", err)
	}
	var value map[string]string
	if err := json.Unmarshal(stripped, &value); err != nil {
		t.Fatalf("comment-stripped JSON is invalid: %v\n%s", err, stripped)
	}
	if value["url"] != "https://example.invalid/a//b" || value["path"] != "a/*b*/c" {
		t.Fatalf("quoted comment markers changed: %#v", value)
	}
	if _, err := stripNetifyJSONComments([]byte("{/* unterminated")); err == nil {
		t.Fatal("unterminated block comment unexpectedly accepted")
	}
}

func TestLoadNetifyCategoryListsDomainRegexNetworkAndCustom(t *testing.T) {
	root := t.TempDir()
	categoriesDir := filepath.Join(root, "categories.d")
	if err := os.Mkdir(categoriesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	customPath := filepath.Join(root, "custom-categories.json")
	customJSON := `[
  // Custom application category; unknown metadata is ignored.
  {
    "id": 10001, /* v5.2 requires custom IDs >= 10001 */
    "tag": "self_harm",
    "label": "Self Harm",
    "description": "Custom category",
    "metadata": "https://example.invalid/a//b"
  }
]`
	if err := os.WriteFile(customPath, []byte(customJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"05-advertiser.conf": "dom:priority.example\n",
		"10-adult.conf":      "dom:adult.example\ndom:priority.example\nrxp:^video[0-9]+\\.adult\\.test$\nnet:203.0.113.0/24\n",
		"20-self_harm.conf":  "dom:custom.example\nnet:2001:db8:1234::/48\n",
		"readme.txt":         "bad:ignored.example\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(categoriesDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lists, err := loadNetifyCategoryListsDir(categoriesDir, customPath)
	if err != nil {
		t.Fatalf("load category lists: %v", err)
	}
	for host, want := range map[string]netifyCategoryMatch{
		"adult.example":      {ID: 2, Tag: "adult"},
		"sub.adult.example.": {ID: 2, Tag: "adult"},
		"video12.adult.test": {ID: 2, Tag: "adult"},
		"x.custom.example":   {ID: 10001, Tag: "self_harm"},
		"priority.example":   {ID: 3, Tag: "advertiser"},
		"not-custom.example": {},
	} {
		if got := lists.MatchDomain(host); got != want {
			t.Errorf("MatchDomain(%q) = %#v, want %#v", host, got, want)
		}
	}
	for address, want := range map[string]netifyCategoryMatch{
		"203.0.113.77":     {ID: 2, Tag: "adult"},
		"2001:db8:1234::7": {ID: 10001, Tag: "self_harm"},
		"198.51.100.1":     {},
	} {
		if got := lists.MatchNetwork(netip.MustParseAddr(address)); got != want {
			t.Errorf("MatchNetwork(%q) = %#v, want %#v", address, got, want)
		}
	}
}

func TestNetifyApplicationAndProtocolCategoryIndexes(t *testing.T) {
	root := t.TempDir()
	categoriesDir := filepath.Join(root, "categories.d")
	if err := os.Mkdir(categoriesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(categoriesDir, "10-games.conf"), []byte("dom:game.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	customPath := filepath.Join(root, "custom-categories.json")
	if err := os.WriteFile(customPath, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(root, "netify-categories.json")
	current := `{
  "last_update": 1800000000,
  "application_tag_index": {"adult": 2, "business": 5},
  "application_index": {"2": [100], "5": [200]},
  "protocol_tag_index": {"business": 3, "security": 8},
  "protocol_index": {"3": [6], "8": [17]}
}`
	if err := os.WriteFile(indexPath, []byte(current), 0o600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{
		OutputDir: root, Interval: time.Second,
		NetifyCategoriesDir: categoriesDir, NetifyCustomCategoriesFile: customPath,
		NetifyCategoryIndexFile: indexPath,
	})
	if err := a.NetifyConfigurationError(); err != nil {
		t.Fatalf("load current-format category indexes: %v", err)
	}
	flow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.8"),
		SrcPort: 54000, DstPort: 443,
	}
	ctx, ok := a.netifySoftDissectorContext(flow, "", "game.example", 100, 17)
	if !ok {
		t.Fatal("expected soft-dissector context")
	}
	for _, expression := range []string{
		"application_category == 'adult'",
		"app_category_id == 2",
		"protocol_category == 'security'",
		"protocol_category_id == 8",
		"category == 'adult'",
		"category == 'games'",
		"category_id == 2",
	} {
		matched, err := evaluateNetifySoftDissectorExpression(expression, ctx)
		if err != nil || !matched {
			t.Errorf("expression %q = %v, %v; want true, nil", expression, matched, err)
		}
	}
	if matched, err := evaluateNetifySoftDissectorExpression("category != 'adult'", ctx); err != nil || !matched {
		t.Fatalf("Netify category != behavior = %v, %v; want true when domain category differs", matched, err)
	}
	signaturePath := filepath.Join(root, "apps.conf")
	if err := os.WriteFile(signaturePath, []byte("app:100:netify.first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signatures := &netifyApplicationSignatureStore{}
	signatures.refresh(signaturePath, time.Unix(1_800_000_000, 0))
	a.netifyAppSignatures = signatures
	categoryMetadata := a.flowCategoryMetadata("first", "game.example", 17)
	if want := (flowCategoryMetadata{Application: 2, Protocol: 8, Domain: 12}); categoryMetadata != want {
		t.Fatalf("flow category metadata = %#v, want %#v", categoryMetadata, want)
	}
	encodedEvent, err := json.Marshal(NetifyFlowEvent{Category: &categoryMetadata})
	if err != nil {
		t.Fatalf("marshal Netify event category metadata: %v", err)
	}
	var decodedEvent struct {
		Category flowCategoryMetadata `json:"category"`
	}
	if err := json.Unmarshal(encodedEvent, &decodedEvent); err != nil {
		t.Fatalf("unmarshal Netify event category metadata: %v", err)
	}
	if decodedEvent.Category != categoryMetadata {
		t.Fatalf("serialized Netify event category metadata = %#v, want %#v", decodedEvent.Category, categoryMetadata)
	}

	indexInfo, err := os.Stat(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(
		current,
		`"application_index": {"2": [100], "5": [200]}`,
		`"application_index": {"2": [200], "5": [100]}`,
		1,
	)
	if updated == current {
		t.Fatal("test setup did not update application category")
	}
	if err := os.WriteFile(indexPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(indexPath, indexInfo.ModTime(), indexInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := a.ReloadNetifyConfigurationIfChanged(); err != nil {
		t.Fatalf("reload changed category index: %v", err)
	}
	ctx, ok = a.netifySoftDissectorContext(flow, "", "game.example", 100, 17)
	if !ok {
		t.Fatal("expected context after category-index reload")
	}
	if matched, err := evaluateNetifySoftDissectorExpression("app_category == 'business' && category_id == 5", ctx); err != nil || !matched {
		t.Fatalf("updated category index was not published: matched=%v err=%v", matched, err)
	}

	legacyPath := filepath.Join(root, "legacy-categories.json")
	legacy := `{"last_update": 1, "application_index": {"adult": [100]}, "protocol_index": {"security": [17]}}`
	if err := os.WriteFile(legacyPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyLists, err := loadNetifyCategoryLists(categoriesDir, customPath, legacyPath)
	if err != nil {
		t.Fatalf("load legacy category indexes: %v", err)
	}
	if got := legacyLists.MatchApplication(100); got != (netifyCategoryMatch{ID: 1, Tag: "adult"}) {
		t.Fatalf("legacy application category=%#v, want ID 1/tag adult", got)
	}
	if got := legacyLists.MatchProtocol(17); got != (netifyCategoryMatch{ID: 1, Tag: "security"}) {
		t.Fatalf("legacy protocol category=%#v, want ID 1/tag security", got)
	}
}

func TestNetifyCategoryLoadRejectsUnknownAndMalformedConfig(t *testing.T) {
	root := t.TempDir()
	categoriesDir := filepath.Join(root, "categories.d")
	if err := os.Mkdir(categoriesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	customPath := filepath.Join(root, "custom-categories.json")
	if err := os.WriteFile(customPath, []byte(`[{"id":10001,"tag":"bad_tag","label":"Bad","description":"Bad"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(categoriesDir, "10-missing.conf"), []byte("dom:missing.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadNetifyCategoryListsDir(categoriesDir, customPath); err == nil {
		t.Fatal("unknown category tag unexpectedly accepted")
	}
	if err := os.Remove(filepath.Join(categoriesDir, "10-missing.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(categoriesDir, "10-bad_tag.conf"), []byte("rxp:[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadNetifyCategoryListsDir(categoriesDir, customPath); err == nil {
		t.Fatal("invalid POSIX extended regex unexpectedly accepted")
	}
	if err := os.WriteFile(customPath, []byte(`[{"id":9999,"tag":"too_low","label":"X","description":"Y"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadNetifyCategoryListsDir(categoriesDir, customPath); err == nil {
		t.Fatal("custom category ID below 10001 unexpectedly accepted")
	}
}

func TestNetifyCategoryExpressionContextAndAtomicReload(t *testing.T) {
	root := t.TempDir()
	groupsDir := filepath.Join(root, "address-groups.d")
	categoriesDir := filepath.Join(root, "categories.d")
	if err := os.Mkdir(groupsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Mkdir(categoriesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(groupsDir, "10-staff.conf"), []byte("192.168.1.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(categoriesDir, "10-adult.conf"), []byte("dom:adult.example\nnet:203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(categoriesDir, "20-games.conf"), []byte("net:192.168.1.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	customPath := filepath.Join(root, "custom-categories.json")
	if err := os.WriteFile(customPath, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{
		OutputDir: root, Interval: time.Second,
		LANPrefixes:            []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		NetifyAddressGroupsDir: groupsDir, NetifyCategoriesDir: categoriesDir,
		NetifyCustomCategoriesFile: customPath,
	})
	if err := a.NetifyConfigurationError(); err != nil {
		t.Fatalf("startup Netify config load: %v", err)
	}
	flow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("192.168.1.10"), Dst: netip.MustParseAddr("203.0.113.80"),
		SrcPort: 54000, DstPort: 443,
	}
	ctx, ok := a.netifySoftDissectorContext(flow, "", "video.adult.example", 0, 0)
	if !ok {
		t.Fatal("expected expression context")
	}
	for _, expression := range []string{
		"domain_category == 'adult'",
		"domain_category == 'rx:ad.*'",
		"category == 'adult'",
		"domain_category_id == 2",
		"src_network_category == 'games'",
		"local_network_category == 'games'",
		"other_network_category == 'adult'",
		"network_category_id == 12",
		"dst_network_category_id == 2",
		"local_ip == @staff",
	} {
		got, err := evaluateNetifySoftDissectorExpression(expression, ctx)
		if err != nil || !got {
			t.Errorf("expression %q = %v, %v; want true, nil", expression, got, err)
		}
	}
	ambiguous := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("198.51.100.10"), Dst: netip.MustParseAddr("203.0.113.80"),
		SrcPort: 50000, DstPort: 443,
	}
	ambiguousCtx, ok := a.netifySoftDissectorContext(ambiguous, "", "video.adult.example", 0, 0)
	if !ok {
		t.Fatal("expected ambiguous expression context")
	}
	for _, expression := range []string{"local_network_category == 'games'", "other_network_category != 'adult'"} {
		got, err := evaluateNetifySoftDissectorExpression(expression, ambiguousCtx)
		if err != nil || got {
			t.Errorf("ambiguous local/other category expression %q = %v, %v; want false, nil", expression, got, err)
		}
	}
	if _, err := evaluateNetifySoftDissectorExpression("domain_category == 'rx:['", ctx); err == nil {
		t.Fatal("invalid category-tag regular expression unexpectedly accepted")
	}
	if err := os.WriteFile(filepath.Join(categoriesDir, "10-adult.conf"), []byte("dom:adult.example\nrxp:[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.ReloadNetifyConfiguration(); err == nil {
		t.Fatal("malformed category reload unexpectedly succeeded")
	}
	if err := a.NetifyConfigurationError(); err == nil {
		t.Fatal("reload failure was not observable")
	}
	ctx, ok = a.netifySoftDissectorContext(flow, "", "video.adult.example", 0, 0)
	if !ok {
		t.Fatal("expected expression context after failed reload")
	}
	if got, err := evaluateNetifySoftDissectorExpression("domain_category == 'adult' && local_ip == @staff", ctx); err != nil || !got {
		t.Fatalf("failed reload displaced prior generation: %v, %v", got, err)
	}
}

func TestNetifyConfigurationPollReload(t *testing.T) {
	root := t.TempDir()
	groupsDir := filepath.Join(root, "address-groups.d")
	categoriesDir := filepath.Join(root, "categories.d")
	if err := os.Mkdir(groupsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(categoriesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	groupPath := filepath.Join(groupsDir, "10-staff.conf")
	categoryPath := filepath.Join(categoriesDir, "10-adult.conf")
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(groupPath, "192.168.1.0/24\n")
	write(categoryPath, "dom:adult.example\n")
	customPath := filepath.Join(root, "custom-categories.json")
	write(customPath, "[]\n")
	a := NewAggregator(Config{
		OutputDir: root, Interval: time.Second,
		NetifyAddressGroupsDir: groupsDir, NetifyCategoriesDir: categoriesDir,
		NetifyCustomCategoriesFile: customPath,
	})
	address := netip.MustParseAddr("192.168.1.20")
	if !a.netifyAddressGroupsSnapshot().ContainsIP("staff", address) {
		t.Fatal("startup address group missing")
	}

	write(groupPath, "198.51.100.0/24\n")
	categoryInfo, err := os.Stat(categoryPath)
	if err != nil {
		t.Fatal(err)
	}
	write(categoryPath, "dom:games.example\n")
	if err := os.Chtimes(categoryPath, categoryInfo.ModTime(), categoryInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := a.ReloadNetifyConfigurationIfChanged(); err != nil {
		t.Fatalf("reload changed Netify configuration: %v", err)
	}
	if a.netifyAddressGroupsSnapshot().ContainsIP("staff", address) {
		t.Fatal("poll reload retained the old address-group member")
	}
	flow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("192.0.2.20"), Dst: netip.MustParseAddr("203.0.113.80"),
		SrcPort: 54000, DstPort: 443,
	}
	ctx, ok := a.netifySoftDissectorContext(flow, "", "adult.example", 0, 0)
	if !ok {
		t.Fatal("expected soft-dissector context after reload")
	}
	if !ctx.AddressGroups.ContainsIP("staff", netip.MustParseAddr("198.51.100.20")) ||
		ctx.AddressGroups.ContainsIP("staff", address) {
		t.Fatal("flow expression context did not observe the complete reloaded configuration")
	}
	if got, err := evaluateNetifySoftDissectorExpression("domain_category == 'adult'", ctx); err != nil || got {
		t.Fatalf("old category remained after reload: got=%v err=%v", got, err)
	}
	ctx, ok = a.netifySoftDissectorContext(flow, "", "games.example", 0, 0)
	if !ok {
		t.Fatal("expected context for updated category")
	}
	if got, err := evaluateNetifySoftDissectorExpression("domain_category == 'adult'", ctx); err != nil || !got {
		t.Fatalf("updated category not published: got=%v err=%v", got, err)
	}

	write(groupPath, "not-an-address\n")
	if err := a.ReloadNetifyConfigurationIfChanged(); err == nil {
		t.Fatal("invalid changed configuration unexpectedly reloaded")
	}
	if err := a.NetifyConfigurationError(); err == nil {
		t.Fatal("invalid configuration error was not retained")
	}
	if !a.netifyAddressGroupsSnapshot().ContainsIP("staff", netip.MustParseAddr("198.51.100.20")) {
		t.Fatal("invalid reload displaced the last valid address-group generation")
	}
	if err := a.ReloadNetifyConfigurationIfChanged(); err != nil {
		t.Fatalf("unchanged invalid configuration should not be reparsed: %v", err)
	}
	write(groupPath, "203.0.113.0/24\n")
	if err := a.ReloadNetifyConfigurationIfChanged(); err != nil {
		t.Fatalf("retry after configuration repair: %v", err)
	}
	if err := a.NetifyConfigurationError(); err != nil {
		t.Fatalf("configuration error not cleared after successful retry: %v", err)
	}
	if !a.netifyAddressGroupsSnapshot().ContainsIP("staff", netip.MustParseAddr("203.0.113.20")) {
		t.Fatal("repaired address-group generation not published")
	}
}
