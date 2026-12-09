package traffic

import (
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoadGlobalUCIOnlyReadsGlobalSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	content := "config trafficchart 'other'\n\toption interval '99'\n\n" +
		"config trafficchart 'global'\n\toption interval '7'\n\toption hist_sec '120'\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadGlobalUCI(path)
	if got["interval"] != "7" || got["hist_sec"] != "120" {
		t.Fatalf("unexpected UCI options: %#v", got)
	}
}

func TestLoadGlobalUCIReadsListOptionsInOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	content := "config trafficchart 'global'\n" +
		"\tlist alert_groups 'category-ads-and-telemetry'\n" +
		"\tlist alert_groups 'category-proxy-tunnels'\n" +
		"\tlist alert_groups 'category-public-tracker'\n" +
		"\tlist alert_groups 'category-telemetry'\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadGlobalUCI(path)
	want := "category-ads-and-telemetry category-proxy-tunnels category-public-tracker category-telemetry"
	if got["alert_groups"] != want {
		t.Fatalf("alert_groups = %q, want %q", got["alert_groups"], want)
	}
}

func TestLoadGlobalUCILongOptionDoesNotTruncateFollowingOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	largeValue := strings.Repeat("x", 70*1024)
	content := "config trafficchart 'global'\n option oversized '" + largeValue + "'\n option interval '7'\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadGlobalUCI(path)
	if got["oversized"] != largeValue {
		t.Fatalf("oversized option length=%d, want %d", len(got["oversized"]), len(largeValue))
	}
	if got["interval"] != "7" {
		t.Fatalf("option after long line was lost: %#v", got)
	}
}

func TestLoadConfigReadsStaticApplicationSignatureImport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(path, []byte("config trafficchart 'global'\n option netify_apps_file '/tmp/netify-apps.conf'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", path)
	t.Setenv("NETIFY_APPS_FILE", "")
	t.Setenv("LAN_CIDRS", "192.168.1.0/24")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NetifyAppsFile != "/tmp/netify-apps.conf" {
		t.Fatalf("NetifyAppsFile = %q, want UCI path", cfg.NetifyAppsFile)
	}
	if cfg.DPIAllPorts {
		t.Fatal("DPIAllPorts default = true, want conservative known-port mode")
	}
	t.Setenv("NATIVE_DPI_ALL_PORTS", "0")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DPIAllPorts {
		t.Fatal("DPIAllPorts ignored explicit NATIVE_DPI_ALL_PORTS=0")
	}
	t.Setenv("NATIVE_DPI_ALL_PORTS", "1")
	t.Setenv("NETIFY_APPS_FILE", "/tmp/override-netify-apps.conf")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NetifyAppsFile != "/tmp/override-netify-apps.conf" {
		t.Fatalf("NetifyAppsFile = %q, want environment override", cfg.NetifyAppsFile)
	}
}

func TestLoadConfigReadsNetifyV52ConfigurationDirectoriesFromEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(path, []byte("config trafficchart 'global'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", path)
	t.Setenv("LAN_CIDRS", "192.168.1.0/24")
	t.Setenv("NETIFY_ADDRESS_GROUPS_DIR", "/tmp/address-groups.d")
	t.Setenv("NETIFY_CATEGORIES_DIR", "/tmp/categories.d")
	t.Setenv("NETIFY_CUSTOM_CATEGORIES_FILE", "/tmp/custom-categories.json")
	t.Setenv("NETIFY_CATEGORY_INDEX_FILE", "/tmp/netify-categories.json")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NetifyAddressGroupsDir != "/tmp/address-groups.d" ||
		cfg.NetifyCategoriesDir != "/tmp/categories.d" ||
		cfg.NetifyCustomCategoriesFile != "/tmp/custom-categories.json" ||
		cfg.NetifyCategoryIndexFile != "/tmp/netify-categories.json" {
		t.Fatalf("Netify v5.2 config paths = %q / %q / %q / %q", cfg.NetifyAddressGroupsDir, cfg.NetifyCategoriesDir, cfg.NetifyCustomCategoriesFile, cfg.NetifyCategoryIndexFile)
	}
}

func TestLoadGlobalUCIAcceptsExactQuotedAndUnquotedGlobalSections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	content := "config trafficchart 'global_backup'\n" +
		" option interval '99'\n" +
		"config trafficchart global # unquoted section name is valid\n" +
		" option interval '7' # trailing comment\n" +
		"config 'trafficchart' \"other\"\n" +
		" option interval '88'\n" +
		"config \"trafficchart\" 'global'\n" +
		" option hist_sec 120\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadGlobalUCI(path)
	if got["interval"] != "7" || got["hist_sec"] != "120" {
		t.Fatalf("unexpected exact global-section options: %#v", got)
	}
}

func TestLoadGlobalUCISelectsGlobalBySectionNameNotType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	content := "config unrelated 'global'\n" +
		" option enabled 'off'\n" +
		"config trafficchart 'other'\n" +
		" option enabled 'on'\n" +
		"config unrelated 'named-global-extra'\n" +
		" option enabled 'yes'\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadGlobalUCI(path)
	if got["enabled"] != "off" {
		t.Fatalf("global section should be selected by name regardless of type; got %#v", got)
	}
}

func TestLoadGlobalUCIParsesLibUCIEscapingAndInlineComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	content := "config trafficchart 'global' # section comment\n" +
		" option alert_keywords \"TikTok, \\\"adult*\\\", #tag\" # trailing comment\n" +
		" option rdns_server 'local'\\''dns'\n" +
		" option out_dir \"/tmp/traffic\\\\chart\" # escaped slash in double quotes\n" +
		" option ignored 'unterminated\n" +
		" option later 'still-read'\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadGlobalUCI(path)
	if got["alert_keywords"] != `TikTok, "adult*", #tag` {
		t.Fatalf("alert_keywords=%q", got["alert_keywords"])
	}
	if got["rdns_server"] != "local'dns" {
		t.Fatalf("rdns_server=%q", got["rdns_server"])
	}
	if got["out_dir"] != `/tmp/traffic\chart` {
		t.Fatalf("out_dir=%q", got["out_dir"])
	}
	if _, exists := got["ignored"]; exists {
		t.Fatalf("malformed quoted option was accepted: %#v", got)
	}
	if got["later"] != "still-read" {
		t.Fatalf("malformed line prevented following options from being read: %#v", got)
	}
}

func TestParseUCIOptionRejectsTrailingTokensAndMalformedQuotes(t *testing.T) {
	for _, line := range []string{
		`option path '/mnt/chart' unexpected`,
		`option path '/mnt/chart`,
		`option path /mnt/chart\`,
	} {
		if _, _, ok := parseUCIOption(line); ok {
			t.Errorf("accepted malformed UCI option %q", line)
		}
	}
	key, value, ok := parseUCIOption(`option alert_keywords "*video # streaming*" # comment`)
	if !ok || key != "alert_keywords" || value != "*video # streaming*" {
		t.Fatalf("got (%q, %q, %v) for quoted # value", key, value, ok)
	}
	key, value, ok = parseUCIOption(`option label 'left'\''right'`)
	if !ok || key != "label" || value != "left'right" {
		t.Fatalf("got (%q, %q, %v) for adjacent UCI quote segments", key, value, ok)
	}
	key, value, ok = parseUCIOption(`option path '/mnt/chart'backup`)
	if !ok || key != "path" || value != "/mnt/chartbackup" {
		t.Fatalf("got (%q, %q, %v) for adjacent quoted/unquoted segments", key, value, ok)
	}
}

func TestHistoryTargetsParseGlobalListsAndLuCISections(t *testing.T) {
	path := t.TempDir() + "/trafficchart"
	config := `config trafficchart 'global'
 option persist_dir '/mnt/all-store'
 option persist_dir_5m '/media/fast-a /media/fast-b'

config persist_target 'cfg0123'
 option path '/mnt/disk/chart'
 option tier_5m '0'
 option tier_1h '1'
 option tier_1d '1'
`
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadHistoryTargets(path, "", "", "", "")
	byPath := map[string][3]bool{}
	for _, target := range got {
		byPath[target.Dir] = target.Tiers
	}
	want := map[string][3]bool{
		"/mnt/all-store":  {true, true, true},
		"/media/fast-a":   {true, false, false},
		"/media/fast-b":   {true, false, false},
		"/mnt/disk/chart": {false, true, true},
	}
	if !reflect.DeepEqual(byPath, want) {
		t.Fatalf("targets=%#v want=%#v", byPath, want)
	}
}

func TestHistoryTargetsParseQuotedSectionsAndTrailingComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	config := "config 'trafficchart' \"global\" # global section\n" +
		" option persist_dir '/mnt/global-store' # all tiers\n" +
		"config persist_target 'luci-target' # LuCI table section\n" +
		" option path '/media/history-store' # removable disk\n" +
		" option tier_5m '0' # disabled\n" +
		" option tier_1h '1'\n" +
		" option tier_1d '1'\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadHistoryTargets(path, "", "", "", "")
	byPath := map[string][3]bool{}
	for _, target := range got {
		byPath[target.Dir] = target.Tiers
	}
	want := map[string][3]bool{
		"/mnt/global-store":    {true, true, true},
		"/media/history-store": {false, true, true},
	}
	if !reflect.DeepEqual(byPath, want) {
		t.Fatalf("targets=%#v want=%#v", byPath, want)
	}
}

func TestParseUCIOptionPreservesSpaceSeparatedPathLists(t *testing.T) {
	key, value, ok := parseUCIOption("option persist_dir '/mnt/a /mnt/b'")
	if !ok || key != "persist_dir" || value != "/mnt/a /mnt/b" {
		t.Fatalf("got %q %q %v", key, value, ok)
	}
}

func TestHistoryTargetFlashIsDailyOnlyAndPathsAreRestricted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	config := `config trafficchart 'global'
 option persist_dir '/etc/trafficchart-data/legacy'
 option persist_dir_5m '/etc/trafficchart-data/fast'
 option persist_dir_1d '/etc/trafficchart-data/daily /mnt/daily'
 option persist_dir_1h '/mnt/hourly'

config persist_target 'flash-daily'
 option path '/etc/trafficchart-data/luci-daily'
 option tier_5m '0'
 option tier_1h '0'
 option tier_1d '1'
`
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadHistoryTargets(path, "", "", "", "")
	byPath := map[string][3]bool{}
	for _, target := range got {
		byPath[target.Dir] = target.Tiers
	}
	want := map[string][3]bool{
		"/etc/trafficchart-data/daily":      {false, false, true},
		"/etc/trafficchart-data/luci-daily": {false, false, true},
		"/mnt/hourly":                       {false, true, false},
		"/mnt/daily":                        {false, false, true},
	}
	if !reflect.DeepEqual(byPath, want) {
		t.Fatalf("targets=%#v want=%#v", byPath, want)
	}
	for _, ignored := range []string{"/etc/trafficchart-data/legacy", "/etc/trafficchart-data/fast"} {
		if _, exists := byPath[ignored]; exists {
			t.Errorf("internal flash path unexpectedly enabled outside daily tier: %q", ignored)
		}
	}
	for _, invalid := range []string{"/root/history", "/mnt/../etc/passwd", "/media/a\\b", "/var/lib/history"} {
		if _, ok := normalizeHistoryTargetPath(invalid); ok {
			t.Errorf("unsafe path unexpectedly accepted: %q", invalid)
		}
	}
}

func TestLoadConfigClampsPersistenceInterval(t *testing.T) {
	out := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", out)
	t.Setenv("LAN_CIDRS", "192.168.50.0/24")
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("PERSIST_SEC", "1")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PersistSec != time.Minute {
		t.Fatalf("unexpected persistence interval clamp: %s", cfg.PersistSec)
	}
}

func TestLoadConfigUsesNativeDPIMapOverride(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "trafficchart")
	uciMap := filepath.Join(dir, "uci", "dpi.map")
	envMap := filepath.Join(dir, "env", "dpi.map")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\noption native_dpi_map '"+uciMap+"'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	previous, existed := os.LookupEnv("NATIVE_DPI_MAP")
	if err := os.Unsetenv("NATIVE_DPI_MAP"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("NATIVE_DPI_MAP", previous)
		} else {
			_ = os.Unsetenv("NATIVE_DPI_MAP")
		}
	})
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NativeDPIMap != uciMap {
		t.Fatalf("UCI native_dpi_map=%q, want %q", cfg.NativeDPIMap, uciMap)
	}
	t.Setenv("NATIVE_DPI_MAP", envMap)
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NativeDPIMap != envMap {
		t.Fatalf("environment native DPI map=%q, want %q", cfg.NativeDPIMap, envMap)
	}
}

func TestLoadConfigOutputDirUsesOnlyRawShellEnvironmentOverride(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n option out_dir '/tmp/from-uci'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("OUT_DIR", "")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	first, err := LoadConfig()
	if err != nil && first.OutputDir != "/var/run/trafficchart" {
		t.Fatal(err)
	}
	if first.OutputDir != "/var/run/trafficchart" {
		t.Fatalf("UCI out_dir was used although the shell aggregator has no such tc_cfg option: %q", first.OutputDir)
	}

	// The source uses ${OUT_DIR:-...}, not a trimmed environment helper.
	// Leading and trailing spaces are therefore part of an explicitly set path.
	// The value is a relative path and LoadConfig creates it; run in a scratch
	// directory so the test cannot litter the source tree.
	if wd, err := os.Getwd(); err == nil {
		if err := os.Chdir(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(wd) })
	}
	t.Setenv("OUT_DIR", "  /tmp/from-env  ")
	second, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if second.OutputDir != "  /tmp/from-env  " {
		t.Fatalf("raw OUT_DIR override=%q, want whitespace-preserving value", second.OutputDir)
	}
}

func TestLoadConfigReadsUnattributedRateWindowsLikeLegacyEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.168.1.0/24")
	t.Setenv("INTERVAL", "4")
	t.Setenv("RATE_WIN", "20")
	t.Setenv("UN_WIN", "31")
	t.Setenv("UN_WIN_RX", "72")
	t.Setenv("UN_WIN_LONG", "0")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UnWindowsSet || cfg.UnWindowTXSeconds != 31 || cfg.UnWindowRXSeconds != 72 || cfg.UnWindowLongSeconds != 0 {
		t.Fatalf("UN windows = set:%v tx:%v rx:%v long:%v, want true/31/72/0", cfg.UnWindowsSet, cfg.UnWindowTXSeconds, cfg.UnWindowRXSeconds, cfg.UnWindowLongSeconds)
	}
	// AWK int(window / INTERVAL + 0.5) truncates toward zero, so
	// 31/4 rounds to 8 and 72/4 rounds to 18 (not conventional rounding).
	if cfg.UnPollsTX != 8 || cfg.UnPollsRX != 18 || cfg.UnPollsLong != 2 {
		t.Fatalf("UN poll capacities = tx:%d rx:%d long:%d, want 8/18/2", cfg.UnPollsTX, cfg.UnPollsRX, cfg.UnPollsLong)
	}

	// Startup clamps TX to max(RATE_WIN, 2*INTERVAL), RX to TX,
	// and only clamps a positive long window to RX. Zero disables it.
	t.Setenv("UN_WIN", "10")
	t.Setenv("UN_WIN_RX", "5")
	t.Setenv("UN_WIN_LONG", "10")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UnWindowTXSeconds != 20 || cfg.UnWindowRXSeconds != 20 || cfg.UnWindowLongSeconds != 20 {
		t.Fatalf("clamped UN windows = tx:%v rx:%v long:%v, want 20/20/20", cfg.UnWindowTXSeconds, cfg.UnWindowRXSeconds, cfg.UnWindowLongSeconds)
	}
	if cfg.UnPollsTX != 5 || cfg.UnPollsRX != 5 || cfg.UnPollsLong != 5 {
		t.Fatalf("clamped UN poll capacities = tx:%d rx:%d long:%d, want 5/5/5", cfg.UnPollsTX, cfg.UnPollsRX, cfg.UnPollsLong)
	}
}

func TestLoadConfigReadsAdaptivePollControlsLikeLegacyEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(dir, "trafficchart"))
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.168.1.0/24")
	t.Setenv("INTERVAL", "4")
	t.Setenv("INTERVAL_MAX", "9")
	t.Setenv("ADAPT_BUDGET", "0.3")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalMax != 9*time.Second || cfg.AdaptBudget != 0.3 {
		t.Fatalf("adaptive controls = max %s budget %v, want 9s/0.3", cfg.IntervalMax, cfg.AdaptBudget)
	}

	t.Setenv("INTERVAL_MAX", "2") // AWK clamps a maximum below INTERVAL up to INTERVAL.
	t.Setenv("ADAPT_BUDGET", "0")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalMax != 4*time.Second || cfg.AdaptBudget != 0 {
		t.Fatalf("clamped adaptive controls = max %s budget %v, want 4s/0", cfg.IntervalMax, cfg.AdaptBudget)
	}

	t.Setenv("INTERVAL_MAX", "4.5") // AWK treats this as a numeric ceiling, not an integer.
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalMax != 4500*time.Millisecond {
		t.Fatalf("fractional adaptive ceiling = %s, want 4.5s", cfg.IntervalMax)
	}

	t.Setenv("INTERVAL_MAX", "NaN")
	t.Setenv("ADAPT_BUDGET", "NaN")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalMax != 4*time.Second || cfg.IntervalMaxDisplaySet || !math.IsNaN(cfg.AdaptBudget) {
		t.Fatalf("BusyBox NaN comparison/clamp = max %s displaySet=%v budget %v, want 4s/false/NaN", cfg.IntervalMax, cfg.IntervalMaxDisplaySet, cfg.AdaptBudget)
	}
}

func TestReadGlobalOptionUsesLastAssignmentLikeLoadGlobalUCI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	config := `config trafficchart 'global'
 option persist_dir '/mnt/old'
 option persist_dir '/mnt/current'
config persist_target 'x'
 option path '/mnt/not-global'
`
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if got := readGlobalOption(path, "persist_dir"); got != "/mnt/current" {
		t.Fatalf("got %q, want last global assignment", got)
	}
}

func TestLoadConfigNormalizesLinkHeaderSetting(t *testing.T) {
	for raw, want := range map[string]string{"auto": "auto", "18": "18", "0": "0", "100": "auto", "bogus": "auto"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
			t.Setenv("OUT_DIR", t.TempDir())
			t.Setenv("LAN_IFACES", "no-such-interface-for-test")
			t.Setenv("LAN_CIDRS", "192.168.50.0/24")
			t.Setenv("DNS_AUTO_RESOLVERS", "0")
			t.Setenv("L2_OVERHEAD", raw)
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.L2Overhead != want {
				t.Fatalf("L2Overhead=%q want %q", cfg.L2Overhead, want)
			}
		})
	}
}

func TestLoadConfigReadsLegacyTooltipEnvironmentSettings(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("TOOLTIP_EVERY", "-1")
	t.Setenv("MX_MAX", "0")
	t.Setenv("PAIR_MAX", "17")
	t.Setenv("TBL_IDLE_LONG", "90")
	t.Setenv("TBL_IDLE_SHORT", "7")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TooltipEvery != -1 || cfg.TooltipMatrixMax != 0 || cfg.TooltipDeviceAppMax != 17 ||
		cfg.TooltipIdleLong != 90*time.Second || cfg.TooltipIdleShort != 7*time.Second || !cfg.TooltipOptionsSet {
		t.Fatalf("legacy tooltip environment settings not loaded: %#v", cfg)
	}
}

func TestLoadConfigReadsConfiguredHourlyHistoryRetention(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(conf, []byte("config trafficchart 'global'\n"+
		" option hist_hour_keep '48'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", conf)
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("HOUR_SEC", "300")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HistoryHourKeep != 48 || cfg.historyKeep(1) != 48 {
		t.Fatalf("hourly history retention = %d / %d, want configured 48 buckets", cfg.HistoryHourKeep, cfg.historyKeep(1))
	}
	if cfg.HistoryHourSeconds != 300 {
		t.Fatalf("HOUR_SEC = %v, want 300", cfg.HistoryHourSeconds)
	}
}

func TestLoadConfigAcceptsThreeHourLegacyHistoryDivisor(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("HOUR_SEC", "10800")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HistoryHourSeconds != 10800 {
		t.Fatalf("HistoryHourSeconds=%v, want 10800", cfg.HistoryHourSeconds)
	}
	startKey, _ := historyBucketKeysFromLocalEpoch(21600, cfg)
	endKey, _ := historyBucketKeysFromLocalEpoch(32400, cfg)
	if endKey-startKey != 1 {
		t.Fatalf("three-hour history keys advanced by %d, want one bucket over 10,800 seconds", endKey-startKey)
	}
}

func TestLoadConfigReadsLegacyHistoryBucketDivisors(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("HOUR_SEC", "1800.5tail")
	t.Setenv("DAY_SEC", "0.5")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HistoryHourSeconds != 1800.5 || cfg.HistoryDaySeconds != 86400 {
		t.Fatalf("history divisors = hour %v/day %v, want 1800.5/86400", cfg.HistoryHourSeconds, cfg.HistoryDaySeconds)
	}
}

func TestLoadConfigReadsRouterProxyAttributionSettings(t *testing.T) {
	out := t.TempDir()
	conf := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(conf, []byte("config trafficchart 'global'\n"+
		" option attr_totals '1'\n"+
		" option attr_topapps '1'\n"+
		" option attr_ports '3128 8443 3128'\n"+
		" option attr_skip_ports '22 53 443'\n"+
		" option attr_win '45'\n"+
		" option attr_tol '0.4'\n"+
		" option attr_min '4096'\n"+
		" option attr_share '0.3'\n"+
		" option attr_max_apps '12'\n"+
		" option attr_max_devices '8'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", conf)
	t.Setenv("OUT_DIR", out)
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AttrTotals || !cfg.AttrTopApps || cfg.AttrWindow != 45*time.Second || cfg.AttrPolls != 12 || cfg.AttrTolerance != 0.4 || cfg.AttrMinBytes != 4096 || cfg.AttrMinShare != 0.3 || cfg.AttrMaxApps != 12 || cfg.AttrMaxDevices != 8 {
		t.Fatalf("proxy attribution settings not loaded: %#v", cfg)
	}
	if got, want := cfg.AttrPorts, []uint16{3128, 8443}; !reflect.DeepEqual(got, want) {
		t.Fatalf("allow ports=%v want=%v", got, want)
	}
	if got, want := cfg.AttrSkipPorts, []uint16{22, 53, 443}; !reflect.DeepEqual(got, want) {
		t.Fatalf("skip ports=%v want=%v", got, want)
	}
}

func TestLoadConfigPreservesATTRWINZeroAndLegacyMinimumPolls(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("INTERVAL", "4")
	t.Setenv("ATTR_WIN", "0")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AttrWindow != 0 || cfg.AttrPolls != 2 {
		t.Fatalf("ATTR_WIN=0 must remain zero seconds with ATTR_POLLS floor 2; window=%s polls=%d", cfg.AttrWindow, cfg.AttrPolls)
	}
}

func TestLoadConfigUsesAWKNumericCoercionForProxyEnvironmentOverrides(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("INTERVAL", "4")
	t.Setenv("ATTR_TOTALS", "2.5")
	t.Setenv("ATTR_TOPAPPS", "0.5")
	t.Setenv("ATTR_WIN", "4.5")
	t.Setenv("ATTR_TOL", "1.5")
	t.Setenv("ATTR_MIN", "-1")
	t.Setenv("ATTR_SHARE", "-0.5")
	t.Setenv("ATTR_MAX_APPS", "-1")
	t.Setenv("ATTR_MAX_DEVICES", "3.5")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AttrTotals || !cfg.AttrTopApps {
		t.Fatalf("nonzero AWK numeric flags should be true: totals=%v topapps=%v", cfg.AttrTotals, cfg.AttrTopApps)
	}
	if cfg.AttrWindow != 4500*time.Millisecond || cfg.AttrPolls != 2 {
		t.Fatalf("fractional ATTR_WIN should follow AWK int(window/interval)+1: window=%s polls=%d", cfg.AttrWindow, cfg.AttrPolls)
	}
	if cfg.AttrTolerance != 1.5 || cfg.AttrMinBytes != -1 || !cfg.AttrMinBytesSet || cfg.AttrMinShare != -0.5 {
		t.Fatalf("numeric proxy overrides were clamped/defaulted: tolerance=%v min=%v minSet=%v share=%v", cfg.AttrTolerance, cfg.AttrMinBytes, cfg.AttrMinBytesSet, cfg.AttrMinShare)
	}
	if cfg.AttrMaxApps != -1 || cfg.AttrMaxDevices != 3 {
		t.Fatalf("ATTR_MAX_* must use AWK integer truncation: apps=%d devices=%d", cfg.AttrMaxApps, cfg.AttrMaxDevices)
	}
}

func TestAWKNaNRelationalComparisonsMatchBusyBox(t *testing.T) {
	ref := referenceAWK(t)
	for _, raw := range []string{"nan", "-NaN", "Infinity", "-inf", "1"} {
		t.Run(raw, func(t *testing.T) {
			cmd := exec.Command(ref[0], append(append([]string(nil), ref[1:]...), `BEGIN {
		n = ENVIRON["TC_AWK_COMPARE"] + 0
		printf "%d,%d,%d,%d,%d,%d,%d,%d", (n < 0), (n <= 0), (n > 0), (n >= 0), (0 < n), (0 <= n), (0 > n), (0 >= n)
	}`)...)
			cmd.Env = append(os.Environ(), "TC_AWK_COMPARE="+raw)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run BusyBox comparison reference: %v: %s", err, output)
			}
			fields := strings.Split(string(output), ",")
			if len(fields) != 8 {
				t.Fatalf("BusyBox comparisons=%q", output)
			}
			values := []bool{
				awkLess(awkNumeric(raw), 0), awkLessEqual(awkNumeric(raw), 0),
				awkNumeric(raw) > 0, awkNumeric(raw) >= 0,
				awkLess(0, awkNumeric(raw)), awkLessEqual(0, awkNumeric(raw)),
				0 > awkNumeric(raw), 0 >= awkNumeric(raw),
			}
			for i, field := range fields {
				want := field == "1"
				if values[i] != want {
					t.Errorf("comparison %d for %q = %v, BusyBox=%q", i, raw, values[i], field)
				}
			}
		})
	}
}

func TestAWKNumericConsumesLeadingNumericPrefix(t *testing.T) {
	tests := []struct {
		raw  string
		want float64
	}{
		{raw: "1abc", want: 1},
		{raw: "abc1", want: 0},
		{raw: " \t2.5x", want: 2.5},
		{raw: "  -3.2", want: -3.2},
		{raw: "1e", want: 1},
		{raw: "1e+tail", want: 1},
		{raw: "+.4z", want: 0.4},
		{raw: "-.5abc", want: -0.5},
		{raw: ".e2", want: 0},
		{raw: "1.2.3", want: 1.2},
		{raw: "0x10", want: 16},
		{raw: "0X1F", want: 31},
		{raw: "+0x10", want: 16},
		{raw: "-0x10", want: -16},
		{raw: " 0x1p3", want: 8},
		{raw: "0x1.8p1", want: 3},
		{raw: "0x.8", want: 0.5},
		{raw: "0x1p", want: 1},
		{raw: "0x", want: 0},
		{raw: "0xg", want: 0},
		{raw: "010", want: 10},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			if got := awkNumeric(tt.raw); got != tt.want {
				t.Fatalf("awkNumeric(%q)=%v want %v", tt.raw, got, tt.want)
			}
		})
	}
}

// referenceAWK returns the AWK command used for differential tests. The
// OpenWrt target runs BusyBox awk, so it is preferred over whatever `awk`
// happens to be installed (mawk and gawk disagree on hex and inf/nan).
func referenceAWK(t *testing.T) []string {
	t.Helper()
	for _, candidate := range []string{"busybox", "/usr/lib/initcpio/busybox"} {
		if bb, err := exec.LookPath(candidate); err == nil {
			if out, err := exec.Command(bb, "awk", "BEGIN{printf \"ok\"}").Output(); err == nil && string(out) == "ok" {
				return []string{bb, "awk"}
			}
		}
	}
	if awk, err := exec.LookPath("awk"); err == nil {
		return []string{awk}
	}
	t.Skip("neither busybox awk nor awk is available; pure Go numeric-prefix cases still run")
	return nil
}

// referenceAWKCommand builds a command that runs the reference AWK (BusyBox
// awk when available) with the given arguments.
func referenceAWKCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	ref := referenceAWK(t)
	return exec.Command(ref[0], append(append([]string(nil), ref[1:]...), args...)...)
}

func TestLoadConfigSortsL2CandidatesExactlyLikeBusyBoxAwk(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	raw := "14 nan 22 -inf inf 10"
	t.Setenv("L2_CANDIDATES", raw)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}

	ref := referenceAWK(t)
	program := `BEGIN {
	n = split(ENVIRON["L2_CANDIDATES"], c, / +/)
	for (i = 1; i <= n; i++) c[i] += 0
	for (i = 2; i <= n; i++) {
		v = c[i]; j = i - 1
		while (j >= 1 && c[j] > v) { c[j + 1] = c[j]; j-- }
		c[j + 1] = v
	}
	for (i = 1; i <= n; i++) printf "%s%.17g", (i == 1 ? "" : ","), c[i]
}`
	cmd := exec.Command(ref[0], append(append([]string(nil), ref[1:]...), program)...)
	cmd.Env = os.Environ()
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original AWK candidate sort: %v: %s", err, output)
	}
	wantTokens := strings.Split(string(output), ",")
	if len(cfg.L2Candidates) != len(wantTokens) {
		t.Fatalf("Go candidates=%v, AWK candidates=%q", cfg.L2Candidates, output)
	}
	for i, token := range wantTokens {
		want, err := strconv.ParseFloat(token, 64)
		if err != nil {
			t.Fatalf("parse AWK candidate %q: %v", token, err)
		}
		got := cfg.L2Candidates[i]
		switch {
		case math.IsNaN(want):
			if !math.IsNaN(got) {
				t.Errorf("candidate[%d]=%v, AWK=%q (NaN)", i, got, token)
			}
		case math.IsInf(want, 0):
			if !math.IsInf(got, 0) || math.Signbit(got) != math.Signbit(want) {
				t.Errorf("candidate[%d]=%v, AWK=%q", i, got, token)
			}
		case got != want:
			t.Errorf("candidate[%d]=%v, AWK=%v", i, got, want)
		}
	}
}

func TestAWKNumericMatchesInstalledAWK(t *testing.T) {
	ref := referenceAWK(t)
	values := []string{
		"1abc", "abc1", " \t2.5x", "  -3.2", "1e", "1e+tail",
		"+.4z", "-.5abc", ".e2", "1.2.3", "1e-3tail",
		"0x10", "0X1F", "+0x10", "-0x10", "0x", "0xg", "0x1p3", "0x1.8p1",
		"0x.8", "0x1p", "0x1p+", "0x1p1024", "010", "1_000",
		"Infinity", "-inf", "+INF", "nan", "-NaN", "nan(payload)", "infjunk", "junkInf", "1e999", "-1e999", "1e-9999",
	}
	for _, raw := range values {
		t.Run(raw, func(t *testing.T) {
			args := append(append([]string(nil), ref[1:]...), `BEGIN { printf "%.17g", ENVIRON["TC_AWK_NUM"] + 0 }`)
			cmd := exec.Command(ref[0], args...)
			cmd.Env = []string{"TC_AWK_NUM=" + raw}
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("run AWK numeric conversion: %v", err)
			}
			got := awkNumeric(raw)
			if strings.Contains(strings.ToLower(string(output)), "nan") {
				// NaN sign is libc-dependent (glibc keeps it, musl drops it): only NaN-ness is compared.
				if !math.IsNaN(got) {
					t.Fatalf("Go AWK coercion for %q = %v (signbit=%v), reference AWK = %q", raw, got, math.Signbit(got), output)
				}
				return
			}
			want, err := strconv.ParseFloat(string(output), 64)
			if err != nil {
				t.Fatalf("parse AWK result %q: %v", output, err)
			}
			if math.IsInf(want, 0) {
				if !math.IsInf(got, 0) || math.Signbit(got) != math.Signbit(want) {
					t.Fatalf("Go AWK coercion for %q = %v, reference AWK = %v", raw, got, want)
				}
				return
			}
			if got != want {
				t.Fatalf("Go AWK coercion for %q = %.17g, reference AWK = %.17g", raw, got, want)
			}
		})
	}
}

func TestAWKNumericPreservesNonFiniteStrtodValues(t *testing.T) {
	tests := []struct {
		raw      string
		negative bool
	}{
		{raw: "Infinity"}, {raw: "-inf", negative: true},
		{raw: "nan"}, {raw: "-NaN", negative: true},
		{raw: "nan(payload)"}, {raw: "1e999"}, {raw: "-1e999", negative: true},
		{raw: "0x1p1024"},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got := awkNumeric(tt.raw)
			if strings.Contains(strings.ToLower(tt.raw), "nan") {
				if !math.IsNaN(got) || math.Signbit(got) != tt.negative {
					t.Fatalf("awkNumeric(%q)=%v signbit=%v, want NaN signbit=%v", tt.raw, got, math.Signbit(got), tt.negative)
				}
				return
			}
			if !math.IsInf(got, 0) || math.Signbit(got) != tt.negative {
				t.Fatalf("awkNumeric(%q)=%v signbit=%v, want infinity signbit=%v", tt.raw, got, math.Signbit(got), tt.negative)
			}
		})
	}
}

func TestNonFiniteUnattributedWindowsMatchBusyBoxIntAndLagClamps(t *testing.T) {
	for _, window := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if got := unRatePollCount(window, 4); got != 2 {
			t.Errorf("unRatePollCount(%v,4)=%d, want floor 2 after BusyBox int(non-finite)", window, got)
		}
		if got := unRateLag(window, 8, 4); got != 1 {
			t.Errorf("unRateLag(%v,8,4)=%d, want lag clamp 1 after BusyBox int(non-finite)", window, got)
		}
	}
	for _, window := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		if got := calibrationPollCount(window, 4); got != 2 {
			t.Errorf("calibrationPollCount(%v,4)=%d, want minimum 2", window, got)
		}
	}
}

func TestLoadConfigPreservesNaNAttributionLoopLimits(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("ATTR_MAX_APPS", "nan")
	t.Setenv("ATTR_MAX_DEVICES", "-NaN")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AttrMaxApps > 0 || cfg.AttrMaxDevices > 0 {
		t.Fatalf("NaN loop bounds must follow BusyBox int(NaN) <= 0 behavior: apps=%d devices=%d", cfg.AttrMaxApps, cfg.AttrMaxDevices)
	}
}

func TestLoadConfigKeepsBusyBoxNonFiniteRateWindows(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("INTERVAL", "4")
	t.Setenv("RATE_WIN", "20")
	t.Setenv("UN_WIN", "Infinity")
	t.Setenv("UN_WIN_RX", "nan")
	t.Setenv("UN_WIN_LONG", "-inf")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !math.IsInf(cfg.UnWindowTXSeconds, 1) || !math.IsInf(cfg.UnWindowRXSeconds, 1) || !math.IsInf(cfg.UnWindowLongSeconds, -1) {
		t.Fatalf("BusyBox NaN/< normalization mismatch: tx=%v rx=%v long=%v", cfg.UnWindowTXSeconds, cfg.UnWindowRXSeconds, cfg.UnWindowLongSeconds)
	}
	if cfg.UnPollsTX != 2 || cfg.UnPollsRX != 2 || cfg.UnPollsLong != 2 {
		t.Fatalf("non-finite UN ring capacities = %d/%d/%d, want 2/2/2", cfg.UnPollsTX, cfg.UnPollsRX, cfg.UnPollsLong)
	}
}

func TestLoadConfigReadsRowKeepLimit(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("ROW_KEEP", "17")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RowKeep != 17 {
		t.Fatalf("RowKeep=%d want 17", cfg.RowKeep)
	}
	t.Setenv("ROW_KEEP", "-1")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RowKeep != 40 {
		t.Fatalf("negative ROW_KEEP should fall back to shell default 40, got %d", cfg.RowKeep)
	}
}

func TestLoadConfigReadsAndClampsRateWindow(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("INTERVAL", "4")
	t.Setenv("RATE_WIN", "1")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RateWin != 8*time.Second {
		t.Fatalf("RATE_WIN should be at least twice INTERVAL, got %s", cfg.RateWin)
	}
	t.Setenv("RATE_WIN", "37")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RateWin != 37*time.Second {
		t.Fatalf("RATE_WIN=%s want 37s", cfg.RateWin)
	}
}

func TestLoadConfigReadsAndClampsHostMaximum(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("HOST_MAX", "18")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HostMax != 20 {
		t.Fatalf("HOST_MAX must have a minimum of 20, got %d", cfg.HostMax)
	}
	t.Setenv("HOST_MAX", "96")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HostMax != 96 {
		t.Fatalf("HOST_MAX=%d want 96", cfg.HostMax)
	}
	t.Setenv("HOST_MAX", "-1")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HostMax != 512 {
		t.Fatalf("invalid HOST_MAX should use default 512, got %d", cfg.HostMax)
	}
}

func TestValidDNSResolverTokensRejectMalformedAddresses(t *testing.T) {
	raw := "1.1.1.1, 2001:4860:4860::8888 999.999.999.999 192.0.2.999 bad::ip fe80::1%br-lan 192.0.2.53"
	got := validDNSResolverTokens(raw)
	want := []string{"1.1.1.1", "2001:4860:4860::8888", "192.0.2.53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("validDNSResolverTokens(%q)=%q want %q", raw, got, want)
	}
}

func TestValidDNSResolverTokensDoNotSplitUnicodeWhitespace(t *testing.T) {
	raw := "192.168.1.1\u00a0192.168.1.2"
	if got := validDNSResolverTokens(raw); len(got) != 0 {
		t.Fatalf("validDNSResolverTokens(%q)=%q; backend separators must remain ASCII space/comma/tab", raw, got)
	}
}

func TestValidDNSResolverTokensRejectNonASCIIBoundaryWhitespace(t *testing.T) {
	for _, raw := range []string{
		"\u00a0192.168.1.1",
		"192.168.1.1\u00a0",
		"\r192.168.1.1",
		"192.168.1.1\r",
	} {
		if got := validDNSResolverTokens(raw); len(got) != 0 {
			t.Errorf("validDNSResolverTokens(%q)=%q; non-ASCII boundary whitespace must remain part of the token and invalidate it", raw, got)
		}
	}
}

func TestWANDevUnicodeWhitespaceRemainsInsideOneInvalidShellToken(t *testing.T) {
	raw := "eth0\u00a0pppoe-wan"
	fields := shellFields(raw)
	if !reflect.DeepEqual(fields, []string{raw}) {
		t.Fatalf("shellFields(%q)=%q, want one unchanged token", raw, fields)
	}
	if validWANDeviceName(fields[0]) {
		t.Fatalf("WAN token %q unexpectedly passed backend device-name validation", fields[0])
	}
}

func TestLoadConfigReadsHostMaxAndValidatedDNSResolversFromUCI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	config := "config trafficchart 'global'\n" +
		" option host_max '24'\n" +
		" option dns_resolvers '1.1.1.1 999.999.999.999 2001:4860:4860::8888'\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	// These are normally environment overrides; remove them so this test
	// exercises the persisted UCI values rather than the process environment.
	for _, name := range []string{"HOST_MAX", "DNS_RESOLVERS"} {
		old, had := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(name, old)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
	t.Setenv("TC_CONF", path)
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HostMax != 24 {
		t.Fatalf("HostMax=%d, want UCI value 24", cfg.HostMax)
	}
	wantResolvers := []string{"1.1.1.1", "2001:4860:4860::8888"}
	if !reflect.DeepEqual(cfg.DNSResolvers, wantResolvers) {
		t.Fatalf("DNSResolvers=%q, want validated UCI values %q", cfg.DNSResolvers, wantResolvers)
	}

	// Exercise the loaded resolver list in the actual DNS lookup path, not
	// just in the Config struct.
	agg := NewAggregator(cfg)
	const nowUnix = int64(1500)
	const clientIP = "192.0.2.10"
	const remoteIP = "198.51.100.20"
	agg.dnsMap["1.1.1.1|"+remoteIP] = dnsResolved{Host: "configured-resolver.example", Expiry: 1800, Keep: 3600}
	if got, ok := agg.dnsFind(clientIP, remoteIP, nowUnix); !ok || got.Host != "configured-resolver.example" {
		t.Fatalf("UCI-loaded DNS resolver was not used by dnsFind: got %#v (found=%v)", got, ok)
	}

	// Also exercise the UCI-loaded host_max against the live destination table.
	class := trafficClass{deviceKey: "aa:bb:cc:dd:ee:24", deviceName: "client", deviceIP: "192.0.2.24"}
	for i := 1; i <= 32; i++ {
		class.remote = netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}).String()
		agg.addTotals("HTTPS", class, 1, 0, 1, 0, true)
	}
	if len(agg.hosts) > 24 {
		t.Fatalf("UCI-loaded host_max was not applied to the live table: got %d rows, max 24", len(agg.hosts))
	}
	if _, ok := agg.hosts[otherHostKey]; !ok {
		t.Fatalf("UCI-loaded host_max did not fold excess destinations into (other): %#v", agg.hosts)
	}
}

func TestLoadConfigReadsLegacyAlertKeywords(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n\toption alert_keywords 'TikTok, *adult*'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := cfg.AlertKeywords, []string{"TikTok", "*adult*"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AlertKeywords=%v want=%v", got, want)
	}
}

func TestLoadConfigSplitsAlertGroupsOnDefaultShellWhitespace(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	config := "config trafficchart 'global'\n" +
		" option alert_groups 'category-video\tcategory-ads'\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	previous, existed := os.LookupEnv("ALERT_GROUPS")
	if err := os.Unsetenv("ALERT_GROUPS"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("ALERT_GROUPS", previous)
		} else {
			_ = os.Unsetenv("ALERT_GROUPS")
		}
	})
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"category-video", "category-ads"}
	if !reflect.DeepEqual(cfg.AlertGroups, want) {
		t.Fatalf("AlertGroups=%q, want shell-IFS tokenization %q", cfg.AlertGroups, want)
	}
	agg := NewAggregator(cfg)
	for _, group := range want {
		if !agg.hasAlertGroup(group) {
			t.Errorf("configured alert group %q is not recognized by the aggregator", group)
		}
	}
}

func TestLoadConfigReadsAppLimit(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n option app_max '0'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AppMax != 0 || !cfg.AppMaxSet {
		t.Fatalf("app_max=0 not preserved: AppMax=%d AppMaxSet=%v", cfg.AppMax, cfg.AppMaxSet)
	}
}

func TestLoadConfigRejectsInvalidUCISettingsAsWholeValues(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	config := "config trafficchart 'global'\n" +
		" option row_keep '-1'\n" +
		" option app_max '-1'\n" +
		" option attr_share '1'\n" +
		" option attr_tol '2'\n" +
		" option attr_ports '3128 invalid'\n" +
		" option alert_groups 'unsafe-group'\n" +
		" option persist_sec '0'\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RowKeep != 40 || cfg.AppMax != 400 {
		t.Fatalf("invalid limits not defaulted: row_keep=%d app_max=%d", cfg.RowKeep, cfg.AppMax)
	}
	if cfg.AttrMinShare != 0.25 || cfg.AttrTolerance != 0.6 {
		t.Fatalf("invalid ratio/num not defaulted: share=%v tolerance=%v", cfg.AttrMinShare, cfg.AttrTolerance)
	}
	if len(cfg.AttrPorts) != 0 || !reflect.DeepEqual(cfg.AlertGroups, []string{"category-porn"}) {
		t.Fatalf("invalid list/group not defaulted: ports=%v groups=%v", cfg.AttrPorts, cfg.AlertGroups)
	}
	if cfg.PersistSec != time.Minute {
		t.Fatalf("zero persistence interval not clamped: %s", cfg.PersistSec)
	}
}

func TestDiscoverDHCPResolversDoesNotConsumeFollowingOptions(t *testing.T) {
	dir := t.TempDir()
	dhcp := filepath.Join(dir, "dhcp")
	config := `config dhcp 'lan'
 option dhcp_option '3,192.0.2.254 6,192.0.2.1,2001:db8::1'
 option dns '2001:db8::53 203.0.113.53'

config dhcp 'guest'
 list dhcp_option 'option:dns-server,198.51.100.53'
 list dhcp_option '15,not-a-resolver 42,203.0.113.77'

config dnsmasq 'main'
 option dns '192.0.2.1'
`
	if err := os.WriteFile(dhcp, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DHCP_CONF", dhcp)
	// Read-only resolver discovery must no longer depend on the UCI command.
	t.Setenv("UCI", filepath.Join(dir, "missing-uci-command"))
	got := discoverDHCPResolvers()
	want := []string{
		"192.0.2.1",
		"198.51.100.53",
		"2001:0db8:0000:0000:0000:0000:0000:0001",
		"2001:0db8:0000:0000:0000:0000:0000:0053",
		"203.0.113.53",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discoverDHCPResolvers() = %#v, want %#v", got, want)
	}
}

func TestParseUCIConfigSectionsPreservesOptionAndListSemantics(t *testing.T) {
	raw := `config dnsmasq 'main'
 option dhcp_option '3,192.0.2.254'
 list dhcp_option '6,192.0.2.1'
 list dhcp_option '6,2001:db8::1'
 option dns '192.0.2.53'
 list dns '2001:db8::53'

config host
 option name 'first'
 list mac 'aa:bb:cc:dd:ee:01'
 list mac 'aa:bb:cc:dd:ee:02'
 option mac 'aa:bb:cc:dd:ee:03'
 list ip '192.0.2.30'
`
	sections := parseUCIConfigSections(raw)
	if len(sections) != 2 {
		t.Fatalf("got %d sections, want 2: %#v", len(sections), sections)
	}
	got := sections[0].Options["dhcp_option"]
	want := []string{"3,192.0.2.254", "6,192.0.2.1", "6,2001:db8::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("list values = %#v, want %#v", got, want)
	}
	if got := sections[0].Options["dns"]; !reflect.DeepEqual(got, []string{"192.0.2.53", "2001:db8::53"}) {
		t.Fatalf("option/list replacement and append = %#v", got)
	}
	if got := sections[1].Options["mac"]; !reflect.DeepEqual(got, []string{"aa:bb:cc:dd:ee:03"}) {
		t.Fatalf("option should replace preceding list = %#v", got)
	}
}

func TestParseUCIConfigSectionsLongLineDoesNotTruncateFollowingSections(t *testing.T) {
	largeValue := strings.Repeat("x", 1100*1024)
	raw := "config dhcp 'lan'\n option oversized '" + largeValue + "'\n" +
		"config dhcp 'wan'\n option ignore '1'\n"
	got := parseUCIConfigSections(raw)
	if len(got) != 2 || got[1].Name != "wan" {
		t.Fatalf("section after long line was lost: %#v", got)
	}
	if values := got[0].Options["oversized"]; len(values) != 1 || values[0] != largeValue {
		t.Fatalf("oversized option was not retained (count=%d)", len(values))
	}
	if values := got[1].Options["ignore"]; !reflect.DeepEqual(values, []string{"1"}) {
		t.Fatalf("following DHCP option=%#v, want [1]", values)
	}
}

func TestDHCPConfigParsesStaticHostsAndDnsmasqDomainsWithoutUCI(t *testing.T) {
	dir := t.TempDir()
	dhcp := filepath.Join(dir, "dhcp")
	raw := `config dnsmasq
 option domain 'home.test'
 list domain 'guest.test'
 option leasefile '/tmp/custom-dhcp.leases'

config host 'desktop'
 option name "O'Brien PC"
 list mac 'aa:bb:cc:dd:ee:20'
 list ip '192.0.2.20'

config domain 'desktop-alias'
 option name "O'Brien PC.home.test"
 list ip '192.0.2.21'
`
	if err := os.WriteFile(dhcp, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DHCP_CONF", dhcp)
	t.Setenv("UCI", filepath.Join(dir, "missing-uci-command"))
	sections, err := loadDHCPConfigSections()
	if err != nil {
		t.Fatal(err)
	}
	if got := firstDNSMasqLeaseFile(sections); got != "/tmp/custom-dhcp.leases" {
		t.Fatalf("first dnsmasq lease file=%q", got)
	}
	inv := newHostInventory()
	parseDHCPConfig(raw, inv)
	mac := "aa:bb:cc:dd:ee:20"
	if got := inv.macName[mac]; got != "O_Brien PC" {
		t.Fatalf("static host label=%q", got)
	}
	for _, ip := range []string{"192.0.2.20", "192.0.2.21"} {
		if got := inv.ipMAC[ip]; got != mac {
			t.Errorf("static IP %s mapped to %q, want %q", ip, got, mac)
		}
	}
}

func TestFirstDNSMasqLeaseFileUsesOnlyFirstDNSMasqSection(t *testing.T) {
	sections := parseUCIConfigSections(`config dhcp 'lan'
 option leasefile '/tmp/not-dnsmasq.leases'
config dnsmasq 'first'
config dnsmasq 'second'
 option leasefile '/tmp/second.leases'
`)
	if got := firstDNSMasqLeaseFile(sections); got != "" {
		t.Fatalf("second dnsmasq section must not override the first section: %q", got)
	}
}

func TestDHCPConfigPathHonorsConfigDirectoryAndExplicitOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DHCP_CONF", "")
	t.Setenv("UCI_CONFIG_DIR", dir)
	if got, want := dhcpConfigPath(), filepath.Join(dir, "dhcp"); got != want {
		t.Fatalf("default DHCP UCI path=%q want %q", got, want)
	}
	explicit := filepath.Join(dir, "custom-dhcp")
	t.Setenv("DHCP_CONF", explicit)
	if got := dhcpConfigPath(); got != explicit {
		t.Fatalf("DHCP_CONF override=%q want %q", got, explicit)
	}
}

func TestHistoryTargetsMergeCrossTierByConfiguredSpellingLikeShell(t *testing.T) {
	storageRoot := filepath.Join(t.TempDir(), "storage")
	outsideRoot := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", storageRoot)
	if err := os.MkdirAll(storageRoot, 0700); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(storageRoot, "history")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(storageRoot, "history-alias")
	if err := os.Symlink(realDir, alias); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(storageRoot, "outside-alias")
	if err := os.Symlink(outsideRoot, outside); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(t.TempDir(), "trafficchart")
	config := "config trafficchart 'global'\n" +
		" option persist_dir_5m '" + realDir + " " + alias + "'\n" +
		" option persist_dir_1h '" + outside + "'\n" +
		"\nconfig persist_target 'alias-section'\n" +
		" option path '" + alias + "'\n" +
		" option tier_5m '0'\n" +
		" option tier_1h '1'\n" +
		" option tier_1d '1'\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	got := loadHistoryTargets(configPath, "", "", "", "")
	if len(got) != 2 {
		t.Fatalf("targets=%#v, want two cross-tier targets with different cleaned spellings", got)
	}
	if got[0].Dir != realDir {
		t.Fatalf("first target path=%q, want %q", got[0].Dir, realDir)
	}
	if want := [3]bool{true, false, false}; got[0].Tiers != want {
		t.Fatalf("first target tiers=%v, want %v", got[0].Tiers, want)
	}
	if got[1].Dir != alias {
		t.Fatalf("second target path=%q, want symlink spelling %q", got[1].Dir, alias)
	}
	if want := [3]bool{false, true, true}; got[1].Tiers != want {
		t.Fatalf("second target tiers=%v, want %v", got[1].Tiers, want)
	}
}

func TestHistoryTargetsKeepUnavailableMountByLexicalPath(t *testing.T) {
	storageRoot := filepath.Join(t.TempDir(), "storage")
	t.Setenv("TC_PERSIST_ROOTS", storageRoot)
	missing := filepath.Join(storageRoot, "usb", "trafficchart")
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	config := "config trafficchart 'global'\n option persist_dir_5m '" + missing + "'\n" +
		" option persist_dir_1h '" + missing + "'\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	got := loadHistoryTargets(configPath, "", "", "", "")
	if len(got) != 1 || got[0].Dir != missing || got[0].Tiers != [3]bool{true, true, false} {
		t.Fatalf("unavailable mount target=%#v, want one lexical target in 5m+1h", got)
	}
}

func TestLoadConfigFastPathDefaultsOnAndHonorsUCIAndEnvironment(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "trafficchart")
	out := t.TempDir()
	unset := func(name string) {
		old, existed := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(name, old)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
	load := func() Config {
		t.Helper()
		t.Setenv("TC_CONF", conf)
		t.Setenv("OUT_DIR", out)
		t.Setenv("LAN_CIDRS", "192.168.1.0/24")
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	unset("FASTPATH")
	if err := os.WriteFile(conf, []byte("config trafficchart 'global'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg := load(); !cfg.FastPath {
		t.Fatal("FASTPATH must default to enabled like the AWK aggregator")
	}

	if err := os.WriteFile(conf, []byte("config trafficchart 'global'\n option fastpath '0'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg := load(); cfg.FastPath {
		t.Fatal("UCI fastpath=0 was ignored")
	}

	t.Setenv("FASTPATH", "1")
	if cfg := load(); !cfg.FastPath {
		t.Fatal("FASTPATH environment override did not enable the cache")
	}
	t.Setenv("FASTPATH", "0")
	if cfg := load(); cfg.FastPath {
		t.Fatal("FASTPATH environment override did not disable the cache")
	}
}

func TestLoadConfigReadsAWKLinkCalibrationOverrides(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("INTERVAL", "4")
	t.Setenv("L2_INIT", "19.5")
	t.Setenv("L2_CANDIDATES", "22 14 18")
	t.Setenv("CAL_WIN", "10")
	t.Setenv("CAL_KEEP", "3")
	t.Setenv("CAL_MIN", "5")
	t.Setenv("CAL_PCTL", "130")
	t.Setenv("CAL_TOL", "0.25")
	t.Setenv("CAL_MAX_PKT", "321")
	t.Setenv("CAL_MIN_PKTS", "123")
	t.Setenv("HM_INIT", "67.5")
	t.Setenv("HM_KEEP", "2")
	t.Setenv("HM_MIN", "5")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LinkCalibrationSet || cfg.L2Init != 19.5 || !equalFloatSlices(cfg.L2Candidates, []float64{14, 18, 22}) ||
		cfg.CalPolls != 3 || cfg.CalKeep != 4 || cfg.CalMin != 4 || cfg.CalPercentile != 100 ||
		cfg.CalTolerance != 0.25 || cfg.CalMaxPacket != 321 || cfg.CalMinPackets != 123 ||
		cfg.HMInit != 67.5 || cfg.HMKeep != 4 || cfg.HMMin != 4 {
		t.Fatalf("AWK calibration overrides not loaded/coerced correctly: %#v", cfg)
	}
}

func TestCalibrationPollCountMatchesAWKRounding(t *testing.T) {
	for _, tc := range []struct {
		window, interval float64
		want             int
	}{
		{30, 4, 8}, // int(7.5 + 0.5)
		{10, 4, 3}, // int(2.5 + 0.5)
		{30, 7, 4}, // int(4.285... + 0.5)
		{1, 4, 2},  // CAL_K has a floor of two
		{0, 4, 2},  // same for a zero-duration window
		{30, 0, 8}, // invalid interval falls back to one second
	} {
		if got := calibrationPollCount(tc.window, int(tc.interval)); got != tc.want {
			t.Errorf("calibrationPollCount(%v,%v)=%d, want %d", tc.window, tc.interval, got, tc.want)
		}
	}
}

func TestLoadConfigPreservesAWKNumericTooltipIdleOverrides(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("TBL_IDLE_LONG", "-9.5tail")
	t.Setenv("TBL_IDLE_SHORT", "-21.5tail")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TooltipIdleLong != -9500*time.Millisecond || cfg.TooltipIdleShort != -21500*time.Millisecond {
		t.Fatalf("tooltip idle overrides = %s/%s, want -9.5s/-21.5s AWK numeric coercion", cfg.TooltipIdleLong, cfg.TooltipIdleShort)
	}
}

func TestLoadConfigPreservesIPv4MappedRouterAddressFamily(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.168.1.0/24")
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("ROUTER_IPS", "::ffff:192.168.1.1")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	mapped := netip.MustParseAddr("::ffff:192.168.1.1")
	if !cfg.RouterIPs[mapped] {
		t.Fatalf("mapped IPv6 router key missing: %#v", cfg.RouterIPs)
	}
	if cfg.RouterIPs[mapped.Unmap()] {
		t.Fatalf("mapped IPv6 router address was collapsed into IPv4: %#v", cfg.RouterIPs)
	}
}

func TestLoadConfigUsesNetworkLANDeviceWhenLANIfacesNotConfigured(t *testing.T) {
	root := t.TempDir()
	trafficConfig := filepath.Join(root, "trafficchart")
	networkConfig := filepath.Join(root, "network")
	if err := os.WriteFile(trafficConfig, []byte("config trafficchart 'global'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(networkConfig, []byte("config interface 'lan'\n option device 'lo'\n option proto 'static'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", trafficConfig)
	t.Setenv("NETWORK_CONF", networkConfig)
	t.Setenv("LAN_IFACES", "")
	t.Setenv("LAN_CIDRS", "")
	t.Setenv("ROUTER_IPS", "")
	t.Setenv("OUT_DIR", filepath.Join(root, "runtime"))
	t.Setenv("DNS_AUTO_RESOLVERS", "0")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() with configured network.interface.lan device: %v", err)
	}
	if !reflect.DeepEqual(cfg.LANIfaces, []string{"lo"}) {
		t.Fatalf("LANIfaces = %#v, want [lo] from /etc/config/network", cfg.LANIfaces)
	}
	want := netip.MustParsePrefix("127.0.0.0/8")
	found := false
	for _, prefix := range cfg.LANPrefixes {
		if prefix == want {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("LANPrefixes = %#v, want loopback prefix %s derived from configured LAN device", cfg.LANPrefixes, want)
	}
}

func TestLoadConfigExplicitLANIfacesOverrideNetworkDiscovery(t *testing.T) {
	root := t.TempDir()
	trafficConfig := filepath.Join(root, "trafficchart")
	networkConfig := filepath.Join(root, "network")
	if err := os.WriteFile(trafficConfig, []byte("config trafficchart 'global'\n option lan_ifaces 'custom-lan0 custom-lan1'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(networkConfig, []byte("config interface 'lan'\n option device 'lo'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", trafficConfig)
	t.Setenv("NETWORK_CONF", networkConfig)
	t.Setenv("LAN_IFACES", "")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("ROUTER_IPS", "")
	t.Setenv("OUT_DIR", filepath.Join(root, "runtime"))
	t.Setenv("DNS_AUTO_RESOLVERS", "0")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.LANIfaces, []string{"custom-lan0", "custom-lan1"}) {
		t.Fatalf("LANIfaces = %#v, want explicit UCI override", cfg.LANIfaces)
	}
}

func TestLoadConfigEnvironmentLANIfacesOverrideNetworkAndUCI(t *testing.T) {
	root := t.TempDir()
	trafficConfig := filepath.Join(root, "trafficchart")
	networkConfig := filepath.Join(root, "network")
	if err := os.WriteFile(trafficConfig, []byte("config trafficchart 'global'\n option lan_ifaces 'uci-lan'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(networkConfig, []byte("config interface 'lan'\n option device 'lo'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", trafficConfig)
	t.Setenv("NETWORK_CONF", networkConfig)
	t.Setenv("LAN_IFACES", "env-lan0,env-lan1")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("ROUTER_IPS", "")
	t.Setenv("OUT_DIR", filepath.Join(root, "runtime"))
	t.Setenv("DNS_AUTO_RESOLVERS", "0")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.LANIfaces, []string{"env-lan0", "env-lan1"}) {
		t.Fatalf("LANIfaces = %#v, want explicit environment override", cfg.LANIfaces)
	}
}

func TestLoadConfigManualLANCIDRsOverrideDiscoveredInterfacePrefixes(t *testing.T) {
	root := t.TempDir()
	trafficConfig := filepath.Join(root, "trafficchart")
	networkConfig := filepath.Join(root, "network")
	if err := os.WriteFile(trafficConfig, []byte("config trafficchart 'global'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(networkConfig, []byte("config interface 'lan'\n option device 'lo'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", trafficConfig)
	t.Setenv("NETWORK_CONF", networkConfig)
	t.Setenv("LAN_IFACES", "")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("ROUTER_IPS", "")
	t.Setenv("OUT_DIR", filepath.Join(root, "runtime"))
	t.Setenv("DNS_AUTO_RESOLVERS", "0")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	if !reflect.DeepEqual(cfg.LANPrefixes, want) {
		t.Fatalf("LANPrefixes = %#v, want manual LAN_CIDRS override only %#v", cfg.LANPrefixes, want)
	}
}

func TestFirstDNSMasqLeaseFileSkipsNamedSectionsForAnonymousUCISelector(t *testing.T) {
	sections := parseUCIConfigSections(`config dnsmasq 'custom_named'
 option leasefile '/tmp/named-dnsmasq.leases'
config dnsmasq
 option leasefile '/tmp/first-anonymous-dnsmasq.leases'
config dnsmasq
 option leasefile '/tmp/second-anonymous-dnsmasq.leases'
`)
	if got, want := firstDNSMasqLeaseFile(sections), "/tmp/first-anonymous-dnsmasq.leases"; got != want {
		t.Fatalf("dhcp.@dnsmasq[0].leasefile = %q, want %q", got, want)
	}
}

func TestLoadConfigUsesAnonymousNetworkLANDeviceReference(t *testing.T) {
	root := t.TempDir()
	trafficConfig := filepath.Join(root, "trafficchart")
	networkConfig := filepath.Join(root, "network")
	if err := os.WriteFile(trafficConfig, []byte("config trafficchart 'global'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	network := `config device 'named_before'
 option name 'eth0'
config device
 option name 'lo'
config interface 'lan'
 option proto 'static'
 option device '@device[0]'
`
	if err := os.WriteFile(networkConfig, []byte(network), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", trafficConfig)
	t.Setenv("NETWORK_CONF", networkConfig)
	t.Setenv("LAN_IFACES", "")
	t.Setenv("LAN_CIDRS", "")
	t.Setenv("ROUTER_IPS", "")
	t.Setenv("OUT_DIR", filepath.Join(root, "runtime"))
	t.Setenv("DNS_AUTO_RESOLVERS", "0")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() with anonymous @device[0] LAN: %v", err)
	}
	if !reflect.DeepEqual(cfg.LANIfaces, []string{"lo"}) {
		t.Fatalf("LANIfaces = %#v, want [lo] from anonymous network device reference", cfg.LANIfaces)
	}
	want := netip.MustParsePrefix("127.0.0.0/8")
	for _, prefix := range cfg.LANPrefixes {
		if prefix == want {
			return
		}
	}
	t.Fatalf("LANPrefixes = %#v, want %s from the anonymous LAN device", cfg.LANPrefixes, want)
}
