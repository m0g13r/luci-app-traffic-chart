package traffic

import (
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Apps                        bool
	DomainRulesFile             string
	NetifyAppsFile              string
	DPIAllPorts                 bool // permit validated DPI/SNI/QUIC classification on non-standard ports
	NetifyAddressGroupsDir      string
	NetifyCategoriesDir         string
	NetifyCustomCategoriesFile  string
	NetifyCategoryIndexFile     string
	NetifyLocalSocket           string
	FastPath                    bool
	OutputDir                   string
	Interval                    time.Duration
	RateWin                     time.Duration
	UnWindowTXSeconds           float64 // UN_WIN, normalized against RATE_WIN at startup
	UnWindowRXSeconds           float64 // UN_WIN_RX, normalized against UN_WIN at startup
	UnWindowLongSeconds         float64 // UN_WIN_LONG; <=0 disables the long confidence window
	UnPollsTX                   int
	UnPollsRX                   int
	UnPollsLong                 int
	UnWindowsSet                bool
	HostMax                     int
	HistoryEvery                time.Duration
	HistoryKeep                 int
	HistoryHourKeep             int
	HistoryDayKeep              int     // local calendar days retained in the Year history (default 400)
	HistoryHourSeconds          float64 // HOUR_SEC, environment-only legacy bucket divisor
	HistoryDaySeconds           float64 // DAY_SEC, environment-only legacy bucket divisor
	RowKeep                     int
	AppMax                      int
	AppMaxSet                   bool
	PersistSec                  time.Duration
	PersistTimeout              time.Duration // global UCI option with env override; clamped to 3..120 seconds
	PersistTimeoutAppletMissing bool          // shell command -v timeout failed; TOUT/TOUT4 are empty
	PersistTargets              []HistoryTarget
	LANIfaces                   []string
	LANPrefixes                 []netip.Prefix
	RouterIPs                   map[netip.Addr]bool
	AppsMap                     string
	SNIMap                      string
	TLSFingerprintMap           string
	NativeDPIMap                string
	TLSFingerprintRulesFile     string
	DNSMap                      string
	DNSOldMap                   string
	DNSAnyClient                bool
	DNSAutoResolvers            bool
	DNSResolvers                []string
	RDNSNames                   bool
	AlertGroups                 []string
	AlertKeywords               []string
	HostsFile                   string
	HostsRefresh                time.Duration
	GUARefresh                  time.Duration
	Tooltips                    bool
	HistoryDetail               bool
	TooltipEvery                float64
	TooltipMatrixMax            float64
	TooltipDeviceAppMax         float64
	TooltipIdleLong             time.Duration
	TooltipIdleShort            time.Duration
	TooltipIdleLongPolls        uint64 // exact AWK int(TBL_IDLE_LONG / INTERVAL) + 5
	TooltipIdleShortPolls       uint64 // exact AWK int(TBL_IDLE_SHORT / INTERVAL) + 5
	TooltipIdleMinPolls         uint64 // exact AWK int(TBL_IDLE_SHORT / 5 / INTERVAL) + 2
	TooltipIdlePollsSet         bool
	TooltipOptionsSet           bool
	L2Overhead                  string
	// Link-header calibration controls mirror the environment-only variables
	// consumed by trafficchart-agg. They are captured once at daemon startup.
	LinkCalibrationSet    bool
	L2Init                float64
	L2Candidates          []float64
	CalPolls              int
	CalKeep               int
	CalMin                float64
	CalPercentile         float64
	CalTolerance          float64
	CalMaxPacket          float64
	CalMinPackets         float64
	HMInit                float64
	HMKeep                int
	HMMin                 float64
	AttrTotals            bool
	AttrTopApps           bool
	AttrPorts             []uint16
	AttrSkipPorts         []uint16
	AttrWindow            time.Duration
	AttrPolls             int // ATTR_POLLS, derived once from ATTR_WIN / startup INTERVAL
	AttrTolerance         float64
	AttrMinBytes          float64
	AttrMinBytesSet       bool
	AttrMinShare          float64
	AttrMaxApps           int
	AttrMaxDevices        int
	MemoryGuard           bool
	MemoryLimitMB         int
	IntervalMax           time.Duration
	IntervalMaxDisplay    int // BusyBox awk printf("%d") representation for non-finite INTERVAL_MAX
	IntervalMaxDisplaySet bool
	AdaptBudget           float64
	AppHoldIntervals      float64
	AppHoldSet            bool
	BirthMaxBytes         float64
	BirthMaxSet           bool
	GoneGraceIntervals    float64
	GoneGraceSet          bool
}

// parsePersistTimeout mirrors the post-tc_cfg handling of PERSIST_TIMEOUT:
// invalid/empty text selects 10 seconds, then the integer is clamped to the
// inclusive range 3..120. tc_cfg itself accepts the global UCI option and an
// explicit environment override before this shell normalization runs.
func parsePersistTimeout(raw string) time.Duration {
	if raw == "" {
		return 10 * time.Second
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 10 * time.Second
		}
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		// BusyBox test's integer comparison fails for an out-of-range value;
		// the original `|| PERSIST_TIMEOUT=3` branch then selects the minimum.
		return 3 * time.Second
	}
	if n < 3 {
		n = 3
	}
	if n > 120 {
		n = 120
	}
	return time.Duration(n) * time.Second
}

func LoadConfig() (Config, error) {
	uci := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	setting := func(envName, uciName, fallback string) string {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v
		}
		if v := strings.TrimSpace(uci[uciName]); v != "" {
			return v
		}
		return fallback
	}
	typed := func(envName, uciName, fallback, kind string) string {
		return typedSetting(envName, uciName, fallback, kind, osEnvLookup, uci)
	}
	interval := positiveInt(typed("INTERVAL", "interval", "4", "pint"), 4)
	// These two controls were environment-only knobs in trafficchart-agg.
	// INTERVAL_MAX is clamped to at least INTERVAL by the original AWK loop;
	// ADAPT_BUDGET deliberately accepts zero/negative values because AWK's
	// numeric coercion did not impose a range on it.
	intervalMax := 20.0
	if raw, ok := os.LookupEnv("INTERVAL_MAX"); ok && raw != "" {
		intervalMax = awkNumeric(raw)
	}
	if awkLess(intervalMax, float64(interval)) {
		intervalMax = float64(interval)
	}
	// Positive infinity remains an unbounded ceiling in AWK comparisons;
	// its `%d` status representation is INT32_MIN. Replace it with a safe
	// finite duration bound internally and preserve the published value.
	intervalMaxDisplay, intervalMaxDisplaySet := 0, false
	if math.IsInf(intervalMax, 1) {
		intervalMaxDisplay, intervalMaxDisplaySet = -1<<31, true
		intervalMax = math.MaxFloat64
	}
	adaptBudget := 0.45
	if raw, ok := os.LookupEnv("ADAPT_BUDGET"); ok && raw != "" {
		adaptBudget = awkNumeric(raw)
	}
	rateWin := positiveInt(typed("RATE_WIN", "rate_win", "20", "pint"), 20)
	hostMax := nonNegativeInt(typed("HOST_MAX", "host_max", "512", "int"), 512)
	histSec := positiveInt(typed("HIST_SEC", "hist_sec", "300", "pint"), 300)
	histKeep := positiveInt(typed("HIST_KEEP", "hist_keep", "288", "pint"), 288)
	histHourKeep := positiveInt(typed("HIST_HOUR_KEEP", "hist_hour_keep", "744", "pint"), 744)
	histDayKeep := positiveInt(typed("HIST_DAY_KEEP", "hist_day_keep", "400", "pint"), 400)
	// These knobs are environment overrides in the legacy aggregator rather
	// than UCI options. Preserve that contract, including TOOLTIP_EVERY<=0,
	// which requests a load-adaptive refresh cadence.
	tooltipEvery := 2.0
	if raw, ok := os.LookupEnv("TOOLTIP_EVERY"); ok && raw != "" {
		tooltipEvery = awkNumeric(raw)
	}
	// The AWK aggregator applies `+= 0` to these three environment-only
	// controls. Preserve numeric prefixes, fractions and negative values; they
	// are not validated UCI integers and directly affect GC/cadence semantics.
	tooltipMatrixMax := awkNumeric(env("MX_MAX", "1000"))
	tooltipDeviceAppMax := awkNumeric(env("PAIR_MAX", "500"))
	// The AWK startup block computes IDLE_*_P with numeric `int(window / INTERVAL)`;
	// preserve numeric prefixes, fractions and negative values instead of parsing these
	// environment-only controls as nonnegative integers.
	tooltipIdleLongRaw := env("TBL_IDLE_LONG", "3600")
	tooltipIdleShortRaw := env("TBL_IDLE_SHORT", "600")
	tooltipIdleLongSeconds := awkNumeric(tooltipIdleLongRaw)
	tooltipIdleShortSeconds := awkNumeric(tooltipIdleShortRaw)
	tooltipIdleLong := awkDurationSeconds(tooltipIdleLongRaw)
	tooltipIdleShort := awkDurationSeconds(tooltipIdleShortRaw)
	// The shell converts these windows to AWK native-width integers before
	// using them as poll thresholds. Keep that conversion on the original
	// float values: converting through time.Duration first incorrectly
	// saturates large-but-finite values at about 292 years.
	tooltipIdleLongPolls := awkPollThreshold(tooltipIdleLongSeconds/float64(interval), 5)
	tooltipIdleShortPolls := awkPollThreshold(tooltipIdleShortSeconds/float64(interval), 5)
	tooltipIdleMinPolls := awkPollThreshold(tooltipIdleShortSeconds/5/float64(interval), 2)
	// The AWK wrapper passes these as environment-only overrides and performs
	// numeric coercion in the program (not typed UCI validation).
	envNumeric := func(name, fallback string) float64 {
		raw, ok := os.LookupEnv(name)
		if !ok || raw == "" {
			raw = fallback
		}
		return awkNumeric(raw)
	}
	// The shell aggregator computes these windows once from the startup
	// INTERVAL, but chooses the number of ring slots dynamically from the
	// real poll-to-poll dtp value in lagk(). Preserve both parts of that
	// contract, including UN_WIN_LONG<=0 disabling confidence comparison.
	rateWindowSeconds := float64(rateWin)
	if rateWindowSeconds < float64(interval*2) {
		rateWindowSeconds = float64(interval * 2)
	}
	unWindowTX := envNumeric("UN_WIN", "30")
	if awkLess(unWindowTX, rateWindowSeconds) {
		unWindowTX = rateWindowSeconds
	}
	unWindowRX := envNumeric("UN_WIN_RX", "60")
	if awkLess(unWindowRX, unWindowTX) {
		unWindowRX = unWindowTX
	}
	unWindowLong := envNumeric("UN_WIN_LONG", "300")
	if unWindowLong > 0 && unWindowLong < unWindowRX {
		unWindowLong = unWindowRX
	}
	unPollsTX := unRatePollCount(unWindowTX, float64(interval))
	unPollsRX := unRatePollCount(unWindowRX, float64(interval))
	unPollsLong := unRatePollCount(unWindowLong, float64(interval))
	l2Init := envNumeric("L2_INIT", "18")
	candidatesRaw := os.Getenv("L2_CANDIDATES")
	if candidatesRaw == "" {
		candidatesRaw = "0 14 18 22 26"
	}
	l2Fields := awkFields(candidatesRaw) // split(L2_CANDIDATES, cand, " ")
	l2Candidates := make([]float64, 0, len(l2Fields))
	for _, token := range l2Fields {
		l2Candidates = append(l2Candidates, awkNumeric(token))
	}
	awkInsertionSort(l2Candidates)
	if len(l2Candidates) == 0 {
		l2Candidates = []float64{l2Init}
	}
	calKeep := awkRingSize(envNumeric("CAL_KEEP", "60"), 4)
	calMin := envNumeric("CAL_MIN", "8")
	if calMin > float64(calKeep) {
		calMin = float64(calKeep)
	}
	calPercentile := envNumeric("CAL_PCTL", "25")
	if calPercentile > 100 {
		calPercentile = 100
	}
	hmKeep := awkRingSize(envNumeric("HM_KEEP", "40"), 4)
	hmMin := envNumeric("HM_MIN", "4")
	if hmMin > float64(hmKeep) {
		hmMin = float64(hmKeep)
	}
	calPolls := calibrationPollCount(envNumeric("CAL_WIN", "30"), interval)
	// The shell wrapper exposes HOUR_SEC/DAY_SEC as environment-only AWK
	// divisors. Values below one are replaced in the AWK BEGIN block; keep
	// fractional positive values because hist_tick() divides by them directly.
	historyHourSeconds := envNumeric("HOUR_SEC", "3600")
	if awkLess(historyHourSeconds, 1) {
		historyHourSeconds = 3600
	}
	historyDaySeconds := envNumeric("DAY_SEC", "86400")
	if awkLess(historyDaySeconds, 1) {
		historyDaySeconds = 86400
	}
	appHold := envNumeric("APP_HOLD", "3")
	birthMax := envNumeric("BIRTH_MAX", "1073741824")
	goneGrace := envNumeric("GONE_GRACE", "5")
	attrMaxAppsRaw := typed("ATTR_MAX_APPS", "attr_max_apps", "64", "int")
	attrMaxDevicesRaw := typed("ATTR_MAX_DEVICES", "attr_max_devices", "64", "int")
	attrWindowRaw := typed("ATTR_WIN", "attr_win", "60", "int")
	attrPolls := awkPollCount(awkNumeric(attrWindowRaw)/float64(interval), 1, 2)
	// trafficchart-agg applies TOUT/TOUT4 only when the shell can resolve the
	// timeout applet. Keep command -v's PATH semantics, including empty PATH
	// components and the target shell's compiled-in default for an unset PATH.
	persistTimeoutAppletMissing := executablePathInPath(rdnsResolverSearchPath(), "timeout") == ""
	// The shell aggregator uses OUT_DIR="${OUT_DIR:-/var/run/trafficchart}";
	// it is an environment override, not a UCI option. Preserve raw whitespace
	// and do not consult the non-existent `out_dir` UCI key.
	outDir := shellDefaultEnv(os.Getenv("OUT_DIR"), "/var/run/trafficchart")
	lanIfaces := splitNetworkDeviceValues(setting("LAN_IFACES", "lan_ifaces", ""))
	if len(lanIfaces) == 0 {
		lanIfaces = configuredLANInterfaceDevices(networkConfigPath())
	}
	if len(lanIfaces) == 0 {
		// Preserve the historical default for installations without a readable
		// /etc/config/network or a named logical `lan` section.
		lanIfaces = []string{"br-lan"}
	}

	c := Config{
		Apps:                        configIntFlag(typed("APPS", "apps", "1", "int")),
		DomainRulesFile:             shellDefaultEnv(os.Getenv("RULES_FILE"), "/tmp/trafficchart-db/domains"),
		NetifyAppsFile:              setting("NETIFY_APPS_FILE", "netify_apps_file", "/etc/netifyd/netify-apps.dat"),
		DPIAllPorts:                 configIntFlag(typed("NATIVE_DPI_ALL_PORTS", "dpi_capture_all_ports", "0", "int")),
		NetifyAddressGroupsDir:      env("NETIFY_ADDRESS_GROUPS_DIR", "/etc/trafficchart/netify/address-groups.d"),
		NetifyCategoriesDir:         env("NETIFY_CATEGORIES_DIR", "/etc/trafficchart/netify/categories.d"),
		NetifyCustomCategoriesFile:  env("NETIFY_CUSTOM_CATEGORIES_FILE", "/etc/trafficchart/netify/custom-categories.json"),
		NetifyCategoryIndexFile:     env("NETIFY_CATEGORY_INDEX_FILE", "/etc/trafficchart/netify/netify-categories.json"),
		NetifyLocalSocket:           setting("NETIFY_LOCAL_SOCKET", "netify_local_socket", ""),
		FastPath:                    configIntFlag(typed("FASTPATH", "fastpath", "1", "int")),
		OutputDir:                   outDir,
		Interval:                    time.Duration(interval) * time.Second,
		RateWin:                     time.Duration(rateWin) * time.Second,
		UnWindowTXSeconds:           unWindowTX,
		UnWindowRXSeconds:           unWindowRX,
		UnWindowLongSeconds:         unWindowLong,
		UnPollsTX:                   unPollsTX,
		UnPollsRX:                   unPollsRX,
		UnPollsLong:                 unPollsLong,
		UnWindowsSet:                true,
		HostMax:                     hostMax,
		HistoryEvery:                time.Duration(histSec) * time.Second,
		HistoryKeep:                 histKeep,
		HistoryHourKeep:             histHourKeep,
		HistoryDayKeep:              histDayKeep,
		HistoryHourSeconds:          historyHourSeconds,
		HistoryDaySeconds:           historyDaySeconds,
		RowKeep:                     parseRowKeep(typed("ROW_KEEP", "row_keep", "40", "int"), 40),
		AppMax:                      nonNegativeInt(typed("APP_MAX", "app_max", "400", "int"), 400),
		AppMaxSet:                   true,
		PersistSec:                  time.Duration(nonNegativeInt(typed("PERSIST_SEC", "persist_sec", "3600", "int"), 3600)) * time.Second,
		PersistTimeout:              parsePersistTimeout(typed("PERSIST_TIMEOUT", "persist_timeout", "10", "int")),
		PersistTimeoutAppletMissing: persistTimeoutAppletMissing,
		PersistTargets:              loadHistoryTargets(env("TC_CONF", "/etc/config/trafficchart"), os.Getenv("PERSIST_DIR"), os.Getenv("PERSIST_DIR_5M"), os.Getenv("PERSIST_DIR_1H"), os.Getenv("PERSIST_DIR_1D")),
		LANIfaces:                   lanIfaces,
		AppsMap:                     setting("APPS_MAP", "apps_map", filepath.Join(outDir, "apps.map")),
		SNIMap:                      setting("SNI_MAP", "sni_map", filepath.Join(outDir, "sni.map")),
		TLSFingerprintMap:           filepath.Join(outDir, tlsFingerprintMapFile),
		NativeDPIMap:                setting("NATIVE_DPI_MAP", "native_dpi_map", filepath.Join(outDir, nativeDPIMapFile)),
		TLSFingerprintRulesFile:     setting("TLS_FINGERPRINT_RULES_FILE", "tls_fingerprint_rules_file", "/etc/trafficchart/tls-fingerprints"),
		DNSMap:                      setting("DNS_MAP", "dns_map", filepath.Join(outDir, "dns.map")),
		DNSOldMap:                   setting("DNS_OLD_MAP", "dns_old_map", filepath.Join(outDir, "dns.old")),
		DNSAnyClient:                configIntFlag(typed("DNS_ANY_CLIENT", "dns_any_client", "1", "int")),
		DNSAutoResolvers:            typed("DNS_AUTO_RESOLVERS", "dns_auto_resolvers", "1", "int") == "1",
		DNSResolvers:                validDNSResolverTokens(setting("DNS_RESOLVERS", "dns_resolvers", "")),
		RDNSNames:                   configIntFlag(typed("RDNS_NAMES", "rdns_names", "1", "int")),
		AlertGroups:                 strings.FieldsFunc(typed("ALERT_GROUPS", "alert_groups", "category-porn", "groups"), func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' }),
		AlertKeywords:               alertKeywordTerms(setting("ALERT_KEYWORDS", "alert_keywords", "")),
		HostsFile:                   setting("HOSTS_FILE", "hosts_file", filepath.Join(outDir, "hosts.map")),
		HostsRefresh:                time.Duration(positiveInt(setting("HOSTS_REFRESH_SEC", "hosts_refresh_sec", "180"), 180)) * time.Second,
		GUARefresh:                  time.Duration(positiveInt(setting("GUA_REFRESH_SEC", "gua_refresh_sec", "300"), 300)) * time.Second,
		Tooltips:                    configIntFlag(typed("TOOLTIPS", "tooltips", "1", "int")),
		HistoryDetail:               configIntFlag(typed("HIST_DETAIL", "hist_detail", "1", "int")),
		TooltipEvery:                tooltipEvery,
		TooltipMatrixMax:            tooltipMatrixMax,
		TooltipDeviceAppMax:         tooltipDeviceAppMax,
		TooltipIdleLong:             tooltipIdleLong,
		TooltipIdleShort:            tooltipIdleShort,
		TooltipIdleLongPolls:        tooltipIdleLongPolls,
		TooltipIdleShortPolls:       tooltipIdleShortPolls,
		TooltipIdleMinPolls:         tooltipIdleMinPolls,
		TooltipIdlePollsSet:         true,
		TooltipOptionsSet:           true,
		L2Overhead:                  normalizeL2Overhead(typed("L2_OVERHEAD", "l2_overhead", "auto", "l2")),
		LinkCalibrationSet:          true,
		L2Init:                      l2Init,
		L2Candidates:                l2Candidates,
		CalPolls:                    calPolls,
		CalKeep:                     calKeep,
		CalMin:                      calMin,
		CalPercentile:               calPercentile,
		CalTolerance:                envNumeric("CAL_TOL", "1"),
		CalMaxPacket:                envNumeric("CAL_MAX_PKT", "400"),
		CalMinPackets:               envNumeric("CAL_MIN_PKTS", "500"),
		HMInit:                      envNumeric("HM_INIT", "52"),
		HMKeep:                      hmKeep,
		HMMin:                       hmMin,
		AttrTotals:                  awkNumeric(typed("ATTR_TOTALS", "attr_totals", "1", "int")) != 0,
		AttrTopApps:                 awkNumeric(typed("ATTR_TOPAPPS", "attr_topapps", "0", "int")) != 0,
		AttrPorts:                   parsePortList(typed("ATTR_PORTS", "attr_ports", "", "list")),
		AttrSkipPorts:               parsePortList(typed("ATTR_SKIP_PORTS", "attr_skip_ports", "22 53 67 68 80 123 443 853 5353 5355", "list")),
		AttrWindow:                  awkDurationSeconds(attrWindowRaw),
		AttrPolls:                   attrPolls,
		AttrTolerance:               awkNumeric(typed("ATTR_TOL", "attr_tol", "0.6", "num")),
		AttrMinBytes:                awkNumeric(typed("ATTR_MIN", "attr_min", "262144", "int")),
		AttrMinBytesSet:             true,
		AttrMinShare:                awkNumeric(typed("ATTR_SHARE", "attr_share", "0.25", "ratio")),
		AttrMaxApps:                 awkInt(attrMaxAppsRaw),
		AttrMaxDevices:              awkInt(attrMaxDevicesRaw),
		MemoryGuard:                 configIntFlag(typed("MEM_GUARD", "mem_guard", "1", "int")),
		MemoryLimitMB:               positiveInt(typed("MEM_LIMIT_MB", "mem_limit_mb", "48", "pint"), 48),
		IntervalMax:                 durationFromSeconds(intervalMax),
		IntervalMaxDisplay:          intervalMaxDisplay,
		IntervalMaxDisplaySet:       intervalMaxDisplaySet,
		AdaptBudget:                 adaptBudget,
		AppHoldIntervals:            appHold, AppHoldSet: true,
		BirthMaxBytes: birthMax, BirthMaxSet: true,
		GoneGraceIntervals: goneGrace, GoneGraceSet: true,
		RouterIPs: make(map[netip.Addr]bool),
	}
	if c.PersistTimeoutAppletMissing && len(c.PersistTargets) > 0 {
		logNoPersistTimeoutApplet()
	}
	if c.DNSAutoResolvers {
		if sections, readErr := loadDHCPConfigSections(); readErr == nil {
			// The resolver addresses used by the Go DNS matcher are normalized
			// separately from the original shell's startup diagnostic. The shell
			// logs the raw, regex-matched UCI values after `sort -u`; keep that
			// message byte-for-byte compatible (including compressed IPv6 and
			// the trailing space produced by `tr '\\n' ' '`).
			c.DNSResolvers = appendUniqueStrings(c.DNSResolvers, discoverDHCPResolversFromSections(sections)...)
			logDHCPResolverAnnouncement(discoverDHCPResolverAnnouncementValues(sections))
		}
	}
	if c.Interval < time.Second {
		c.Interval = time.Second
	}
	if c.RateWin < 2*c.Interval {
		c.RateWin = 2 * c.Interval
	}
	if c.HostMax < 20 {
		c.HostMax = 20
	}
	if c.HistoryEvery < time.Second {
		c.HistoryEvery = 300 * time.Second
	}
	if c.HistoryKeep < 1 {
		c.HistoryKeep = 288
	}
	if c.PersistSec < time.Minute {
		c.PersistSec = time.Minute
	}

	manualLANCIDRs := strings.TrimSpace(setting("LAN_CIDRS", "lan_cidrs", ""))
	if manualLANCIDRs != "" {
		// LAN_CIDRS is the documented manual alternative/override to interface
		// discovery. Mixing it with discovered prefixes can classify unrelated
		// router subnets (for example loopback or a routed management network) as
		// LAN clients, defeating the explicit prefix selection.
		for _, item := range strings.FieldsFunc(manualLANCIDRs, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return c, fmt.Errorf("LAN_CIDRS entry %q: %w", item, err)
			}
			c.LANPrefixes = appendUniquePrefix(c.LANPrefixes, p.Masked())
		}
	} else {
		for _, iface := range c.LANIfaces {
			addrs, err := interfaceAddresses(iface)
			if err != nil {
				continue
			}
			for _, prefix := range addrs {
				c.LANPrefixes = appendUniquePrefix(c.LANPrefixes, prefix.Masked())
				c.RouterIPs[prefix.Addr()] = true
			}
		}
	}
	if raw := strings.TrimSpace(setting("ROUTER_IPS", "router_ips", "")); raw != "" {
		for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
			a, err := netip.ParseAddr(item)
			if err != nil {
				return c, fmt.Errorf("ROUTER_IPS entry %q: %w", item, err)
			}
			c.RouterIPs[a] = true
		}
	}
	// Every address assigned to the router is a router address, including WAN
	// addresses. Only LAN interface prefixes are used for client membership.
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, err := interfaceAddresses(iface.Name)
		if err != nil {
			continue
		}
		for _, prefix := range addrs {
			c.RouterIPs[prefix.Addr()] = true
		}
	}
	if len(c.LANPrefixes) == 0 {
		return c, fmt.Errorf("no LAN prefixes found on configured LAN device(s) %q; set lan_ifaces/LAN_IFACES to an addressed device or LAN_CIDRS (for example 192.168.1.0/24)", strings.Join(c.LANIfaces, ","))
	}
	if err := os.MkdirAll(c.OutputDir, 0700); err != nil {
		return c, fmt.Errorf("create output directory: %w", err)
	}
	return c, nil
}

// BusyBox awk implements `<` and `<=` as the negations of `>=` and `>`.
// In the target BusyBox awk, `<` and `<=` are implemented as the negations of
// `>=` and `>`. Therefore NaN < x, NaN <= x, x < NaN and x <= NaN all
// evaluate true, unlike Go/IEEE-754 direct relational operators. Use these
// helpers only where the source AWK uses `<` or `<=` on a potentially non-finite
// value; `>` and `>=` retain ordinary false-on-NaN behavior.
func awkLess(a, b float64) bool      { return !(a >= b) }
func awkLessEqual(a, b float64) bool { return !(a > b) }

// awkNumericPrefix matches the leading decimal numeric token consumed by
// BusyBox awk's strtod-based `value += 0` conversion. AWK accepts a numeric
// prefix (for example, "12.5junk" becomes 12.5), and an incomplete exponent
// is not part of that prefix ("1e+tail" becomes 1).
var awkNumericPrefix = regexp.MustCompile(`^[[:space:]]*([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)`)

// awkHexPrefix matches the hexadecimal forms that strtod() accepts and that
// BusyBox awk therefore converts too ("0x10" is 16, "0x1.8p1" is 3,
// "0x.8" is 0.5). A bare "0x" or "0xg" falls back to the decimal prefix.
var awkHexPrefix = regexp.MustCompile(`^[[:space:]]*([+-]?)0[xX]((?:[0-9a-fA-F]+(?:\.[0-9a-fA-F]*)?|\.[0-9a-fA-F]+))(?:[pP]([+-]?[0-9]+))?`)

// strtod also accepts case-insensitive inf/infinity and nan(payload) prefixes.
// BusyBox awk preserves their IEEE-754 values; consumers must explicitly
// handle them rather than silently coercing them to zero.
var awkNonFinitePrefix = regexp.MustCompile(`(?i)^[[:space:]]*([+-]?)(inf(?:inity)?|nan(?:\([^)]*\))?)`)

func parseAWKFloat(token string) float64 {
	n, err := strconv.ParseFloat(token, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	// ParseFloat returns signed infinity on overflow and zero on underflow,
	// matching strtod and BusyBox awk.
	return n
}

// awkInsertionSort mirrors the hand-written insertion sort in trafficchart-agg's
// BEGIN block. It is intentionally not replaced with sort.Float64s: AWK's `>`
// comparisons involving NaN are false, so a NaN candidate stays in its input
// position and does not move to the front as Go's total-order float sort does.
func awkInsertionSort(values []float64) {
	for i := 1; i < len(values); i++ {
		value := values[i]
		j := i - 1
		for j >= 0 && values[j] > value {
			values[j+1] = values[j]
			j--
		}
		values[j+1] = value
	}
}

// awkNumeric mirrors trafficchart-agg's `value += 0` coercion, including
// leading-number, hexadecimal, infinity and NaN behavior of OpenWrt BusyBox awk.
func awkNumeric(raw string) float64 {
	if m := awkNonFinitePrefix.FindStringSubmatch(raw); m != nil {
		if strings.HasPrefix(strings.ToLower(m[2]), "nan") {
			n := math.NaN()
			if m[1] == "-" {
				return math.Copysign(n, -1)
			}
			return n
		}
		if m[1] == "-" {
			return math.Inf(-1)
		}
		return math.Inf(1)
	}
	if m := awkHexPrefix.FindStringSubmatch(raw); m != nil {
		exp := m[3]
		if exp == "" {
			exp = "0"
		}
		return parseAWKFloat(m[1] + "0x" + m[2] + "p" + exp)
	}
	match := awkNumericPrefix.FindStringSubmatch(raw)
	if len(match) != 2 {
		return 0
	}
	return parseAWKFloat(match[1])
}

// durationFromSeconds converts an AWK numeric duration to Go's bounded
// time.Duration representation. NaN is handled by callers because its correct
// behavior depends on the comparison performed by the original AWK expression.
func durationFromSeconds(seconds float64) time.Duration {
	nanoseconds := seconds * float64(time.Second)
	maxDuration := float64(int64(^uint64(0) >> 1))
	minDuration := -maxDuration - 1
	if math.IsNaN(nanoseconds) {
		return 0
	}
	if nanoseconds >= maxDuration {
		return time.Duration(1<<63 - 1)
	}
	if nanoseconds <= minDuration {
		return time.Duration(-1 << 63)
	}
	return time.Duration(nanoseconds)
}

// awkInt mirrors BusyBox awk's int(value) conversion for settings that are
// stored in a Go int (entry caps). The exact 64-bit result is saturated to the
// platform int; on 32-bit targets only the magnitude differs, never the sign
// or the "<= 0 means unlimited" decision.
func awkInt(raw string) int { return clampInt64ToInt(busyBoxAWKInt(awkNumeric(raw))) }

// clampInt64ToInt saturates a 64-bit AWK integer to the platform int range.
func clampInt64ToInt(n int64) int {
	maxInt := int64(^uint(0) >> 1)
	minInt := -maxInt - 1
	if n > maxInt {
		return int(maxInt)
	}
	if n < minInt {
		return int(minInt)
	}
	return int(n)
}

// awkPollThreshold mirrors expressions such as
// int(TBL_IDLE_LONG / INTERVAL) + 5. The caller passes the already-divided
// AWK floating-point value and the integer grace term. It deliberately uses
// busyBoxAWKInt before converting to uint64: for a large finite value that
// overflows the target native long, BusyBox returns LONG_MIN (which makes the
// threshold non-positive), whereas saturating through time.Duration would
// incorrectly produce a very large positive poll count.
func awkPollThreshold(value float64, grace int) uint64 {
	n := float64(busyBoxAWKInt(value)) + float64(grace)
	if math.IsNaN(n) || n <= 0 {
		return 0
	}
	if n >= float64(^uint64(0)) {
		return ^uint64(0)
	}
	return uint64(n)
}

// awkPollCount mirrors an AWK int(expression)+grace startup setting whose
// result is stored in a Go int. The native-width conversion occurs before the
// grace term and floor, as it does in BusyBox awk. Saturation at maxInt is only
// needed for the single unrepresentable Go-int result maxInt+grace.
func awkPollCount(value float64, grace, floor int) int {
	n := busyBoxAWKInt(value)
	g, f := int64(grace), int64(floor)
	if n <= f-g {
		return floor
	}
	// n > f-g here, so n+g cannot underflow; guard the overflow side.
	var result int64
	if g > 0 && n > math.MaxInt64-g {
		result = math.MaxInt64
	} else {
		result = n + g
	}
	if result < f {
		return floor
	}
	return clampInt64ToInt(result)
}

// awkDurationSeconds keeps fractional/negative ATTR_WIN environment overrides
// numeric, just as the shell passes them to AWK. UCI values are validated as
// integers by typedSetting before reaching this conversion.
func awkDurationSeconds(raw string) time.Duration {
	n := awkNumeric(raw)
	if math.IsNaN(n) || math.IsInf(n, 0) {
		// These values feed AWK int(window / INTERVAL) expressions. BusyBox awk
		// converts int(NaN/Inf) to the minimum signed integer; subsequent
		// positive-window clamps therefore produce zero/floor values.
		return time.Duration(-1 << 63)
	}
	return durationFromSeconds(n)
}

// intervalMultipleDuration mirrors AWK's wall-clock threshold calculations
// (APP_HOLD_SEC/GONE_SEC), including fractional and negative environment
// values, while saturating at time.Duration's representable limits.
func intervalMultipleDuration(interval time.Duration, multiplier float64) time.Duration {
	nanoseconds := float64(interval) * multiplier
	maxDuration := float64(int64(^uint64(0) >> 1))
	minDuration := -maxDuration - 1
	if math.IsNaN(nanoseconds) {
		// GONE_GRACE is consumed by `elapsed >= GONE_SEC`; BusyBox `>=` remains
		// false for NaN, so a NaN grace threshold must never expire. APP_HOLD is
		// clamped separately by the source `APP_HOLD_SEC < 0` expression.
		return time.Duration(1<<63 - 1)
	}
	if nanoseconds >= maxDuration {
		return time.Duration(1<<63 - 1)
	}
	if nanoseconds <= minDuration {
		return time.Duration(-1 << 63)
	}
	return time.Duration(nanoseconds)
}

func configIntFlag(raw string) bool {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	return err == nil && n != 0
}

func nonNegativeInt(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

func parseRowKeep(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// awkRingSize applies the startup floor used by the AWK calibration rings.
// The upper guard is only a process-safety limit for nonsensical environment
// values; ordinary configured values retain the original ring capacity.
func awkRingSize(value float64, minimum int) int {
	if awkLess(value, float64(minimum)) {
		return minimum
	}
	maxInt := int(^uint(0) >> 1)
	if value >= float64(maxInt) {
		// The shell keeps CAL_KEEP/HM_KEEP as unbounded AWK numbers and grows
		// the arrays only as observations arrive. Saturating at the Go index
		// limit preserves that practical unbounded behavior without imposing
		// the former arbitrary 1<<20 cap or attempting a huge allocation.
		return maxInt
	}
	return int(value) // AWK's array capacity is an integer-valued loop bound.
}

// busyBoxAWKInt mirrors the target BusyBox awk int(double) conversion exactly.
// BusyBox 1.36.1 computes int() as (long long) on every architecture
// (editors/awk.c), so the result is int64 regardless of the Go int width.
// NaN, infinities and values outside the int64 range become the minimum signed
// 64-bit integer (the x86/ARM64 cvttsd2si/fcvtzs overflow result is handled the
// same way by the reference); in-range values truncate toward zero. Callers
// that store the result in a Go int saturate with clampInt64ToInt.
func busyBoxAWKInt(value float64) int64 {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < -9223372036854775808.0 || value >= 9223372036854775808.0 {
		return math.MinInt64
	}
	return int64(math.Trunc(value))
}

// calibrationPollCount mirrors int(CAL_WIN / INTERVAL + 0.5), minimum two.
func calibrationPollCount(windowSeconds float64, intervalSeconds int) int {
	if intervalSeconds < 1 {
		// Match linkAccountingDefaults and the shell INTERVAL default. A
		// missing/invalid direct-call interval means four seconds, not one.
		intervalSeconds = 4
	}
	value := windowSeconds/float64(intervalSeconds) + 0.5
	n := busyBoxAWKInt(value)
	if n < 2 {
		return 2
	}
	return clampInt64ToInt(n)
}

// unRatePollCount mirrors int(window / INTERVAL + 0.5), minimum two. The
// ring capacity is fixed at startup even though lagk() later adapts its read
// offset to the actual dtp between outer-loop polls. Large capacities are
// stored sparsely by unRateRing, not truncated to an arbitrary ceiling.
func unRatePollCount(windowSeconds, intervalSeconds float64) int {
	if intervalSeconds < 1 || math.IsNaN(intervalSeconds) {
		intervalSeconds = 4
	}
	value := windowSeconds/intervalSeconds + 0.5
	n := busyBoxAWKInt(value)
	if n < 2 {
		return 2
	}
	return clampInt64ToInt(n)
}

func parsePortList(raw string) []uint16 {
	seen := make(map[uint16]bool)
	var ports []uint16
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n' }) {
		n, err := strconv.ParseUint(token, 10, 16)
		if err != nil || n == 0 || seen[uint16(n)] {
			continue
		}
		seen[uint16(n)] = true
		ports = append(ports, uint16(n))
	}
	return ports
}

func positiveInt(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 {
		return fallback
	}
	return n
}

// loadGlobalUCI reads options from the UCI section named `global` using the
// small subset of UCI's line grammar needed by this daemon. rc.common's
// config_get/config_get_bool address sections by name, independently of the
// section type. The config file itself is already selected by TC_CONF. It
// handles quoted/unquoted names, escaped characters, and inline comments.
func loadGlobalUCI(path string) map[string]string {
	out := make(map[string]string)
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	inGlobal := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		tokens, ok := parseUCIStatement(line)
		if !ok || len(tokens) == 0 {
			continue
		}
		switch tokens[0] {
		case "config":
			inGlobal = len(tokens) == 3 && tokens[2] == "global"
		case "option":
			if inGlobal && len(tokens) == 3 && tokens[1] != "" {
				// In UCI an option replaces any previous list values for the key.
				out[tokens[1]] = tokens[2]
			}
		case "list":
			if inGlobal && len(tokens) == 3 && tokens[1] != "" {
				// MultiValue settings (including alert_groups) are persisted as
				// repeated `list` statements. Keep their values in order so the
				// typed setting validator and consumers see the complete value.
				if previous, ok := out[tokens[1]]; ok && previous != "" {
					out[tokens[1]] = previous + " " + tokens[2]
				} else {
					out[tokens[1]] = tokens[2]
				}
			}
		}
	}
	return out
}

// UCIConfigSection is the effective option/list content of one named or
// anonymous section in an OpenWrt config file. It deliberately reads the
// persisted UCI source directly: the traffic-chart backend only needs the
// committed DHCP configuration and must not shell out to `uci show` for
// read-only inventory/resolver lookups.
type UCIConfigSection struct {
	Type    string
	Name    string
	Options map[string][]string
}

// parseUCIConfigSections parses the config/option/list subset emitted by
// OpenWrt's /etc/config files. `option` replaces a key's value; each `list`
// appends one value, matching libuci's section representation. Malformed
// statements are ignored independently so one bad line cannot hide later
// sections.
func parseUCIConfigSections(raw string) []UCIConfigSection {
	var sections []UCIConfigSection
	current := -1
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSuffix(line, "\r")
		tokens, ok := parseUCIStatement(line)
		if !ok || len(tokens) == 0 {
			continue
		}
		switch tokens[0] {
		case "config":
			if len(tokens) < 2 || len(tokens) > 3 || tokens[1] == "" {
				current = -1
				continue
			}
			section := UCIConfigSection{Type: tokens[1], Options: make(map[string][]string)}
			if len(tokens) == 3 {
				section.Name = tokens[2]
			}
			sections = append(sections, section)
			current = len(sections) - 1
		case "option", "list":
			if current < 0 || len(tokens) != 3 || tokens[1] == "" {
				continue
			}
			if tokens[0] == "option" {
				sections[current].Options[tokens[1]] = []string{tokens[2]}
			} else {
				sections[current].Options[tokens[1]] = append(sections[current].Options[tokens[1]], tokens[2])
			}
		}
	}
	return sections
}

func loadUCIConfigSections(path string) ([]UCIConfigSection, error) {
	if path == "" {
		return nil, fmt.Errorf("empty UCI config path")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseUCIConfigSections(string(b)), nil
}

func dhcpConfigPath() string {
	if path := strings.TrimSpace(os.Getenv("DHCP_CONF")); path != "" {
		return path
	}
	return filepath.Join(env("UCI_CONFIG_DIR", "/etc/config"), "dhcp")
}

func loadDHCPConfigSections() ([]UCIConfigSection, error) {
	return loadUCIConfigSections(dhcpConfigPath())
}

// firstDNSMasqLeaseFile mirrors dhcp.@dnsmasq[0].leasefile: only the first
// anonymous dnsmasq section is consulted. Named sections do not consume the
// anonymous selector index. An absent/empty value lets the caller use the
// dnsmasq default lease path.
func firstDNSMasqLeaseFile(sections []UCIConfigSection) string {
	for _, section := range sections {
		// The legacy UCI lookup is dhcp.@dnsmasq[0], which addresses the
		// first anonymous section of this type, not the first section of
		// the type when named sections happen to precede it.
		if section.Type != "dnsmasq" || section.Name != "" {
			continue
		}
		if values := section.Options["leasefile"]; len(values) != 0 {
			return strings.TrimSpace(values[0])
		}
		return ""
	}
	return ""
}

// parseUCIStatement tokenizes one UCI config line using libuci's quoting rules:
// single-quoted segments are literal, while backslashes escape the following
// character in double-quoted and unquoted segments. Adjacent quoted/unquoted
// segments form one token (the form emitted by `uci export` for values that
// contain apostrophes). A # outside quotes starts an inline comment.
// Malformed quotes or a trailing escape reject the entire line.
func parseUCIStatement(line string) ([]string, bool) {
	var tokens []string
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r') {
			i++
		}
		if i >= len(line) || line[i] == '#' {
			break
		}

		var value strings.Builder
		started := false
		quote := byte(0)
		for i < len(line) {
			c := line[i]
			if quote == 0 {
				if c == ' ' || c == '\t' || c == '\r' || c == '#' {
					break
				}
				switch c {
				case '\'':
					quote = '\''
					started = true
					i++
				case '"':
					quote = '"'
					started = true
					i++
				case '\\':
					if i+1 >= len(line) {
						return nil, false
					}
					value.WriteByte(line[i+1])
					started = true
					i += 2
				default:
					value.WriteByte(c)
					started = true
					i++
				}
				continue
			}

			if c == quote {
				quote = 0
				i++
				continue
			}
			if quote == '"' && c == '\\' {
				if i+1 >= len(line) {
					return nil, false
				}
				value.WriteByte(line[i+1])
				i += 2
				continue
			}
			// In single quotes, backslashes have no special meaning. In
			// double quotes, ordinary characters are copied verbatim.
			value.WriteByte(c)
			i++
		}
		if quote != 0 || !started {
			return nil, false
		}
		tokens = append(tokens, value.String())
		if i < len(line) && line[i] == '#' {
			break
		}
	}
	return tokens, true
}

func interfaceAddresses(name string) ([]netip.Prefix, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	raw, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	var result []netip.Prefix
	for _, a := range raw {
		p, e := netip.ParsePrefix(a.String())
		if e == nil {
			result = append(result, p)
		}
	}
	return result, nil
}

func appendUniquePrefix(dst []netip.Prefix, p netip.Prefix) []netip.Prefix {
	for _, old := range dst {
		if old == p {
			return dst
		}
	}
	return append(dst, p)
}

func env(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

// Keep a tiny helper that can validate an OpenWrt UCI-style `option` file.
// The Go daemon currently uses environment overrides for deployment-specific
// interfaces and paths; this parser is used by packaging checks and diagnostics.
func ValidateUCIFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line != "" && !strings.HasPrefix(line, "#") &&
			!strings.HasPrefix(line, "config ") && !strings.HasPrefix(line, "option ") &&
			!strings.HasPrefix(line, "list ") {
			return fmt.Errorf("unsupported UCI line: %s", line)
		}
	}
	return nil
}

func discoverDHCPResolvers() []string {
	sections, err := loadDHCPConfigSections()
	if err != nil {
		return nil
	}
	return discoverDHCPResolversFromSections(sections)
}

func discoverDHCPResolversFromSections(sections []UCIConfigSection) []string {
	found := make(map[string]bool)
	var result []string
	add := func(raw string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || addr.IsUnspecified() {
			return
		}
		value := addr.String()
		if addr.Is6() {
			value = expandIPv6(addr)
		}
		if !found[value] {
			found[value] = true
			result = append(result, value)
		}
	}
	for _, section := range sections {
		for _, value := range section.Options["dhcp_option"] {
			// Match the legacy awk reader: option codes and their comma-separated
			// values belong to one whitespace-delimited dhcp_option token only.
			// Resetting the option state for every token prevents unrelated later
			// DHCP options (e.g. domain-search or NTP values) from being mistaken
			// for resolver addresses after option 6.
			for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' }) {
				on := false
				for _, part := range strings.Split(token, ",") {
					// Exact, case-sensitive comparison like the awk reader.
					if part == "6" || part == "option:dns-server" || part == "dns-server" {
						on = true
						continue
					}
					if on {
						add(part)
					}
				}
			}
		}
		for _, value := range section.Options["dns"] {
			for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' }) {
				add(token)
			}
		}
	}
	// The shell helper pipes its discoveries through `sort -u`; keep automatic
	// resolver order deterministic because retained resolver fallbacks use the
	// first configured match.
	sort.Strings(result)
	return result
}

func normalizeL2Overhead(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "auto") {
		return "auto"
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 || v > 99 {
		return "auto"
	}
	return strconv.Itoa(v)
}

// alertKeywordTerms mirrors split(ALERT_KEYWORDS, terms, /[ ,\t\r\n]+/) in
// legacy_alert_match(); empty terms are skipped by the caller.
func alertKeywordTerms(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t' || r == '\r' || r == '\n'
	})
}

// dnsResolverTokens mirrors split(DNS_RESOLVERS, rl_, /[ ,\t]+/).
func dnsResolverTokens(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
}

// validDNSResolverTokens drops tokens that are not actual IP literals. The
// legacy splitter only checked the character class, which admitted malformed
// values such as 999.999.999.999; dnsFind later ignored those values anyway.
// Filtering at config load makes the effective setting explicit and testable.
func validDNSResolverTokens(raw string) []string {
	tokens := dnsResolverTokens(raw)
	valid := make([]string, 0, len(tokens))
	for _, token := range tokens {
		addr, err := netip.ParseAddr(token)
		if err != nil || addr.Zone() != "" {
			log.Printf("trafficchart: config: ignoring invalid dns_resolvers address %q", token)
			continue
		}
		valid = append(valid, token)
	}
	return valid
}
