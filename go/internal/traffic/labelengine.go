package traffic

// Port der Label-Logik des awk-Aggregators (app_account, netify_resolve,
// dns_find, rdns_*, app_disp, fbname): "erster bekannter Wert gilt",
// Quellen-Prioritaeten (netify > dns/sni > rdns), Pending-Hold bis das
// Netify-Label eintrifft und Rueckfallnamen wie im Original.

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const awkSub = "\x1c"

type flowState struct {
	app, appSrc               string
	host, hostSrc             string
	ndpiContentDetectorID     ndpiProtocolID
	nativeDPIProtocolID       uint16
	nativeDPIMasterProtocolID uint16
	softDissectorProtocolSet  bool
	softDissectorProtocolID   uint16
	softDissectorMasterID     uint16
	giveUp                    bool
	groupHit                  bool
	checkedAppGen             uint64
	// Resolver checks are scoped to committed map generations, matching the
	// per-flow *_checked arrays in the legacy AWK aggregator.
	checkedDNSGen         uint64
	checkedDNSGroupGen    uint64
	checkedSNIGen         uint64
	checkedNativeGen      uint64
	checkedNetifyAppsGen  uint64
	checkedNetifyAppsHost string
	checkedNativeHost     string
	checkedNativeApp      string
	checkedNativeSrc      string
	checkedNative         bool
	// Version tokens mirror the AWK *_checked arrays used by its FASTPATH
	// resolver-retry gate. Empty map versions intentionally do not force a retry.
	checkedAppsVersion string
	checkedDNSVersion  string
	checkedSNIVersion  string
	checkedRDNSVersion string
	dnsCached          dnsResolved
	dnsCachedFound     bool
	sv                 string // "proto|dport" fuer fbname
}

type pendingFlow struct {
	class         trafficClass
	inB, outB     uint64
	inP, outP     uint64
	first         time.Time
	remote, proto string
	isRouterWAN   bool
}

type netifyIndex struct {
	pairApp, pairHost        map[string]string
	pairAppAmb, pairAppInc   map[string]bool
	pairHostAmb, pairHostInc map[string]bool
	pairHostApp              map[string]string
	pairHostAppAmb           map[string]bool
	hostApp, hostAppKey      map[string]string
	hostAmb                  map[string]bool
	lines                    int
}

func newNetifyIndex() *netifyIndex {
	return &netifyIndex{
		pairApp: map[string]string{}, pairHost: map[string]string{},
		pairAppAmb: map[string]bool{}, pairAppInc: map[string]bool{},
		pairHostAmb: map[string]bool{}, pairHostInc: map[string]bool{},
		pairHostApp: map[string]string{}, pairHostAppAmb: map[string]bool{},
		hostApp: map[string]string{}, hostAppKey: map[string]string{}, hostAmb: map[string]bool{},
	}
}

type labelEngine struct {
	flows   map[string]*flowState
	pending map[string]*pendingFlow
	acanon  map[string]string
	idx     *netifyIndex

	sniIP    map[string]sniMapEntry
	sniIPAmb map[string]bool

	rmap          map[string]string
	rmapVer       string
	rwCur, rwPrev map[string]bool
	rwLast        map[string]bool
	rdnsStarted   bool
}

func (a *Aggregator) L() *labelEngine {
	if a.lbl == nil {
		a.lbl = &labelEngine{
			flows: map[string]*flowState{}, pending: map[string]*pendingFlow{},
			acanon: map[string]string{}, idx: newNetifyIndex(),
			sniIP: map[string]sniMapEntry{}, sniIPAmb: map[string]bool{},
			rmap: map[string]string{}, rwCur: map[string]bool{}, rwPrev: map[string]bool{}, rwLast: map[string]bool{},
		}
	}
	return a.lbl
}

func (e *labelEngine) reset() {
	e.pending = map[string]*pendingFlow{}
}

// ---- Namenshelfer (regdom, app_key, app_disp, fbname) ----

var reNonDomChar = regexp.MustCompile(`[^a-z0-9.:_-]`)
var reDigitsDots = regexp.MustCompile(`^[0-9.]+$`)

func regdom(h string) string {
	h = reNonDomChar.ReplaceAllString(strings.ToLower(h), "_")
	if reDigitsDots.MatchString(h) || strings.Contains(h, ":") {
		return h
	}
	p := strings.Split(h, ".")
	n := len(p)
	if n <= 2 {
		return h
	}
	l, sl := p[n-1], p[n-2]
	if len(l) == 2 {
		switch sl {
		case "co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go":
			return p[n-3] + "." + sl + "." + l
		}
	}
	return sl + "." + l
}

func appKey(a string) string {
	// Fast path: already lowercase ASCII letters/digits only, so lowering and
	// filtering would return the input unchanged.
	plain := true
	for i := 0; i < len(a); i++ {
		c := a[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			plain = false
			break
		}
	}
	if plain {
		return a
	}
	// ASCII-only input (the common case): lower and filter byte-wise in a stack
	// buffer. Non-ASCII runes can lower to ASCII (U+212A KELVIN SIGN -> 'k'), so
	// they take the general path below.
	if len(a) <= 64 {
		var buf [64]byte
		out := buf[:0]
		ascii := true
		for i := 0; i < len(a); i++ {
			c := a[i]
			if c >= 0x80 {
				ascii = false
				break
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
				out = append(out, c)
			}
		}
		if ascii {
			return string(out)
		}
	}
	return appKeyGeneral(a)
}

func appKeyGeneral(a string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(a) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func appSpecial(a string) bool { return a != "" && (a[0] == '[' || a[0] == '(') }

var reSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
var reSlugSplit = regexp.MustCompile(`[-_]`)

func jsonSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
}

func (e *labelEngine) appDisp(a string) string {
	a = jsonSafe(a)
	warn := strings.HasSuffix(a, warningMarker)
	if warn {
		a = strings.TrimSuffix(a, warningMarker)
	}
	if isZeroAppLabel(a) {
		a = "Unknown"
	}
	suffix := ""
	if warn {
		suffix = warningMarker
	}
	if reSlug.MatchString(a) {
		var o []string
		for _, w := range reSlugSplit.Split(a, -1) {
			if w == "" {
				continue
			}
			o = append(o, strings.ToUpper(w[:1])+w[1:])
		}
		if len(o) > 0 {
			a = strings.Join(o, " ")
		}
	}
	if appSpecial(a) {
		return a + suffix
	}
	if k := appKey(a); k != "" {
		if c, ok := e.acanon[k]; ok {
			return c + suffix
		}
	}
	return a + suffix
}

// appHistoryNameFor returns the canonical application label before the live
// APP_MAX accounting cap. Daily history needs the original key so the global
// Year ranking can be calculated from every observed application.
func (a *Aggregator) appHistoryNameFor(app string) string {
	e := a.L()
	warn := strings.HasSuffix(app, warningMarker)
	if warn {
		app = strings.TrimSuffix(app, warningMarker)
	}
	app = e.appDisp(app)
	if !appSpecial(app) {
		if k := appKey(app); k != "" {
			if _, ok := e.acanon[k]; !ok {
				if len(e.acanon) >= 4000 {
					e.acanon = map[string]string{}
				}
				e.acanon[k] = app
			}
		}
	}
	if warn && !strings.HasSuffix(app, warningMarker) {
		app += warningMarker
	}
	return app
}

// appNameFor mirrors app_name(): canonical spelling plus the live APP_MAX cap.
func (a *Aggregator) appNameFor(app string) string {
	return a.limitApplicationName(a.appHistoryNameFor(app))
}

var portNames = func() map[string]string {
	m := map[string]string{}
	for _, kv := range strings.Fields("udp/53=DNS tcp/53=DNS tcp/853=DNS-over-TLS udp/123=NTP tcp/22=SSH tcp/80=HTTP tcp/443=HTTPS udp/443=QUIC " +
		"tcp/8443=HTTPS udp/8443=QUIC tcp/25=SMTP tcp/465=SMTP tcp/587=SMTP tcp/143=IMAP tcp/993=IMAP tcp/110=POP3 tcp/995=POP3 " +
		"tcp/21=FTP tcp/445=SMB tcp/3389=RDP udp/5353=mDNS udp/1900=SSDP udp/3478=STUN udp/5060=SIP tcp/5060=SIP " +
		"udp/51820=WireGuard udp/1194=OpenVPN tcp/1194=OpenVPN tcp/8008=Chromecast tcp/8009=Chromecast " +
		"tcp/1883=MQTT tcp/8883=MQTT tcp/3306=MySQL tcp/5432=PostgreSQL tcp/6379=Redis " +
		"tcp/5222=XMPP tcp/5223=Apple_Push tcp/6667=IRC tcp/6697=IRC " +
		"udp/67=DHCP udp/68=DHCP") {
		i := strings.IndexByte(kv, '=')
		m[kv[:i]] = strings.ReplaceAll(kv[i+1:], "_", " ")
	}
	return m
}()

// fbname: sv = "proto|dport" des Original-Tuples.
func fbname(sv, proto string) string {
	if i := strings.IndexByte(sv, '|'); i >= 0 {
		pt, _ := strconv.Atoi(sv[i+1:])
		// Build "proto/port" in a stack buffer: a map lookup keyed by
		// string(buf) does not allocate, unlike proto+"/"+strconv.Itoa(pt).
		var kb [32]byte
		k := append(kb[:0], proto...)
		k = append(k, '/')
		k = strconv.AppendInt(k, int64(pt), 10)
		if v, ok := portNames[string(k)]; ok {
			return v
		}
		if pt < 32768 {
			// "[" + sv[:i] + "/" + pt + "]" with a single allocation.
			k = append(k[:0], '[')
			k = append(k, sv[:i]...)
			k = append(k, '/')
			k = strconv.AppendInt(k, int64(pt), 10)
			k = append(k, ']')
			return string(k)
		}
	}
	return "[" + proto + "]"
}

// ---- Netify-Index (load_map / pair_observe / host_app_add / netify_resolve) ----

func pairKey(proto, client, remote string) string { return proto + awkSub + client + awkSub + remote }

// appendNetifyTupleKey appends proto|src|dst|sport|dport (the apps.map key).
func appendNetifyTupleKey(dst []byte, proto, src, remote string, sp, dp uint16) []byte {
	dst = append(dst, proto...)
	dst = append(dst, '|')
	dst = append(dst, src...)
	dst = append(dst, '|')
	dst = append(dst, remote...)
	dst = append(dst, '|')
	dst = appendUint16(dst, sp)
	dst = append(dst, '|')
	return appendUint16(dst, dp)
}

func (x *netifyIndex) observePair(proto, client, remote, app, host string) {
	k := pairKey(proto, client, remote)
	if app != "" && app != "Unknown" {
		if _, ok := x.pairApp[k]; !ok {
			x.pairApp[k] = app
		} else if x.pairApp[k] != app {
			x.pairAppAmb[k] = true
		}
	} else {
		x.pairAppInc[k] = true
	}
	if host != "" {
		if _, ok := x.pairHost[k]; !ok {
			x.pairHost[k] = host
		} else if x.pairHost[k] != host {
			x.pairHostAmb[k] = true
		}
		if app != "" && app != "Unknown" && !isGenericApp(app) {
			ak := k + awkSub + strings.ToLower(app)
			if _, ok := x.pairHostApp[ak]; !ok {
				x.pairHostApp[ak] = host
			} else if x.pairHostApp[ak] != host {
				x.pairHostAppAmb[ak] = true
			}
		}
	} else {
		x.pairHostInc[k] = true
	}
}

func (x *netifyIndex) addHostApp(host, app string) {
	h := cleanNetifyHost(host)
	if h == "" || app == "" || app == "Unknown" || isGenericApp(app) {
		return
	}
	la := strings.ToLower(app)
	if strings.Contains(app, "://") || (strings.Contains(la, ".") && regexp.MustCompile(`^[a-z0-9-]+([.][a-z0-9-]+)+$`).MatchString(la)) {
		return
	}
	ak := appKey(app)
	if ak == "" || ak == "dns" || ak == "mdns" || ak == "llmnr" {
		return
	}
	set := func(k string) {
		if x.hostAmb[k] {
			return
		}
		if _, ok := x.hostApp[k]; !ok {
			x.hostApp[k] = app
			x.hostAppKey[k] = ak
		} else if x.hostAppKey[k] != ak {
			delete(x.hostApp, k)
			delete(x.hostAppKey, k)
			x.hostAmb[k] = true
		}
	}
	set(h)
	if rd := regdom(h); rd != "" && rd != h {
		set(rd)
	}
}

func (x *netifyIndex) observeMapRow(row appMapIndexRow) {
	// namap is incremented once for every accepted input line, not once for
	// each unique amap key. host_app_add() also runs before tuple validation.
	x.lines++
	if row.Host != "" && row.App != "" && row.App != "Unknown" && !isGenericApp(row.App) && row.Kind != "p" {
		x.addHostApp(row.Host, row.App)
	}
	if row.PairEligible {
		x.observePair(row.Proto, row.Src, row.Dst, row.App, row.Host)
		x.observePair(row.Proto, row.Dst, row.Src, row.App, row.Host)
	}
}

// rebuildNetifyIndex derives pair and host/app indexes from the ordered input
// rows retained by loadAppsMap(). Rebuilding from appMap would lose duplicate
// rows, empty-label evidence, and host/application associations from records
// whose tuple key is not eligible for pair_observe().
func (a *Aggregator) rebuildNetifyIndex() {
	e := a.L()
	if a.netifyIndexBuilt && a.netifyIndexGeneration == a.appMapGeneration {
		return
	}
	idx := newNetifyIndex()
	for _, row := range a.appMapRows {
		idx.observeMapRow(row)
	}
	e.idx = idx
	a.netifyIndexGeneration = a.appMapGeneration
	a.netifyIndexBuilt = true
}

func (x *netifyIndex) hostLookup(host string) string {
	h := cleanNetifyHost(host)
	if h == "" {
		return ""
	}
	if v, ok := x.hostApp[h]; ok && !x.hostAmb[h] {
		return v
	}
	if rd := regdom(h); rd != "" {
		if v, ok := x.hostApp[rd]; ok && !x.hostAmb[rd] {
			return v
		}
	}
	return ""
}

func (a *Aggregator) netifyResolve(proto, src, dst string, sp, dp uint16) (app, host string) {
	x := a.L().idx
	// Map lookups use m[string(buf)], which Go performs without allocating.
	var k1buf, k2buf [160]byte
	k1 := appendNetifyTupleKey(k1buf[:0], proto, src, dst, sp, dp)
	k2 := appendNetifyTupleKey(k2buf[:0], proto, dst, src, dp, sp)
	if v, ok := a.appMap[string(k1)]; ok {
		app, host = v.App, v.Host
	}
	if v, ok := a.appMap[string(k2)]; ok {
		if v.App != "" && v.App != "Unknown" && (app == "" || app == "Unknown" || (isGenericApp(app) && !isGenericApp(v.App))) {
			app = v.App
		}
		if host == "" {
			host = v.Host
		}
	}
	pk1, pk2 := pairKey(proto, src, dst), pairKey(proto, dst, src)
	if app == "" || app == "Unknown" {
		if !x.pairAppAmb[pk1] && !x.pairAppInc[pk1] {
			app = x.pairApp[pk1]
		}
		if app == "" || app == "Unknown" {
			if !x.pairAppAmb[pk2] && !x.pairAppInc[pk2] {
				app = x.pairApp[pk2]
			}
		}
	}
	if host == "" && app != "" && app != "Unknown" && !isGenericApp(app) {
		hk := pk1 + awkSub + strings.ToLower(app)
		if v, ok := x.pairHostApp[hk]; ok && !x.pairHostAppAmb[hk] {
			host = v
		} else {
			hk = pk2 + awkSub + strings.ToLower(app)
			if v, ok := x.pairHostApp[hk]; ok && !x.pairHostAppAmb[hk] {
				host = v
			}
		}
	}
	if host == "" {
		if !x.pairHostAmb[pk1] && !x.pairHostInc[pk1] {
			host = x.pairHost[pk1]
		}
		if host == "" && !x.pairHostAmb[pk2] && !x.pairHostInc[pk2] {
			host = x.pairHost[pk2]
		}
	}
	host = cleanNetifyHost(host)
	if app == "Unknown" {
		app = ""
	}
	return
}

// ---- DNS-Reihenfolge wie dns_find ----

func (a *Aggregator) dnsFind(client, remote string, now int64) (dnsResolved, bool) {
	return a.dnsFindWithPrefix(client, remote, "", now)
}

// dnsFindForFlow uses the VLAN carried by the conntrack/capture join when it
// is known. Legacy unscoped dns.map rows remain available to untagged/unknown
// flows, but are never used as a fallback for a flow with a known VLAN.
func (a *Aggregator) dnsFindForFlow(client, remote string, flow Flow, now int64) (dnsResolved, bool) {
	prefix := ""
	if flow.HasVLANID {
		prefix = dnsVLANPrefix(flow.VLANID)
	}
	return a.dnsFindWithPrefix(client, remote, prefix, now)
}

func (a *Aggregator) dnsFindWithPrefix(client, remote, prefix string, now int64) (dnsResolved, bool) {
	client, remote = canonicalDNSIP(client), canonicalDNSIP(remote)
	if client == "" || remote == "" {
		return dnsResolved{}, false
	}
	// trafficchart-agg calls mac_of(clientip), not a direct neighbour-table
	// lookup. Preserve its amac and IPv6 iidmac fallbacks for DNS attribution.
	mac := a.macOf(client)
	live := func(scope string) (dnsResolved, bool) {
		v, ok := a.dnsMap[scope]
		return v, ok && busyBoxAWKGreaterThan(dnsResolvedExpiryValue(v), float64(now))
	}
	old := func(scope string) (dnsResolved, bool) {
		if current, exists := a.dnsMap[scope]; exists {
			// dns_old_key() first checks the committed dns.map candidate after
			// its TTL expires. It outranks dns.old and remains usable until Keep.
			if busyBoxAWKLessEqual(dnsResolvedExpiryValue(current), float64(now)) && busyBoxAWKGreaterThan(dnsResolvedKeepValue(current), float64(now)) {
				return current, true
			}
			return dnsResolved{}, false
		}
		// A live scope can be absent from dnsMap when its names are ambiguous.
		// The legacy AWK dlive array still suppresses dns.old in that case; a
		// stale retained name must not override current-but-ambiguous evidence.
		if a.dnsLiveScopes[scope] {
			return dnsResolved{}, false
		}
		v, ok := a.dnsOldMap[scope]
		return v, ok && busyBoxAWKGreaterThan(dnsResolvedKeepValue(v), float64(now))
	}
	ck := prefix + client + "|" + remote
	if v, ok := live(ck); ok {
		return v, true
	}
	if mac != "" {
		if v, ok := live(prefix + mac + "|" + remote); ok {
			return v, true
		}
	}
	var best dnsResolved
	found := false
	for _, r := range a.cfg.DNSResolvers {
		if r = canonicalDNSIP(r); r == "" {
			continue
		}
		if v, ok := live(prefix + r + "|" + remote); ok && (!found || busyBoxAWKGreaterThan(dnsResolvedExpiryValue(v), dnsResolvedExpiryValue(best))) {
			best, found = v, true
		}
	}
	if found {
		return best, true
	}
	if v, ok := old(ck); ok {
		return v, true
	}
	if mac != "" {
		if v, ok := old(prefix + mac + "|" + remote); ok {
			return v, true
		}
	}
	if a.cfg.DNSAnyClient {
		if v, ok := live(prefix + "*|" + remote); ok {
			return v, true
		}
	}
	for _, r := range a.cfg.DNSResolvers {
		if r = canonicalDNSIP(r); r == "" {
			continue
		}
		if v, ok := old(prefix + r + "|" + remote); ok {
			return v, true
		}
	}
	if a.cfg.DNSAnyClient {
		if v, ok := old(prefix + "*|" + remote); ok {
			return v, true
		}
	}
	return dnsResolved{}, false
}

// ---- SNI-Fallbacks (client+server eindeutig, global eindeutig) ----

func (a *Aggregator) loadSNIGlobal(now time.Time) {
	a.loadSNIGlobalAtEpoch(now.Unix())
}

func (a *Aggregator) loadSNIGlobalAtEpoch(epochNow int64) {
	e := a.L()
	ips, amb := map[string]sniMapEntry{}, map[string]bool{}
	for _, row := range a.sniMapRows {
		if !(sniMapRowExpiry(row) > float64(epochNow)) || a.isSNIInvalidated(row.Key, row.UpdatedAt) {
			continue
		}
		if old, ok := ips[row.Server]; ok {
			if old.Host != row.Host {
				amb[row.Server] = true
			}
			if sniMapRowExpiry(row) > sniMapEntryExpiry(old) {
				old.Expiry = row.Expiry
				old.ExpiryUnix = sniMapRowExpiry(row)
				ips[row.Server] = old
			}
		} else {
			ips[row.Server] = sniMapEntry{Host: row.Host, Expiry: row.Expiry, ExpiryUnix: sniMapRowExpiry(row)}
		}
	}
	e.sniIP, e.sniIPAmb = ips, amb
}

// ---- Reverse DNS (rdns.map lesen, rdns.req schreiben) ----

func (a *Aggregator) loadRDNS(now time.Time) {
	a.loadRDNSAtEpoch(now.Unix())
}

func (a *Aggregator) loadRDNSAtEpoch(epochNow int64) {
	e := a.L()
	if !a.cfg.RDNSNames {
		return
	}
	// The legacy writer publishes rdns.map atomically and then bumps
	// rdns.map.ver. Follow that commit marker instead of relying on mtime/size:
	// a same-size replacement or preserved timestamp must still be observed
	// when (and only when) the version token advances.
	verPath := filepath.Join(a.cfg.OutputDir, "rdns.map.ver")
	version, hasRecord := readAWKGetlineRecord(verPath)
	if !hasRecord {
		// The original uses one getline, not file existence. A missing marker
		// and an empty marker file both return zero records; clear once and
		// retain the "-" sentinel until a record is published.
		if e.rmapVer != "-" {
			e.rmap, e.rmapVer = map[string]string{}, "-"
		}
		return
	}
	if version != "" && version == e.rmapVer {
		return
	}
	// The marker is written only after rdns.map has been replaced. Clear first
	// so a missing/truncated map for a new generation cannot leak stale names.
	e.rmapVer = version
	e.rmap = map[string]string{}
	f, err := os.Open(filepath.Join(a.cfg.OutputDir, "rdns.map"))
	if err != nil {
		return
	}
	defer f.Close()
	m := map[string]string{}
	// The shipped load_rdns_map() consumes the file with AWK getline and has
	// no Scanner-style maximum record size. Keep complete rows through a later
	// read error, but do not impose an artificial limit on a valid long record.
	_ = forEachAWKLine(f, func(line string) {
		fl := strings.Split(line, "\t")
		if len(fl) < 3 || fl[1] == "-" {
			return
		}
		// load_rdns_map() evaluates expiry as AWK "f[3] + 0" and cleans
		// the name with the aggregator's clean_host(), not a strict integer
		// parser or the Netify-specific hostname cleaner.
		exp := busyBoxAWKNumericValue(fl[2])
		ip, name := legacyAggregatorV6Full(fl[0]), cleanAggregatorAWKHost(fl[1])
		if ip == "" || name == "" || busyBoxAWKLessEqual(exp, float64(epochNow)) {
			return
		}
		m[ip] = name
	})
	e.rmap = m
}

func (e *labelEngine) rdnsWant(ip string) {
	if _, ok := e.rmap[ip]; ok || e.rwCur[ip] || len(e.rwCur) >= 128 {
		return
	}
	e.rwCur[ip] = true
}

// ---- Kern: resolveLabels (Teil von app_account vor der Buchung) ----

func (a *Aggregator) resolveLabels(f Flow, key string, class trafficClass, clientIP string, now time.Time) *flowState {
	e := a.L()
	st := e.flows[key]
	if st == nil {
		st = &flowState{}
		e.flows[key] = st
	}
	nowU := a.effectiveEpochNow(now)
	st.softDissectorProtocolSet = false
	st.softDissectorProtocolID = 0
	st.softDissectorMasterID = 0
	app, asrc := "", ""
	if st.app != "" && st.app != "Unknown" {
		app, asrc = st.app, st.appSrc
		if strings.HasSuffix(app, warningMarker) {
			app = strings.TrimSuffix(app, warningMarker)
			st.app = app
		}
	}
	// Native DPI and nDPI host/IP content labels are short-lived capture
	// observations. Re-evaluate them on every poll so a stale classifier result
	// cannot permanently shadow a newer domain or endpoint mapping.
	if asrc == "ndpi-content" {
		app, asrc = "", ""
		st.app, st.appSrc = "", ""
		st.ndpiContentDetectorID = 0
	}
	// Native DPI labels are short-lived capture observations. Re-evaluate them
	// from the published dpi.map each poll so expired or removed rows cannot
	// leave a permanent application label on a long-lived conntrack flow.
	if asrc == "native-dpi" {
		app, asrc = "", ""
		st.app, st.appSrc = "", ""
		st.nativeDPIProtocolID, st.nativeDPIMasterProtocolID = 0, 0
	}
	hh, hsrc := "", ""
	if st.host != "" {
		if hh = cleanNetifyHost(st.host); hh != "" {
			hsrc = st.hostSrc
		} else {
			st.host, st.hostSrc = "", ""
		}
	}
	needApp := app == "" || app == "Unknown" || isGenericApp(app) || asrc != "netify"
	needHost := hh == "" || hsrc == "rdns"

	tcpudp := f.Protocol == "tcp" || f.Protocol == "udp"
	if !tcpudp {
		st.giveUp = true
	} else {
		// fbname follows the original conntrack tuple dport, not the
		// listener/service port used by inbound class attribution.
		// Recompute the "proto|dport" service key only when it changed; the
		// comparison itself does not allocate.
		var svBuf [24]byte
		sv := append(svBuf[:0], f.Protocol...)
		sv = append(sv, '|')
		sv = appendUint16(sv, f.DstPort)
		if st.sv != string(sv) {
			st.sv = string(sv)
		}
	}

	// Netify can refine a previously specific DPI label after its map snapshot
	// advances (flow_dpi_update / flow_dpi_complete). Revisit existing Netify
	// labels only when the parsed apps.map contents actually changed; unresolved
	// and provisional labels continue to be retried on every poll.
	checkNetify := needApp || needHost || st.checkedAppGen != a.appMapGeneration
	if tcpudp && checkNetify {
		if len(a.appMap) > 0 || len(e.idx.pairApp) > 0 || len(e.idx.pairHost) > 0 || len(e.idx.pairHostApp) > 0 {
			srcK, dstK := appTupleAddrKey(f.Src), appTupleAddrKey(f.Dst)
			napp, nhost := a.netifyResolve(f.Protocol, srcK, dstK, f.SrcPort, f.DstPort)
			if napp != "" && !isGenericApp(napp) && (needApp || asrc == "netify") && napp != app {
				app, asrc = napp, "netify"
				st.app, st.appSrc = app, asrc
				needApp = false
			}
			if needHost && nhost != "" {
				hh, hsrc = nhost, "netify"
				st.host, st.hostSrc = hh, hsrc
				needHost = false
			}
		}
		st.checkedAppGen = a.appMapGeneration
	}

	remote := class.remoteKey
	if remote == "" {
		remote = canonicalDNSIP(class.remote)
	}
	groupHit := st.groupHit
	dnsGeneration := a.dnsLookupGeneration
	dnsAlwaysCheck := a.dnsMapVersion == "" || a.dnsOldMapVersion == ""
	checkDNS := (needApp || needHost) && (dnsAlwaysCheck || st.checkedDNSGen != dnsGeneration)
	checkDNSGroup := len(a.cfg.AlertGroups) > 0 && (dnsAlwaysCheck || st.checkedDNSGroupGen != dnsGeneration)
	if checkDNS || checkDNSGroup {
		d, ok := dnsResolved{}, false
		if clientIP != "" {
			d, ok = a.dnsFindForFlow(canonicalDNSIP(clientIP), remote, f, nowU)
		}
		if checkDNS && ok {
			if needApp && d.App != "" {
				app, asrc = d.App, "dns"
				st.app, st.appSrc = app, asrc
				needApp = isGenericApp(app)
			}
			if needHost && d.Host != "" {
				hh, hsrc = d.Host, "dns"
				st.host, st.hostSrc = hh, hsrc
				needHost = false
			}
		}
		if checkDNSGroup {
			groupHit = ok && a.hasAlertGroup(d.Groups)
			st.groupHit = groupHit
			if !dnsAlwaysCheck {
				st.checkedDNSGroupGen = dnsGeneration
			}
		}
		if checkDNS && !dnsAlwaysCheck {
			st.checkedDNSGen = dnsGeneration
		}
	}

	quic := f.Protocol == "udp" && (f.DstPort == 443 || f.DstPort == 8443 || a.cfg.DPIAllPorts)
	checkSNI := (f.Protocol == "tcp" || quic && (hh == "" || hsrc == "rdns")) &&
		clientIP != "" && hsrc != "sni" && (a.sniMapVersion == "" || st.checkedSNIGen != a.sniMapGeneration)
	if checkSNI {
		if h := a.lookupFlowSNI(f, hh, hsrc, nowU, remote); h != "" {
			hh, hsrc = h, "sni"
			st.host, st.hostSrc = hh, hsrc
		}
		if a.sniMapVersion != "" {
			st.checkedSNIGen = a.sniMapGeneration
		}
	}

	if hh != "" && hsrc != "rdns" {
		if mapped := e.idx.hostLookup(hh); mapped != "" && (app == "" || app == "Unknown" || isGenericApp(app) || asrc != "netify") {
			app, asrc = mapped, "netify"
			st.app, st.appSrc = app, asrc
		}
	}
	// Netify's application-signature database is separate from the protocol
	// registry. It maps hostnames and destination CIDRs to app IDs/tags; only
	// unresolved or generic protocol labels are eligible for this fallback.
	if a.cfg.Apps && a.cfg.NetifyAppsFile != "" {
		if a.netifyAppSignatures == nil {
			a.netifyAppSignatures = &netifyApplicationSignatureStore{}
		}
		a.netifyAppSignatures.refresh(resolveNetifyAppsSignaturePath(a.cfg.NetifyAppsFile), now)
		signatureGeneration := a.netifyAppSignatures.generationID()
		if asrc == "netify-signature" &&
			(st.checkedNetifyAppsGen != signatureGeneration || st.checkedNetifyAppsHost != hh) {
			app, asrc = "", ""
			st.app, st.appSrc = "", ""
		}
		if (app == "" || app == "Unknown" || isGenericApp(app)) &&
			(st.checkedNetifyAppsGen != signatureGeneration || st.checkedNetifyAppsHost != hh || st.checkedNetifyAppsGen == 0) {
			mapped := ""
			if hh != "" && hsrc != "rdns" {
				if candidate, ok := a.netifyAppSignatures.findDomain(hh); ok {
					mapped = candidate
				}
			}
			// Netify Agent excludes DNS-master flows from CIDR application
			// matching and prefers the remote/server endpoint before the client.
			if mapped == "" && !isDNSLabel(app, fallbackApp(f.Protocol, f.DstPort)) {
				candidates := make([]netip.Addr, 0, 3)
				if ip, err := netip.ParseAddr(remote); err == nil {
					candidates = append(candidates, ip)
				}
				if f.Dst.IsValid() {
					candidates = append(candidates, f.Dst)
				}
				if f.Src.IsValid() {
					candidates = append(candidates, f.Src)
				}
				for _, ip := range candidates {
					if candidate, ok := a.netifyAppSignatures.findIP(ip); ok {
						mapped = candidate
						break
					}
				}
			}
			if mapped != "" && mapped != "Unknown" {
				app, asrc = mapped, "netify-signature"
				st.app, st.appSrc = app, asrc
			}
			st.checkedNetifyAppsGen = signatureGeneration
			st.checkedNetifyAppsHost = hh
		}
	}
	// Re-evaluate previous fingerprint-derived labels on every poll. Clear them
	// before domain resolution so a newly learned DNS/SNI rule can supersede a
	// client-stack fingerprint; JA3/JA4/JA3S/JA4S is only a fallback after service/domain
	// identity has had a chance to classify the flow.
	if asrc == "tlsfp" {
		app, asrc = "", ""
		st.app, st.appSrc = "", ""
	}

	// Native V2Fly host classification is performed inside Traffic Chart. It is
	// deliberately evaluated after Netify's learned host->app association, so
	// a concrete DPI label always wins; DNS/SNI domain labels fill unresolved
	// and generic protocol labels. Cache the result by domain-rule generation,
	// host and incoming app label to avoid scanning keyword rules on every poll.
	if a.cfg.Apps && hh != "" && hsrc != "rdns" {
		if a.nativeApps == nil {
			a.nativeApps = &nativeAppRules{}
		}
		a.nativeApps.refresh(a.cfg.DomainRulesFile, now)
		nativeEligible := app == "" || app == "Unknown" || isGenericApp(app) || asrc == "native"
		inputChanged := !st.checkedNative || st.checkedNativeApp != app || st.checkedNativeSrc != asrc
		if nativeEligible && (st.checkedNativeGen != a.nativeApps.generation || st.checkedNativeHost != hh || inputChanged) {
			if mapped := a.nativeApps.classify(hh); mapped != "" {
				app, asrc = mapped, "native"
				st.app, st.appSrc = app, asrc
			} else if asrc == "native" {
				// A database generation can remove or rename a prior native rule.
				app, asrc = "", ""
				st.app, st.appSrc = "", ""
			}
			st.checkedNativeGen = a.nativeApps.generation
			st.checkedNativeHost = hh
			st.checkedNativeApp = app
			st.checkedNativeSrc = asrc
			st.checkedNative = true
		}
	}

	// Resolve the tuple-aware Native DPI entry once per flow/poll. The same
	// observation supplies both the application fallback and the protocol IDs
	// consumed later by Netify's soft-dissector stage. Repeating the lookup for
	// generic labels used to rebuild identical NAT tuple keys twice.
	var nativeDPIEntry nativeDPIMapEntry
	var nativeDPIEntryOK bool
	if a.cfg.Apps {
		nativeDPIEntry, nativeDPIEntryOK = a.lookupFlowNativeDPIEntry(f, nowU)
	}

	// nDPI-inspired protocol dissectors provide a native fallback for
	// protocols whose payloads have been validated by their wire signatures.
	// Concrete Netify/DNS/SNI/domain results always retain precedence.
	if a.cfg.Apps && (app == "" || app == "Unknown" || isGenericApp(app)) {
		if nativeDPIEntryOK {
			app, asrc = nativeDPIEntry.App, "native-dpi"
			st.app, st.appSrc = app, asrc
			st.nativeDPIProtocolID = nativeDPIEntry.ProtocolID
			st.nativeDPIMasterProtocolID = nativeDPIEntry.MasterID
		} else {
			st.nativeDPIProtocolID, st.nativeDPIMasterProtocolID = 0, 0
		}
	}

	// nDPI 4.14's content-match rules refine unresolved/generic transport
	// labels from HTTP Host/TLS SNI names and known service endpoint ranges.
	// Netify application catalog metadata is attached separately; these matches
	// do not invent a Netify protocol ID where the Agent catalog has no mapping.
	if a.cfg.Apps && (app == "" || app == "Unknown" || isGenericApp(app)) {
		contentHost := ""
		if hh != "" && hsrc != "rdns" {
			contentHost = hh
		}
		var remoteAddr netip.Addr
		if remote != "" {
			remoteAddr, _ = netip.ParseAddr(remote)
		}
		if match, ok := ndpi414ContentMatch(contentHost, remoteAddr); ok {
			app, asrc = match.Application, "ndpi-content"
			st.app, st.appSrc = app, asrc
			st.ndpiContentDetectorID = match.DetectorID
		}
	}

	// JA3/JA4 signatures identify a TLS client implementation, not necessarily
	// the service at the remote endpoint. Use them only as an explicit,
	// administrator-curated fallback after Netify, DNS and host rules.
	if a.cfg.Apps && (app == "" || app == "Unknown" || isGenericApp(app)) {
		if a.tlsFingerprintRules == nil {
			a.tlsFingerprintRules = &tlsFingerprintRules{}
		}
		a.tlsFingerprintRules.refresh(a.cfg.TLSFingerprintRulesFile, now)
		if fingerprint, ok := a.lookupFlowTLSFingerprint(f, nowU); ok {
			if mapped := a.tlsFingerprintRules.classify(fingerprint); mapped != "" {
				app, asrc = mapped, "tlsfp"
				st.app, st.appSrc = app, asrc
			}
		}
	}

	// Protocol recognition is independent of the visible application label.
	// Preserve a current native-DPI protocol observation even when a stronger
	// Netify/DNS/SNI source supplied the app name; nDPI's protocol_id field is
	// still an input to Netify soft-dissector rules in that case.
	if a.cfg.Apps {
		if nativeDPIEntryOK {
			st.nativeDPIProtocolID = nativeDPIEntry.ProtocolID
			st.nativeDPIMasterProtocolID = nativeDPIEntry.MasterID
		} else if asrc != "native-dpi" {
			st.nativeDPIProtocolID, st.nativeDPIMasterProtocolID = 0, 0
		}
	}

	// Netify's soft-dissector stage runs after ordinary protocol and application
	// detection. Keep its first-match ordering and let explicit app/protocol
	// overrides refine earlier SNI, signature, and native-DPI results.
	if a.cfg.Apps && a.cfg.NetifyAppsFile != "" && a.netifyAppSignatures != nil {
		applicationID := netifySoftApplicationID(a.netifyAppSignatures, app)
		applicationTag := a.netifyAppSignatures.applicationTagForLabel(app)
		protocolID := st.nativeDPIProtocolID
		tunnelType := "none"
		if _, ok := a.lookupFlowNativeGTPEntry(f, nowU); ok {
			tunnelType = "gtp"
		}
		ctx, ok := a.netifySoftDissectorContext(f, applicationTag, hh, applicationID, protocolID, tunnelType)
		if ok {
			if hsrc == "dns" {
				ctx.DNSHostname = hh
			}
			if hsrc == "sni" {
				ctx.TLSSNI = hh
			}
			if fingerprint, found := a.lookupFlowTLSFingerprint(f, nowU); found {
				ctx.TLSJA4 = fingerprint.JA4
				ctx.TLSVersion = fingerprint.NegotiatedVersion
				ctx.TLSCipher = fingerprint.Cipher
				ctx.TLSCipherKnown = fingerprint.ServerHelloSeen
				ctx.ECHVersion = fingerprint.ECHVersion
				ctx.TLSALPN = fingerprint.ALPN
				if ctx.TLSSNI == "" && fingerprint.HasSNI {
					ctx.TLSSNI = fingerprint.Host
				}
			}
			if match, matched := a.netifyAppSignatures.matchSoftDissector(ctx); matched {
				if match.Rule.ApplicationID >= 0 {
					if match.Rule.ApplicationID == 0 {
						app, asrc = "", ""
						st.app, st.appSrc = "", ""
					} else {
						app = cleanAppLabel(match.Tag)
						if app == "" {
							app = "Unknown"
						}
						asrc = "netify-soft-dissector"
						st.app, st.appSrc = app, asrc
					}
				}
				if match.Rule.ProtocolID >= 0 {
					st.softDissectorProtocolSet = true
					st.softDissectorProtocolID, st.softDissectorMasterID = netifySoftSetProtocol(match.Rule.ProtocolID)
				}
			}
		}
	}

	if a.cfg.RDNSNames && (hh == "" || hsrc == "rdns") && remote != "" {
		if ip, err := netip.ParseAddr(remote); err == nil && !a.isLAN(ip) && !isNonHost(ip) {
			if n, ok := e.rmap[remote]; ok {
				hh, hsrc = n, "rdns"
				st.host, st.hostSrc = hh, hsrc
			} else if hh == "" {
				switch f.DstPort {
				case 53, 853, 123, 5353:
				default:
					if f.Bytes[0]+f.Bytes[1] >= 16384 {
						e.rdnsWant(remote)
					}
				}
			}
		}
	}
	// The original fast path skips a stable row only after every published
	// resolver generation has been considered. Preserve the exact tokens (not
	// merely local generation counters) so map publication invalidates a skip.
	if a.appsMapVersion != "" {
		st.checkedAppsVersion = a.appsMapVersion
	}
	if a.dnsMapVersion != "" || (a.dnsOldMapVersion != "" && a.dnsOldMapVersion != "-") {
		st.checkedDNSVersion = a.dnsMapVersion + awkSub + a.dnsOldMapVersion
	}
	if a.sniMapVersion != "" {
		st.checkedSNIVersion = a.sniMapVersion
	}
	if a.cfg.RDNSNames {
		st.checkedRDNSVersion = e.rmapVer
	}
	// A zero app name is not a classification. Clear it so the normal pending
	// and service-name fallback path can run instead of accounting an app "0".
	if isZeroAppLabel(st.app) {
		st.app, st.appSrc = "", ""
	}
	return st
}

// accountFlowLabels bucht die Deltas eines Flows (Teil von app_account ab
// "if a != ”"). Das Geraet ist vom Aufrufer bereits sofort gebucht worden.
func (a *Aggregator) accountFlowLabels(f Flow, key string, class trafficClass, clientIP string, inB, outB, inP, outP uint64, now time.Time) {
	e := a.L()
	st := a.resolveLabels(f, key, class, clientIP, now)
	p := e.pending[key]
	// parse_pass() calls app_account() for a flow without a delta and without
	// a pending entry only in resolver mode (resolve_only=1): names are
	// resolved, but acct()/app_name() are never reached, so no application or
	// host row, no APP_MAX slot and no pending (APP_HOLD) entry is created.
	// The same holds for the warm baseline poll.
	if p == nil && inB == 0 && outB == 0 && inP == 0 && outP == 0 {
		return
	}
	alertHit := st.groupHit
	if !alertHit && st.app != "" && legacyAlertMatch(strings.TrimSuffix(st.app, warningMarker), a.cfg.AlertKeywords) {
		alertHit = true
	}
	if alertHit && st.app != "" && !strings.HasSuffix(st.app, warningMarker) {
		st.app += warningMarker
	}
	rem := class.remote
	app := st.app
	if app != "" && app != "Unknown" && !isZeroAppLabel(app) {
		wasPendingRouter := false
		if p != nil {
			wasPendingRouter = p.isRouterWAN
			inB, outB, inP, outP = inB+p.inB, outB+p.outB, inP+p.inP, outP+p.outP
			delete(e.pending, key)
		}
		dest := rem
		if st.host != "" {
			dest = regdom(st.host)
		}
		if alertHit {
			dest = withWarningMarker(dest)
		}
		historyAppName := a.appHistoryNameFor(app)
		appName := a.limitApplicationName(historyAppName)
		a.addAppHostTotalsWithHistory(appName, historyAppName, class, inB, outB, inP, outP, dest)
		if wasPendingRouter {
			a.accountProxyRouterFlow(appName, class.remote, inB, inP, outB, outP, now)
		}
		return
	}
	if st.giveUp || e.idx.lines == 0 {
		wasPendingRouter := false
		if p != nil {
			wasPendingRouter = p.isRouterWAN
			inB, outB, inP, outP = inB+p.inB, outB+p.outB, inP+p.inP, outP+p.outP
			delete(e.pending, key)
		}
		dest := rem
		if st.host != "" {
			dest = regdom(st.host)
		}
		historyAppName := a.appHistoryNameFor(fbname(st.sv, f.Protocol))
		appName := a.limitApplicationName(historyAppName)
		a.addAppHostTotalsWithHistory(appName, historyAppName, class, inB, outB, inP, outP, dest)
		if wasPendingRouter {
			a.accountProxyRouterFlow(appName, class.remote, inB, inP, outB, outP, now)
		}
		return
	}
	if p == nil {
		p = &pendingFlow{first: now}
		e.pending[key] = p
	}
	p.class, p.remote, p.proto = class, rem, f.Protocol
	p.isRouterWAN = a.isRouter(f.Src) && !a.isLAN(f.Dst) && !a.isRouter(f.Dst)
	p.inB, p.outB, p.inP, p.outP = p.inB+inB, p.outB+outB, p.inP+inP, p.outP+outP
	if now.Sub(p.first) >= a.appHoldWindow {
		a.releasePending(key, st)
		st.giveUp = true
	}
}

// releasePending bucht aufgestaute Deltas unter dem Rueckfallnamen (pend_release).
// The optional proxy-pool contribution is phase-sensitive: ordinary resolution
// happens inside parse_pass(), before router_attribute(); the gone-flow sweep
// calls pend_release() after router_attribute(), where rti/rto are no longer
// consumed and are cleared at the next parse pass.
func (a *Aggregator) releasePending(key string, st *flowState) {
	a.releasePendingWithProxyPool(key, st, true)
}

func (a *Aggregator) releasePendingAfterAttribution(key string, st *flowState) {
	a.releasePendingWithProxyPool(key, st, false)
}

func (a *Aggregator) releasePendingWithProxyPool(key string, st *flowState, addProxyPool bool) {
	e := a.L()
	p := e.pending[key]
	if p == nil {
		return
	}
	delete(e.pending, key)
	sv := ""
	if st != nil {
		sv = st.sv
	}
	dest := p.remote
	if st != nil && st.host != "" {
		dest = regdom(st.host)
	}
	historyAppName := a.appHistoryNameFor(fbname(sv, p.proto))
	appName := a.limitApplicationName(historyAppName)
	a.addAppHostTotalsWithHistory(appName, historyAppName, p.class, p.inB, p.outB, p.inP, p.outP, dest)
	if addProxyPool && p.isRouterWAN {
		a.accountProxyRouterFlow(appName, p.class.remote, p.inB, p.inP, p.outB, p.outP, a.lastPoll)
	}
}

// dropFlow vergisst einen Flow, dessen Ersatz noch vor router_attribute()
// gebucht wird (z.B. Tuple-Reuse); Pending darf in diesem Poll noch in den
// Proxy-Pool eingehen.
func (a *Aggregator) dropFlow(key string) {
	a.dropFlowWithProxyPhase(key, true)
}

// dropFlowAfterAttribution spiegelt den GONE_SWEEP im Original: er laeuft
// nach router_attribute(). pend_release() bucht App-/Host-Totals, aber dessen
// rti/rto-Eintrag wird nicht mehr in qr aufgenommen.
func (a *Aggregator) dropFlowAfterAttribution(key string) {
	a.dropFlowWithProxyPhase(key, false)
}

func (a *Aggregator) dropFlowWithProxyPhase(key string, addProxyPool bool) {
	if a.flowAWKOrder != nil {
		a.flowAWKOrder.Delete(key)
	}
	e := a.L()
	if _, ok := e.pending[key]; ok {
		if addProxyPool {
			a.releasePending(key, e.flows[key])
		} else {
			a.releasePendingAfterAttribution(key, e.flows[key])
		}
	}
	delete(e.flows, key)
}

// flowDisplay: App/Host/Alert fuer die Liste der aktivsten Flows (top_flows).
type flowDPIFields struct {
	Protocol              string
	ProtocolID            uint16
	MasterProtocol        string
	MasterID              uint16
	DetectionGuessed      bool
	SSHClientHASSH        string
	SSHServerHASSH        string
	SSHClientAlgorithms   string
	SSHServerAlgorithms   string
	SSHHostKeyType        string
	SSHHostKeySHA256      string
	SSHSignatureAlgorithm string
	SSHHASSHVersion       string
	GTP                   *NetifyFlowGTP
}

// flowNativeDPIFields retains the state-only accessor used by protocol
// unit tests and non-flow display paths. Flow-row construction uses the
// tuple-aware variant below so SSH fingerprints can be attached independently
// of which resolver supplied the visible application label.
func (a *Aggregator) flowNativeDPIFields(key string) flowDPIFields {
	return a.flowNativeDPIFieldsForFlow(key, Flow{}, 0)
}

func (a *Aggregator) flowNativeDPIFieldsForFlow(key string, flow Flow, now int64) flowDPIFields {
	if a == nil {
		return flowDPIFields{}
	}
	var result flowDPIFields
	// SSH HASSH values are metadata, not an application label. Preserve them
	// even when a stronger Netify/domain source supplied the visible app name.
	if entry, ok := a.lookupFlowNativeDPIEntry(flow, now); ok {
		result.DetectionGuessed = entry.DetectionGuessed
		result.SSHClientHASSH = entry.SSHClientHASSH
		result.SSHServerHASSH = entry.SSHServerHASSH
		result.SSHClientAlgorithms = entry.SSHClientAlgorithms
		result.SSHServerAlgorithms = entry.SSHServerAlgorithms
		result.SSHHostKeyType = entry.SSHHostKeyType
		result.SSHHostKeySHA256 = entry.SSHHostKeySHA256
		result.SSHSignatureAlgorithm = entry.SSHSignatureAlgorithm
		if entry.SSHClientHASSH != "" || entry.SSHServerHASSH != "" {
			result.SSHHASSHVersion = sshHASSHVersion
		}
	}
	if entry, ok := a.lookupFlowNativeGTPEntry(flow, now); ok {
		result.GTP = a.netifyGTPMetadata(entry, flow)
	}
	if a.lbl == nil {
		return result
	}
	st := a.lbl.flows[key]
	if st == nil {
		return result
	}
	if st.softDissectorProtocolSet {
		if st.softDissectorProtocolID != 0 {
			result.Protocol = netifySoftProtocolDisplayName(st.softDissectorProtocolID)
			result.ProtocolID = st.softDissectorProtocolID
			result.MasterProtocol = netifySoftProtocolDisplayName(st.softDissectorMasterID)
			result.MasterID = st.softDissectorMasterID
		}
		return result
	}
	// Preserve the project's established output policy: native DPI protocol
	// metadata is published only for native-DPI-owned labels. The
	// protocol ID is still retained internally above for Netify nsd evaluation.
	if st.appSrc != "native-dpi" || st.nativeDPIProtocolID == 0 {
		return result
	}
	protocol, protocolOK := netifyProtocolInfoByID(st.nativeDPIProtocolID)
	master, masterOK := netifyProtocolInfoByID(st.nativeDPIMasterProtocolID)
	if !protocolOK || !masterOK {
		return result
	}
	result.Protocol, result.ProtocolID = protocol.Name, st.nativeDPIProtocolID
	result.MasterProtocol, result.MasterID = master.Name, st.nativeDPIMasterProtocolID
	return result
}

func (a *Aggregator) flowDisplay(key string, f Flow) (app, host string, destAlert bool) {
	e := a.L()
	st := e.flows[key]
	sv := f.Protocol + "|" + strconv.Itoa(int(f.DstPort))
	if !(f.Protocol == "tcp" || f.Protocol == "udp") {
		sv = ""
	}
	if st != nil && st.app != "" && st.app != "Unknown" && !isZeroAppLabel(st.app) {
		app = st.app
	} else {
		app = fbname(sv, f.Protocol)
	}
	app = e.appDisp(app)
	if st != nil {
		host = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r) {
				return r
			}
			return '_'
		}, st.host)
		destAlert = st.groupHit
	}
	return
}

// addAppHostTotals mirrors addTotals without repeating the device counters,
// which PollWithWiFi has already accounted independently.
func (a *Aggregator) addAppHostTotals(app string, c trafficClass, inB, outB, inP, outP uint64, host string) {
	a.addAppHostTotalsWithHistory(app, app, c, inB, outB, inP, outP, host)
}

// addAppHostTotalsWithHistory keeps the capped app key for existing live and
// hourly accounting while preserving the original canonical label in daily data.
func (a *Aggregator) addAppHostTotalsWithHistory(app, historyApp string, c trafficClass, inB, outB, inP, outP uint64, host string) {
	historyHost := c.remote
	if strings.TrimSpace(host) != "" {
		historyHost = historySafeText(host)
	}
	a.addTotalsWithHistoryKeys(app, historyApp, c, inB, outB, inP, outP, false, historyHost)
	if row := a.devices[c.deviceKey]; row != nil {
		row.Warn = row.Warn || hasWarningMarker(app)
	}
}
