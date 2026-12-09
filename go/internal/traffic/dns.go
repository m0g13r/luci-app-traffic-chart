package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	dnsMaxMappings                = 8192
	dnsMaxPending                 = 4096
	dnsMaxReverseAliasesPerTarget = 16
)

type dnsRule struct {
	key    string
	app    string
	groups []string
	rx     *regexp.Regexp
}

// dnsRuleBucket keeps the original row order for duplicate exact/suffix keys
// without allocating a separate []int for every (usually unique) domain rule.
// Exact application rules use last; suffix application rules use first. Group
// membership uses every row in first + duplicates, preserving source order.
type dnsRuleBucket struct {
	first      int
	last       int
	duplicates []int // includes first, followed by every duplicate row
}

type dnsRuleIndex struct {
	exact    map[string]dnsRuleBucket
	suffix   map[string]dnsRuleBucket
	keywords []int
	regexps  []int
}

type dnsDomainClassification struct {
	app    string
	groups string
}

const dnsDomainClassifyCacheLimit = 4096

type dnsMapEntry struct {
	Client           string
	IP               string
	Host             string
	App              string
	Expiry           int64 // integer view retained for existing callers and diagnostics
	ExpiryAWK        float64
	Groups           string
	Keep             int64 // integer view retained for existing callers and diagnostics
	KeepAWK          float64
	WrittenExpiryAWK float64 // expiry value last published in dns.map (map_fexp)
	// VLANIDs are in-memory capture scope only. The legacy dns.map/dns.old
	// formats remain unchanged; integrated capture snapshots retain this
	// metadata so a hostname observed on one VLAN is not attributed on another.
	VLANIDs []uint16
	// Unscoped preserves a pre-existing legacy/global row when a later answer
	// adds VLAN-specific observations. Unknown-VLAN consumers can continue to
	// use the legacy row while known-VLAN flows use only their scoped key.
	Unscoped bool
}

type dnsPending struct {
	Name      string
	Client    string
	QType     string
	Created   int64
	Transport string
	VLANID    uint16
	VLANKnown bool
}

type dnsAnswer struct {
	Owner string
	Type  string
	Value string
	TTL   int64
}

type dnsObserver struct {
	outDir            string
	captureGeneration string
	rulesPath         string
	rulesModTime      time.Time
	rulesSize         int64
	rulesFileInfo     os.FileInfo // detects atomic replacement even when size and mtime are unchanged
	nextRuleStat      int64
	keepSeconds       int64
	alertGroups       map[string]bool
	rulesOK           bool
	rules             []dnsRule
	ruleIndex         dnsRuleIndex
	classifyCache     map[string]dnsDomainClassification
	pending           map[string]dnsPending
	pendingOrder      *busyboxAWKArray // reproduces trafficchart-dns req_time for-in walks
	pendingOrderKeys  map[string]string
	pendingOrderByKey map[string]string
	entries           map[string]dnsMapEntry
	// mapDirty mirrors trafficchart-dns' dirty flag: do not walk and serialize
	// the complete DNS map on every housekeeping tick when no row needs to be
	// published. WrittenExpiryAWK on each row mirrors the shell's map_fexp
	// threshold without maintaining a second map of duplicated DNS keys.
	mapDirty        bool
	scopeDirty      bool
	nextExpireScan  int64
	entryOrder      *busyboxAWKArray // reproduces trafficchart-dns map_exp for-in walks
	entryOrderKeys  map[string]string
	entryOrderByKey map[string]string
	aliases         map[string]map[string]int64    // client -> alias -> expiry
	aliasTargets    map[string]map[string]string   // client -> alias -> target
	aliasReverse    map[string]map[string][]string // client -> target -> bounded parents in AWK insertion order
	aliasCount      int
	sequence        int64
	liveVersion     string
	oldVersion      string
	// scopeGeneration changes when the VLAN identity of an in-memory DNS row
	// changes without changing the legacy on-disk dns.map representation.
	scopeGeneration     uint64
	lastNow             int64
	lastFlush           int64
	oldLastFlush        int64
	oldSignature        string
	oldSignatureOK      bool
	liveSnapshot        string
	oldSnapshot         string
	liveSnapshotOK      bool
	oldSnapshotOK       bool
	liveScopeSnapshot   string
	oldScopeSnapshot    string
	liveScopeSnapshotOK bool
	oldScopeSnapshotOK  bool
}

func newDNSObserver(outDir, rulesFile string, keepSeconds int64, alertGroups []string) *dnsObserver {
	o := &dnsObserver{
		outDir: outDir, rulesPath: rulesFile, keepSeconds: keepSeconds,
		alertGroups: make(map[string]bool), pending: make(map[string]dnsPending),
		classifyCache: make(map[string]dnsDomainClassification, 256),
		pendingOrder:  newBusyBoxAWKArray(), pendingOrderKeys: make(map[string]string), pendingOrderByKey: make(map[string]string),
		entries: make(map[string]dnsMapEntry), entryOrder: newBusyBoxAWKArray(), entryOrderKeys: make(map[string]string), entryOrderByKey: make(map[string]string),
		aliases: make(map[string]map[string]int64), aliasTargets: make(map[string]map[string]string),
		aliasReverse: make(map[string]map[string][]string),
	}
	for _, group := range alertGroups {
		if group = strings.TrimSpace(group); group != "" {
			o.alertGroups[group] = true
		}
	}
	o.loadRules(rulesFile)
	o.loadExisting()
	return o
}

// dnsKeepSeconds mirrors trafficchart-dns' DNS_KEEP_HOURS validation: zero
// disables retained-old answers, malformed/negative values fall back to 48 h,
// and values above the supported 720 h ceiling are capped at 720 h.
func dnsKeepSeconds(raw string) int64 {
	if raw == "" {
		return 48 * 3600
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 48 * 3600
		}
	}
	if len(raw) > 4 {
		return 720 * 3600
	}
	hours, err := strconv.Atoi(raw)
	if err != nil {
		return 48 * 3600
	}
	if hours > 720 {
		hours = 720
	}
	return int64(hours) * 3600
}

func (o *dnsObserver) loadRules(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	rules := make([]dnsRule, 0, len(o.rules))
	readErr := forEachAWKLine(f, func(record string) {
		line := strings.TrimSpace(record)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 || fields[0] == "" {
			return
		}
		// The original trafficchart-dns loader lower-cases every key,
		// including regexp rules, before matching lower-cased query names.
		key := strings.ToLower(strings.TrimSpace(fields[0]))
		r := dnsRule{key: key, app: strings.TrimSpace(fields[1])}
		if len(fields) >= 3 && fields[2] != "" {
			for _, g := range strings.Split(fields[2], ",") {
				g = strings.TrimSpace(g)
				if o.alertGroups[g] {
					r.groups = append(r.groups, g)
				}
			}
		}
		if strings.HasPrefix(r.key, "r:") {
			compiled, compileErr := regexp.Compile(r.key[2:])
			if compileErr != nil {
				return
			}
			r.rx = compiled
		}
		rules = append(rules, r)
	})
	// The AWK RULES reader has unbounded getline records and only accepts the
	// new ruleset after the entire file closes successfully. Preserve the
	// previous in-memory rules on an actual read/close error, but do not impose
	// a Scanner token limit on a valid rule record.
	if readErr != nil {
		return
	}
	stat, statErr := f.Stat()
	if statErr == nil {
		o.rulesModTime = stat.ModTime()
		o.rulesSize = stat.Size()
		o.rulesFileInfo = stat
	} else {
		o.rulesFileInfo = nil
	}
	o.rules = rules
	o.ruleIndex = buildDNSRuleIndex(rules)
	o.classifyCache = make(map[string]dnsDomainClassification, 256)
	o.rulesOK = true
}

// refreshRules notices an updater publishing a new domains file while capture stays active.
func (o *dnsObserver) refreshRules(now int64) {
	if o.rulesPath == "" || now < o.nextRuleStat {
		return
	}
	o.nextRuleStat = now + 3
	stat, err := os.Stat(o.rulesPath)
	if err != nil {
		return // retain the last known-good rules if /tmp is transiently unavailable
	}
	// The updater publishes with atomic rename. A same-length replacement can
	// retain the old timestamp (for example on coarse-timestamp filesystems),
	// so size+mtime alone is not a sufficient generation check. Compare file
	// identity as well; this catches replacement even when those fields match.
	sameFile := o.rulesFileInfo != nil && os.SameFile(stat, o.rulesFileInfo)
	if o.rulesOK && sameFile && stat.ModTime().Equal(o.rulesModTime) && stat.Size() == o.rulesSize {
		return
	}
	oldRules, oldOK, oldMod, oldSize, oldFileInfo := o.rules, o.rulesOK, o.rulesModTime, o.rulesSize, o.rulesFileInfo
	o.rulesOK = false
	o.loadRules(o.rulesPath)
	if !o.rulesOK {
		o.rules, o.rulesOK, o.rulesModTime, o.rulesSize, o.rulesFileInfo = oldRules, oldOK, oldMod, oldSize, oldFileInfo
		return
	}
	for key, entry := range o.entries {
		app, groups := o.classifyDomain(entry.Host)
		if entry.App != app || entry.Groups != groups {
			entry.App, entry.Groups = app, groups
			o.entries[key] = entry
			o.mapDirty = true
		}
	}
}

func (o *dnsObserver) loadExisting() {
	startedAt := time.Now()
	restoreNow := startedAt.Unix()
	var parsedRows, classifiedRows int
	for _, name := range []string{"dns.map", "dns.old"} {
		path := filepath.Join(o.outDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		version, versionPresent := readAWKGetlineRecord(path + ".ver")
		scopeRows, scopeSnapshot, scopePresent, scopeValid := readDNSMapScope(path+".scope", version, versionPresent, string(data))
		if scopePresent && !scopeValid {
			// A sidecar/version mismatch can result from an interrupted atomic
			// publication. Never reinterpret VLAN-scoped rows as global legacy
			// rows: that would leak a hostname across isolated networks. Fail
			// closed for this generation and let fresh DNS observations rebuild it.
			log.Printf("trafficchartd capture: ignoring %s because DNS scope metadata is invalid or does not match its version", name)
			if name == "dns.map" {
				o.liveSnapshot, o.liveSnapshotOK, o.liveVersion = string(data), true, version
				o.mapDirty, o.scopeDirty = true, true
			} else {
				o.oldSnapshot, o.oldSnapshotOK, o.oldVersion = string(data), true, version
				o.oldSignatureOK = false
			}
			continue
		}
		if versionPresent {
			if name == "dns.map" {
				o.liveSnapshot, o.liveSnapshotOK = string(data), true
				o.liveVersion = version
			} else {
				o.oldSnapshot, o.oldSnapshotOK = string(data), true
				o.oldVersion = version
			}
		}
		if scopePresent {
			if name == "dns.map" {
				o.liveScopeSnapshot, o.liveScopeSnapshotOK = scopeSnapshot, true
			} else {
				o.oldScopeSnapshot, o.oldScopeSnapshotOK = scopeSnapshot, true
			}
		} else if name == "dns.map" {
			// Maps written before VLAN-scope sidecars are legacy/global. Keep
			// their established behavior, then publish an explicit sidecar on
			// the next flush so later scope changes survive daemon restarts.
			o.scopeDirty = true
		}
		_ = forEachAWKLine(bytes.NewReader(data), func(record string) {
			fields := strings.Split(record, "\t")
			entry, ok := parseDNSObserverRestoreEntryFields(fields, restoreNow)
			if !ok {
				return
			}
			if scopeRow, scoped := scopeRows[dnsEntryKey(entry.Client, entry.IP, entry.Host)]; scoped {
				entry.VLANIDs = append([]uint16(nil), scopeRow.VLANIDs...)
				entry.Unscoped = scopeRow.Unscoped
				if len(entry.VLANIDs) != 0 {
					o.scopeGeneration++
				}
			}
			parsedRows++
			client, ip, host := entry.Client, entry.IP, entry.Host
			savedApp, savedGroups := entry.App, entry.Groups
			if o.rulesOK {
				entry.App, entry.Groups = o.classifyDomain(host)
				classifiedRows++
				if entry.App != savedApp || entry.Groups != savedGroups {
					o.mapDirty = true
				}
			}
			// trafficchart-dns restores map_fexp from the expiry in each
			// accepted row; subsequent small TTL refreshes are compared with
			// this persisted value rather than the in-memory expiry.
			entry.WrittenExpiryAWK = dnsMapExpiryValue(entry)
			key := dnsEntryKey(client, ip, host)
			if old, ok := o.entries[key]; !ok {
				o.entries[key] = entry
				o.rememberEntryOrder(key, entry)
			} else {
				o.mapDirty = true
				// trafficchart-dns marks every duplicate dirty, but rejects the
				// entire row when its expiry is lower. A larger keep-until value
				// alone must not replace app/groups/expiry/keep from the older row.
				if busyBoxAWKLessThan(dnsMapExpiryValue(entry), dnsMapExpiryValue(old)) {
					return
				}
				// Equal or later expiry replaces the complete row while preserving
				// the original AWK array slot/order for this key.
				o.entries[key] = entry
				o.mapDirty = true
			}
		})
	}
	if parsedRows != 0 {
		log.Printf("trafficchartd capture: parsed %d DNS rows (%d classified, %d domain rules) in %s",
			parsedRows, classifiedRows, len(o.rules), time.Since(startedAt).Round(time.Millisecond))
	}
}

func (o *dnsObserver) processAnswers(client, query, qtype string, answers []dnsAnswer, now int64) {
	o.processAnswersWithVLAN(client, query, qtype, answers, now, 0, false)
}

func (o *dnsObserver) processAnswersWithVLAN(client, query, qtype string, answers []dnsAnswer, now int64, vlanID uint16, vlanKnown bool) {
	if client == "" {
		return
	}
	client = canonicalDNSIP(client)
	aliasClient := client
	if vlanKnown {
		aliasClient += "\x00vlan=" + strconv.FormatUint(uint64(vlanID), 10)
	}
	if query != "" {
		query = cleanDNSName(query)
	}
	if client == "" || query != "" && !validDNSName(query) {
		return
	}
	o.lastNow = now
	qtype = strings.ToUpper(qtype)

	aliases := make(map[string]dnsAnswer)
	aliasRecords := 0
	fallbackHost := ""
	for _, answer := range answers {
		if answer.Type != "CNAME" && answer.Type != "HTTPS-ALIAS" && answer.Type != "SVCB-ALIAS" {
			continue
		}
		// The legacy handle_resp() accepts HTTPS/SVCB alias-mode records only
		// for HTTPS/SVCB questions. Such records can appear in additional
		// sections of an A/AAAA response; treating them as aliases would make
		// unrelated glue addresses reachable from the queried owner.
		if (answer.Type == "HTTPS-ALIAS" || answer.Type == "SVCB-ALIAS") && qtype != "" && qtype != "HTTPS" && qtype != "SVCB" {
			continue
		}
		aliasRecords++
		// trafficchart-dns keeps `cn` as the last valid alias target and uses
		// it as the host when a response arrives without a matching request.
		// The wire decoder only emits valid alias targets, so every row here
		// corresponds to the original AWK's `validname(x)` branch.
		fallbackHost = answer.Value
		owner := answer.Owner
		// Use the queried name only if a decoder supplies an ownerless alias record.
		if owner == "" && aliasRecords == 1 {
			owner = query
		}
		if owner != "" {
			if _, exists := aliases[owner]; !exists {
				aliases[owner] = answer
			}
		}
	}
	startName := query
	if startName == "" {
		startName = fallbackHost
	}
	relevant := make(map[string]bool)
	if startName != "" {
		relevant[startName] = true
	}
	minimumAliasTTL := int64(-1)
	current := startName
	for depth := 0; depth < 8; depth++ {
		alias, ok := aliases[current]
		if !ok || alias.Value == "" || relevant[alias.Value] {
			break
		}
		ttl := alias.TTL
		if ttl < 0 {
			ttl = 60
		}
		if ttl > 3600 {
			ttl = 3600
		}
		if minimumAliasTTL < 0 || ttl < minimumAliasTTL {
			minimumAliasTTL = ttl
		}
		relevant[alias.Value] = true
		if ttl > 0 {
			o.setAlias(aliasClient, current, alias.Value, now+ttl)
		} else {
			o.deleteAlias(aliasClient, current)
		}
		current = alias.Value
	}

	eligible := func(answer dnsAnswer) bool {
		if answer.Type == "A" {
			return qtype != "AAAA"
		}
		if answer.Type == "AAAA" {
			return qtype != "A"
		}
		if answer.Type == "HTTPS" || answer.Type == "SVCB" {
			return qtype == "" || qtype == "HTTPS" || qtype == "SVCB"
		}
		return false
	}
	haveOwner := false
	for _, answer := range answers {
		if eligible(answer) && answer.Owner != "" {
			haveOwner = true
		}
	}
	for _, answer := range answers {
		if !eligible(answer) {
			continue
		}
		if answer.Owner != "" && !relevant[answer.Owner] || answer.Owner == "" && haveOwner {
			continue
		}
		ttl := answer.TTL
		if ttl < 0 {
			ttl = 60
		}
		if ttl > 86400 {
			ttl = 86400
		}
		if minimumAliasTTL >= 0 && ttl > minimumAliasTTL {
			ttl = minimumAliasTTL
		}
		if !netipAddrValid(answer.Value) {
			continue
		}
		host := query
		if host == "" {
			host = fallbackHost
		}
		if host == "" {
			continue
		}
		expiry := now + ttl
		o.putWithVLAN(client, answer.Value, host, expiry, vlanID, vlanKnown)
		if expiry > now {
			o.propagateAliasesWithVLAN(client, aliasClient, answer.Value, host, expiry, now, vlanID, vlanKnown)
		}
	}
}

func (o *dnsObserver) setAlias(client, parent, target string, expiry int64) {
	if o.aliases[client] == nil {
		o.aliases[client] = make(map[string]int64)
	}
	if o.aliasTargets[client] == nil {
		o.aliasTargets[client] = make(map[string]string)
	}
	oldTarget, exists := o.aliasTargets[client][parent]
	if !exists {
		if o.aliasCount >= dnsMaxMappings {
			return
		}
		o.aliasCount++
	} else {
		o.removeAliasReverse(client, oldTarget, parent)
	}
	o.aliases[client][parent] = expiry
	o.aliasTargets[client][parent] = target

	// trafficchart-dns stores reverse parents in an AWK string list and
	// propagates them in insertion order. A Go map loses that order, which can
	// change BusyBox hash-chain order for newly inserted DNS mappings and in
	// turn alter flush order or capacity eviction. Keep the same bounded list.
	if o.aliasReverse[client] == nil {
		o.aliasReverse[client] = make(map[string][]string)
	}
	parents := o.aliasReverse[client][target]
	if len(parents) < dnsMaxReverseAliasesPerTarget {
		found := false
		for _, existingParent := range parents {
			if existingParent == parent {
				found = true
				break
			}
		}
		if !found {
			o.aliasReverse[client][target] = append(parents, parent)
		}
	}
}

func (o *dnsObserver) removeAliasReverse(client, target, parent string) {
	if targets := o.aliasReverse[client]; targets != nil {
		if parents := targets[target]; len(parents) != 0 {
			for i, candidate := range parents {
				if candidate == parent {
					parents = append(parents[:i], parents[i+1:]...)
					break
				}
			}
			if len(parents) == 0 {
				delete(targets, target)
			} else {
				targets[target] = parents
			}
		}
		if len(targets) == 0 {
			delete(o.aliasReverse, client)
		}
	}
}

func (o *dnsObserver) deleteAlias(client, parent string) {
	if _, exists := o.aliases[client][parent]; exists {
		target := o.aliasTargets[client][parent]
		delete(o.aliases[client], parent)
		delete(o.aliasTargets[client], parent)
		o.removeAliasReverse(client, target, parent)
		o.aliasCount--
	}
	if len(o.aliases[client]) == 0 {
		delete(o.aliases, client)
		delete(o.aliasTargets, client)
	}
}

func (o *dnsObserver) propagateAliases(client, ip, host string, expiry, now int64) {
	o.propagateAliasesWithVLAN(client, client, ip, host, expiry, now, 0, false)
}

func (o *dnsObserver) propagateAliasesWithVLAN(client, aliasClient, ip, host string, expiry, now int64, vlanID uint16, vlanKnown bool) {
	visited := map[string]bool{host: true}
	current := []struct {
		name  string
		until int64
	}{{host, expiry}}
	for depth := 0; depth < 8 && len(current) > 0; depth++ {
		next := make([]struct {
			name  string
			until int64
		}, 0)
		for _, child := range current {
			for _, parent := range o.aliasReverse[aliasClient][child.name] {
				if visited[parent] || o.aliasTargets[aliasClient][parent] != child.name {
					continue
				}
				expiry := o.aliases[aliasClient][parent]
				if expiry <= now {
					continue
				}
				until := child.until
				if expiry < until {
					until = expiry
				}
				if until > now {
					o.putWithVLAN(client, ip, parent, until, vlanID, vlanKnown)
					visited[parent] = true
					next = append(next, struct {
						name  string
						until int64
					}{parent, until})
				}
			}
		}
		current = next
	}
}

func dnsContainsVLANID(values []uint16, target uint16) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func (o *dnsObserver) put(client, ip, host string, expiry int64) {
	o.putWithVLAN(client, ip, host, expiry, 0, false)
}

func (o *dnsObserver) putWithVLAN(client, ip, host string, expiry int64, vlanID uint16, vlanKnown bool) {
	client, ip, host = canonicalDNSIP(client), canonicalDNSIP(ip), cleanDNSName(host)
	if client == "" || ip == "" || !validDNSName(host) {
		return
	}
	if parsed, err := netip.ParseAddr(ip); err == nil && (parsed.IsUnspecified() || parsed.IsLoopback()) {
		return
	}
	key := dnsEntryKey(client, ip, host)
	old, exists := o.entries[key]
	if expiry <= o.lastNow {
		if exists {
			delete(o.entries, key)
			o.forgetEntryOrder(key)
			o.mapDirty = true
		}
		return
	}
	app, groups := old.App, old.Groups
	if o.rulesOK {
		app, groups = o.classifyDomain(host)
	}
	if !exists && len(o.entries) >= dnsMaxMappings {
		o.expire(o.lastNow)
		if len(o.entries) >= dnsMaxMappings {
			// trafficchart-dns first finds the minimum expiry in one AWK hash
			// walk, then removes the first matching entry in a second walk.
			// Because no insertion/deletion occurs between those loops, this is
			// equivalent to the first minimum in the same BusyBox walk order.
			o.ensureEntryOrder()
			victim := ""
			oldest := float64(0)
			for _, walkKey := range o.entryOrder.Keys() {
				candidate := o.entryOrderKeys[walkKey]
				entry, ok := o.entries[candidate]
				if ok && (oldest == 0 || busyBoxAWKLessThan(dnsMapExpiryValue(entry), oldest)) {
					oldest, victim = dnsMapExpiryValue(entry), candidate
				}
			}
			if victim != "" {
				delete(o.entries, victim)
				o.forgetEntryOrder(victim)
				o.mapDirty = true
			}
		}
	}
	keep := expiry + o.keepSeconds
	keepAWK := float64(keep)
	if exists && busyBoxAWKGreaterThan(dnsMapKeepValue(old), keepAWK) {
		keepAWK = dnsMapKeepValue(old)
		keep = int64ViewOfAWKNumber(keepAWK)
	}
	vlanIDs := append([]uint16(nil), old.VLANIDs...)
	unscoped := old.Unscoped
	if exists && len(old.VLANIDs) == 0 && vlanKnown {
		// The row was already available through the legacy unscoped map. Keep
		// that compatibility for flows without VLAN ancillary data while adding
		// the newly observed VLAN-specific identity.
		unscoped = true
	}
	if vlanKnown && !dnsContainsVLANID(vlanIDs, vlanID) {
		vlanIDs = append(vlanIDs, vlanID)
		o.scopeGeneration++
		o.scopeDirty = true
	}
	newEntry := dnsMapEntry{Client: client, IP: ip, Host: host, App: app, Expiry: expiry, ExpiryAWK: float64(expiry), Groups: groups, Keep: keep, KeepAWK: keepAWK, WrittenExpiryAWK: old.WrittenExpiryAWK, VLANIDs: vlanIDs, Unscoped: unscoped}
	// Match the original AWK reader: new mappings, changed app/group
	// classifications, and expiries more than 30 seconds beyond the last
	// written row mark the map dirty. Small TTL refreshes only update memory.
	if !exists || old.Host != newEntry.Host || old.App != newEntry.App || old.Groups != newEntry.Groups ||
		float64(expiry) > old.WrittenExpiryAWK+30 {
		o.mapDirty = true
	}
	o.entries[key] = newEntry
	if !exists {
		o.rememberEntryOrder(key, o.entries[key])
	}
}

// invalidateAmbiguousGTPDNSFlow removes DNS state that can no longer be
// assigned to one subscriber tunnel. A GTP collision is keyed by the inner
// transport tuple, so only packets to/from DNS port 53 identify the client
// endpoint whose pending requests and answer rows are affected here.
func (o *dnsObserver) invalidateAmbiguousGTPDNSFlow(packet networkPacket) {
	if o == nil || (packet.srcPort != 53 && packet.dstPort != 53) {
		return
	}
	client := packet.src
	if packet.srcPort == 53 {
		client = packet.dst
	}
	clientIP := canonicalDNSIP(client.String())
	if clientIP == "" {
		return
	}
	for key, pending := range o.pending {
		if pending.Client != clientIP {
			continue
		}
		if packet.vlanKnown && pending.VLANKnown && pending.VLANID != packet.vlanID {
			continue
		}
		delete(o.pending, key)
		o.forgetPendingOrder(key)
	}

	changed := false
	for key, entry := range o.entries {
		if entry.Client != clientIP {
			continue
		}
		if packet.vlanKnown && !entry.Unscoped && len(entry.VLANIDs) != 0 {
			remaining := make([]uint16, 0, len(entry.VLANIDs))
			removed := false
			for _, vlanID := range entry.VLANIDs {
				if vlanID == packet.vlanID {
					removed = true
					continue
				}
				remaining = append(remaining, vlanID)
			}
			if !removed {
				continue
			}
			if len(remaining) != 0 {
				entry.VLANIDs = remaining
				o.entries[key] = entry
				changed = true
				continue
			}
		}
		delete(o.entries, key)
		o.forgetEntryOrder(key)
		o.mapDirty = true
		changed = true
	}
	if aliases := o.aliases[clientIP]; len(aliases) != 0 {
		for parent := range aliases {
			o.deleteAlias(clientIP, parent)
		}
		changed = true
	}
	if changed {
		// The legacy dns.map bytes do not encode VLAN scope. The in-memory
		// capture snapshot does, so advance its scope generation even when a
		// deletion only changes the VLANIDs retained on an existing row.
		o.scopeGeneration++
		o.scopeDirty = true
	}
}

// classifyDomainApp is the linear reference implementation retained for
// parity tests. Production DNS restoration uses the prebuilt dnsRuleIndex in
// classifyDNSDomain. Exact rows win; otherwise the longest matching suffix
// overrides the longest keyword.
func classifyDomainApp(rules []dnsRule, host string) string {
	var exact, suffix, keyword *dnsRule
	for i := range rules {
		r := &rules[i]
		switch {
		case strings.HasPrefix(r.key, "="):
			if host == strings.TrimPrefix(r.key, "=") {
				exact = r
			}
		case strings.HasPrefix(r.key, "~"):
			term := strings.TrimPrefix(r.key, "~")
			if term != "" && strings.Contains(host, term) &&
				(keyword == nil || len(term) > len(strings.TrimPrefix(keyword.key, "~")) ||
					(len(term) == len(strings.TrimPrefix(keyword.key, "~")) && term < strings.TrimPrefix(keyword.key, "~"))) {
				keyword = r
			}
		case strings.HasPrefix(r.key, "r:"):
			// Regexp entries only contribute warning groups.
		default:
			if host == r.key || strings.HasSuffix(host, "."+r.key) {
				if suffix == nil || len(r.key) > len(suffix.key) {
					suffix = r
				}
			}
		}
	}
	if exact != nil && exact.app != "" {
		return exact.app
	}
	app := ""
	if keyword != nil {
		app = keyword.app
	}
	if suffix != nil {
		app = suffix.app
	}
	return app
}

func (o *dnsObserver) classifyDomain(host string) (string, string) {
	if cached, ok := o.classifyCache[host]; ok {
		return cached.app, cached.groups
	}
	classified := classifyDNSDomain(o.rules, o.ruleIndex, host)
	if o.classifyCache == nil {
		o.classifyCache = make(map[string]dnsDomainClassification, 256)
	}
	// Match trafficchart-dns' bounded per-name app/groups caches. Clearing at
	// 4096 avoids unbounded growth on routers seeing arbitrary hostnames.
	if len(o.classifyCache) >= dnsDomainClassifyCacheLimit {
		o.classifyCache = make(map[string]dnsDomainClassification, 256)
	}
	o.classifyCache[host] = classified
	return classified.app, classified.groups
}

func buildDNSRuleIndex(rules []dnsRule) dnsRuleIndex {
	index := dnsRuleIndex{
		exact:  make(map[string]dnsRuleBucket),
		suffix: make(map[string]dnsRuleBucket),
	}
	for i := range rules {
		key := rules[i].key
		switch {
		case strings.HasPrefix(key, "="):
			addDNSRuleBucket(index.exact, key[1:], i)
		case strings.HasPrefix(key, "~"):
			if len(key) > 1 {
				index.keywords = append(index.keywords, i)
			}
		case strings.HasPrefix(key, "r:"):
			if rules[i].rx != nil {
				index.regexps = append(index.regexps, i)
			}
		default:
			addDNSRuleBucket(index.suffix, key, i)
		}
	}
	return index
}

func addDNSRuleBucket(index map[string]dnsRuleBucket, key string, row int) {
	bucket, exists := index[key]
	if !exists {
		index[key] = dnsRuleBucket{first: row, last: row}
		return
	}
	if bucket.duplicates == nil {
		bucket.duplicates = []int{bucket.first, row}
	} else {
		bucket.duplicates = append(bucket.duplicates, row)
	}
	bucket.last = row
	index[key] = bucket
}

func appendDNSRuleBucketRows(dst []int, bucket dnsRuleBucket) []int {
	dst = append(dst, bucket.first)
	if bucket.duplicates != nil {
		dst = append(dst, bucket.duplicates[1:]...)
	}
	return dst
}

// classifyDNSDomain is the indexed equivalent of the original trafficchart-dns
// rule walk. Exact, suffix, keyword and regexp matches retain the Go port's
// existing precedence and group ordering while avoiding a full scan of the
// (potentially 100k+) domain table for every restored DNS-map row.
func classifyDNSDomain(rules []dnsRule, index dnsRuleIndex, host string) dnsDomainClassification {
	var exact *dnsRule
	if bucket, ok := index.exact[host]; ok {
		exact = &rules[bucket.last] // last exact row wins in the legacy Go classifier
	}

	var keyword *dnsRule
	keywordTerm := ""
	for _, row := range index.keywords {
		rule := &rules[row]
		term := rule.key[1:]
		if strings.Contains(host, term) && (keyword == nil || len(term) > len(keywordTerm) ||
			(len(term) == len(keywordTerm) && term < keywordTerm)) {
			keyword = rule
			keywordTerm = term
		}
	}

	var suffix *dnsRule
	for candidate := host; ; {
		if bucket, ok := index.suffix[candidate]; ok {
			suffix = &rules[bucket.first] // most-specific suffix; first duplicate wins
			break
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}

	app := ""
	if keyword != nil {
		app = keyword.app
	}
	if suffix != nil {
		app = suffix.app // a suffix row overrides a keyword, even with an empty app
	}
	if exact != nil && exact.app != "" {
		app = exact.app
	}

	// Collect only matching row numbers, then sort them into source order. The
	// previous implementation scanned every rule twice and allocated a fresh
	// uniqueness map for each matching row. This keeps groups byte-for-byte in
	// source order while work is proportional to matches plus keyword/regex rows.
	matched := make([]int, 0, 8)
	if bucket, ok := index.exact[host]; ok {
		matched = appendDNSRuleBucketRows(matched, bucket)
	}
	for candidate := host; ; {
		if bucket, ok := index.suffix[candidate]; ok {
			matched = appendDNSRuleBucketRows(matched, bucket)
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}
	for _, row := range index.keywords {
		if strings.Contains(host, rules[row].key[1:]) {
			matched = append(matched, row)
		}
	}
	for _, row := range index.regexps {
		if rules[row].rx.MatchString(host) {
			matched = append(matched, row)
		}
	}
	sort.Ints(matched)

	groups := make([]string, 0, 4)
	seenGroups := make(map[string]struct{}, 4)
	for _, row := range matched {
		for _, group := range rules[row].groups {
			if group == "" {
				continue
			}
			if _, exists := seenGroups[group]; exists {
				continue
			}
			seenGroups[group] = struct{}{}
			groups = append(groups, group)
		}
	}
	return dnsDomainClassification{app: app, groups: strings.Join(groups, ",")}
}

func appendUniqueStrings(dst []string, src ...string) []string {
	seen := make(map[string]bool, len(dst)+len(src))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range src {
		if s != "" && !seen[s] {
			dst = append(dst, s)
			seen[s] = true
		}
	}
	return dst
}

func (o *dnsObserver) expirePending(now int64) {
	for key, pending := range o.pending {
		if pending.Created+30 <= now {
			delete(o.pending, key)
			o.forgetPendingOrder(key)
		}
	}
}

func (o *dnsObserver) expire(now int64) {
	for key, entry := range o.entries {
		if busyBoxAWKLessEqual(dnsMapKeepValue(entry), float64(now)) {
			delete(o.entries, key)
			o.forgetEntryOrder(key)
			o.mapDirty = true
		}
	}
	for client, aliases := range o.aliases {
		for parent, expiry := range aliases {
			if expiry <= now {
				o.deleteAlias(client, parent)
			}
		}
	}
	o.expirePending(now)
}

func (o *dnsObserver) flush(now int64, force bool) error {
	if now <= 0 {
		now = time.Now().Unix()
	}
	clockMovedBack := o.lastNow != 0 && now < o.lastNow
	o.lastNow = now
	// trafficchart-dns runs expire_maps() at most every five seconds. The Go
	// ticker is one second because it also services unrelated capture tasks;
	// do not turn that into a full DNS-map scan on every tick.
	if o.nextExpireScan == 0 || now >= o.nextExpireScan || clockMovedBack {
		o.expire(now)
		o.nextExpireScan = now + 5
	}
	// The reference reader flushes only when dirty and only every
	// FLUSH_S=max(INTERVAL/2,2) seconds. Avoid rebuilding the ordered map and
	// allocating a complete snapshot when no observable DNS row changed.
	if !force {
		if !o.mapDirty && !o.scopeDirty && o.liveScopeSnapshotOK {
			return nil
		}
		if o.lastFlush != 0 && now >= o.lastFlush && now-o.lastFlush < 2 {
			return nil
		}
	}
	live := make([]dnsMapEntry, 0, len(o.entries))
	o.ensureEntryOrder()
	// The original flush() and flush_old() each traverse map_exp with a
	// BusyBox awk for-in loop. Filtering the same walk preserves the exact
	// row order in the live snapshot. Retained rows are published separately
	// on DNS packet arrival (or at final shutdown), like the shell worker.
	o.entryOrder.Range(func(walkKey string) bool {
		key := o.entryOrderKeys[walkKey]
		entry, exists := o.entries[key]
		if exists && busyBoxAWKGreaterThan(dnsMapExpiryValue(entry), float64(now)) {
			live = append(live, entry)
		}
		return true
	})
	if err := o.writeMap("dns.map", "dns.map.ver", live, now); err != nil {
		return err
	}
	o.mapDirty = false
	o.lastFlush = now
	if force {
		return o.flushOld(now, true)
	}
	return nil
}

func (o *dnsObserver) flushOldOnCapturePacket(now int64) error {
	if now <= 0 {
		now = time.Now().Unix()
	}
	o.lastNow = now
	return o.flushOld(now, false)
}

func (o *dnsObserver) flushOld(now int64, force bool) error {
	// flushOldOnCapturePacket() is called for every DNS packet. The old map is
	// intentionally refreshed at most once per minute; check the cadence
	// before walking the full DNS map to build its retained-entry snapshot.
	if !force && o.oldLastFlush != 0 && now >= o.oldLastFlush && now-o.oldLastFlush < 60 {
		return nil
	}
	old := o.retainedEntries(now)
	if !o.shouldFlushOld(now, force, old) {
		return nil
	}
	if err := o.writeMap("dns.old", "dns.old.ver", old, now); err != nil {
		return err
	}
	o.oldSignature = dnsOldSignature(old)
	o.oldSignatureOK = true
	return nil
}

func (o *dnsObserver) retainedEntries(now int64) []dnsMapEntry {
	old := make([]dnsMapEntry, 0, len(o.entries))
	o.ensureEntryOrder()
	o.entryOrder.Range(func(walkKey string) bool {
		key := o.entryOrderKeys[walkKey]
		entry, exists := o.entries[key]
		if exists &&
			!busyBoxAWKGreaterThan(dnsMapExpiryValue(entry), float64(now)) &&
			busyBoxAWKGreaterThan(dnsMapKeepValue(entry), float64(now)) {
			old = append(old, entry)
		}
		return true
	})
	return old
}

func (o *dnsObserver) shouldFlushOld(now int64, force bool, entries []dnsMapEntry) bool {
	if !force && o.oldLastFlush != 0 && now >= o.oldLastFlush && now-o.oldLastFlush < 60 {
		return false
	}
	o.oldLastFlush = now
	signature := dnsOldSignature(entries)
	return !o.oldSignatureOK || signature != o.oldSignature
}

func dnsOldSignature(entries []dnsMapEntry) string {
	var expirySum, keepSum float64
	var scopes strings.Builder
	for _, entry := range entries {
		expirySum += dnsMapExpiryValue(entry)
		keepSum += dnsMapKeepValue(entry)
		if len(entry.VLANIDs) != 0 || entry.Unscoped {
			fmt.Fprintf(&scopes, "%s\x00%s\x00%s:%t:", entry.Client, entry.IP, entry.Host, entry.Unscoped)
			for _, vlanID := range entry.VLANIDs {
				fmt.Fprintf(&scopes, "%d,", vlanID)
			}
			scopes.WriteByte('\n')
		}
	}
	return fmt.Sprintf("%d:%.0f:%.0f:%s", len(entries), expirySum, keepSum, scopes.String())
}

type dnsMapScopeSidecar struct {
	Version     string                  `json:"version"`
	MapSHA256   string                  `json:"map_sha256"`
	ScopeSHA256 string                  `json:"scope_sha256"`
	Rows        []dnsMapScopeSidecarRow `json:"rows,omitempty"`
}

type dnsMapScopeSidecarRow struct {
	Client   string   `json:"client"`
	IP       string   `json:"ip"`
	Host     string   `json:"host"`
	VLANIDs  []uint16 `json:"vlans"`
	Unscoped bool     `json:"unscoped,omitempty"`
}

func dnsMapScopeSnapshot(version, mapSnapshot string, entries []dnsMapEntry) (string, error) {
	mapDigest := sha256.Sum256([]byte(mapSnapshot))
	metadata := dnsMapScopeSidecar{Version: strings.TrimSpace(version), MapSHA256: hex.EncodeToString(mapDigest[:])}
	for _, entry := range entries {
		if len(entry.VLANIDs) == 0 && !entry.Unscoped {
			continue
		}
		metadata.Rows = append(metadata.Rows, dnsMapScopeSidecarRow{
			Client: entry.Client, IP: entry.IP, Host: entry.Host,
			VLANIDs: append([]uint16(nil), entry.VLANIDs...), Unscoped: entry.Unscoped,
		})
	}
	rowsJSON, err := json.Marshal(metadata.Rows)
	if err != nil {
		return "", err
	}
	scopeDigest := sha256.Sum256(rowsJSON)
	metadata.ScopeSHA256 = hex.EncodeToString(scopeDigest[:])
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return "", err
	}
	return string(encoded) + "\n", nil
}

func readDNSMapScope(path, expectedVersion string, versionPresent bool, mapSnapshot string) (map[string]dnsMapScopeSidecarRow, string, bool, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", false, true
		}
		return nil, "", true, false
	}
	var metadata dnsMapScopeSidecar
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, string(data), true, false
	}
	if versionPresent {
		if metadata.Version != expectedVersion {
			return nil, string(data), true, false
		}
	} else if metadata.Version != "" {
		return nil, string(data), true, false
	}
	mapDigest := sha256.Sum256([]byte(mapSnapshot))
	if metadata.MapSHA256 != hex.EncodeToString(mapDigest[:]) {
		return nil, string(data), true, false
	}
	rowsJSON, err := json.Marshal(metadata.Rows)
	if err != nil {
		return nil, string(data), true, false
	}
	scopeDigest := sha256.Sum256(rowsJSON)
	if metadata.ScopeSHA256 != hex.EncodeToString(scopeDigest[:]) {
		return nil, string(data), true, false
	}
	rows := make(map[string]dnsMapScopeSidecarRow, len(metadata.Rows))
	for _, row := range metadata.Rows {
		if row.Client == "" || row.IP == "" || row.Host == "" || len(row.VLANIDs) == 0 && !row.Unscoped {
			return nil, string(data), true, false
		}
		seen := make(map[uint16]bool, len(row.VLANIDs))
		for _, vlanID := range row.VLANIDs {
			if vlanID > 4095 || seen[vlanID] {
				return nil, string(data), true, false
			}
			seen[vlanID] = true
		}
		key := dnsEntryKey(row.Client, row.IP, row.Host)
		if _, duplicate := rows[key]; duplicate {
			return nil, string(data), true, false
		}
		row.VLANIDs = append([]uint16(nil), row.VLANIDs...)
		rows[key] = row
	}
	return rows, string(data), true, true
}

func writeDNSAtomicFile(path, contents string) error {
	tmp := path + ".tmp." + strconv.Itoa(os.Getpid())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(contents); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (o *dnsObserver) writeMap(filename, version string, entries []dnsMapEntry, now int64) error {
	if !captureGenerationCurrent(o.outDir, o.captureGeneration) {
		// Ignore a late EOF/flush from a reader belonging to an older capture
		// generation. Its observations must not overwrite the current maps.
		return nil
	}
	var content strings.Builder
	for _, entry := range entries {
		if _, err := fmt.Fprintf(&content, "%s\t%s\t%s\t%s\t%.0f\t%s\t%.0f\n", entry.Client, entry.IP, entry.Host, entry.App, dnsMapExpiryValue(entry), entry.Groups, dnsMapKeepValue(entry)); err != nil {
			return err
		}
	}
	snapshot := content.String()
	knownMap, previousMap := false, ""
	knownScope, previousScope := false, ""
	currentVersion := ""
	if filename == "dns.map" {
		knownMap, previousMap = o.liveSnapshotOK, o.liveSnapshot
		knownScope, previousScope = o.liveScopeSnapshotOK, o.liveScopeSnapshot
		currentVersion = o.liveVersion
	} else if filename == "dns.old" {
		knownMap, previousMap = o.oldSnapshotOK, o.oldSnapshot
		knownScope, previousScope = o.oldScopeSnapshotOK, o.oldScopeSnapshot
		currentVersion = o.oldVersion
	} else {
		return fmt.Errorf("unsupported DNS map %q", filename)
	}
	mapChanged := !knownMap || snapshot != previousMap
	nextSequence := o.sequence
	versionValue := strings.TrimSpace(currentVersion)
	if mapChanged {
		nextSequence++
		versionValue = strings.TrimSpace(formatCaptureMapVersion(o.captureGeneration, now, uint64(nextSequence)))
	}
	scopeSnapshot, err := dnsMapScopeSnapshot(versionValue, snapshot, entries)
	if err != nil {
		return err
	}
	scopeChanged := !knownScope || scopeSnapshot != previousScope
	if !mapChanged && !scopeChanged {
		if filename == "dns.map" {
			o.rememberWrittenLiveExpiries(entries)
		}
		return nil
	}

	// The sidecar carries the version token of the corresponding legacy map.
	// The token is the commit marker: after a crash between file renames, the
	// loader rejects mismatched scope metadata rather than treating a scoped
	// hostname as globally applicable.
	if err := writeDNSAtomicFile(filepath.Join(o.outDir, filename+".scope"), scopeSnapshot); err != nil {
		return err
	}
	if mapChanged {
		if err := writeDNSAtomicFile(filepath.Join(o.outDir, filename), snapshot); err != nil {
			return err
		}
		verValue := formatCaptureMapVersion(o.captureGeneration, now, uint64(nextSequence))
		if err := writeDNSAtomicFile(filepath.Join(o.outDir, version), verValue); err != nil {
			return err
		}
		o.sequence = nextSequence
		if filename == "dns.map" {
			o.liveVersion = strings.TrimSpace(verValue)
		} else {
			o.oldVersion = strings.TrimSpace(verValue)
		}
	}
	if filename == "dns.map" {
		o.liveSnapshot, o.liveSnapshotOK = snapshot, true
		o.liveScopeSnapshot, o.liveScopeSnapshotOK = scopeSnapshot, true
		o.scopeDirty = false
		o.rememberWrittenLiveExpiries(entries)
	} else {
		o.oldSnapshot, o.oldSnapshotOK = snapshot, true
		o.oldScopeSnapshot, o.oldScopeSnapshotOK = scopeSnapshot, true
	}
	return nil
}

// rememberWrittenLiveExpiries mirrors trafficchart-dns' map_fexp array
// without allocating a second hash map with another copy of every DNS key.
// The persisted expiry lives alongside its in-memory row and is not emitted
// to dns.map.
func (o *dnsObserver) rememberWrittenLiveExpiries(entries []dnsMapEntry) {
	for _, entry := range entries {
		key := dnsEntryKey(entry.Client, entry.IP, entry.Host)
		current, ok := o.entries[key]
		if !ok {
			continue
		}
		current.WrittenExpiryAWK = dnsMapExpiryValue(entry)
		o.entries[key] = current
	}
}

func dnsEntryKey(client, ip, host string) string { return client + "\x00" + ip + "\x00" + host }

func dnsVLANPrefix(vlanID uint16) string {
	return "vlan=" + strconv.FormatUint(uint64(vlanID), 10) + "|"
}

// dnsAWKArrayKey is the exact multidimensional key used by trafficchart-dns:
// client SUBSEP ip SUBSEP host. Keep the Go lookup key separate because its
// NUL separators are an internal implementation detail, not an AWK key.
func dnsAWKArrayKey(client, ip, host string) string {
	return client + awkSubsep + ip + awkSubsep + host
}

func dnsPendingKey(transport, client string, sourcePort, id uint16) string {
	return transport + "|" + client + "|" + strconv.Itoa(int(sourcePort)) + "|" + strconv.Itoa(int(id))
}

func dnsPendingVLANKey(transport, client string, sourcePort, id uint16, vlanID uint16, vlanKnown bool) string {
	key := dnsPendingKey(transport, client, sourcePort, id)
	if vlanKnown {
		key += "|vlan=" + strconv.FormatUint(uint64(vlanID), 10)
	}
	return key
}

// tcpdump exposes the request endpoint as address.port; trafficchart-dns uses
// proto SUBSEP endpoint SUBSEP id as its req_time associative-array key.
func dnsAWKPendingKey(transport, sourceAddress string, sourcePort, id uint16) string {
	// tcpdump prints IPv6 endpoints in compressed form in its request summary;
	// unlike map_exp, req_time uses that textual endpoint directly (no v6full).
	if address, err := netip.ParseAddr(strings.TrimSpace(sourceAddress)); err == nil {
		sourceAddress = address.String()
	}
	return transport + awkSubsep + sourceAddress + "." + strconv.Itoa(int(sourcePort)) + awkSubsep + strconv.Itoa(int(id))
}

func (o *dnsObserver) ensurePendingOrder() {
	if o.pendingOrder == nil {
		o.pendingOrder = newBusyBoxAWKArray()
	}
	if o.pendingOrderKeys == nil {
		o.pendingOrderKeys = make(map[string]string)
	}
	if o.pendingOrderByKey == nil {
		o.pendingOrderByKey = make(map[string]string)
	}
	for _, walkKey := range o.pendingOrder.Keys() {
		key, ok := o.pendingOrderKeys[walkKey]
		if !ok {
			o.pendingOrder.Delete(walkKey)
			continue
		}
		if _, exists := o.pending[key]; !exists {
			o.pendingOrder.Delete(walkKey)
			delete(o.pendingOrderKeys, walkKey)
			delete(o.pendingOrderByKey, key)
		}
	}
}

func (o *dnsObserver) rememberPendingOrder(key, walkKey string) {
	o.ensurePendingOrder()
	if !o.pendingOrder.Contains(walkKey) {
		o.pendingOrder.Insert(walkKey)
		o.pendingOrderKeys[walkKey] = key
		o.pendingOrderByKey[key] = walkKey
	}
}

func (o *dnsObserver) forgetPendingOrder(key string) {
	if o.pendingOrder == nil || o.pendingOrderKeys == nil || o.pendingOrderByKey == nil {
		return
	}
	walkKey := o.pendingOrderByKey[key]
	if walkKey == "" {
		return
	}
	o.pendingOrder.Delete(walkKey)
	delete(o.pendingOrderKeys, walkKey)
	delete(o.pendingOrderByKey, key)
}

func (o *dnsObserver) ensureEntryOrder() {
	if o.entryOrder == nil {
		o.entryOrder = newBusyBoxAWKArray()
	}
	if o.entryOrderKeys == nil {
		o.entryOrderKeys = make(map[string]string)
	}
	if o.entryOrderByKey == nil {
		o.entryOrderByKey = make(map[string]string)
	}
	// Production insertions and deletions maintain all three structures
	// incrementally. In the steady state this O(1) check avoids walking every
	// entry and copying the complete BusyBox hash order at every flush. The
	// slower repair path remains for legacy callers/tests that seed entries
	// directly without rememberEntryOrder().
	if o.entryOrder.count == len(o.entries) &&
		len(o.entryOrderKeys) == len(o.entries) &&
		len(o.entryOrderByKey) == len(o.entries) {
		return
	}
	for _, walkKey := range o.entryOrder.Keys() {
		key, ok := o.entryOrderKeys[walkKey]
		if !ok {
			o.entryOrder.Delete(walkKey)
			continue
		}
		if _, exists := o.entries[key]; !exists {
			o.entryOrder.Delete(walkKey)
			delete(o.entryOrderKeys, walkKey)
		}
	}
	// A few focused tests and legacy call sites seed entries directly. Repair
	// those entries once, while production paths insert at the moment AWK would.
	for key, entry := range o.entries {
		walkKey := dnsAWKArrayKey(entry.Client, entry.IP, entry.Host)
		if !o.entryOrder.Contains(walkKey) {
			o.entryOrder.Insert(walkKey)
			o.entryOrderKeys[walkKey] = key
			o.entryOrderByKey[key] = walkKey
		}
	}
}

func (o *dnsObserver) rememberEntryOrder(key string, entry dnsMapEntry) {
	// Production restore and insertion paths already know which single key
	// was added. Keep this operation incremental instead of calling
	// ensureEntryOrder(), which walks the entire map and would make restoring
	// an 8192-row dns.map quadratic. Manual/legacy map seeding is repaired by
	// ensureEntryOrder() at the eviction and flush boundaries where a complete
	// traversal is actually required.
	if o.entryOrder == nil {
		o.entryOrder = newBusyBoxAWKArray()
	}
	if o.entryOrderKeys == nil {
		o.entryOrderKeys = make(map[string]string)
	}
	if o.entryOrderByKey == nil {
		o.entryOrderByKey = make(map[string]string)
	}
	walkKey := dnsAWKArrayKey(entry.Client, entry.IP, entry.Host)
	if !o.entryOrder.Contains(walkKey) {
		o.entryOrder.Insert(walkKey)
		o.entryOrderKeys[walkKey] = key
		o.entryOrderByKey[key] = walkKey
	}
}

func (o *dnsObserver) forgetEntryOrder(key string) {
	if o.entryOrder == nil || o.entryOrderKeys == nil {
		return
	}
	walkKey := o.entryOrderByKey[key]
	if walkKey == "" {
		return
	}
	o.entryOrder.Delete(walkKey)
	delete(o.entryOrderKeys, walkKey)
	delete(o.entryOrderByKey, key)
}
func cleanDNSName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.Trim(name, "\"'()[]")
	name = strings.TrimRight(name, ".,;:")
	return name
}

// canonicalDNSIP mirrors trafficchart-dns' v6full(): unlike canonicalIP(), it
// preserves IPv4-mapped IPv6 as an IPv6 key and expands it to eight hextets.
// This distinction matters for dns.map because the original AWK writer and
// trafficchart-agg's v6full() reader both retain the mapped address family.
func canonicalDNSIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexByte(raw, '%'); i >= 0 {
		raw = raw[:i]
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	if ip.Is6() {
		return expandIPv6(ip)
	}
	return addrString(ip)
}
func validDNSName(name string) bool {
	// Permit underscores inside service labels while rejecting a leading underscore,
	// matching the configured domain-rule grammar.
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " \t\r\n") {
		return false
	}
	if name[0] < 'a' || name[0] > 'z' {
		if name[0] < '0' || name[0] > '9' {
			return false
		}
	}
	last := name[len(name)-1]
	if !(last >= 'a' && last <= 'z' || last >= '0' && last <= '9') {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func netipAddrValid(ip string) bool { _, err := netip.ParseAddr(ip); return err == nil }

// dnsMapExpiryValue/dnsMapKeepValue preserve the floating-point values AWK
// stores after `field + 0`. The int64 members remain as compatibility views
// for existing internal callers and log formatting; all parity-sensitive
// comparisons use these numeric accessors.
func dnsMapExpiryValue(entry dnsMapEntry) float64 {
	if entry.ExpiryAWK != 0 || entry.Expiry == 0 {
		return entry.ExpiryAWK
	}
	return float64(entry.Expiry)
}

func dnsMapKeepValue(entry dnsMapEntry) float64 {
	if entry.KeepAWK != 0 || entry.Keep == 0 {
		return entry.KeepAWK
	}
	return float64(entry.Keep)
}

func dnsResolvedExpiryValue(entry dnsResolved) float64 {
	if entry.ExpiryAWK != 0 || entry.Expiry == 0 {
		return entry.ExpiryAWK
	}
	return float64(entry.Expiry)
}

func dnsResolvedKeepValue(entry dnsResolved) float64 {
	if entry.KeepAWK != 0 || entry.Keep == 0 {
		return entry.KeepAWK
	}
	return float64(entry.Keep)
}

func int64ViewOfAWKNumber(value float64) int64 {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0
	}
	if value >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	if value <= float64(math.MinInt64) {
		return math.MinInt64
	}
	return int64(value)
}

type dnsResolved struct {
	Host      string
	App       string
	Groups    string
	Expiry    int64 // integer view retained for existing callers and diagnostics
	ExpiryAWK float64
	Keep      int64 // integer view retained for existing callers and diagnostics
	KeepAWK   float64
}

func (a *Aggregator) loadDNSMaps(now time.Time) {
	a.loadDNSMapsAtEpoch(now.Unix())
}

func (a *Aggregator) loadDNSMapsAtEpoch(epochNow int64) {
	macSignature := a.dnsClientMACSignature()
	snapshot := a.captureMetadataForPoll()
	if snapshot != nil && snapshot.DNSLivePublished {
		if snapshot.DNSLiveVersion != a.dnsMapVersion || macSignature != a.dnsMapMACSignature {
			a.dnsMapVersion = snapshot.DNSLiveVersion
			a.dnsMapMACSignature = macSignature
			rows := normalizeCaptureDNSRows(snapshot.DNSLiveRows, false)
			clientMACs := a.dnsClientMACMap(rows)
			a.dnsMap = resolveDNSMapEntriesWithMAC(rows, epochNow, true, false, a.cfg.DNSAnyClient, clientMACs)
			a.dnsLiveScopes = dnsLiveScopesFromEntries(rows, epochNow, a.cfg.DNSAnyClient, clientMACs)
			a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
		}
	} else {
		version, present := readAWKGetlineRecord(a.cfg.DNSMap + ".ver")
		if !present || version == "" {
			a.dnsMapVersion = ""
			a.dnsMap = map[string]dnsResolved{}
			a.dnsLiveScopes = map[string]bool{}
			a.dnsMapMACSignature = macSignature
			rows, _ := readDNSMapEntries(a.cfg.DNSMap)
			clientMACs := a.dnsClientMACMap(rows)
			a.dnsMap = resolveDNSMapEntriesWithMAC(rows, epochNow, true, false, a.cfg.DNSAnyClient, clientMACs)
			a.dnsLiveScopes = dnsLiveScopesFromEntries(rows, epochNow, a.cfg.DNSAnyClient, clientMACs)
			a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
		} else if version != a.dnsMapVersion || macSignature != a.dnsMapMACSignature {
			a.dnsMapVersion = version
			a.dnsMap = map[string]dnsResolved{}
			a.dnsLiveScopes = map[string]bool{}
			a.dnsMapMACSignature = macSignature
			rows, _ := readDNSMapEntries(a.cfg.DNSMap)
			clientMACs := a.dnsClientMACMap(rows)
			a.dnsMap = resolveDNSMapEntriesWithMAC(rows, epochNow, true, false, a.cfg.DNSAnyClient, clientMACs)
			a.dnsLiveScopes = dnsLiveScopesFromEntries(rows, epochNow, a.cfg.DNSAnyClient, clientMACs)
			a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
		}
	}

	if snapshot != nil && snapshot.DNSOldPublished {
		if snapshot.DNSOldVersion != a.dnsOldMapVersion || macSignature != a.dnsOldMapMACSignature {
			a.dnsOldMapVersion = snapshot.DNSOldVersion
			a.dnsOldMap = map[string]dnsResolved{}
			a.dnsOldMapMACSignature = macSignature
			rows := normalizeCaptureDNSRows(snapshot.DNSOldRows, true)
			a.dnsOldMap = resolveDNSMapEntriesWithMAC(rows, epochNow, false, false, a.cfg.DNSAnyClient, a.dnsClientMACMap(rows))
			a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
		}
	} else {
		oldVersion, oldPresent := readAWKGetlineRecord(a.cfg.DNSOldMap + ".ver")
		if !oldPresent {
			if a.dnsOldMapVersion != "-" || a.dnsOldMapMACSignature != macSignature {
				a.dnsOldMapVersion = "-"
				a.dnsOldMap = map[string]dnsResolved{}
				a.dnsOldMapMACSignature = macSignature
				a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
			}
		} else if oldVersion == "" {
			a.dnsOldMapVersion = ""
			a.dnsOldMap = map[string]dnsResolved{}
			a.dnsOldMapMACSignature = macSignature
			rows, _ := readDNSOldMapEntries(a.cfg.DNSOldMap)
			a.dnsOldMap = resolveDNSMapEntriesWithMAC(rows, epochNow, false, false, a.cfg.DNSAnyClient, a.dnsClientMACMap(rows))
			a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
		} else if oldVersion != a.dnsOldMapVersion || macSignature != a.dnsOldMapMACSignature {
			a.dnsOldMapVersion = oldVersion
			a.dnsOldMap = map[string]dnsResolved{}
			a.dnsOldMapMACSignature = macSignature
			rows, _ := readDNSOldMapEntries(a.cfg.DNSOldMap)
			a.dnsOldMap = resolveDNSMapEntriesWithMAC(rows, epochNow, false, false, a.cfg.DNSAnyClient, a.dnsClientMACMap(rows))
			a.dnsLookupGeneration = nextMapGeneration(a.dnsLookupGeneration)
		}
	}
}

// nextMapGeneration advances a non-zero generation token used by per-flow
// label checks. Zero remains reserved for an uninitialized generation.
func nextMapGeneration(current uint64) uint64 {
	current++
	if current == 0 {
		current = 1
	}
	return current
}

func readDNSMapEntries(path string) ([]dnsMapEntry, error) {
	return readDNSMapEntriesMode(path, false)
}

// readDNSOldMapEntries mirrors load_dns_old(): unlike load_dns_map(), it needs
// seven fields and a digit-only keep-until field; an invalid keep field means
// zero, not expiry. The caller's resolver then rejects keep <= epoch_now.
func readDNSOldMapEntries(path string) ([]dnsMapEntry, error) {
	return readDNSMapEntriesMode(path, true)
}

func readDNSMapEntriesMode(path string, oldMap bool) ([]dnsMapEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	entries := make([]dnsMapEntry, 0, 256)
	readErr := forEachAWKLine(f, func(line string) {
		fields := strings.Split(line, "\t")
		entry, ok := parseDNSMapEntryFields(fields, oldMap)
		if ok {
			entries = append(entries, entry)
		}
	})
	// AWK keeps rows successfully read before a later I/O error. Return that
	// prefix with the error so commit-marker consumers can publish the same
	// partial snapshot instead of retaining a stale previous generation.
	return entries, readErr
}

// parseDNSObserverRestoreEntryFields mirrors the trafficchart-dns startup
// restore loop, which intentionally does not canonicalize or validate the
// stored client/IP/host strings. The writer normally emits normalized values,
// but the reader's contract is simply non-empty fields plus a still-retained
// keep timestamp. Keep this separate from the aggregator's load_dns_map()
// reader, whose v6full()/clean_host() calls have different semantics.
func parseDNSObserverRestoreEntryFields(fields []string, now int64) (dnsMapEntry, bool) {
	if len(fields) < 5 {
		return dnsMapEntry{}, false
	}
	client, ip, host := fields[0], fields[1], fields[2]
	if client == "" || ip == "" || host == "" {
		return dnsMapEntry{}, false
	}
	expiryAWK := busyBoxAWKNumericValue(fields[4])
	keepAWK := expiryAWK
	if len(fields) >= 7 && asciiDecimalDigits(fields[6]) {
		keepAWK = busyBoxAWKNumericValue(fields[6])
	}
	if busyBoxAWKLessThan(keepAWK, expiryAWK) {
		keepAWK = expiryAWK
	}
	if busyBoxAWKLessEqual(keepAWK, float64(now)) {
		return dnsMapEntry{}, false
	}
	entry := dnsMapEntry{
		Client: client, IP: ip, Host: host, App: fields[3],
		Expiry: int64ViewOfAWKNumber(expiryAWK), ExpiryAWK: expiryAWK,
		Keep: int64ViewOfAWKNumber(keepAWK), KeepAWK: keepAWK,
	}
	if len(fields) >= 6 {
		entry.Groups = fields[5]
	}
	return entry, true
}

// parseDNSMapEntryFields mirrors the two distinct original readers. The live
// map falls back to expiry when keep is absent/non-numeric and raises keep to
// expiry when necessary. The dns.old reader instead requires seven fields and
// makes invalid keep equal zero.
func parseDNSMapEntryFields(fields []string, oldMap bool) (dnsMapEntry, bool) {
	if len(fields) < 5 || oldMap && len(fields) < 7 {
		return dnsMapEntry{}, false
	}
	client, ip, host := canonicalDNSIP(fields[0]), canonicalDNSIP(fields[1]), cleanDNSName(fields[2])
	if client == "" || ip == "" || !validDNSName(host) {
		return dnsMapEntry{}, false
	}
	expiryAWK := busyBoxAWKNumericValue(fields[4])
	keepAWK := float64(0)
	if !oldMap {
		keepAWK = expiryAWK
	}
	if len(fields) >= 7 && asciiDecimalDigits(fields[6]) {
		keepAWK = busyBoxAWKNumericValue(fields[6])
	}
	if !oldMap && busyBoxAWKLessThan(keepAWK, expiryAWK) {
		keepAWK = expiryAWK
	}
	entry := dnsMapEntry{
		Client: client, IP: ip, Host: host, App: fields[3],
		Expiry: int64ViewOfAWKNumber(expiryAWK), ExpiryAWK: expiryAWK,
		Keep: int64ViewOfAWKNumber(keepAWK), KeepAWK: keepAWK,
	}
	if len(fields) >= 6 {
		entry.Groups = fields[5]
	}
	return entry, true
}

// dnsLiveScopesFromEntries mirrors the legacy AWK dlive array. It records
// every scope with at least one live DNS row, including client-MAC and optional
// any-client aliases, even when the scope is ambiguous and has no dnsMap value.
func dnsClientVLANKey(client string, vlanID uint16) string {
	return client + "\x00vlan=" + strconv.FormatUint(uint64(vlanID), 10)
}

// dnsEntryLookupKeys returns every resolver key justified by one DNS row.
// Scoped MAC aliases are looked up separately per VLAN; a generic mac_of()
// result must not make a tagged DNS row visible on a different VLAN.
func dnsEntryLookupKeys(entry dnsMapEntry, anyClient bool, ipMAC map[string]string) []string {
	keys := make([]string, 0, 3*(len(entry.VLANIDs)+1))
	seen := make(map[string]bool)
	appendBase := func(prefix string, includeMAC bool, macKey string) {
		base := entry.Client + "|" + entry.IP
		if key := prefix + base; !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
		if includeMAC {
			if mac := ipMAC[macKey]; mac != "" {
				key := prefix + mac + "|" + entry.IP
				if !seen[key] {
					seen[key] = true
					keys = append(keys, key)
				}
			}
		}
		if anyClient {
			key := prefix + "*|" + entry.IP
			if !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
	}
	if len(entry.VLANIDs) == 0 || entry.Unscoped {
		appendBase("", true, entry.Client)
	}
	for _, vlanID := range entry.VLANIDs {
		prefix := dnsVLANPrefix(vlanID)
		appendBase(prefix, true, dnsClientVLANKey(entry.Client, vlanID))
	}
	return keys
}

// dnsLiveScopesFromEntries mirrors the legacy AWK dlive array. It records
// every scope with at least one live DNS row, including client-MAC and optional
// any-client aliases, even when the scope is ambiguous and has no dnsMap value.
func dnsLiveScopesFromEntries(entries []dnsMapEntry, now int64, anyClient bool, ipMAC map[string]string) map[string]bool {
	scopes := make(map[string]bool)
	for _, entry := range entries {
		if entry.Client == "" || entry.IP == "" || busyBoxAWKLessEqual(dnsMapExpiryValue(entry), float64(now)) {
			continue
		}
		for _, key := range dnsEntryLookupKeys(entry, anyClient, ipMAC) {
			scopes[key] = true
		}
	}
	return scopes
}

// dnsClientMACMap resolves unscoped rows through mac_of(), including retained
// IPv6 identities. VLAN-scoped rows use the capture MAC snapshot for that exact
// VLAN instead of allowing an unrelated VLAN's MAC to become an alias.
func (a *Aggregator) dnsClientMACMap(entries []dnsMapEntry) map[string]string {
	macs := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.Client == "" {
			continue
		}
		if len(entry.VLANIDs) == 0 || entry.Unscoped {
			if mac := a.macOf(entry.Client); mac != "" {
				macs[entry.Client] = mac
			}
		}
		if len(entry.VLANIDs) == 0 {
			continue
		}
		ip, err := netip.ParseAddr(entry.Client)
		if err != nil {
			continue
		}
		for _, vlanID := range entry.VLANIDs {
			if mac := a.captureMACForFlow(ip, vlanID, true); mac != "" {
				macs[dnsClientVLANKey(entry.Client, vlanID)] = mac
			}
		}
	}
	return macs
}

// dnsClientMACSignature makes changes in every mac_of() source invalidate
// both DNS map generations, matching refresh_hosts() clearing the AWK map
// versions after a successful helper refresh.
func (a *Aggregator) dnsClientMACSignature() string {
	entries := make([]string, 0, len(a.ipMAC))
	for ip, mac := range a.ipMAC {
		entries = append(entries, "h|"+ip+"="+mac)
	}
	if a.v6 != nil {
		for ip, mac := range a.v6.amac {
			entries = append(entries, "a|"+ip+"="+mac)
		}
		for iid, mac := range a.v6.iidMAC {
			entries = append(entries, "i|"+iid+"="+mac)
		}
		for iid, until := range a.v6.iidAmb {
			entries = append(entries, "x|"+iid+"="+strconv.FormatInt(until.Unix(), 10))
		}
	}
	sort.Strings(entries)
	var b strings.Builder
	for _, entry := range entries {
		b.WriteString(entry)
		b.WriteByte('\n')
	}
	return b.String()
}

// resolveDNSMapEntries retains the original helper API for unit tests and
// one-shot readers that do not have a neighbour table.
func resolveDNSMapEntries(entries []dnsMapEntry, now int64, liveOnly, expiredOnly, anyClient bool) map[string]dnsResolved {
	return resolveDNSMapEntriesWithMAC(entries, now, liveOnly, expiredOnly, anyClient, nil)
}

func resolveDNSMapEntriesWithMAC(entries []dnsMapEntry, now int64, liveOnly, expiredOnly, anyClient bool, ipMAC map[string]string) map[string]dnsResolved {
	result := make(map[string]dnsResolved)
	type bucket struct {
		entries map[string]dnsMapEntry
		order   []string // first-seen hostname order, matching the AWK file scan
	}
	buckets := make(map[string]*bucket)
	for _, entry := range entries {
		expiryAWK, keepAWK := dnsMapExpiryValue(entry), dnsMapKeepValue(entry)
		if liveOnly && busyBoxAWKLessEqual(expiryAWK, float64(now)) || expiredOnly && (busyBoxAWKGreaterThan(expiryAWK, float64(now)) || busyBoxAWKLessEqual(keepAWK, float64(now))) || !liveOnly && !expiredOnly && busyBoxAWKLessEqual(keepAWK, float64(now)) {
			continue
		}
		keys := dnsEntryLookupKeys(entry, anyClient, ipMAC)
		for _, key := range keys {
			if buckets[key] == nil {
				buckets[key] = &bucket{entries: make(map[string]dnsMapEntry)}
			}
			old, exists := buckets[key].entries[entry.Host]
			if !exists {
				buckets[key].order = append(buckets[key].order, entry.Host)
				buckets[key].entries[entry.Host] = entry
			} else {
				// AWK tracks the best app/expiry and the maximum keep-until
				// independently for each exact hostname.
				if busyBoxAWKGreaterThan(dnsMapExpiryValue(entry), dnsMapExpiryValue(old)) {
					old.App, old.Groups, old.Expiry, old.ExpiryAWK = entry.App, entry.Groups, entry.Expiry, entry.ExpiryAWK
				}
				if busyBoxAWKGreaterThan(dnsMapKeepValue(entry), dnsMapKeepValue(old)) {
					old.Keep, old.KeepAWK = entry.Keep, entry.KeepAWK
				}
				buckets[key].entries[entry.Host] = old
			}
		}
	}
	for key, b := range buckets {
		regDomains := make(map[string]bool)
		var best dnsMapEntry
		for i, host := range b.order {
			entry := b.entries[host]
			regDomains[dnsRegistrableDomain(entry.Host)] = true
			// The AWK resolver keeps the first candidate when expiries tie.
			// Use first-seen map-file order instead of Go map iteration order.
			if i == 0 || busyBoxAWKGreaterThan(dnsMapExpiryValue(entry), dnsMapExpiryValue(best)) {
				best = entry
			}
		}
		// DNS does not identify a conntrack flow. Avoid choosing between names
		// from different registrable domains that share a CDN address.
		if len(regDomains) > 1 {
			continue
		}
		host := best.Host
		if len(b.order) > 1 {
			host = dnsRegistrableDomain(best.Host)
		}
		result[key] = dnsResolved{Host: host, App: best.App, Groups: best.Groups, Expiry: best.Expiry, ExpiryAWK: dnsMapExpiryValue(best), Keep: best.Keep, KeepAWK: dnsMapKeepValue(best)}
	}
	return result
}

func dnsRegistrableDomain(host string) string {
	return regdom(host)
}

func (a *Aggregator) resolveDNS(clientIP, remoteIP string, now time.Time) dnsResolved {
	value, ok := a.dnsFind(canonicalDNSIP(clientIP), canonicalDNSIP(remoteIP), a.effectiveEpochNow(now))
	if !ok {
		return dnsResolved{}
	}
	return value
}

func (a *Aggregator) hasAlertGroup(groups string) bool {
	if groups == "" || len(a.cfg.AlertGroups) == 0 {
		return false
	}
	selected := make(map[string]bool, len(a.cfg.AlertGroups))
	for _, group := range a.cfg.AlertGroups {
		selected[strings.TrimSpace(group)] = true
	}
	for _, group := range strings.Split(groups, ",") {
		if selected[strings.TrimSpace(group)] {
			return true
		}
	}
	return false
}
