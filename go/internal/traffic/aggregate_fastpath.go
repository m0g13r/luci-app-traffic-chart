package traffic

// aggregateFastPathMaxEntries mirrors the bounded fastv table in the AWK
// reference. Keeping a second, smaller/larger unbounded map would defeat the
// purpose of the reader's 20k-entry snapshot cache.
const aggregateFastPathMaxEntries = 20000

type aggregateFastKind uint8

const (
	aggregateFastIgnore aggregateFastKind = iota + 1
	aggregateFastSkipPublic
	aggregateFastCounted
)

type aggregateFastEntry struct {
	kind      aggregateFastKind
	skipKey   string
	zeroCount bool
	proxy     bool
	// class is shared and immutable. Keeping it behind a pointer keeps the
	// entry small enough (<=128 B) for Go to store map values inline instead of
	// allocating every value separately, and lets an unchanged flow carry the
	// same class forward from poll to poll without copying or allocating.
	class *trafficClass
}

// fastClassPtr returns a shared pointer for c, reusing the prior poll's pointer
// when the class is unchanged so steady-state flows do not allocate.
func fastClassPtr(prior *trafficClass, c trafficClass) *trafficClass {
	if prior != nil && *prior == c {
		return prior
	}
	p := new(trafficClass)
	*p = c
	return p
}

func stageAggregateFastEntry(dst map[string]aggregateFastEntry, key string, entry aggregateFastEntry) {
	if dst == nil || key == "" {
		return
	}
	if _, exists := dst[key]; !exists && len(dst) >= aggregateFastPathMaxEntries {
		return
	}
	dst[key] = entry
}

// aggregateFastCanSkip is the Go equivalent of resolver_needs_retry() plus
// the AWK gen/pdage guards. The conntrack reader has already proven that the
// entire ctnetlink entry is unchanged (except CTA_TIMEOUT); this gate ensures
// no outstanding labels/pending bytes or newly published resolver generation
// would be bypassed. Markerless legacy maps are reread every poll, so ordinary
// flows must not be skipped while one of those configured sources is in that
// mode. Proxy-service rows do not pass through app/host resolution at all.
func (a *Aggregator) aggregateFastCanSkip(key string) bool {
	if a == nil || !a.cfg.FastPath || key == "" {
		return false
	}
	if _, exists := a.previous[key]; !exists {
		return false
	}
	e := a.L()
	if e.pending[key] != nil {
		return false
	}
	entry, hasEntry := a.fastEligible[key]
	if hasEntry && entry.proxy {
		return true
	}
	st := e.flows[key]
	// Native DPI rows are short-lived capture observations. They must be
	// revalidated against dpi.map each poll so expiry, capture restart, or a
	// changed protocol policy can remove/update the label and its protocol IDs.
	if st != nil && st.appSrc == "native-dpi" {
		return false
	}

	// apps.map without a .ver marker is a supported legacy mode. loadAppsMap
	// reparses it each poll and advances appMapGeneration when the contents
	// change; do not rely only on the publication token (which is empty here).
	if a.cfg.AppsMap != "" && (st == nil || st.checkedAppGen != a.appMapGeneration) {
		return false
	}
	if a.appsMapVersion != "" && (st == nil || st.checkedAppsVersion != a.appsMapVersion) {
		return false
	}

	// The live DNS map and a present-but-empty dns.old marker are also
	// poll-reload sources. The literal "-" is different: it means dns.old has
	// no published snapshot and remains empty until a marker appears.
	if a.cfg.DNSMap != "" && a.dnsMapVersion == "" {
		return false
	}
	if a.cfg.DNSOldMap != "" && a.dnsOldMapVersion == "" {
		return false
	}
	if a.dnsMapVersion != "" || (a.dnsOldMapVersion != "" && a.dnsOldMapVersion != "-") {
		want := a.dnsMapVersion + awkSub + a.dnsOldMapVersion
		if st == nil || st.checkedDNSVersion != want {
			return false
		}
	}

	// An unversioned/empty-token SNI map is reloaded every poll. A new SNI row
	// can refine a TCP hostname even if conntrack itself has not changed.
	if a.cfg.SNIMap != "" && a.sniMapVersion == "" {
		return false
	}
	if a.sniMapVersion != "" && (st == nil || st.checkedSNIVersion != a.sniMapVersion) {
		return false
	}

	// RDNS with an empty (but present) marker is poll-reloaded; a missing
	// marker is represented by "-" and stays empty until publication.
	if a.cfg.RDNSNames && e.rmapVer == "" {
		return false
	}
	if a.cfg.RDNSNames && (st == nil || st.checkedRDNSVersion != e.rmapVer) {
		return false
	}
	return true
}

// AggregateFastPathStats reports the cumulative number of aggregation rows
// skipped by the AWK-compatible state machine and the current eligibility set.
func (a *Aggregator) AggregateFastPathStats() (skipped uint64, eligible int) {
	if a == nil {
		return 0, 0
	}
	return a.fastPathSkipped, len(a.fastEligible)
}
