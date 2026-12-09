package traffic

// Host rate snapshots, transposed. The AWK model keeps one array per rate
// sample, each holding every host. A host fold (host_fold) therefore touches
// every sample, which costs K map lookups per folded host. Here the K samples
// of one host live together in a small ring of counters, so a fold is one
// lookup. Reads treat "absent" like zero, exactly as the per-sample maps did,
// and presence is tracked per slot so the observable contents stay identical
// (rateSnapshotHostsView rebuilds the per-sample map for comparison).

type hostRateHist struct {
	c []rateCounters
	p []bool
}

func newHostRateHist(r int) *hostRateHist {
	return &hostRateHist{c: make([]rateCounters, r), p: make([]bool, r)}
}

// hostRateFreeMax bounds the recycled rings kept for hosts that appear later.
const hostRateFreeMax = 4096

func (a *Aggregator) getHostRateHist(r int) *hostRateHist {
	if n := len(a.hostRateFree); n > 0 {
		h := a.hostRateFree[n-1]
		a.hostRateFree = a.hostRateFree[:n-1]
		if len(h.c) == r { // present flags were cleared when it was released
			return h
		}
	}
	return newHostRateHist(r)
}

// putHostRateHist recycles a ring nothing refers to any more (its host was
// folded or left the table); only the present flags matter for reuse.
func (a *Aggregator) putHostRateHist(h *hostRateHist) {
	if len(a.hostRateFree) >= hostRateFreeMax || len(h.c) != a.hostRateR {
		return
	}
	clear(h.p)
	a.hostRateFree = append(a.hostRateFree, h)
}

func (h *hostRateHist) anyPresent() bool {
	for _, p := range h.p {
		if p {
			return true
		}
	}
	return false
}

// ringSnapshotHosts records the current host counters into the next ring slot
// and returns that slot. After it returns, slot s is present for a host iff the
// host is in a.hosts now, as snapshotHosts(a.hosts) would have copied it.
func (a *Aggregator) ringSnapshotHosts() int {
	r := a.rateK + 2
	if r < 6 {
		r = 6
	}
	if a.hostRates == nil || a.hostRateR != r {
		a.materializeRingedSnapshots()
		a.hostRates = make(map[string]*hostRateHist, len(a.hosts))
		a.hostRateFree = nil
		a.hostRateR = r
		a.hostRateSeq = 0
	}
	slot := int(a.hostRateSeq % uint64(r))
	a.hostRateSeq++
	for key, row := range a.hosts {
		rec := a.hostRates[key]
		if rec == nil {
			rec = a.getHostRateHist(r)
			a.hostRates[key] = rec
		}
		rec.c[slot] = rateCounters{in: row.InBytes, out: row.OutBytes, inRemainder: row.proxyRemainders.inBytes, outRemainder: row.proxyRemainders.outBytes}
		rec.p[slot] = true
	}
	if len(a.hostRates) > len(a.hosts) {
		for key, rec := range a.hostRates {
			if _, ok := a.hosts[key]; ok {
				continue
			}
			rec.p[slot] = false
			if !rec.anyPresent() {
				delete(a.hostRates, key)
				a.putHostRateHist(rec)
			}
		}
	}
	return slot
}

// resetHostRates drops the ring together with the samples that referenced it.
func (a *Aggregator) resetHostRates() {
	a.hostRates = nil
	a.hostRateFree = nil
	a.hostRateR = 0
	a.hostRateSeq = 0
}

// rateSnapshotHostsView returns the per-sample host map of snapshot i.
func (a *Aggregator) rateSnapshotHostsView(i int) map[string]rateCounters {
	s := &a.rateSnapshots[i]
	if !s.ringed {
		return s.hosts
	}
	m := make(map[string]rateCounters)
	for key, rec := range a.hostRates {
		if s.slot < len(rec.p) && rec.p[s.slot] {
			m[key] = rec.c[s.slot]
		}
	}
	return m
}

// materializeRingedSnapshots turns every ring-backed snapshot back into a
// per-sample map (used when the ring geometry changes).
func (a *Aggregator) materializeRingedSnapshots() {
	for i := range a.rateSnapshots {
		if a.rateSnapshots[i].ringed {
			a.rateSnapshots[i].hosts = a.rateSnapshotHostsView(i)
			a.rateSnapshots[i].ringed = false
		}
	}
}

func snapshotHostCounters(s *rateSnapshot, rec *hostRateHist, key string) rateCounters {
	if s.ringed {
		if rec != nil && s.slot < len(rec.p) && rec.p[s.slot] {
			return rec.c[s.slot]
		}
		return rateCounters{}
	}
	return s.hosts[key]
}

// applyHostRatesSnapshots is applyHostRates over two snapshots that may be
// ring-backed or map-backed.
func (a *Aggregator) applyHostRatesSnapshots(current, baseline *rateSnapshot, seconds float64) {
	ringed := current.ringed || baseline.ringed
	for key, row := range a.hosts {
		var rec *hostRateHist
		if ringed {
			rec = a.hostRates[key]
		}
		old, now := snapshotHostCounters(baseline, rec, key), snapshotHostCounters(current, rec, key)
		row.InBPS = rateDeltaExact(now.in, now.inRemainder, old.in, old.inRemainder, seconds)
		row.OutBPS = rateDeltaExact(now.out, now.outRemainder, old.out, old.outRemainder, seconds)
	}
}

// foldRateSnapshotHosts moves the victims' rate counters into (other) in every
// rate snapshot, like host_fold() does for each retained sample.
func (a *Aggregator) foldRateSnapshotHosts(victims []string) {
	for i := range a.rateSnapshots {
		s := &a.rateSnapshots[i]
		if s.ringed || len(s.hosts) == 0 {
			continue
		}
		for _, victim := range victims {
			row, present := s.hosts[victim]
			if !present {
				continue // absent == zero row: the original only deleted a missing key
			}
			delete(s.hosts, victim)
			if row.in == 0 && row.out == 0 {
				continue
			}
			other := s.hosts[otherHostKey]
			other.in += row.in
			other.out += row.out
			s.hosts[otherHostKey] = other
		}
	}
	if a.hostRates == nil {
		return
	}
	var other *hostRateHist
	for _, victim := range victims {
		rec := a.hostRates[victim]
		if rec == nil {
			continue
		}
		for i := range a.rateSnapshots {
			s := &a.rateSnapshots[i]
			if !s.ringed || s.slot >= len(rec.p) || !rec.p[s.slot] {
				continue
			}
			row := rec.c[s.slot]
			rec.p[s.slot] = false
			if row.in == 0 && row.out == 0 {
				continue
			}
			if other == nil {
				if other = a.hostRates[otherHostKey]; other == nil {
					other = a.getHostRateHist(a.hostRateR)
					a.hostRates[otherHostKey] = other
				}
			}
			var o rateCounters
			if other.p[s.slot] {
				o = other.c[s.slot]
			}
			o.in += row.in
			o.out += row.out
			other.c[s.slot] = o
			other.p[s.slot] = true
		}
		delete(a.hostRates, victim)
		a.putHostRateHist(rec)
	}
}
