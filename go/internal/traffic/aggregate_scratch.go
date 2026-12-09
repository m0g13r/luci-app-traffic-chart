package traffic

// scratchMapMaxEntries bounds the per-poll scratch maps that are kept between
// polls. Go maps never shrink, so a one-off burst of flows must not pin its
// peak bucket array for the lifetime of the daemon: above this size the map is
// dropped and the next poll allocates a right-sized one exactly as before.
const scratchMapMaxEntries = 8192

// takeSeenMap returns an empty set for one poll, reusing the previous poll's
// map when it is small enough.
func (a *Aggregator) takeSeenMap(hint int) map[string]bool {
	m := a.seenBuf
	a.seenBuf = nil
	if m == nil {
		return make(map[string]bool, hint)
	}
	clear(m)
	return m
}

func (a *Aggregator) putSeenMap(m map[string]bool) {
	if m != nil && len(m) <= scratchMapMaxEntries {
		a.seenBuf = m
	}
}

// takeFastMap returns an empty FASTPATH staging map, reusing the map that was
// retired by the previous poll instead of allocating (and later garbage
// collecting) a few hundred KiB per poll.
func (a *Aggregator) takeFastMap(hint int) map[string]aggregateFastEntry {
	m := a.fastSpare
	a.fastSpare = nil
	if m == nil {
		return make(map[string]aggregateFastEntry, hint)
	}
	clear(m)
	return m
}

// recycleFastMap keeps the map that is being replaced as the next poll's
// staging map. It must only be called with a map that is no longer reachable
// through a.fastEligible.
func (a *Aggregator) recycleFastMap(old map[string]aggregateFastEntry) {
	if old != nil && len(old) <= scratchMapMaxEntries {
		a.fastSpare = old
	}
}
