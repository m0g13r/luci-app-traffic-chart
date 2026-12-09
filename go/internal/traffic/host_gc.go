package traffic

import (
	"sort"
	"time"
)

const otherHostKey = "(other)"

// ensureHostSlot enforces HOST_MAX on the live destination table. Hostnames are
// the accounting keys (as in the AWK aggregator), while IP and DNS resolution
// remain attached to the source flow and are not changed by a fold.
func (a *Aggregator) ensureHostSlot(key string, _ time.Time) string {
	if key == "" {
		key = "unknown"
	}
	if _, exists := a.hosts[key]; exists {
		a.ensureHostAWKKey(key)
		a.hostLastSeenPoll[key] = a.pollSequence
		return key
	}
	if len(a.hosts) >= a.cfg.HostMax {
		a.collectHostGarbage()
		if len(a.hosts) >= a.cfg.HostMax {
			key = otherHostKey
		}
	}
	if _, exists := a.hosts[key]; !exists && a.hostGCBudget > 0 && a.hostGCSet && a.hostGCLastPoll == a.pollSequence {
		a.hostGCBudget--
	}
	a.ensureHostAWKKey(key)
	a.hostLastSeenPoll[key] = a.pollSequence
	return key
}

// ensureHostAWKKey keeps the BusyBox awk hseen array in sync with the
// host-key lifecycle. On the production path keys are inserted at the exact
// host_add() point; this also makes direct accumulator setup in tests safe.
func (a *Aggregator) ensureHostAWKKey(key string) {
	if a.hostAWKOrder == nil {
		a.hostAWKOrder = newBusyBoxAWKArray()
	}
	a.hostAWKOrder.Insert(key)
}

type hostGCCandidate struct {
	key  string
	last uint64
	walk int
}

type hostFoldOp struct {
	table            map[string]map[string]*historyRelated
	tableIndex       int
	oldOwner, oldKey string
	newOwner, newKey string
	item             *historyRelated
}

// syncHostAWKOrder imports only keys seeded outside host_add()/host_fold().
// Production paths already have an exact insertion history; sorted seeding is
// a deterministic fallback for fixtures that construct the internal maps.
func (a *Aggregator) syncHostAWKOrder() {
	if a.hostAWKOrder == nil {
		a.hostAWKOrder = newBusyBoxAWKArray()
	}
	// Production invariant (audited: hostLastSeenPoll is only written right after
	// hostAWKOrder.Insert in ensureHostSlot/foldHost, deleted together with the
	// order key in foldHost, reset together in resetLive; a.hosts is only written
	// after ensureHostSlot): the order holds exactly the hostLastSeenPoll keys and
	// every host row key is one of them. Equal sizes then mean nothing is missing.
	// Fixtures that fill the maps directly change the sizes and take the full scan.
	if len(a.hostAWKOrder.present) == len(a.hostLastSeenPoll) && len(a.hosts) <= len(a.hostLastSeenPoll) {
		return
	}
	missing := a.hostGCMissingBuf[:0]
	for key := range a.hostLastSeenPoll {
		if !a.hostAWKOrder.Contains(key) {
			missing = append(missing, key)
		}
	}
	for key := range a.hosts {
		if !a.hostAWKOrder.Contains(key) {
			if _, seen := a.hostLastSeenPoll[key]; !seen {
				missing = append(missing, key)
			}
		}
	}
	if len(missing) > 1 {
		sort.Strings(missing)
	}
	for _, key := range missing {
		a.hostAWKOrder.Insert(key)
	}
	a.hostGCMissingBuf = missing[:0]
}

func (a *Aggregator) flushRateFold() {
	a.rateFoldDeferred = false
	if len(a.rateFoldVictims) > 0 {
		a.foldRateSnapshotHosts(a.rateFoldVictims)
		clear(a.rateFoldVictims)
		a.rateFoldVictims = a.rateFoldVictims[:0]
	}
}

// collectHostGarbage mirrors host_gc() in trafficchart-agg. Idle ages are
// counted in daemon polls, not wall time: adaptive polling changes elapsed
// seconds without changing the original poll thresholds. The thresholds are
// calculated once at daemon startup from the configured base INTERVAL.
func (a *Aggregator) collectHostGarbage() int {
	if a.hostGCSet && a.hostGCLastPoll == a.pollSequence && a.hostGCBudget > 0 {
		return a.hostGCBudget
	}
	a.syncHostAWKOrder()
	a.rateFoldDeferred = true
	defer a.flushRateFold()
	a.hostGCSet = true
	a.hostGCLastPoll = a.pollSequence
	before := len(a.hosts)
	// AWK evaluates HOST_MAX/20 as floating point; its `freed <
	// HOST_MAX/20 + 1` loop therefore needs ceil(HOST_MAX/20)+1 folds
	// when the division is fractional (e.g. 512 -> 27, not 26).
	want := (a.cfg.HostMax+19)/20 + 1
	freed := 0 // host_gc() limits the number of folded entries, not net slots.
	bands := [3]uint64{a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls}
	walkBands, prefetched, havePrefetched := a.scanHostGC(min(bands[0], min(bands[1], bands[2])), want)
	for _, idlePolls := range bands {
		if !walkBands {
			break
		}
		// BusyBox awk's for (key in hseen) order is a snapshot of hash
		// buckets, not Go map order. host_fold() mutates hseen during this
		// walk, but hashwalk_init() has already copied the original keys.
		a.hostGCKeysBuf = a.hostAWKOrder.AppendKeysInto(a.hostGCKeysBuf[:0])
		for _, key := range a.hostGCKeysBuf {
			last := a.hostLastSeenPoll[key] // AWK reads a missing hlast[] as zero.
			if key == otherHostKey || a.pollSequence < last || a.pollSequence-last < idlePolls {
				continue
			}
			a.foldHost(key)
			freed++
			if freed >= want {
				a.hostGCBudget = before - len(a.hosts)
				if a.hostGCBudget <= 0 {
					a.tableFullLog("destinations")
				}
				return a.hostGCBudget
			}
		}
	}
	lruStart := freed
	victims, ok := prefetched, havePrefetched
	if !havePrefetched || freed != 0 {
		victims, ok = a.oldestHostVictimsBatch(want - freed)
	}
	if hostGCBatchVictims && ok {
		for _, victim := range victims {
			a.foldHost(victim)
			freed++
		}
	} else {
		for freed < want {
			oldestKey := a.oldestHostVictim()
			if oldestKey == "" {
				break
			}
			a.foldHost(oldestKey)
			freed++
		}
	}
	if freed > lruStart {
		a.tableFullLog("destinations (LRU folded into other)")
	}
	a.hostGCBudget = before - len(a.hosts)
	if a.hostGCBudget <= 0 {
		a.tableFullLog("destinations")
	}
	return a.hostGCBudget
}

// hostGCWindow keeps the `limit` smallest (last, walk) candidates in sorted
// order. walk is strictly increasing across add() calls, so equal `last` values
// keep their walk order and the order is total.
type hostGCWindow struct {
	items []hostGCCandidate
	limit int
}

func (w *hostGCWindow) add(key string, last uint64, walk int) {
	n := len(w.items)
	if n >= w.limit && last >= w.items[n-1].last {
		return
	}
	pos := n
	for pos > 0 && w.items[pos-1].last > last {
		pos--
	}
	if n < w.limit {
		w.items = append(w.items, hostGCCandidate{})
		n++
	}
	copy(w.items[pos+1:], w.items[pos:n-1])
	w.items[pos] = hostGCCandidate{key, last, walk}
}

// hostGCBatchAllowed mirrors the refusal rule of oldestHostVictimsBatch.
func (a *Aggregator) hostGCBatchAllowed() bool {
	order := a.hostAWKOrder
	if order == nil || order.buckets == nil {
		return false
	}
	return order.Contains(otherHostKey) || order.count+1 <= len(order.buckets)*8 || order.next >= len(order.primes)
}

// scanHostGC is one table walk answering both questions collectHostGarbage
// asks before folding: does any key reach the idle threshold and, if not,
// which `count` keys the LRU path would pick (nothing is folded in between).
func (a *Aggregator) scanHostGC(idlePolls uint64, count int) (anyIdle bool, victims []string, haveVictims bool) {
	collect := count > 0 && a.hostGCBatchAllowed()
	w := hostGCWindow{items: a.hostGCCandidates[:0], limit: count}
	if collect && cap(w.items) < count+1 {
		w.items = make([]hostGCCandidate, 0, count+1)
	}
	walk := 0
	a.hostAWKOrder.Range(func(key string) bool {
		if key != otherHostKey {
			last := a.hostLastSeenPoll[key]
			if a.pollSequence >= last && a.pollSequence-last >= idlePolls {
				anyIdle = true
				return false
			}
			if collect && last < a.pollSequence+1 {
				w.add(key, last, walk)
			}
		}
		walk++
		return true
	})
	a.hostGCCandidates = w.items[:0]
	if anyIdle || !collect {
		return anyIdle, nil, false
	}
	out := a.hostGCVictimsBuf[:0]
	if cap(out) < len(w.items) {
		out = make([]string, len(w.items))
	} else {
		out = out[:len(w.items)]
	}
	for i := range out {
		out[i] = w.items[i].key
	}
	a.hostGCVictimsBuf = out
	return false, out, true
}

// hostGCBatchVictims selects the LRU victims of one host_gc() run in a single
// pass instead of one full table walk per victim. It exists only so tests can
// compare both paths; it is always true in production.
var hostGCBatchVictims = true

// oldestHostVictimsBatch returns the victims that `count` successive
// oldestHostVictim()+foldHost() steps would pick, in the same order, using one
// walk of the table. It reports ok=false when it cannot guarantee that result.
//
// Why the batch is exact: foldHost only deletes the victim from the BusyBox
// key order, so the walk order of the remaining keys does not change, and the
// victims' hlast values are untouched by earlier folds. Each step then picks
// the key with the smallest hlast, the first one in walk order on ties
// (strict "<"), skipping (other) and keys newer than the current poll.
// The single exception is the very first fold creating (other): that insert can
// trigger a BusyBox hash rebuild, which reorders the walk. The batch is refused
// in that case and the caller falls back to the step-by-step path.
func (a *Aggregator) oldestHostVictimsBatch(count int) ([]string, bool) {
	if count <= 0 {
		return nil, true
	}
	order := a.hostAWKOrder
	if order == nil || order.buckets == nil {
		return nil, false
	}
	if !order.Contains(otherHostKey) && order.count+1 > len(order.buckets)*8 && order.next < len(order.primes) {
		return nil, false
	}
	w := hostGCWindow{items: a.hostGCCandidates[:0], limit: count}
	if cap(w.items) < count+1 {
		w.items = make([]hostGCCandidate, 0, count+1)
	}
	walk := 0
	order.Range(func(key string) bool {
		if key != otherHostKey {
			if last := a.hostLastSeenPoll[key]; last < a.pollSequence+1 {
				w.add(key, last, walk)
			}
		}
		walk++
		return true
	})
	window := w.items
	a.hostGCCandidates = window[:0]
	victims := a.hostGCVictimsBuf[:0]
	if cap(victims) < len(window) {
		victims = make([]string, len(window))
	} else {
		victims = victims[:len(window)]
	}
	for i := range victims {
		victims[i] = window[i].key
	}
	a.hostGCVictimsBuf = victims
	return victims, true
}

// oldestHostVictim mirrors the `oldest=n+1; for (k in hseen) if
// (hlast[k] < oldest)` selection in host_gc(). A strict comparison is
// significant: equal-poll candidates retain the first BusyBox hash-walk key.
func (a *Aggregator) oldestHostVictim() string {
	oldestKey := ""
	oldest := a.pollSequence + 1
	// The walk does not mutate the array, so it can iterate the live buckets
	// instead of copying the whole key list for every victim (this used to
	// allocate and walk a fresh snapshot up to HOST_MAX/20+1 times per GC).
	a.hostAWKOrder.Range(func(key string) bool {
		if key == otherHostKey {
			return true
		}
		last := a.hostLastSeenPoll[key]
		if last < oldest {
			oldestKey, oldest = key, last
		}
		return true
	})
	return oldestKey
}

func (a *Aggregator) foldHost(victim string) {
	if victim == "" || victim == otherHostKey {
		return
	}
	otherExisted := a.hostAWKOrder.Contains(otherHostKey)
	if !otherExisted {
		// host_fold() inserts hseen["(other)"] before deleting the
		// current victim, which can change the next BusyBox hash walk.
		a.hostAWKOrder.Insert(otherHostKey)
		a.hostLastSeenPoll[otherHostKey] = a.pollSequence
	}
	mergeHostRows(a.hosts, victim)
	mergeHostRows(a.histHosts, victim)
	// Daily history is the source for the Year view. It must retain the
	// original destination keys after they leave the bounded live HOST_MAX
	// table; folding histDay here would turn the entire Year view into (other).
	for _, acc := range []*historyAccumulator{a.liveRelations, a.histRelations, a.histHour} {
		foldHostAccumulatorWithBuf(acc, victim, &a.hostFoldOpsBuf)
	}
	if a.rateFoldDeferred {
		a.rateFoldVictims = append(a.rateFoldVictims, victim)
	} else {
		a.foldRateSnapshotHosts([]string{victim})
	}
	delete(a.hostLastSeenPoll, victim)
	a.hostAWKOrder.Delete(victim)
}

func mergeHostRows(rows map[string]*HostRow, victim string) {
	src := rows[victim]
	if src == nil {
		return
	}
	dst := rows[otherHostKey]
	if dst == nil {
		dst = &HostRow{Name: otherHostKey}
		rows[otherHostKey] = dst
	}
	mergeCounts(&dst.Counts, &src.Counts)
	dst.Warn = dst.Warn || src.Warn
	dst.Count += src.Count + 1
	dst.Name = otherHostKey
	dst.IP = ""
	dst.Top = nil
	delete(rows, victim)
}

func foldHostAccumulator(acc *historyAccumulator, victim string) {
	var ops []hostFoldOp
	foldHostAccumulatorWithBuf(acc, victim, &ops)
}

func foldHostAccumulatorWithBuf(acc *historyAccumulator, victim string, opsBuf *[]hostFoldOp) {
	if acc == nil {
		return
	}
	mergeHostRows(acc.hosts, victim)

	// trafficchart-agg scans the shared mx slot array from 1..mxcnt while
	// folding a destination. Collect both matrix types and replay in that
	// exact slot order so mxfree receives entries in the same order.
	ops := (*opsBuf)[:0]
	if byDevice := acc.hostDevices[victim]; byDevice != nil {
		for device, item := range byDevice {
			if item != nil {
				ops = append(ops, hostFoldOp{
					table: acc.hostDevices, tableIndex: 2,
					oldOwner: victim, oldKey: device,
					newOwner: otherHostKey, newKey: device, item: item,
				})
			}
		}
	}
	for app, destinations := range acc.appDest {
		if item := destinations[victim]; item != nil {
			ops = append(ops, hostFoldOp{
				table: acc.appDest, tableIndex: 0,
				oldOwner: app, oldKey: victim,
				newOwner: app, newKey: otherHostKey, item: item,
			})
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].item.Slot != ops[j].item.Slot {
			return ops[i].item.Slot < ops[j].item.Slot
		}
		// Slots are unique in the original mx table. This fallback is only
		// for test-created rows that have not been allocated through Go.
		if ops[i].tableIndex != ops[j].tableIndex {
			return ops[i].tableIndex < ops[j].tableIndex
		}
		if ops[i].oldOwner != ops[j].oldOwner {
			return ops[i].oldOwner < ops[j].oldOwner
		}
		return ops[i].oldKey < ops[j].oldKey
	})
	for _, op := range ops {
		oldItems := op.table[op.oldOwner]
		if oldItems == nil || oldItems[op.oldKey] != op.item {
			continue
		}
		newItems := op.table[op.newOwner]
		if dst := newItems[op.newKey]; dst != nil && dst != op.item {
			mergeHistoryRelated(dst, op.item)
			delete(oldItems, op.oldKey)
			acc.relationSize[op.tableIndex]--
			acc.releaseRelationSlot(op.tableIndex, op.item.Slot)
			if len(oldItems) == 0 && op.oldOwner != op.newOwner {
				delete(op.table, op.oldOwner)
			}
			continue
		}
		if op.oldOwner == op.newOwner {
			delete(oldItems, op.oldKey)
			oldItems[op.newKey] = op.item
		} else {
			delete(oldItems, op.oldKey)
			if len(oldItems) == 0 {
				delete(op.table, op.oldOwner)
			}
			if newItems == nil {
				newItems = make(map[string]*historyRelated)
				op.table[op.newOwner] = newItems
			}
			newItems[op.newKey] = op.item
		}
	}
}

func mergeHistoryRelated(dst, src *historyRelated) {
	if dst == nil || src == nil {
		return
	}
	adjustHistoryRelatedBytes(dst, true, float64(src.InBytes)+src.InRemainder)
	adjustHistoryRelatedBytes(dst, false, float64(src.OutBytes)+src.OutRemainder)
	dst.Warn = dst.Warn || src.Warn
	if src.LastSeen.After(dst.LastSeen) {
		dst.LastSeen = src.LastSeen
	}
	if src.LastSeenPoll > dst.LastSeenPoll {
		dst.LastSeenPoll = src.LastSeenPoll
	}
	if src.Warn || dst.Name == "" {
		dst.Name = src.Name
	}
	if dst.Label == "" {
		dst.Label = src.Label
	}
}
