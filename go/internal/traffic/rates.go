package traffic

import "time"

type rateCounters struct {
	in           uint64
	out          uint64
	inRemainder  float64
	outRemainder float64
}

type rateSnapshot struct {
	at      time.Time
	poll    uint64
	apps    map[string]rateCounters
	devices map[string]rateCounters
	hosts   map[string]rateCounters
	ctIn    uint64
	ctOut   uint64
	// ringed: the host counters live in Aggregator.hostRates at ring slot
	// `slot` instead of in hosts (see rates_hostring.go).
	ringed bool
	slot   int
}

type tcRateSample struct {
	at    time.Time
	rx    float64
	tx    float64
	hasRX bool
	hasTX bool
}

func snapshotCounts(rows map[string]*Counts) map[string]rateCounters {
	out := make(map[string]rateCounters, len(rows))
	for key, row := range rows {
		out[key] = rateCounters{in: row.InBytes, out: row.OutBytes, inRemainder: row.proxyRemainders.inBytes, outRemainder: row.proxyRemainders.outBytes}
	}
	return out
}

func snapshotDevices(rows map[string]*DeviceRow) map[string]rateCounters {
	out := make(map[string]rateCounters, len(rows))
	for key, row := range rows {
		// Live device rates follow AWK's dib_rt/dob_rt, not the visible
		// cumulative totals (which may include Wi-Fi peer traffic).
		out[key] = row.wanRates
	}
	return out
}

func snapshotHosts(rows map[string]*HostRow) map[string]rateCounters {
	out := make(map[string]rateCounters, len(rows))
	for key, row := range rows {
		out[key] = rateCounters{in: row.InBytes, out: row.OutBytes, inRemainder: row.proxyRemainders.inBytes, outRemainder: row.proxyRemainders.outBytes}
	}
	return out
}

func rateDelta(current, previous uint64, seconds float64) float64 {
	return rateDeltaExact(current, 0, previous, 0, seconds)
}

func rateDeltaFloat(current, previous, seconds float64) float64 {
	if seconds <= 0 {
		return 0
	}
	delta := current - previous
	if delta < 0 {
		return 0
	}
	return delta / seconds
}

func rateDeltaExact(current uint64, currentRemainder float64, previous uint64, previousRemainder float64, seconds float64) float64 {
	if seconds <= 0 {
		return 0
	}
	delta := (float64(current) + currentRemainder) - (float64(previous) + previousRemainder)
	if delta < 0 {
		// Totals can move backwards when delayed proxy attribution reassigns
		// bytes from the router to a client. A negative rate is never useful.
		return 0
	}
	return delta / seconds
}

func applyCountRates(rows map[string]*Counts, current, baseline map[string]rateCounters, seconds float64) {
	for key, row := range rows {
		old, now := baseline[key], current[key]
		row.InBPS = rateDeltaExact(now.in, now.inRemainder, old.in, old.inRemainder, seconds)
		row.OutBPS = rateDeltaExact(now.out, now.outRemainder, old.out, old.outRemainder, seconds)
	}
}

func applyDeviceRates(rows map[string]*DeviceRow, current, baseline map[string]rateCounters, seconds float64) {
	for key, row := range rows {
		old, now := baseline[key], current[key]
		row.InBPS = rateDeltaExact(now.in, now.inRemainder, old.in, old.inRemainder, seconds)
		row.OutBPS = rateDeltaExact(now.out, now.outRemainder, old.out, old.outRemainder, seconds)
	}
}

func applyHostRates(rows map[string]*HostRow, current, baseline map[string]rateCounters, seconds float64) {
	for key, row := range rows {
		old, now := baseline[key], current[key]
		row.InBPS = rateDeltaExact(now.in, now.inRemainder, old.in, old.inRemainder, seconds)
		row.OutBPS = rateDeltaExact(now.out, now.outRemainder, old.out, old.outRemainder, seconds)
	}
}

// rateRingSize reproduces RATE_K = int(RATE_WIN_MAX / INTERVAL + 0.5) + 2.
// RATE_WIN_MAX is fixed at startup and is at least 60 seconds; the adaptive
// effective window never grows beyond that bound.
func rateRingSize(rateWin, interval time.Duration) int {
	if interval <= 0 {
		interval = time.Second
	}
	maxWindow := rateWin
	if maxWindow < 60*time.Second {
		maxWindow = 60 * time.Second
	}
	base := busyBoxAWKInt(float64(maxWindow)/float64(interval) + 0.5)
	// AWK adds two after int(); evaluate that in floating point to preserve the
	// target's behavior when int() itself returned LONG_MIN on overflow.
	k := busyBoxAWKInt(float64(base) + 2)
	if k < 4 {
		k = 4
	}
	return clampInt64ToInt(k)
}

// rateLag is the exact lagk(win, RATE_K) calculation in trafficchart-agg.
// It is based on the actual start-to-start interval of the last outer poll,
// not on the elapsed-time position of an older snapshot.
func (a *Aggregator) rateLag(window time.Duration) int {
	if a.rateK < 4 {
		a.rateK = rateRingSize(a.cfg.RateWin, a.cfg.Interval)
	}
	dtp := a.ratePollSeconds
	if dtp <= 0 {
		dtp = 1
	}
	lag := busyBoxAWKInt(window.Seconds()/dtp + 0.5)
	if lag < 1 {
		lag = 1
	}
	if lag > int64(a.rateK) {
		lag = int64(a.rateK)
	}
	return int(lag)
}

func zeroEntityRates(a *Aggregator) {
	for _, row := range a.apps {
		row.InBPS, row.OutBPS = 0, 0
	}
	for _, row := range a.devices {
		row.InBPS, row.OutBPS = 0, 0
	}
	for _, row := range a.hosts {
		row.InBPS, row.OutBPS = 0, 0
	}
	a.rateCTRX, a.rateCTTX = 0, 0
}

// updateEntityRates models rates_update()'s zero-time origin and subsequent
// ring samples. The first call establishes rt_t0 and a zero baseline only;
// each later outer poll increments rn and writes one cumulative sample.
func (a *Aggregator) updateEntityRates(now time.Time) {
	if len(a.rateSnapshots) == 0 {
		// A reset_history operation sets rt_init=0. The next rates_update() must
		// establish a new t0 and must not treat the current cumulative totals as
		// a stored sample; all post-reset totals start from zero.
		a.rateSnapshots = []rateSnapshot{{at: now, poll: 0}}
		a.resetHostRates()
		a.rateSequence = 0
		zeroEntityRates(a)
		return
	}
	current := rateSnapshot{
		at:      now,
		poll:    a.proxyPoll,
		apps:    snapshotCounts(a.apps),
		devices: snapshotDevices(a.devices),
		ctIn:    a.ctTotalIn,
		ctOut:   a.ctTotalOut,
	}
	current.slot, current.ringed = a.ringSnapshotHosts(), true
	// The empty zero-baseline sample is retained until the window has filled.
	// Thereafter the slice is bounded to the RATE_K live ring slots.
	a.rateSequence++
	a.rateSnapshots = append(a.rateSnapshots, current)
	a.recomputeEntityRates(now)
	if a.rateSequence > uint64(a.rateK) && len(a.rateSnapshots) > a.rateK {
		a.rateSnapshots = a.rateSnapshots[len(a.rateSnapshots)-a.rateK:]
	}
}

// recomputeEntityRates mirrors rates_update(): lag is rounded from win/dtp,
// then the exact sample at rn-lag is selected. Until rn>lag, the baseline is
// the zero-valued rt_t0 origin. This differs from selecting the last timestamp
// before now-window when adaptive polling or a delayed outer loop changes dtp.
func (a *Aggregator) recomputeEntityRates(now time.Time) {
	if len(a.rateSnapshots) == 0 || a.rateSequence == 0 {
		zeroEntityRates(a)
		return
	}
	current := a.rateSnapshots[len(a.rateSnapshots)-1]
	window := a.rateWinEffective
	if window <= 0 {
		window = a.cfg.RateWin
	}
	lag := a.rateLag(window)
	var baseline rateSnapshot
	if a.rateSequence > uint64(lag) {
		baselineIndex := len(a.rateSnapshots) - 1 - lag
		if baselineIndex < 0 {
			// The retained history is expected to include RATE_K prior samples.
			// Keep this guard for callers that construct partial test/runtime state.
			baselineIndex = 0
		}
		baseline = a.rateSnapshots[baselineIndex]
	} else {
		baseline = a.rateSnapshots[0] // rt_base_* = 0 and rt_t0 = first rates_update
	}
	seconds := current.at.Sub(baseline.at).Seconds()
	if seconds > 0 {
		applyCountRates(a.apps, current.apps, baseline.apps, seconds)
		applyDeviceRates(a.devices, current.devices, baseline.devices, seconds)
		a.applyHostRatesSnapshots(&current, &baseline, seconds)
		a.rateCTRX = rateDelta(current.ctIn, baseline.ctIn, seconds)
		a.rateCTTX = rateDelta(current.ctOut, baseline.ctOut, seconds)
	} else {
		zeroEntityRates(a)
	}
}

// updateTCRates uses the same fixed sample ring and lagk(win, RATE_K) as the
// AWK tc_update(). Only complete paired RX/TX samples advance tc_rn. The first
// successful helper observation establishes tc_t0; partial samples do not
// fabricate a rate sample or change either published direction.
func (a *Aggregator) updateTCRates(now time.Time, paired bool) {
	if !a.tcRateStarted {
		a.tcRateStarted = true
		a.tcRateStart = now
		a.tcRateSequence = 0
		a.tcRateSamples = nil
	}
	if !paired {
		return
	}
	a.tcRateSequence++
	a.tcRateSamples = append(a.tcRateSamples, tcRateSample{
		at: now, rx: a.tcTotalRX, tx: a.tcTotalTX, hasRX: true, hasTX: true,
	})
	window := a.rateWinEffective
	if window <= 0 {
		window = a.cfg.RateWin
	}
	lag := a.rateLag(window)
	var baselineAt time.Time
	var baseRX, baseTX float64
	if a.tcRateSequence > uint64(lag) {
		baselineIndex := len(a.tcRateSamples) - 1 - lag
		if baselineIndex < 0 {
			baselineIndex = 0
		}
		baseline := a.tcRateSamples[baselineIndex]
		baselineAt, baseRX, baseTX = baseline.at, baseline.rx, baseline.tx
	} else {
		baselineAt = a.tcRateStart
	}
	seconds := now.Sub(baselineAt).Seconds()
	a.tcRateRX = rateDeltaFloat(a.tcTotalRX, baseRX, seconds)
	a.tcRateTX = rateDeltaFloat(a.tcTotalTX, baseTX, seconds)
	if a.tcRateSequence > uint64(a.rateK) && len(a.tcRateSamples) > a.rateK {
		a.tcRateSamples = a.tcRateSamples[len(a.tcRateSamples)-a.rateK:]
	}
}

// updateAdaptiveRateWindow reproduces the NSS/ECM stale-counter widening rule:
// when qdisc bytes advance substantially while conntrack barely changes, the
// entity rate window expands to span at least two observed offload bursts.
func (a *Aggregator) updateAdaptiveRateWindow(now time.Time, dtSeconds float64, tcDelta float64, haveDelta bool) {
	if dtSeconds <= 0 {
		dtSeconds = a.cfg.Interval.Seconds()
	}
	if haveDelta && tcDelta > 20000*dtSeconds &&
		float64(a.lastCTIn)+float64(a.lastCTOut) < tcDelta*0.02 {
		a.rateStaleRun += time.Duration(dtSeconds * float64(time.Second))
	} else if a.rateStaleRun > 0 {
		a.rateStaleGap = a.rateStaleRun
		a.rateStaleGapAt = now
		a.rateStaleRun = 0
	}
	if a.rateStaleRun == 0 && a.rateStaleGap > 0 && now.Sub(a.rateStaleGapAt) > 120*time.Second {
		a.rateStaleGap = 0
	}

	base := a.cfg.RateWin
	if base < 2*a.cfg.Interval {
		base = 2 * a.cfg.Interval
	}
	maxWindow := base
	if maxWindow < 60*time.Second {
		maxWindow = 60 * time.Second
	}
	gap := a.rateStaleRun
	if a.rateStaleGap > gap {
		gap = a.rateStaleGap
	}
	window := base
	candidate := time.Duration(2.5 * float64(gap+time.Duration(dtSeconds*float64(time.Second))))
	if candidate > window {
		window = candidate
	}
	if window > maxWindow {
		window = maxWindow
	}
	a.rateWinEffective = window
}
