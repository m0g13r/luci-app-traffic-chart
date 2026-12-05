package traffic

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultL2Init        = 18
	defaultHMInit        = 52
	defaultCalKeep       = 60
	defaultCalMin        = 8
	defaultCalPercentile = 25
	defaultCalTolerance  = 1.0
	defaultCalMaxPacket  = 400.0
	defaultCalMinPackets = 500.0
	defaultHMKeep        = 40
	defaultHMMin         = 4
	defaultUnRXWindow    = 60 * time.Second
	defaultUnTXWindow    = 30 * time.Second
	defaultUnLongWindow  = 5 * time.Minute
)

// busyBoxAWKCounterDelta reproduces the arithmetic performed by
// trafficchart-agg after TC helper values are read with awk's "+0": both the
// current and previous counters are rounded to IEEE-754 float64 before the
// decrease check and subtraction. On a reset, AWK uses the current counter as
// the new-generation delta.
func busyBoxAWKCounterDelta(current, previous uint64) float64 {
	cur, prev := float64(current), float64(previous)
	if cur < prev {
		return cur
	}
	return cur - prev
}

type linkDirectionDelta struct {
	// trafficchart-agg reads TC and conntrack counters into awk doubles before
	// subtracting or accumulating them. Keep the deltas as float64 so values
	// above 2^53 follow the same IEEE-754 rounding as BusyBox awk.
	tcBytes      float64
	ctBytes      float64
	ctPackets    float64
	tcPackets    float64
	hasTCPackets bool
}

type linkWindow struct {
	started           time.Time
	complete          bool
	polls             int
	packetCountersBad bool // AWK cal_pk_bad: sticky only on polls where have_tc is true
	baseRX            linkDirectionDelta
	baseTX            linkDirectionDelta
	rx                linkDirectionDelta
	tx                linkDirectionDelta
}

type linkRatePoint struct {
	at time.Time
	rx float64
	tx float64
}

const unRateDenseCapacity = 1 << 16

type unRateSample struct {
	at    time.Time
	value float64
}

type unRateRing struct {
	times    []time.Time
	values   []float64
	sparse   map[int]unRateSample
	capacity int
	n        uint64
}

// rate mirrors un_rate1(): the ring capacity is fixed at daemon startup, while
// lag is recalculated each poll from the actual elapsed dtp (adaptive polling).
// AWK stores ring slots sparsely in associative arrays. Use dense slices for
// ordinary capacities and a sparse map for very large configured windows so
// the Go port does not need to allocate the entire AWK index range up front.
func (r *unRateRing) rate(k int, windowSeconds, dtp, current float64, now, start time.Time) float64 {
	if k < 2 {
		k = 2
	}
	if r.capacity != k {
		*r = unRateRing{capacity: k}
		if k <= unRateDenseCapacity {
			r.times = make([]time.Time, k)
			r.values = make([]float64, k)
		} else {
			r.sparse = make(map[int]unRateSample)
		}
	}
	r.n++
	slot := int(r.n % uint64(k))
	lag := unRateLag(windowSeconds, k, dtp)
	baseAt, baseValue := start, float64(0)
	if r.n > uint64(lag) {
		oldSlot := int((r.n - uint64(lag)) % uint64(k))
		if r.sparse != nil {
			old := r.sparse[oldSlot]
			baseAt, baseValue = old.at, old.value
		} else {
			baseAt, baseValue = r.times[oldSlot], r.values[oldSlot]
		}
	}
	rate := positiveWindowRate(current, baseValue, now, baseAt)
	if r.sparse != nil {
		r.sparse[slot] = unRateSample{at: now, value: current}
	} else {
		r.times[slot], r.values[slot] = now, current
	}
	return rate
}

func unRateLag(windowSeconds float64, capacity int, dtp float64) int {
	if dtp <= 0 || math.IsNaN(dtp) {
		dtp = 1
	}
	lagValue := windowSeconds/dtp + 0.5
	// BusyBox awk int() overflows/non-finite values to the minimum signed
	// integer; lagk() clamps that result to one before applying the capacity.
	lag := busyBoxAWKInt(lagValue)
	if lag < 1 {
		lag = 1
	}
	if lag > int64(capacity) {
		lag = int64(capacity)
	}
	return int(lag)
}

func positiveWindowRate(current, previous float64, now, before time.Time) float64 {
	dt := now.Sub(before).Seconds()
	if dt <= 0 {
		return 0
	}
	rate := (current - previous) / dt
	if rate > 0 {
		return rate
	}
	return 0
}

type linkAccounting struct {
	auto            bool
	fixedL2         float64
	l2Init          float64
	l2Candidates    []float64
	calPollsTarget  int
	unWindowTX      float64
	unWindowRX      float64
	unWindowLong    float64
	unPollsTX       int
	unPollsRX       int
	unPollsLong     int
	calKeep         int
	calMin          float64
	calPercentile   float64
	calTolerance    float64
	calMaxPacket    float64
	calMinPackets   float64
	hmInit          float64
	hmKeep          int
	hmMin           float64
	l2Estimate      float64
	l2Raw           float64
	l2Samples       []float64
	hmEstimate      float64
	hmSamples       []float64
	window          linkWindow
	windowReady     bool
	cumRX           float64
	cumTX           float64
	points          []linkRatePoint
	lastPollStartAt time.Time
	unStartAt       time.Time
	unRXShort       unRateRing
	unTXShort       unRateRing
	unRXLong        unRateRing
	unTXLong        unRateRing
	// AWK's tcc_* and ct_tot_* are global double totals. Calibration and
	// un_update() subtract saved global snapshots instead of summing local
	// per-poll deltas; this distinction is observable above 2^53.
	totalRX       linkDirectionDelta
	totalTX       linkDirectionDelta
	unBaseRX      linkDirectionDelta
	unBaseTX      linkDirectionDelta
	unInitialized bool
	rxRate        float64
	txRate        float64
	rxConf        int
	txConf        int
	tcpk          int
	dirty         bool
}

func newLinkAccounting(setting string, configs ...Config) *linkAccounting {
	interval := 4 * time.Second
	if len(configs) > 0 && configs[0].Interval > 0 {
		interval = configs[0].Interval
	}
	settings := linkAccountingDefaults(interval)
	if len(configs) > 0 && configs[0].LinkCalibrationSet {
		c := configs[0]
		settings.l2Init = c.L2Init
		settings.l2Candidates = append([]float64(nil), c.L2Candidates...)
		settings.calPollsTarget = c.CalPolls
		settings.calKeep, settings.calMin = c.CalKeep, c.CalMin
		settings.calPercentile, settings.calTolerance = c.CalPercentile, c.CalTolerance
		settings.calMaxPacket, settings.calMinPackets = c.CalMaxPacket, c.CalMinPackets
		settings.hmInit, settings.hmKeep, settings.hmMin = c.HMInit, c.HMKeep, c.HMMin
	}
	if len(configs) > 0 && configs[0].UnWindowsSet {
		c := configs[0]
		settings.unWindowTX, settings.unWindowRX, settings.unWindowLong = c.UnWindowTXSeconds, c.UnWindowRXSeconds, c.UnWindowLongSeconds
		settings.unPollsTX, settings.unPollsRX, settings.unPollsLong = c.UnPollsTX, c.UnPollsRX, c.UnPollsLong
	}
	if settings.calPollsTarget < 2 {
		settings.calPollsTarget = 2
	}
	if settings.calKeep < 4 {
		settings.calKeep = 4
	}
	if settings.hmKeep < 4 {
		settings.hmKeep = 4
	}
	if len(settings.l2Candidates) == 0 {
		settings.l2Candidates = []float64{settings.l2Init}
	}
	setting = strings.TrimSpace(setting)
	la := &linkAccounting{
		auto:   setting == "" || strings.EqualFold(setting, "auto"),
		l2Init: settings.l2Init, l2Candidates: settings.l2Candidates,
		calPollsTarget: settings.calPollsTarget,
		unWindowTX:     settings.unWindowTX, unWindowRX: settings.unWindowRX, unWindowLong: settings.unWindowLong,
		unPollsTX: settings.unPollsTX, unPollsRX: settings.unPollsRX, unPollsLong: settings.unPollsLong,
		calKeep: settings.calKeep, calMin: settings.calMin,
		calPercentile: settings.calPercentile, calTolerance: settings.calTolerance,
		calMaxPacket: settings.calMaxPacket, calMinPackets: settings.calMinPackets,
		hmInit: settings.hmInit, hmKeep: settings.hmKeep, hmMin: settings.hmMin,
		l2Estimate: settings.l2Init, hmEstimate: settings.hmInit,
	}
	if !la.auto {
		v, err := strconv.Atoi(setting)
		if err != nil || v < 0 || v > 99 {
			la.auto = true
		} else {
			la.fixedL2 = float64(v)
			la.l2Estimate = float64(v)
		}
	}
	return la
}

type linkAccountingConfig struct {
	l2Init         float64
	l2Candidates   []float64
	calPollsTarget int
	unWindowTX     float64
	unWindowRX     float64
	unWindowLong   float64
	unPollsTX      int
	unPollsRX      int
	unPollsLong    int
	calKeep        int
	calMin         float64
	calPercentile  float64
	calTolerance   float64
	calMaxPacket   float64
	calMinPackets  float64
	hmInit         float64
	hmKeep         int
	hmMin          float64
}

func linkAccountingDefaults(interval time.Duration) linkAccountingConfig {
	seconds := interval.Seconds()
	if seconds <= 0 {
		seconds = 4
	}
	return linkAccountingConfig{
		l2Init: defaultL2Init, l2Candidates: []float64{0, 14, 18, 22, 26},
		calPollsTarget: calibrationPollCount(30, int(math.Round(seconds))),
		calKeep:        defaultCalKeep, calMin: defaultCalMin, calPercentile: defaultCalPercentile,
		calTolerance: defaultCalTolerance, calMaxPacket: defaultCalMaxPacket, calMinPackets: defaultCalMinPackets,
		unWindowTX: defaultUnTXWindow.Seconds(), unWindowRX: defaultUnRXWindow.Seconds(), unWindowLong: defaultUnLongWindow.Seconds(),
		unPollsTX:   unRatePollCount(defaultUnTXWindow.Seconds(), seconds),
		unPollsRX:   unRatePollCount(defaultUnRXWindow.Seconds(), seconds),
		unPollsLong: unRatePollCount(defaultUnLongWindow.Seconds(), seconds),
		hmInit:      defaultHMInit, hmKeep: defaultHMKeep, hmMin: defaultHMMin,
	}
}

func (l *linkAccounting) l2Now() float64 {
	if l == nil {
		return defaultL2Init
	}
	if l.auto {
		return l.l2Estimate
	}
	return l.fixedL2
}

func (l *linkAccounting) l2Mode() int {
	if l == nil || !l.auto {
		return 0
	}
	if float64(len(l.l2Samples)) >= l.calMin {
		return 2
	}
	return 1
}

func (l *linkAccounting) hmNow() float64 {
	if l == nil {
		return defaultHMInit
	}
	if float64(len(l.hmSamples)) >= l.hmMin {
		return l.hmEstimate
	}
	return l.hmInit
}

func (l *linkAccounting) update(now time.Time, sample TCResult, ctRX, ctTX, ctPkRX, ctPkTX uint64, prevRX, prevTX, prevTCPkRX, prevTCPkTX *uint64) {
	l.updateWithConntrackValidity(now, sample, ctRX, ctTX, ctPkRX, ctPkTX, true, prevRX, prevTX, prevTCPkRX, prevTCPkTX)
}

// updateWithConntrackValidity still advances TC/link-rate baselines when the
// conntrack read is incomplete, but excludes that interval from un-attributed
// traffic and L2 calibration. Otherwise an incomplete kernel sample would be
// misreported as traffic that conntrack never saw.
func (l *linkAccounting) updateWithConntrackValidity(now time.Time, sample TCResult, ctRX, ctTX, ctPkRX, ctPkTX uint64, conntrackValid bool, prevRX, prevTX, prevTCPkRX, prevTCPkTX *uint64) {
	if now.IsZero() {
		now = time.Now()
	}
	pollStartedAt := sample.PollStartedAt
	if pollStartedAt.IsZero() {
		pollStartedAt = now
	}
	dtp := float64(0)
	if !l.lastPollStartAt.IsZero() {
		dtp = pollStartedAt.Sub(l.lastPollStartAt).Seconds()
	}
	l.lastPollStartAt = pollStartedAt

	var rx, tx linkDirectionDelta
	validRX, validTX := false, false
	if conntrackValid {
		rx.ctBytes, rx.ctPackets = float64(ctRX), float64(ctPkRX)
		tx.ctBytes, tx.ctPackets = float64(ctTX), float64(ctPkTX)
	}
	if sample.RXBytes != nil && prevRX != nil {
		rx.tcBytes = busyBoxAWKCounterDelta(*sample.RXBytes, *prevRX)
		validRX = true
	}
	if sample.TXBytes != nil && prevTX != nil {
		tx.tcBytes = busyBoxAWKCounterDelta(*sample.TXBytes, *prevTX)
		validTX = true
	}
	// Packet totals are independently cumulative in tc_update(). A gap in one
	// direction does not discard the other direction's known delta.
	rxPacketDeltaOK := sample.RXPackets != nil && prevTCPkRX != nil
	txPacketDeltaOK := sample.TXPackets != nil && prevTCPkTX != nil
	if rxPacketDeltaOK {
		rx.tcPackets = busyBoxAWKCounterDelta(*sample.RXPackets, *prevTCPkRX)
	}
	if txPacketDeltaOK {
		tx.tcPackets = busyBoxAWKCounterDelta(*sample.TXPackets, *prevTCPkTX)
	}
	tcpkOK := rxPacketDeltaOK && txPacketDeltaOK
	rx.hasTCPackets, tx.hasTCPackets = tcpkOK, tcpkOK
	l.tcpk = boolInt(tcpkOK)

	// tc_update() and parse_pass() advance their global totals independently
	// of have_tc. In particular, CT totals continue to advance on partial TC
	// polls, and TC directions continue independently when the other is absent.
	if validRX {
		l.totalRX.tcBytes += rx.tcBytes
	}
	if validTX {
		l.totalTX.tcBytes += tx.tcBytes
	}
	if rxPacketDeltaOK {
		l.totalRX.tcPackets += rx.tcPackets
	}
	if txPacketDeltaOK {
		l.totalTX.tcPackets += tx.tcPackets
	}
	if conntrackValid {
		l.totalRX.ctBytes += float64(ctRX)
		l.totalRX.ctPackets += float64(ctPkRX)
		l.totalTX.ctBytes += float64(ctTX)
		l.totalTX.ctPackets += float64(ctPkTX)
	}

	haveTC := sample.RXBytes != nil && sample.TXBytes != nil
	if !conntrackValid {
		// A failed conntrack read cannot be reconciled with future deltas. Keep
		// its TC/CT global totals for parity, but move the un_* baseline past the
		// unverifiable interval and poison the current calibration window.
		if l.windowReady && (validRX || validTX) {
			l.window.complete = false
		}
		if l.unInitialized {
			l.unBaseRX, l.unBaseTX = l.totalRX, l.totalTX
		}
		if l.windowReady {
			l.refreshWindowTotals()
		}
		return
	}

	if !haveTC {
		// cal_update()/un_update() both return until the paired byte counters
		// are available, but cumulative totals above remain current.
		if l.windowReady {
			l.refreshWindowTotals()
		}
		return
	}

	if !l.unInitialized {
		// hist_reset() leaves the immediate un_cum_* snapshot intact, then the
		// first complete un_update() clears it and establishes up_* baselines.
		l.cumRX, l.cumTX = 0, 0
		l.rxConf, l.txConf = 1, 1
		l.unBaseRX, l.unBaseTX = l.totalRX, l.totalTX
		l.window = linkWindow{
			started: now, complete: true,
			baseRX: l.totalRX, baseTX: l.totalTX,
		}
		l.windowReady = true
		l.unStartAt = now
		l.unInitialized = true
		return
	}

	if !l.windowReady {
		// Defensive recovery: the AWK calibration baseline is initialized by
		// its first cal_update() call with the current global totals.
		l.window = linkWindow{started: now, complete: true, baseRX: l.totalRX, baseTX: l.totalTX}
		l.windowReady = true
	} else {
		l.refreshWindowTotals()
	}
	if !tcpkOK {
		// cal_pk_bad is sticky only on paired have_tc polls.
		l.window.packetCountersBad = true
	}
	l.window.polls++
	if l.window.polls >= l.calPollsTarget {
		if l.window.complete {
			rxCal, txCal := l.window.rx, l.window.tx
			useWirePackets := !l.window.packetCountersBad
			rxCal.hasTCPackets = useWirePackets && rxCal.tcPackets > 0
			txCal.hasTCPackets = useWirePackets && txCal.tcPackets > 0
			l.evaluateCalibration(rxCal, txCal)
		}
		l.window = linkWindow{started: now, complete: true, baseRX: l.totalRX, baseTX: l.totalTX}
	}

	// un_update() subtracts global totals from its saved up_* snapshot. The
	// subtractions deliberately happen after both sides have been converted
	// to float64 and accumulated, matching BusyBox awk near the 2^53 boundary.
	rxDelta := linkDeltaSince(l.totalRX, l.unBaseRX)
	txDelta := linkDeltaSince(l.totalTX, l.unBaseTX)
	oh, hm := l.l2Now(), l.hmNow()
	if tcpkOK {
		rxMerged := math.Max(rxDelta.tcPackets-rxDelta.ctPackets, 0)
		txMerged := math.Max(txDelta.tcPackets-txDelta.ctPackets, 0)
		l.cumRX += rxDelta.tcBytes - rxDelta.ctBytes - oh*rxDelta.tcPackets - hm*rxMerged
		l.cumTX += txDelta.tcBytes - txDelta.ctBytes - oh*txDelta.tcPackets - hm*txMerged
	} else {
		l.cumRX += rxDelta.tcBytes - rxDelta.ctBytes - oh*rxDelta.ctPackets
		l.cumTX += txDelta.tcBytes - txDelta.ctBytes - oh*txDelta.ctPackets
	}
	l.unBaseRX, l.unBaseTX = l.totalRX, l.totalTX
	l.points = append(l.points, linkRatePoint{at: now, rx: l.cumRX, tx: l.cumTX})
	l.trimPoints(now)
	l.updateRates(now, dtp)
}

// linkDeltaSince performs AWK-style subtraction of cumulative double totals.
// Subtracting locally accumulated deltas is not equivalent when an increment
// is rounded away in a global total above 2^53.
func linkDeltaSince(total, base linkDirectionDelta) linkDirectionDelta {
	return linkDirectionDelta{
		tcBytes:   total.tcBytes - base.tcBytes,
		ctBytes:   total.ctBytes - base.ctBytes,
		ctPackets: total.ctPackets - base.ctPackets,
		tcPackets: total.tcPackets - base.tcPackets,
	}
}

func (l *linkAccounting) refreshWindowTotals() {
	if l == nil || !l.windowReady {
		return
	}
	l.window.rx = linkDeltaSince(l.totalRX, l.window.baseRX)
	l.window.tx = linkDeltaSince(l.totalTX, l.window.baseTX)
}

func (l *linkAccounting) evaluateCalibration(rx, tx linkDirectionDelta) {
	if !l.auto {
		return
	}
	// The AWK reference calls hm_sample() for RX and TX before it evaluates
	// and stores the new L2 sample. hm_sample() therefore uses the L2 estimate
	// from the preceding calibration window, not the estimate being learned
	// from this same pair.
	l.hmSample(rx)
	l.hmSample(tx)

	er := l.calSample(rx)
	et := l.calSample(tx)
	if er >= 0 || et >= 0 {
		e := et
		if er >= 0 && (et < 0 || er < et) {
			e = er
		}
		l.l2Samples = append(l.l2Samples, e)
		l.dirty = true
		if len(l.l2Samples) > l.calKeep {
			l.l2Samples = l.l2Samples[len(l.l2Samples)-l.calKeep:]
		}
		l.estimateL2()
	}
}

func (l *linkAccounting) calSample(d linkDirectionDelta) float64 {
	n := d.ctPackets
	if d.hasTCPackets {
		tp := d.tcPackets
		if tp-n > tp*0.02+2 {
			return -1
		}
		n = tp
	}
	if awkLess(n, l.calMinPackets) || n <= 0 || d.ctBytes/n > l.calMaxPacket {
		return -1
	}
	e := (d.tcBytes - d.ctBytes) / n
	if e < 0 || e > 64 {
		return -1
	}
	return e
}

func (l *linkAccounting) hmSample(d linkDirectionDelta) {
	if !d.hasTCPackets || d.tcPackets <= d.ctPackets {
		return
	}
	merged := d.tcPackets - d.ctPackets
	if merged < 100 || merged < d.tcPackets*0.2 {
		return
	}
	h := (d.tcBytes - d.ctBytes - l.l2Now()*d.tcPackets) / merged
	if awkLess(h, 16) || h > 100 {
		return
	}
	l.hmSamples = append(l.hmSamples, h)
	l.dirty = true
	if len(l.hmSamples) > l.hmKeep {
		l.hmSamples = l.hmSamples[len(l.hmSamples)-l.hmKeep:]
	}
	if float64(len(l.hmSamples)) >= l.hmMin {
		l.hmEstimate = math.Floor(awkPercentile(l.hmSamples, 25) + 0.5)
	}
}

func (l *linkAccounting) estimateL2() {
	if awkLess(float64(len(l.l2Samples)), l.calMin) {
		return
	}
	l.l2Raw = awkPercentile(l.l2Samples, l.calPercentile)
	candidates := l.l2Candidates
	if len(candidates) == 0 {
		candidates = []float64{l.l2Init}
	}
	best := candidates[0]
	for _, c := range candidates {
		if awkLessEqual(c, l.l2Raw+l.calTolerance) {
			best = c
		}
	}
	l.l2Estimate = best
}

// awkPercentile mirrors the one-based index in cal_estimate():
// int((n-1)*p/100)+1. An out-of-range index reads an unset AWK array
// element, which numerically evaluates to zero.
func awkPercentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	v := append([]float64(nil), values...)
	sort.Float64s(v)
	idx := int(float64(len(v)-1) * p / 100) // Go conversion truncates toward zero, like AWK int().
	if idx < 0 || idx >= len(v) {
		return 0
	}
	return v[idx]
}

func percentile(values []float64, p int) float64 {
	if len(values) == 0 {
		return 0
	}
	v := append([]float64(nil), values...)
	sort.Float64s(v)
	idx := int(math.Floor(float64(len(v)-1) * float64(p) / 100))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(v) {
		idx = len(v) - 1
	}
	return v[idx]
}

func (l *linkAccounting) trimPoints(now time.Time) {
	cut := now.Add(-10 * time.Minute)
	idx := 0
	for idx < len(l.points)-1 && l.points[idx].at.Before(cut) {
		idx++
	}
	if idx > 0 {
		l.points = append([]linkRatePoint(nil), l.points[idx:]...)
	}
	if len(l.points) > 1024 {
		l.points = append([]linkRatePoint(nil), l.points[len(l.points)-1024:]...)
	}
}

func (l *linkAccounting) updateRates(now time.Time, dtp float64) {
	rawRX := l.unRXShort.rate(l.unPollsRX, l.unWindowRX, dtp, l.cumRX, now, l.unStartAt)
	rawTX := l.unTXShort.rate(l.unPollsTX, l.unWindowTX, dtp, l.cumTX, now, l.unStartAt)
	l.rxConf, l.txConf = 1, 1
	l.rxRate, l.txRate = rawRX, rawTX
	if l.unWindowLong > 0 {
		longRX := l.unRXLong.rate(l.unPollsLong, l.unWindowLong, dtp, l.cumRX, now, l.unStartAt)
		longTX := l.unTXLong.rate(l.unPollsLong, l.unWindowLong, dtp, l.cumTX, now, l.unStartAt)
		if longRX < l.rxRate {
			l.rxRate = longRX
		}
		if longTX < l.txRate {
			l.txRate = longTX
		}
		if rawRX > 50000 && longRX < rawRX*0.4 {
			l.rxConf = 0
		}
		if rawTX > 50000 && longTX < rawTX*0.4 {
			l.txConf = 0
		}
	}
}

// busyBoxPrintfUint64 mirrors BusyBox awk's `%.0f` serialization for the
// non-negative cumulative unaccounted-byte fields. BusyBox awk rounds ties to
// even; converting a float directly to uint64 would instead truncate it.
func busyBoxPrintfUint64(value float64) uint64 {
	if math.IsNaN(value) || value <= 0 {
		return 0
	}
	rounded := math.RoundToEven(value)
	if math.IsInf(rounded, 1) || rounded >= math.Ldexp(1, 64) {
		return math.MaxUint64
	}
	return uint64(rounded)
}

// busyBoxPrintfInt mirrors BusyBox awk's integer formatting for the `%d`
// fields in rate_json(). It truncates finite values toward zero; NaN, infinities,
// and values outside a signed 32-bit integer become INT32_MIN on the target.
func busyBoxPrintfInt(value float64) int {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < math.MinInt32 || value > math.MaxInt32 {
		return math.MinInt32
	}
	return int(math.Trunc(value))
}

func (l *linkAccounting) output() (rxBPS, txBPS float64, rxBytes, txBytes uint64, rxConf, txConf, l2, l2Mode, l2N, l2Min, hm, hmN, tcpk int, l2Raw float64) {
	if l == nil {
		// un_rx_conf/un_tx_conf are AWK globals first assigned in un_update(); before
		// that (no TC data yet) rate_json() prints them as 0.
		return 0, 0, 0, 0, 0, 0, defaultL2Init, 1, 0, defaultCalMin, defaultHMInit, 0, 0, 0
	}
	rxBPS, txBPS = l.rxRate, l.txRate
	// rate_json() serializes un_cum_* with BusyBox awk's %.0f. That is
	// round-to-nearest, ties-to-even, not Go's float-to-uint truncation.
	rxBytes = busyBoxPrintfUint64(l.cumRX)
	txBytes = busyBoxPrintfUint64(l.cumTX)
	rxConf, txConf = l.rxConf, l.txConf
	l2 = busyBoxPrintfInt(l.l2Now())
	l2Mode, l2N, l2Min, l2Raw = l.l2Mode(), len(l.l2Samples), busyBoxPrintfInt(l.calMin), l.l2Raw
	hm, hmN, tcpk = busyBoxPrintfInt(l.hmNow()), len(l.hmSamples), l.tcpk
	return
}

// loadCalibration reads the compact L2CAL/HMCAL ring representation used by
// the shell aggregator. A malformed file is ignored safely.
func (l *linkAccounting) loadCalibration(path string) bool {
	if l == nil || !l.auto {
		return false
	}
	// AWK getline follows a symlink for the local calibration file. Use Stat
	// (not Lstat) so the Go reader has the same behavior while still requiring
	// the resolved target to be a regular file.
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 {
		return false
	}
	values, _, ok := parseCalibrationLine(lines[0], "L2CAL", l.calKeep, 0, 64, l2CalibrationNumber)
	if !ok {
		return false
	}
	l.l2Samples = values
	l.estimateL2()
	if len(lines) > 1 {
		if hm, _, valid := parseCalibrationLine(lines[1], "HMCAL", l.hmKeep, 16, 100, hmCalibrationNumber); valid {
			l.hmSamples = hm
			if float64(len(hm)) >= l.hmMin {
				l.hmEstimate = math.Floor(awkPercentile(hm, 25) + 0.5)
			}
		}
	}
	l.dirty = false
	return true
}

var (
	// These expressions intentionally mirror the validation expressions in
	// trafficchart-agg:l2_load(). AWK accepts scientific notation for L2CAL,
	// but HMCAL is restricted to unsigned integer/decimal notation.
	l2CalibrationNumber = regexp.MustCompile(`^(0|[1-9][0-9]*)([.][0-9]+)?([eE][+-]?[0-9]+)?$`)
	hmCalibrationNumber = regexp.MustCompile(`^[0-9]+([.][0-9]+)?$`)
	calibrationCount    = regexp.MustCompile(`^[0-9]+$`)
)

// parseCalibrationLine validates one AWK calibration ring and normalizes its
// physical slot order into oldest-to-newest order. The returned pointer is the
// AWK pointer after its legacy fallback rules have been applied.
func parseCalibrationLine(line, tag string, maxCount int, minValue, maxValue float64, numberPattern *regexp.Regexp) ([]float64, int, bool) {
	f := awkFields(line)
	if len(f) < 5 || f[0] != tag || f[1] != "1" || !calibrationCount.MatchString(f[2]) {
		return nil, 0, false
	}
	count, err := strconv.Atoi(f[2])
	if err != nil || count < 1 || count > maxCount || len(f) != 4+count {
		return nil, 0, false
	}
	values := make([]float64, 0, count)
	for _, raw := range f[4:] {
		if !numberPattern.MatchString(raw) {
			return nil, 0, false
		}
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < minValue || v > maxValue {
			return nil, 0, false
		}
		values = append(values, v)
	}

	// trafficchart-agg sets the pointer to count while the ring is not full;
	// when full it restores the persisted pointer, falling back to count if it
	// is outside the ring. AWK's numeric coercion makes a non-numeric pointer 0.
	ptr := count
	if count == maxCount {
		p := awkNumeric(f[3])
		if p >= 1 && p <= float64(maxCount) {
			ptr = int(p)
		}
	}

	// The next AWK insertion overwrites ptr%count + 1. Rotate so that this
	// oldest slot becomes element zero; append/drop-oldest in Go then has the
	// same future membership as the AWK circular buffer.
	if count == maxCount && count > 1 {
		oldest := ptr % count
		values = append(append([]float64(nil), values[oldest:]...), values[:oldest]...)
	}
	return values, ptr, true
}

// hasCalibration reports whether there is a measured L2 sample set worth
// mirroring to persistent storage (only in auto mode).
func (l *linkAccounting) hasCalibration() bool {
	return l != nil && l.auto && len(l.l2Samples) > 0
}

func (l *linkAccounting) saveCalibration(path string) error {
	if l == nil || !l.auto || !l.dirty {
		return nil
	}
	if len(l.l2Samples) == 0 {
		l.dirty = false
		return nil
	}
	line := func(tag string, values []float64, capacity int) string {
		ptr := len(values)
		if ptr == capacity {
			// Samples are stored oldest-to-newest. A full AWK ring with its
			// pointer at capacity has its next write at slot 1 (the oldest slot).
			ptr = capacity
		}
		parts := []string{tag, "1", strconv.Itoa(len(values)), strconv.Itoa(ptr)}
		for _, value := range values {
			parts = append(parts, strconv.FormatFloat(value, 'f', -1, 64))
		}
		return strings.Join(parts, " ")
	}
	content := line("L2CAL", l.l2Samples, l.calKeep)
	if len(l.hmSamples) > 0 {
		content += "\n" + line("HMCAL", l.hmSamples, l.hmKeep)
	}
	if err := atomicWrite(filepath.Clean(path), []byte(content+"\n"), 0600); err != nil {
		return err
	}
	l.dirty = false
	return nil
}

func (l *linkAccounting) resetRuntime() {
	if l == nil {
		return
	}
	l.window = linkWindow{}
	l.windowReady = false
	// hist_reset() clears the un-rate windows and rates, and sets un_init=0,
	// but it does not clear un_cum_* until the next paired un_update(). Keep
	// those bytes in the immediate reset snapshot; the first valid paired TC
	// sample below establishes the new zero baseline.
	l.points = nil
	// hist_reset() clears the conntrack cumulative totals and resets cal_init
	// and un_init, but tc_update()'s global TC totals survive the history reset.
	l.totalRX.ctBytes, l.totalRX.ctPackets = 0, 0
	l.totalTX.ctBytes, l.totalTX.ctPackets = 0, 0
	l.unBaseRX, l.unBaseTX = linkDirectionDelta{}, linkDirectionDelta{}
	l.unInitialized = false
	// dtp is owned by the outer polling loop (t0prev) and survives hist_reset.
	// Only un_t0 is re-established by the first paired un_update().
	l.unStartAt = time.Time{}
	l.unRXShort, l.unTXShort, l.unRXLong, l.unTXLong = unRateRing{}, unRateRing{}, unRateRing{}, unRateRing{}
	l.rxRate, l.txRate = 0, 0
	// un_rx_conf/un_tx_conf and tcpk_ok are not changed by hist_reset(); the
	// next ordinary tc_update()/un_update() call advances them in normal order.
}
