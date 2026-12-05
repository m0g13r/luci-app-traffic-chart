package traffic

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestRateRingSizeAndLagMatchBusyBoxAWK(t *testing.T) {
	const source = `BEGIN {
  INTERVAL=2; RATE_WIN=20; RATE_WIN_MAX=60
  RATE_K=int(RATE_WIN_MAX/INTERVAL+0.5)+2; if (RATE_K<4) RATE_K=4
  dtp=8; win=20
  lag=int(win/((dtp>0)?dtp:1)+0.5)
  if (lag<1) lag=1; if (lag>RATE_K) lag=RATE_K
  printf "%d %.0f\n", RATE_K, lag
}`
	rows := runBusyBoxAWK(t, source)
	if len(rows) != 1 {
		t.Fatalf("BusyBox rate reference emitted %d rows: %v", len(rows), rows)
	}
	var wantK, wantLag int
	if _, err := fmt.Sscan(rows[0], &wantK, &wantLag); err != nil {
		t.Fatal(err)
	}
	gotK := rateRingSize(20*time.Second, 2*time.Second)
	if gotK != wantK {
		t.Fatalf("rateRingSize()=%d; BusyBox RATE_K=%d", gotK, wantK)
	}
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 2 * time.Second, RateWin: 20 * time.Second})
	a.ratePollSeconds = 8
	gotLag := a.rateLag(20 * time.Second)
	if gotLag != wantLag {
		t.Fatalf("rateLag()=%d; BusyBox lagk()=%d", gotLag, wantLag)
	}
}

func TestEntityRatesUseAWKSampleLagRatherThanTimestampThreshold(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 2 * time.Second, RateWin: 20 * time.Second})
	a.ratePollSeconds = 8 // lag=int(20/8+0.5)=3
	a.rateSequence = 4
	a.rateSnapshots = []rateSnapshot{
		{at: t0, poll: 0},
		{at: t0.Add(time.Second), poll: 1, apps: map[string]rateCounters{"HTTPS": {out: 4_000}}},
		{at: t0.Add(3 * time.Second), poll: 2, apps: map[string]rateCounters{"HTTPS": {out: 5_000}}},
		{at: t0.Add(6 * time.Second), poll: 3, apps: map[string]rateCounters{"HTTPS": {out: 7_000}}},
		{at: t0.Add(20 * time.Second), poll: 4, apps: map[string]rateCounters{"HTTPS": {out: 10_000}}},
	}
	a.apps["HTTPS"] = &Counts{OutBytes: 10_000}
	a.recomputeEntityRates(t0.Add(20 * time.Second))
	// The shell selects sample rn-lag = sample 1 (t0+1), not the most recent
	// sample at or before now-RATE_WIN (the zero origin at t0).
	want := 6_000.0 / 19.0
	if math.Abs(a.apps["HTTPS"].OutBPS-want) > 0.0001 {
		t.Fatalf("entity rate=%0.6f, want sample-ring rate %0.6f", a.apps["HTTPS"].OutBPS, want)
	}
}

func TestEntityRateRingUsesZeroOriginUntilLagIsFilled(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 2 * time.Second, RateWin: 20 * time.Second})
	a.ratePollSeconds = 8 // lag=3
	a.rateSequence = 2
	a.rateSnapshots = []rateSnapshot{
		{at: t0, poll: 0},
		{at: t0.Add(3 * time.Second), poll: 1, apps: map[string]rateCounters{"HTTPS": {out: 300}}},
		{at: t0.Add(9 * time.Second), poll: 2, apps: map[string]rateCounters{"HTTPS": {out: 900}}},
	}
	a.apps["HTTPS"] = &Counts{OutBytes: 900}
	a.recomputeEntityRates(t0.Add(9 * time.Second))
	if got, want := a.apps["HTTPS"].OutBPS, 100.0; math.Abs(got-want) > 0.0001 {
		t.Fatalf("underfilled rate=%0.6f want zero-origin rate %0.6f", got, want)
	}
}

func TestTCRatesUsePairedAWKRateRingSamples(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 2 * time.Second, RateWin: 20 * time.Second})
	a.ratePollSeconds = 8 // lag=3
	a.tcRateStarted = true
	a.tcRateStart = t0
	a.tcRateSequence = 4
	a.tcRateSamples = []tcRateSample{
		{at: t0.Add(time.Second), rx: 4_000, tx: 8_000, hasRX: true, hasTX: true},
		{at: t0.Add(3 * time.Second), rx: 5_000, tx: 10_000, hasRX: true, hasTX: true},
		{at: t0.Add(6 * time.Second), rx: 7_000, tx: 14_000, hasRX: true, hasTX: true},
		{at: t0.Add(12 * time.Second), rx: 8_000, tx: 16_000, hasRX: true, hasTX: true},
	}
	a.tcTotalRX, a.tcTotalTX = 10_000, 20_000
	a.updateTCRates(t0.Add(20*time.Second), true)
	if want := 5_000.0 / 17.0; math.Abs(a.tcRateRX-want) > 0.0001 {
		t.Fatalf("TC RX rate=%0.6f want paired ring rate %0.6f", a.tcRateRX, want)
	}
	if want := 10_000.0 / 17.0; math.Abs(a.tcRateTX-want) > 0.0001 {
		t.Fatalf("TC TX rate=%0.6f want paired ring rate %0.6f", a.tcRateTX, want)
	}
	oldRX, oldTX, oldSeq, oldLen := a.tcRateRX, a.tcRateTX, a.tcRateSequence, len(a.tcRateSamples)
	a.updateTCRates(t0.Add(21*time.Second), false)
	if a.tcRateRX != oldRX || a.tcRateTX != oldTX || a.tcRateSequence != oldSeq || len(a.tcRateSamples) != oldLen {
		t.Fatalf("partial TC sample changed paired rate history: rates=(%v,%v) seq=%d len=%d", a.tcRateRX, a.tcRateTX, a.tcRateSequence, len(a.tcRateSamples))
	}
}

func TestPollIntervalForRateLagIsNotCappedAtSixtySeconds(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second, RateWin: 20 * time.Second})
	a.ratePollSeconds = 120
	if got := a.rateLag(20 * time.Second); got != 1 {
		t.Fatalf("rate lag after a 120s outer-loop gap=%d, want 1 (AWK dtp is not capped)", got)
	}
}

func TestAdaptiveWindowChangeAppliesAfterCurrentTCRateLikeAWK(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 2 * time.Second, RateWin: 20 * time.Second})
	a.ratePollSeconds = 8
	a.tcRateStarted = true
	a.tcRateStart = t0
	a.tcRateSequence = 5
	for i := uint64(1); i <= 5; i++ {
		a.tcRateSamples = append(a.tcRateSamples, tcRateSample{
			at: t0.Add(time.Duration(i) * time.Second), rx: float64(i * 1_000), tx: float64(i * 2_000), hasRX: true, hasTX: true,
		})
	}
	a.tcPrevAt = t0
	a.tcPrevRX, a.tcPrevTX = ptr(uint64(1)), ptr(uint64(1))
	a.rateStaleRun = 0
	a.rateSyncInitialized = true // this fixture represents a second consecutive paired sample
	// 200k bytes in each valid direction over an 8s outer poll, with no
	// corresponding conntrack movement, widens win_eff to 40s for the next poll.
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(8 * time.Second),
		RXBytes:   ptr(uint64(200_001)),
		TXBytes:   ptr(uint64(200_001)),
	})
	if a.rateWinEffective != 40*time.Second {
		t.Fatalf("adaptive next-poll window=%s, want 40s", a.rateWinEffective)
	}
	// The current sample is still calculated with the old 20s window: lag=3,
	// so it compares against sequence 3 (t0+3, 3k RX), not the new lag=5.
	want := (200_000.0 - 3_000.0) / 5.0
	if math.Abs(a.tcRateRX-want) > 0.0001 {
		t.Fatalf("current TC rate=%0.6f, want old-window rate %0.6f", a.tcRateRX, want)
	}
}

func TestHistoryResetKeepsTCByteRateRingLikeAWK(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 2 * time.Second, RateWin: 20 * time.Second})
	t0 := time.Unix(1_800_000_000, 0)
	a.tcRateStarted = true
	a.tcRateStart = t0
	a.tcRateSequence = 3
	a.tcRateSamples = []tcRateSample{{at: t0, rx: 100, tx: 200, hasRX: true, hasTX: true}}
	a.tcRateRX, a.tcRateTX = 10, 20
	a.tcHaveSample = true
	a.tcTotalRX, a.tcTotalTX = 300, 600
	a.tcPrevAt = t0.Add(time.Second)
	a.tcPrevRX, a.tcPrevTX = ptr(uint64(400)), ptr(uint64(800))
	a.rateSnapshots = []rateSnapshot{{at: t0, poll: 0}}
	a.rateSequence = 1
	a.Reset(t0.Add(2 * time.Second))
	if !a.tcRateStarted || !a.tcRateStart.Equal(t0) || a.tcRateSequence != 3 || len(a.tcRateSamples) != 1 {
		t.Fatalf("history reset discarded AWK TC rate ring: started=%t t0=%s seq=%d samples=%d", a.tcRateStarted, a.tcRateStart, a.tcRateSequence, len(a.tcRateSamples))
	}
	if a.tcRateRX != 10 || a.tcRateTX != 20 || a.tcTotalRX != 300 || a.tcTotalTX != 600 || a.tcPrevRX == nil || *a.tcPrevRX != 400 || !a.tcHaveSample {
		t.Fatalf("history reset changed TC cumulative state: rates=%v/%v totals=%v/%v prev=%v", a.tcRateRX, a.tcRateTX, a.tcTotalRX, a.tcTotalTX, a.tcPrevRX)
	}
	if len(a.rateSnapshots) != 0 || a.rateSequence != 0 {
		t.Fatalf("history reset did not restart entity rate ring: samples=%d seq=%d", len(a.rateSnapshots), a.rateSequence)
	}
}

func TestFirstOuterPollKeepsConfiguredDTPLikeAWK(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second, RateWin: 20 * time.Second})
	// Construction time is intentionally much earlier. AWK's t0prev starts at
	// -1, so its first pass leaves dtp at the configured INTERVAL.
	a.lastPoll = t0.Add(-90 * time.Second)
	a.Poll(nil, t0)
	if a.ratePollSeconds != 4 {
		t.Fatalf("first outer poll dtp=%v, want configured 4s", a.ratePollSeconds)
	}
	a.Poll(nil, t0.Add(120*time.Second))
	if a.ratePollSeconds != 120 {
		t.Fatalf("subsequent outer poll dtp=%v, want uncapped 120s", a.ratePollSeconds)
	}
}

func TestEntityRateRingUsesAWKAccountingMidpoint(t *testing.T) {
	t0 := time.Now()
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, RateWin: 2 * time.Second})
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.19 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.19 dst=192.168.1.22 sport=443 dport=50000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{flow}, t0)
	firstTn := time.Unix(100, 0)
	a.UpdateTC(TCResult{SampledAt: firstTn, AccountingAt: firstTn})
	flow.Bytes[0] = 1_000
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	secondTn := firstTn.Add(time.Second)
	a.UpdateTC(TCResult{SampledAt: secondTn, AccountingAt: secondTn})
	if got := a.rateSnapshots[len(a.rateSnapshots)-2].at; !got.Equal(firstTn) {
		t.Fatalf("initial rate origin=%s want AWK tn %s", got, firstTn)
	}
	if got := a.rateSnapshots[len(a.rateSnapshots)-1].at; !got.Equal(secondTn) {
		t.Fatalf("current rate sample=%s want AWK tn %s", got, secondTn)
	}
	if got := a.apps["HTTPS"].OutBPS; math.Abs(got-1_000) > 0.001 {
		t.Fatalf("rate after midpoint rebasing=%v want 1000 B/s", got)
	}
}
