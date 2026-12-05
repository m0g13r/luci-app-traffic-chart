package traffic

import (
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func uintPtr(v uint64) *uint64 { return &v }

func TestLinkAccountingIntegerJSONFieldsMatchBusyBoxPrintf(t *testing.T) {
	tests := []struct {
		name                   string
		l2Init, hmInit, calMin float64
	}{
		{name: "fractional values truncate", l2Init: 14.9, hmInit: 52.8, calMin: 3.9},
		{name: "nonfinite values use int32 minimum", l2Init: math.NaN(), hmInit: math.Inf(1), calMin: math.NaN()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			la := newLinkAccounting("auto", Config{
				LinkCalibrationSet: true,
				L2Init:             tt.l2Init, L2Candidates: []float64{14.9},
				CalKeep: 4, CalMin: tt.calMin, CalPolls: 2,
				HMInit: tt.hmInit, HMKeep: 4, HMMin: 4,
			})
			_, _, _, _, _, _, l2, _, _, l2Min, hm, _, _, _ := la.output()

			// The source's rate_json() sends these exact values through AWK
			// sprintf("%d"). Compare with the same target BusyBox formatter.
			fmtValue := func(value float64) string {
				if math.IsNaN(value) {
					return "nan"
				}
				if math.IsInf(value, 1) {
					return "inf"
				}
				if math.IsInf(value, -1) {
					return "-inf"
				}
				return strconv.FormatFloat(value, 'g', -1, 64)
			}
			cmd := referenceAWKCommand(t,
				"-v", "L2="+fmtValue(tt.l2Init),
				"-v", "HM="+fmtValue(tt.hmInit),
				"-v", "CAL="+fmtValue(tt.calMin),
				`BEGIN { printf "%d,%d,%d", L2+0, HM+0, CAL+0 }`,
			)
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("run BusyBox printf reference: %v", err)
			}
			fields := strings.Split(string(output), ",")
			if len(fields) != 3 {
				t.Fatalf("BusyBox printf output=%q", output)
			}
			want := make([]int, 3)
			for i, field := range fields {
				want[i], err = strconv.Atoi(field)
				if err != nil {
					t.Fatalf("parse BusyBox integer %q: %v", field, err)
				}
			}
			if l2 != want[0] || hm != want[1] || l2Min != want[2] {
				t.Fatalf("Go rate integers l2/hm/cal_min=%d/%d/%d, BusyBox=%d/%d/%d", l2, hm, l2Min, want[0], want[1], want[2])
			}
		})
	}
}

func TestUnRateLagMatchesAWKAdaptivePollWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		win  float64
		k    int
		dtp  float64
		want int
	}{
		{name: "normal interval", win: 12, k: 3, dtp: 4, want: 3},
		{name: "stretched polling", win: 12, k: 3, dtp: 10, want: 1},
		{name: "short actual interval", win: 12, k: 3, dtp: 2, want: 3},
		{name: "minimum lag", win: 0, k: 3, dtp: 4, want: 1},
		{name: "capacity clamp", win: 300, k: 3, dtp: 4, want: 3},
		{name: "invalid dtp uses one second", win: 12, k: 3, dtp: 0, want: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := unRateLag(tc.win, tc.k, tc.dtp); got != tc.want {
				t.Fatalf("unRateLag(%v,%d,%v)=%d, want %d", tc.win, tc.k, tc.dtp, got, tc.want)
			}
		})
	}
}

func TestUnRateRingUsesAdaptiveLagAndReadsBeforeOverwrite(t *testing.T) {
	var ring unRateRing
	t0 := time.Unix(1_800_003_000, 0)
	// UN_K=int(12/4+0.5)=3. At a 4-second poll interval, lag=3;
	// on the fourth sample AWK reads sample one from the slot that it is
	// about to overwrite.
	got := ring.rate(3, 12, 4, 100, t0.Add(4*time.Second), t0)
	if math.Abs(got-25) > 1e-9 {
		t.Fatalf("first ring rate=%.9f, want 25", got)
	}
	_ = ring.rate(3, 12, 4, 200, t0.Add(8*time.Second), t0)
	_ = ring.rate(3, 12, 4, 300, t0.Add(12*time.Second), t0)
	got = ring.rate(3, 12, 4, 500, t0.Add(16*time.Second), t0)
	if math.Abs(got-(400.0/12.0)) > 1e-9 {
		t.Fatalf("full ring rate=%.9f, want %.9f", got, 400.0/12.0)
	}

	// The next poll takes ten seconds. lagk() shrinks the look-back from
	// three slots to one, while capacity remains the startup value of three.
	got = ring.rate(3, 12, 10, 700, t0.Add(26*time.Second), t0)
	if math.Abs(got-20) > 1e-9 {
		t.Fatalf("adaptive-lag rate=%.9f, want 20", got)
	}
}

func TestLinkAccountingUsesConfiguredUNWindows(t *testing.T) {
	cfg := Config{
		Interval:          4 * time.Second,
		UnWindowsSet:      true,
		UnWindowTXSeconds: 31, UnWindowRXSeconds: 72, UnWindowLongSeconds: 0,
		UnPollsTX: 8, UnPollsRX: 18, UnPollsLong: 2,
	}
	la := newLinkAccounting("14", cfg)
	if la.unWindowTX != 31 || la.unWindowRX != 72 || la.unWindowLong != 0 ||
		la.unPollsTX != 8 || la.unPollsRX != 18 || la.unPollsLong != 2 {
		t.Fatalf("link accounting did not receive UN window config: %#v", la)
	}
}

func TestLinkAccountingFixedHeaderAndUnattributed(t *testing.T) {
	la := newLinkAccounting("14")
	t0 := time.Unix(1800000000, 0)
	first := TCResult{SampledAt: t0, RXBytes: uintPtr(10000), TXBytes: uintPtr(20000), RXPackets: uintPtr(100), TXPackets: uintPtr(200)}
	la.update(t0, first, 0, 0, 0, 0, nil, nil, nil, nil)
	second := TCResult{SampledAt: t0.Add(time.Second), RXBytes: uintPtr(10700), TXBytes: uintPtr(20600), RXPackets: uintPtr(105), TXPackets: uintPtr(204)}
	la.update(t0.Add(time.Second), second, 500, 400, 5, 4, first.RXBytes, first.TXBytes, first.RXPackets, first.TXPackets)
	_, _, rxBytes, txBytes, _, _, l2, l2Mode, _, _, _, _, tcpk, _ := la.output()
	if rxBytes != 130 || txBytes != 144 {
		t.Fatalf("unattributed bytes rx=%d tx=%d, want 130/144", rxBytes, txBytes)
	}
	if l2 != 14 || l2Mode != 0 || tcpk != 1 {
		t.Fatalf("fixed overhead metadata l2=%d mode=%d tcpk=%d", l2, l2Mode, tcpk)
	}
}

func TestIncompleteConntrackIntervalDoesNotBecomeUnattributedTraffic(t *testing.T) {
	la := newLinkAccounting("14")
	t0 := time.Unix(1800000000, 0)
	first := TCResult{SampledAt: t0, RXBytes: uintPtr(10000), TXBytes: uintPtr(20000), RXPackets: uintPtr(100), TXPackets: uintPtr(200)}
	la.update(t0, first, 0, 0, 0, 0, nil, nil, nil, nil)

	// A conntrack flush makes this TC interval unusable for the
	// attributed-vs-unattributed difference, but TC counters still advance.
	second := TCResult{SampledAt: t0.Add(time.Second), RXBytes: uintPtr(10700), TXBytes: uintPtr(20600), RXPackets: uintPtr(105), TXPackets: uintPtr(204)}
	la.updateWithConntrackValidity(t0.Add(time.Second), second, 0, 0, 0, 0, false,
		first.RXBytes, first.TXBytes, first.RXPackets, first.TXPackets)
	if la.cumRX != 0 || la.cumTX != 0 {
		t.Fatalf("incomplete conntrack interval inflated unattributed counters: rx=%.0f tx=%.0f", la.cumRX, la.cumTX)
	}
	if la.window.complete {
		t.Fatal("incomplete interval must invalidate the current calibration window")
	}

	// The next complete sample resumes ordinary accounting without adding the
	// previous interval's TC-only bytes a second time.
	third := TCResult{SampledAt: t0.Add(2 * time.Second), RXBytes: uintPtr(11400), TXBytes: uintPtr(21200), RXPackets: uintPtr(110), TXPackets: uintPtr(208)}
	la.update(t0.Add(2*time.Second), third, 500, 400, 5, 4,
		second.RXBytes, second.TXBytes, second.RXPackets, second.TXPackets)
	if la.cumRX != 130 || la.cumTX != 144 {
		t.Fatalf("post-gap unattributed counters rx=%.0f tx=%.0f, want 130/144", la.cumRX, la.cumTX)
	}
}

func TestLinkAccountingAutoCalibrationUsesConservativeCandidate(t *testing.T) {
	cfg := Config{
		Interval: 2 * time.Second, LinkCalibrationSet: true,
		L2Init: 18, L2Candidates: []float64{0, 14, 18, 22, 26},
		CalPolls: 2, CalKeep: 60, CalMin: 8, CalPercentile: 25,
		CalTolerance: 1, CalMaxPacket: 400, CalMinPackets: 500,
		HMInit: 52, HMKeep: 40, HMMin: 4,
	}
	la := newLinkAccounting("auto", cfg)
	t0 := time.Unix(1800000000, 0)
	var rxBytes, txBytes, rxPackets, txPackets uint64
	first := TCResult{SampledAt: t0, RXBytes: uintPtr(0), TXBytes: uintPtr(0), RXPackets: uintPtr(0), TXPackets: uintPtr(0)}
	la.update(t0, first, 0, 0, 0, 0, nil, nil, nil, nil)
	for i := 1; i <= cfg.CalPolls*int(cfg.CalMin); i++ {
		rxBytes += 15000
		txBytes += 15000
		rxPackets += 1000
		txPackets += 1000
		now := t0.Add(time.Duration(i) * cfg.Interval)
		sample := TCResult{SampledAt: now, RXBytes: uintPtr(rxBytes), TXBytes: uintPtr(txBytes), RXPackets: uintPtr(rxPackets), TXPackets: uintPtr(txPackets)}
		la.update(now, sample, 1000, 1000, 1000, 1000,
			uintPtr(rxBytes-15000), uintPtr(txBytes-15000), uintPtr(rxPackets-1000), uintPtr(txPackets-1000))
	}
	_, _, _, _, _, _, l2, l2Mode, n, min, _, _, _, raw := la.output()
	if l2 != 14 || l2Mode != 2 || float64(n) < cfg.CalMin || min != int(cfg.CalMin) || raw < 13.9 || raw > 14.1 {
		t.Fatalf("unexpected auto calibration l2=%d mode=%d n=%d min=%d raw=%.2f", l2, l2Mode, n, min, raw)
	}
}

func TestAggregatorPassesCalibrationConfigurationToLinkAccounting(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: 2 * time.Second, L2Overhead: "auto",
		LinkCalibrationSet: true, L2Init: 19, L2Candidates: []float64{12, 16, 20},
		CalPolls: 3, CalKeep: 12, CalMin: 5, CalPercentile: 40,
		CalTolerance: 0.25, CalMaxPacket: 333, CalMinPackets: 222,
		HMInit: 61, HMKeep: 10, HMMin: 3,
	}
	a := NewAggregator(cfg)
	got := a.linkAccount
	if got.l2Init != 19 || !equalFloatSlices(got.l2Candidates, cfg.L2Candidates) || got.calPollsTarget != 3 ||
		got.calKeep != 12 || got.calMin != 5 || got.calPercentile != 40 || got.calTolerance != 0.25 ||
		got.calMaxPacket != 333 || got.calMinPackets != 222 || got.hmInit != 61 || got.hmKeep != 10 || got.hmMin != 3 {
		t.Fatalf("aggregator did not pass calibration config to link accounting: %#v", got)
	}
	if got.hmNow() != 61 {
		t.Fatalf("initial HM estimate=%v, want HM_INIT 61", got.hmNow())
	}
}

func TestHMThresholdAndInitialValueUseConfiguredOverrides(t *testing.T) {
	la := newLinkAccounting("auto", Config{
		Interval: 4 * time.Second, LinkCalibrationSet: true,
		L2Init: 18, L2Candidates: []float64{0, 14, 18}, CalPolls: 2,
		CalKeep: 4, CalMin: 1, CalPercentile: 25, CalTolerance: 1,
		CalMaxPacket: 400, CalMinPackets: 1,
		HMInit: 67, HMKeep: 4, HMMin: 2,
	})
	if got := la.hmNow(); got != 67 {
		t.Fatalf("HM before configured minimum=%v, want 67", got)
	}
	la.hmSamples = []float64{52}
	la.hmEstimate = 52
	if got := la.hmNow(); got != 67 {
		t.Fatalf("HM after one sample=%v, want initial 67 until HM_MIN=2", got)
	}
	la.hmSamples = append(la.hmSamples, 54)
	la.hmEstimate = 53
	if got := la.hmNow(); got != 53 {
		t.Fatalf("HM at configured minimum=%v, want estimate 53", got)
	}
}

func TestLinkAccountingRejectsMergedPacketsForHeaderCalibration(t *testing.T) {
	la := newLinkAccounting("auto")
	d := linkDirectionDelta{tcBytes: 16000, ctBytes: 1000, ctPackets: 100, tcPackets: 1000, hasTCPackets: true}
	if got := la.calSample(d); got >= 0 {
		t.Fatalf("GRO/GSO merged sample should be rejected, got %.2f", got)
	}
}

func TestLinkCalibrationPersistsAndReloads(t *testing.T) {
	path := t.TempDir() + "/l2.cal"
	la := newLinkAccounting("auto")
	la.l2Samples = []float64{14, 14, 18, 14, 14, 18, 14, 14}
	la.hmSamples = []float64{52, 54, 52, 56}
	la.estimateL2()
	la.hmEstimate = percentile(la.hmSamples, 25)
	la.dirty = true
	if err := la.saveCalibration(path); err != nil {
		t.Fatal(err)
	}
	loaded := newLinkAccounting("auto")
	loaded.loadCalibration(path)
	if len(loaded.l2Samples) != 8 || loaded.l2Estimate != 14 || len(loaded.hmSamples) != 4 || loaded.hmEstimate < 51.9 || loaded.hmEstimate > 52.1 {
		t.Fatalf("calibration did not round-trip: l2=%#v estimate=%.1f hm=%#v hmEstimate=%.1f", loaded.l2Samples, loaded.l2Estimate, loaded.hmSamples, loaded.hmEstimate)
	}
}

func TestLinkCalibrationFollowsSymlinkAndRejectsInvalidSamples(t *testing.T) {
	dir := t.TempDir()
	good := dir + "/good.cal"
	if err := os.WriteFile(good, []byte("L2CAL 1 8 1 14 14 14 14 14 14 14 14\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := dir + "/link.cal"
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	la := newLinkAccounting("auto")
	if !la.loadCalibration(link) || len(la.l2Samples) != 8 {
		t.Fatal("regular symlink target must be loaded like AWK getline")
	}
	if err := os.WriteFile(good, []byte("L2CAL 1 2 1 14 99\n"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid := newLinkAccounting("auto")
	if invalid.loadCalibration(link) || len(invalid.l2Samples) != 0 {
		t.Fatal("out-of-range calibration sample must be rejected")
	}
}

func TestResetKeepsLearnedLinkHeaderAndAWKImmediateCounterSnapshot(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, L2Overhead: "auto"})
	a.linkAccount.l2Samples = []float64{14, 14, 14, 14, 14, 14, 14, 14}
	a.linkAccount.estimateL2()
	t0 := time.Unix(1_800_000_000, 0)
	a.linkAccount.cumRX, a.linkAccount.cumTX = 12345, 67890
	a.linkAccount.rxRate, a.linkAccount.txRate = 11, 22
	a.linkAccount.rxConf, a.linkAccount.txConf = 0, 0
	a.linkAccount.tcpk = 1
	a.linkAccount.unInitialized = true
	a.linkAccount.lastPollStartAt = t0
	a.linkAccount.points = []linkRatePoint{{at: t0, rx: 12345, tx: 67890}}
	a.Reset(t0.Add(time.Second))
	if a.linkAccount.l2Estimate != 14 || len(a.linkAccount.l2Samples) != defaultCalMin {
		t.Fatalf("reset discarded calibrated header: %#v", a.linkAccount)
	}
	if a.linkAccount.cumRX != 12345 || a.linkAccount.cumTX != 67890 || len(a.linkAccount.points) != 0 {
		t.Fatalf("reset did not preserve AWK immediate un_cum_* snapshot while clearing un-rate ring: %#v", a.linkAccount)
	}
	if a.linkAccount.rxRate != 0 || a.linkAccount.txRate != 0 || a.linkAccount.rxConf != 0 || a.linkAccount.txConf != 0 || a.linkAccount.tcpk != 1 {
		t.Fatalf("reset changed fields hist_reset() leaves until next update: %#v", a.linkAccount)
	}
	if !a.linkAccount.lastPollStartAt.Equal(t0) || a.linkAccount.unInitialized {
		t.Fatalf("reset changed outer-loop dtp or retained un_init: lastPoll=%s unInitialized=%t", a.linkAccount.lastPollStartAt, a.linkAccount.unInitialized)
	}
	rate := a.BuildSnapshot(t0.Add(time.Second), 0).Rate
	if rate.UnRXBytes != 12345 || rate.UnTXBytes != 67890 || rate.UnRX != 0 || rate.UnTX != 0 || rate.UnRXConf != 0 || rate.UnTXConf != 0 || rate.TCPK != 1 {
		t.Fatalf("immediate reset snapshot differs from hist_reset() state: %#v", rate)
	}
	// The first paired update after reset is un_update()'s !un_init branch:
	// it resets un_cum_* to zero and establishes the new TC baseline.
	a.UpdateTC(TCResult{SampledAt: t0.Add(2 * time.Second), RXBytes: uintPtr(1000), TXBytes: uintPtr(2000), RXPackets: uintPtr(10), TXPackets: uintPtr(20)})
	if a.linkAccount.cumRX != 0 || a.linkAccount.cumTX != 0 || a.linkAccount.rxConf != 1 || a.linkAccount.txConf != 1 || !a.linkAccount.unInitialized {
		t.Fatalf("first paired post-reset TC update did not start fresh untracked totals: %#v", a.linkAccount)
	}
}

func TestAggregatorPublishesNotAttributedAndHeaderCalibrationFields(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, L2Overhead: "14"})
	t0 := time.Unix(1800000000, 0)
	first := TCResult{SampledAt: t0, RXBytes: uintPtr(10000), TXBytes: uintPtr(20000), RXPackets: uintPtr(100), TXPackets: uintPtr(200)}
	a.UpdateTC(first)
	a.lastCTIn, a.lastCTOut = 500, 400
	a.lastCTInPackets, a.lastCTOutPackets = 5, 4
	second := TCResult{SampledAt: t0.Add(time.Second), RXBytes: uintPtr(10700), TXBytes: uintPtr(20600), RXPackets: uintPtr(105), TXPackets: uintPtr(204)}
	a.UpdateTC(second)
	rate := a.BuildSnapshot(t0.Add(time.Second), 0).Rate
	if rate.UnRXBytes != 130 || rate.UnTXBytes != 144 || rate.L2 != 14 || rate.L2Mode != 0 || rate.TCPK != 1 {
		t.Fatalf("unexpected published link-accounting metrics: %#v", rate)
	}
}

func TestCalibrationRingRestorePreservesNextOverwriteSlot(t *testing.T) {
	// AWK stored these four physical slots with slot 2 as the last write.
	// The next write therefore replaces slot 3 (value 30), not slot 1.
	l2, l2Ptr, ok := parseCalibrationLine("L2CAL 1 4 2 10 20 30 40", "L2CAL", 4, 0, 64, l2CalibrationNumber)
	if !ok || l2Ptr != 2 {
		t.Fatalf("L2CAL parse = %v, ptr %d; want valid, ptr 2", ok, l2Ptr)
	}
	want := []float64{30, 40, 10, 20}
	if !equalFloatSlices(l2, want) {
		t.Fatalf("L2CAL chronological ring = %v, want %v", l2, want)
	}
	l2 = append(l2[1:], 50)
	if !equalFloatSlices(l2, []float64{40, 10, 20, 50}) {
		t.Fatalf("L2CAL after next sample = %v", l2)
	}

	hm, hmPtr, ok := parseCalibrationLine("HMCAL 1 4 2 52 54 56 58", "HMCAL", 4, 16, 100, hmCalibrationNumber)
	if !ok || hmPtr != 2 {
		t.Fatalf("HMCAL parse = %v, ptr %d; want valid, ptr 2", ok, hmPtr)
	}
	if !equalFloatSlices(hm, []float64{56, 58, 52, 54}) {
		t.Fatalf("HMCAL chronological ring = %v", hm)
	}
}

func TestCalibrationSaveUsesCanonicalRingPointer(t *testing.T) {
	path := t.TempDir() + "/l2.cal"
	la := newLinkAccounting("auto")
	for i := 0; i < defaultCalKeep; i++ {
		la.l2Samples = append(la.l2Samples, float64(10+i%50))
	}
	for i := 0; i < defaultHMKeep; i++ {
		la.hmSamples = append(la.hmSamples, float64(16+i%85))
	}
	la.dirty = true
	if err := la.saveCalibration(path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if got := strings.Fields(lines[0]); len(got) < 4 || got[3] != strconv.Itoa(defaultCalKeep) {
		t.Fatalf("L2CAL pointer = %v, want %d", got, defaultCalKeep)
	}
	if got := strings.Fields(lines[1]); len(got) < 4 || got[3] != strconv.Itoa(defaultHMKeep) {
		t.Fatalf("HMCAL pointer = %v, want %d", got, defaultHMKeep)
	}
	loaded := newLinkAccounting("auto")
	if !loaded.loadCalibration(path) {
		t.Fatal("saved ring did not reload")
	}
	if !equalFloatSlices(loaded.l2Samples, la.l2Samples) || !equalFloatSlices(loaded.hmSamples, la.hmSamples) {
		t.Fatalf("ring round-trip changed order: L2 %v/%v HM %v/%v", loaded.l2Samples, la.l2Samples, loaded.hmSamples, la.hmSamples)
	}
}

func TestCalibrationNumberValidationMatchesAWKFormats(t *testing.T) {
	for _, raw := range []string{"0", "14", "14.25", "1e-3", "1E+1"} {
		line := "L2CAL 1 1 1 " + raw
		if _, _, ok := parseCalibrationLine(line, "L2CAL", defaultCalKeep, 0, 64, l2CalibrationNumber); !ok {
			t.Errorf("L2CAL rejected AWK-valid number %q", raw)
		}
	}
	for _, raw := range []string{"01", "+1", "-0", ".5", "1.", "NaN", "Inf", "1e2"} {
		line := "L2CAL 1 1 1 " + raw
		if _, _, ok := parseCalibrationLine(line, "L2CAL", defaultCalKeep, 0, 64, l2CalibrationNumber); ok {
			t.Errorf("L2CAL accepted AWK-invalid number %q", raw)
		}
	}
	for _, raw := range []string{"16", "052", "52.5", "100"} {
		line := "HMCAL 1 1 1 " + raw
		if _, _, ok := parseCalibrationLine(line, "HMCAL", defaultHMKeep, 16, 100, hmCalibrationNumber); !ok {
			t.Errorf("HMCAL rejected AWK-valid number %q", raw)
		}
	}
	for _, raw := range []string{"+52", "-0", ".5", "52.", "52e0", "NaN", "Inf"} {
		line := "HMCAL 1 1 1 " + raw
		if _, _, ok := parseCalibrationLine(line, "HMCAL", defaultHMKeep, 16, 100, hmCalibrationNumber); ok {
			t.Errorf("HMCAL accepted AWK-invalid number %q", raw)
		}
	}
}

func TestInvalidOptionalHMCALDoesNotRejectValidL2CAL(t *testing.T) {
	path := t.TempDir() + "/l2.cal"
	content := "L2CAL 1 8 8 14 14 14 14 14 14 14 14\nHMCAL 1 4 4 52 52e0 52 52\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	la := newLinkAccounting("auto")
	if !la.loadCalibration(path) {
		t.Fatal("invalid optional HMCAL must not invalidate the valid L2CAL line")
	}
	if len(la.l2Samples) != 8 || len(la.hmSamples) != 0 {
		t.Fatalf("loaded L2/HM state = %d/%d, want 8/0", len(la.l2Samples), len(la.hmSamples))
	}
}

func TestHMSampleUsesPreviousL2EstimateLikeAWK(t *testing.T) {
	la := newLinkAccounting("auto")
	la.l2Samples = []float64{14, 14, 14, 14, 14, 14, 14}
	la.l2Estimate = 18 // estimate before this paired calibration window

	rx := linkDirectionDelta{
		tcBytes: 22000, ctBytes: 8000, ctPackets: 1000,
		tcPackets: 1000, hasTCPackets: true,
	}
	tx := linkDirectionDelta{
		tcBytes: 38400, ctBytes: 10000, ctPackets: 800,
		tcPackets: 1000, hasTCPackets: true,
	}
	la.evaluateCalibration(rx, tx)
	if len(la.hmSamples) != 1 || math.Abs(la.hmSamples[0]-52) > 0.001 {
		t.Fatalf("HM sample = %v, want 52 using prior L2 estimate 18", la.hmSamples)
	}
	if la.l2Estimate != 14 {
		t.Fatalf("new L2 estimate = %.1f, want 14 after paired window", la.l2Estimate)
	}
}

func equalFloatSlices(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if math.Abs(a[i]-b[i]) > 1e-9 {
			return false
		}
	}
	return true
}

func TestLinkAccountingUsesPairedPacketCounterValidity(t *testing.T) {
	la := newLinkAccounting("14")
	t0 := time.Unix(1_800_002_000, 0)
	first := TCResult{
		SampledAt: t0,
		RXBytes:   uintPtr(10_000), TXBytes: uintPtr(20_000),
		RXPackets: uintPtr(100), TXPackets: uintPtr(200),
	}
	la.update(t0, first, 0, 0, 0, 0, nil, nil, nil, nil)

	// RX has a valid wire-packet delta, but TX's packet counter disappears.
	// AWK tcpk_ok is global: neither direction may use wire-packet accounting.
	second := TCResult{
		SampledAt: t0.Add(time.Second),
		RXBytes:   uintPtr(12_000), TXBytes: uintPtr(21_800),
		RXPackets: uintPtr(140),
	}
	la.update(t0.Add(time.Second), second, 100, 100, 10, 10,
		first.RXBytes, first.TXBytes, first.RXPackets, first.TXPackets)
	if la.cumRX != 1_760 || la.cumTX != 1_560 {
		t.Fatalf("one-sided packet-counter loss must use conntrack packets for both directions: rx=%.0f tx=%.0f, want 1760/1560", la.cumRX, la.cumTX)
	}
	if la.tcpk != 0 {
		t.Fatalf("tcpk=%d after one-sided packet-counter loss, want 0", la.tcpk)
	}

	// TX reappears, but this poll only establishes its new baseline. The
	// paired packet-counter mode remains disabled for this poll as well.
	third := TCResult{
		SampledAt: t0.Add(2 * time.Second),
		RXBytes:   uintPtr(13_000), TXBytes: uintPtr(22_800),
		RXPackets: uintPtr(150), TXPackets: uintPtr(250),
	}
	la.update(t0.Add(2*time.Second), third, 200, 200, 10, 10,
		second.RXBytes, second.TXBytes, second.RXPackets, nil)
	if la.tcpk != 0 {
		t.Fatalf("tcpk=%d on packet-counter recovery poll, want 0", la.tcpk)
	}

	fourth := TCResult{
		SampledAt: t0.Add(3 * time.Second),
		RXBytes:   uintPtr(14_000), TXBytes: uintPtr(23_800),
		RXPackets: uintPtr(160), TXPackets: uintPtr(260),
	}
	la.update(t0.Add(3*time.Second), fourth, 300, 300, 10, 10,
		third.RXBytes, third.TXBytes, third.RXPackets, third.TXPackets)
	if la.tcpk != 1 {
		t.Fatalf("tcpk=%d after both packet-counter deltas recover, want 1", la.tcpk)
	}
}

func TestCalibrationDisablesWirePacketDivisorForWholeWindow(t *testing.T) {
	cfg := Config{
		Interval:           time.Second,
		LinkCalibrationSet: true,
		L2Init:             18, L2Candidates: []float64{0, 1, 2, 10, 18},
		CalPolls: 2, CalKeep: 4, CalMin: 1, CalPercentile: 25,
		CalTolerance: 0, CalMaxPacket: 400, CalMinPackets: 1,
		HMInit: 52, HMKeep: 4, HMMin: 1,
	}
	la := newLinkAccounting("auto", cfg)
	t0 := time.Unix(1_800_002_100, 0)
	first := TCResult{
		SampledAt: t0,
		RXBytes:   uintPtr(0), TXBytes: uintPtr(0),
		RXPackets: uintPtr(0), TXPackets: uintPtr(0),
	}
	la.update(t0, first, 0, 0, 0, 0, nil, nil, nil, nil)

	// The first calibration poll has RX wire packets but no TX wire packets.
	// The next poll restores TX, but it has no previous TX sample to diff.
	// AWK cal_pk_bad therefore forces BOTH directions to use CT packet counts
	// for the complete two-poll calibration window.
	second := TCResult{
		SampledAt: t0.Add(time.Second),
		RXBytes:   uintPtr(1_000), TXBytes: uintPtr(2_000),
		RXPackets: uintPtr(50),
	}
	la.update(t0.Add(time.Second), second, 500, 1_000, 500, 500,
		first.RXBytes, first.TXBytes, first.RXPackets, first.TXPackets)

	third := TCResult{
		SampledAt: t0.Add(2 * time.Second),
		RXBytes:   uintPtr(2_000), TXBytes: uintPtr(4_000),
		RXPackets: uintPtr(100), TXPackets: uintPtr(100),
	}
	la.update(t0.Add(2*time.Second), third, 500, 1_000, 500, 500,
		second.RXBytes, second.TXBytes, second.RXPackets, nil)

	if len(la.l2Samples) != 1 || math.Abs(la.l2Samples[0]-1) > 1e-9 {
		t.Fatalf("L2 calibration sample=%v, want conservative paired-window sample 1", la.l2Samples)
	}
	if len(la.hmSamples) != 0 {
		t.Fatalf("HM samples=%v, want none when either wire-packet counter was missing", la.hmSamples)
	}
	if la.tcpk != 0 {
		t.Fatalf("tcpk=%d on TX packet-counter recovery poll, want 0", la.tcpk)
	}
}

func TestLinkAccountingDefersUnattributedUpdateUntilBothTCByteDirectionsReturn(t *testing.T) {
	la := newLinkAccounting("14")
	t0 := time.Unix(1_800_002_300, 0)
	first := TCResult{
		SampledAt: t0,
		RXBytes:   uintPtr(10_000), TXBytes: uintPtr(20_000),
		RXPackets: uintPtr(100), TXPackets: uintPtr(200),
	}
	la.update(t0, first, 0, 0, 0, 0, nil, nil, nil, nil)

	// A partial tc snapshot still advances each valid cumulative counter, but
	// AWK un_update() returns while have_tc is false, retaining its previous
	// up_* baseline and publishing no new unattributed value.
	second := TCResult{
		SampledAt: t0.Add(time.Second),
		RXBytes:   uintPtr(11_000),
		RXPackets: uintPtr(110), TXPackets: uintPtr(210),
	}
	la.update(t0.Add(time.Second), second, 200, 300, 10, 20,
		first.RXBytes, first.TXBytes, first.RXPackets, first.TXPackets)
	if la.cumRX != 0 || la.cumTX != 0 || len(la.points) != 0 {
		t.Fatalf("partial TC snapshot published unattributed traffic: rx=%.0f tx=%.0f points=%v", la.cumRX, la.cumTX, la.points)
	}

	// The returning TX byte counter is differenced against its last valid
	// baseline. CT and packet totals from the partial poll are included too.
	third := TCResult{
		SampledAt: t0.Add(2 * time.Second),
		RXBytes:   uintPtr(12_000), TXBytes: uintPtr(22_000),
		RXPackets: uintPtr(120), TXPackets: uintPtr(220),
	}
	la.update(t0.Add(2*time.Second), third, 300, 400, 10, 10,
		second.RXBytes, first.TXBytes, second.RXPackets, second.TXPackets)
	if la.cumRX != 1_220 || la.cumTX != 1_020 {
		t.Fatalf("paired TC recovery did not consume the full pending span: rx=%.0f tx=%.0f, want 1220/1020", la.cumRX, la.cumTX)
	}
}

func TestPartialTCBytePollDoesNotPoisonCalibrationPacketCounters(t *testing.T) {
	cfg := Config{
		Interval: time.Second, LinkCalibrationSet: true,
		L2Init: 18, L2Candidates: []float64{0, 14, 18},
		CalPolls: 2, CalKeep: 4, CalMin: 1, CalPercentile: 25,
		CalTolerance: 0, CalMaxPacket: 400, CalMinPackets: 1,
		HMInit: 52, HMKeep: 4, HMMin: 1,
	}
	la := newLinkAccounting("auto", cfg)
	t0 := time.Unix(1_800_002_400, 0)
	first := TCResult{
		SampledAt: t0,
		RXBytes:   uintPtr(0), TXBytes: uintPtr(0),
		RXPackets: uintPtr(0), TXPackets: uintPtr(0),
	}
	la.update(t0, first, 0, 0, 0, 0, nil, nil, nil, nil)

	// have_tc=false: this poll does not advance CAL_K or cal_pk_bad, although
	// all cumulative TC/CT packet counters continue advancing in the source.
	partial := TCResult{
		SampledAt: t0.Add(time.Second),
		RXBytes:   uintPtr(1_000), RXPackets: uintPtr(10), TXPackets: uintPtr(20),
	}
	la.update(t0.Add(time.Second), partial, 500, 300, 10, 20,
		first.RXBytes, first.TXBytes, first.RXPackets, first.TXPackets)
	if la.window.polls != 0 || la.window.packetCountersBad {
		t.Fatalf("partial byte poll changed calibration gate: polls=%d packetBad=%v", la.window.polls, la.window.packetCountersBad)
	}

	second := TCResult{
		SampledAt: t0.Add(2 * time.Second),
		RXBytes:   uintPtr(2_000), TXBytes: uintPtr(4_000),
		RXPackets: uintPtr(20), TXPackets: uintPtr(40),
	}
	la.update(t0.Add(2*time.Second), second, 500, 400, 10, 20,
		partial.RXBytes, first.TXBytes, partial.RXPackets, partial.TXPackets)
	if la.window.polls != 1 || la.window.packetCountersBad {
		t.Fatalf("first complete poll after partial TC sample: polls=%d packetBad=%v", la.window.polls, la.window.packetCountersBad)
	}

	third := TCResult{
		SampledAt: t0.Add(3 * time.Second),
		RXBytes:   uintPtr(3_000), TXBytes: uintPtr(6_000),
		RXPackets: uintPtr(30), TXPackets: uintPtr(60),
	}
	la.update(t0.Add(3*time.Second), third, 500, 400, 10, 20,
		second.RXBytes, second.TXBytes, second.RXPackets, second.TXPackets)
	if len(la.l2Samples) != 1 || la.window.packetCountersBad {
		t.Fatalf("calibration after partial TC poll: samples=%v packetBad=%v", la.l2Samples, la.window.packetCountersBad)
	}
	// RX: 3000 TC / 1500 CT bytes over 30 wire packets = 50.
	// TX: 6000 TC / 1100 CT bytes over 60 wire packets; RX is the
	// conservative (lower) direction selected by cal_eval_pair().
	if math.Abs(la.l2Samples[0]-50) > 1e-9 {
		t.Fatalf("partial-poll calibration sample=%.9f, want 50", la.l2Samples[0])
	}
}
