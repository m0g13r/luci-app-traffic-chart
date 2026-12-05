package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeHistoryWallFixture(t *testing.T, outputDir string, tier int, stamps ...int64) {
	t.Helper()
	path := filepath.Join(outputDir, historyFileName(tier))
	data := "[\n"
	for i, stamp := range stamps {
		if i > 0 {
			data += ",\n"
		}
		data += fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, stamp)
	}
	data += "\n]\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryWallRefreshCadenceAndLastTimestampGateMatchAWK(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second, HistoryEvery: 5 * time.Minute})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	writeHistoryWallFixture(t, out, 0, base.Unix())

	if err := a.InitHistoryWallClock(base, 10_000); err != nil {
		t.Fatal(err)
	}
	if !a.historyWall.wallOK || a.historyLastT != base.Unix() {
		t.Fatalf("initial wall refresh state: wallOK=%v last_t=%d", a.historyWall.wallOK, a.historyLastT)
	}

	// A two-second NTP step is intentionally not observed until the 60-second
	// refresh boundary while the previous wall_ok state is true.
	_, _, wallOK, err := a.refreshHistoryWallClock(base.Add(-2*time.Second), 15_999, false)
	if err != nil {
		t.Fatal(err)
	}
	if !wallOK || a.historyWall.refreshAtHalfCS != 20_000 {
		t.Fatalf("wall clock refreshed before 60s: wallOK=%v refreshedAt=%d", wallOK, a.historyWall.refreshAtHalfCS)
	}
	_, _, wallOK, err = a.refreshHistoryWallClock(base.Add(-2*time.Second), 16_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if wallOK || a.historyWall.refreshAtHalfCS != 32_000 {
		t.Fatalf("backward step did not block wall clock at 60s: wallOK=%v refreshedAt=%d", wallOK, a.historyWall.refreshAtHalfCS)
	}

	// An invalid/high-water-blocked clock retries every 15 seconds, not 60.
	_, _, wallOK, err = a.refreshHistoryWallClock(base.Add(4*time.Second), 17_499, false)
	if err != nil {
		t.Fatal(err)
	}
	if wallOK || a.historyWall.refreshAtHalfCS != 32_000 {
		t.Fatalf("blocked clock refreshed before 15s retry: wallOK=%v refreshedAt=%d", wallOK, a.historyWall.refreshAtHalfCS)
	}
	_, _, wallOK, err = a.refreshHistoryWallClock(base.Add(5*time.Second), 17_500, false)
	if err != nil {
		t.Fatal(err)
	}
	if !wallOK || a.historyWall.refreshAtHalfCS != 35_000 {
		t.Fatalf("clock did not recover at the 15s retry: wallOK=%v refreshedAt=%d", wallOK, a.historyWall.refreshAtHalfCS)
	}
}

func TestHistoryWallRefreshPrunesFutureRowsAndRecomputesHighWater(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	writeHistoryWallFixture(t, out, 0, base.Unix()-10, base.Unix()+30)
	if err := a.InitHistoryWallClock(base, 10_000); err != nil {
		t.Fatal(err)
	}
	// At startup hist_load() ignores a row more than five seconds ahead but
	// leaves the underlying file untouched until a later wall_refresh().
	if a.historyLastT != base.Unix()-10 {
		t.Fatalf("startup high-water=%d, want %d", a.historyLastT, base.Unix()-10)
	}
	before, err := os.ReadFile(filepath.Join(out, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = a.refreshHistoryWallClock(base, 16_000, false)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(out, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) == string(after) {
		t.Fatal("future row was not pruned on the scheduled wall refresh")
	}
	if a.historyLastT != base.Unix()-10 {
		t.Fatalf("recomputed high-water=%d, want retained row %d", a.historyLastT, base.Unix()-10)
	}
}

func TestHistoryWallStartupUsesPreLoadLastTThenChecksLoadedRowsOnNextRefresh(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	writeHistoryWallFixture(t, out, 0, base.Unix()+3)
	if err := a.InitHistoryWallClock(base, 10_000); err != nil {
		t.Fatal(err)
	}
	if !a.historyWall.wallOK || a.historyLastT != base.Unix()+3 {
		t.Fatalf("initial wall_refresh()/hist_load() ordering lost: wallOK=%v last_t=%d", a.historyWall.wallOK, a.historyLastT)
	}
	_, _, wallOK, err := a.refreshHistoryWallClock(base, 16_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if wallOK {
		t.Fatal("scheduled refresh did not apply epoch >= last_t gate")
	}
}

func TestHistoryWallRefreshCachesTimezoneUntilScheduledRefresh(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	utcPlusOne := time.FixedZone("UTC+1", 3600)
	utcPlusTwo := time.FixedZone("UTC+2", 7200)
	base := time.Date(2027, time.January, 15, 12, 0, 0, 0, utcPlusOne)
	if err := a.InitHistoryWallClock(base, 20_000); err != nil {
		t.Fatal(err)
	}
	if a.historyWall.tzOffset != 3600 {
		t.Fatalf("initial timezone offset=%d, want 3600", a.historyWall.tzOffset)
	}
	_, _, _, err := a.refreshHistoryWallClock(base.In(utcPlusTwo), 25_999, false)
	if err != nil {
		t.Fatal(err)
	}
	if a.historyWall.tzOffset != 3600 {
		t.Fatalf("timezone refreshed before 60s: offset=%d", a.historyWall.tzOffset)
	}
	_, _, _, err = a.refreshHistoryWallClock(base.In(utcPlusTwo), 26_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if a.historyWall.tzOffset != 7200 {
		t.Fatalf("timezone offset after 60s refresh=%d, want 7200", a.historyWall.tzOffset)
	}
}

func TestHistoryWallInitializationStartsAllTierElapsedClocksAtDaemonStartup(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second, HistoryEvery: 5 * time.Minute})
	startup := time.Unix(1_800_000_000, 123_000_000)
	if err := a.InitHistoryWallClock(startup, 20_000); err != nil {
		t.Fatal(err)
	}
	if !a.histStarted.Equal(startup) {
		t.Fatalf("5m elapsed origin=%v, want daemon startup %v", a.histStarted, startup)
	}
	if !a.histHour.started.Equal(startup) || !a.histDay.started.Equal(startup) {
		t.Fatalf("long-tier elapsed origins are not daemon startup: hour=%v day=%v startup=%v", a.histHour.started, a.histDay.started, startup)
	}
}

func TestHistoryPersistenceAttachAdvancesLastTAfterInitialWallRefresh(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	writeHistoryWallFixture(t, out, 0, base.Unix())
	if err := a.InitHistoryWallClock(base, 10_000); err != nil {
		t.Fatal(err)
	}
	if !a.historyWall.wallOK {
		t.Fatal("initial wall_refresh should run before persistence attachment")
	}

	// persist_merge() adds an archive row and advances last_t after the
	// initial wall_ok decision. A two-second backward step leaves this row
	// within hist_prune_future()'s five-second allowance, so it must block.
	writeHistoryWallFixture(t, out, 0, base.Unix(), base.Unix()+4)
	a.noteHistoryTimestamp(base.Unix() + 4)
	if a.historyLastT != base.Unix()+4 || !a.historyWall.wallOK {
		t.Fatalf("persistence attach state: wallOK=%v last_t=%d", a.historyWall.wallOK, a.historyLastT)
	}
	_, _, wallOK, err := a.refreshHistoryWallClock(base.Add(2*time.Second), 16_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if wallOK {
		t.Fatal("scheduled wall_refresh did not gate against timestamp merged by persistence attach")
	}
}

func TestHistoryWallRefreshUsesLiveOffsetSampleAndExactPollMidpoint(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	wallNow := time.Unix(1_800_000_000, 0).UTC()
	const refreshUptimeCS int64 = 12_350  // wall_refresh() reads 123.50s
	const tickUptimeHalfCS int64 = 24_681 // poll midpoint is 123.405s

	epochNS, localEpoch, wallOK, err := a.refreshHistoryWallClockAt(wallNow, refreshUptimeCS, tickUptimeHalfCS, true)
	if err != nil {
		t.Fatal(err)
	}
	if !wallOK {
		t.Fatal("wall clock unexpectedly blocked")
	}
	wantOffset := wallNow.Unix()*int64(time.Second) - refreshUptimeCS*int64(10*time.Millisecond)
	if a.historyWall.offsetNS != wantOffset {
		t.Fatalf("cached wall offset=%d, want live wall_refresh offset %d", a.historyWall.offsetNS, wantOffset)
	}
	wantEpoch := tickUptimeHalfCS*int64(5*time.Millisecond) + wantOffset
	if epochNS != wantEpoch {
		t.Fatalf("epoch from wall_ep(t)=%d, want poll midpoint epoch %d", epochNS, wantEpoch)
	}
	if a.historyWall.refreshAtHalfCS != tickUptimeHalfCS {
		t.Fatalf("wall_refresh cadence origin=%d, want poll midpoint %d", a.historyWall.refreshAtHalfCS, tickUptimeHalfCS)
	}
	if got := localEpoch; got != float64(wantEpoch)/float64(time.Second) {
		t.Fatalf("local epoch=%0.9f, want %0.9f", got, float64(wantEpoch)/float64(time.Second))
	}
}

func TestHistoryCloseTimestampUsesFreshUptimeAfterPollMidpoint(t *testing.T) {
	out := t.TempDir()
	cfg := Config{OutputDir: out, Interval: time.Second, HistoryEvery: time.Minute}
	a := NewAggregator(cfg)
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0).UTC()
	tickNow := base.Add(10 * time.Minute)
	const tickUptimeHalfCS int64 = 20_000 // 100.000s midpoint
	const closeUptimeCS int64 = 10_002    // hist_close() samples 100.020s
	const refreshUptimeCS int64 = 10_000  // wall_refresh() sample
	const offsetNS int64 = 1_799_999_900_480_000_000
	a.historyWall = historyWallClock{
		initialized:     true,
		refreshAtHalfCS: tickUptimeHalfCS,
		offsetNS:        offsetNS,
		wallOK:          true,
	}
	a.histStarted = tickNow.Add(-time.Minute)
	a.historyClockReady = true

	if err := a.TickHistoryAtPollMidpoint(base, tickNow, refreshUptimeCS, tickUptimeHalfCS, closeUptimeCS); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	// midpoint: 100.000 + offset 1799999900.480 => .480 (rounds down);
	// hist_close uptime: 100.020 + same offset => .500 (half-up rounds up).
	if !strings.Contains(string(data), `"t":1800000001`) {
		t.Fatalf("history row did not use fresh hist_close() uptime; archive=%s", data)
	}
}
