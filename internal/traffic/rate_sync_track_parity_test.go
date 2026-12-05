package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdaptiveRateSyncInitializationMatchesBusyBoxAWKAfterPartialAndReset(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	syncTrack, err := extractAWKFunction(string(reference), "sync_track")
	if err != nil {
		t.Fatal(err)
	}
	awk := `function state(tag) { printf "%s %d %.0f %.0f\n", tag, gd_init, gd_zrun, win_eff }
BEGIN {
  RATE_WIN = 2; RATE_WIN_MAX = 60; dtp = 4
  gd_init = 0; gd_ct = 0; gd_tc = 0; gd_zrun = 0; gd_gap = 0; win_eff = 0
  ct_tot_in = 0; ct_tot_out = 0; tcc_rx = 0; tcc_tx = 0; have_tc = 1
  sync_track(0); state("baseline")

  # One valid RX direction updates tcc_rx, but have_tc is false; sync_track
  # advances gd_* and clears gd_init.
  tcc_rx = 200000; have_tc = 0
  sync_track(4); state("partial")

  # This is the first paired sample after the gap. AWK only reinitializes
  # gd_init and must not count its large delta as an offload-stale interval.
  tcc_rx = 400000; tcc_tx = 400000; have_tc = 1
  sync_track(8); state("first-complete")

  # A subsequent paired sample may start the stale run.
  tcc_rx = 500000; tcc_tx = 500000
  sync_track(12); state("second-complete")

  # hist_reset() resets gd_init/gd_zrun/gd_gap/win_eff, but not TC totals.
  gd_init = 0; gd_zrun = 0; gd_gap = 0; win_eff = 0
  state("reset")
  tcc_rx = 600000; tcc_tx = 600000
  sync_track(16); state("first-after-reset")
}
` + syncTrack + "\n"
	want := runBusyBoxAWK(t, awk)
	wantRows := []string{
		"baseline 1 0 0",
		"partial 0 0 0",
		"first-complete 1 0 0",
		"second-complete 1 4 20",
		"reset 0 0 0",
		"first-after-reset 1 0 0",
	}
	if strings.Join(want, "\n") != strings.Join(wantRows, "\n") {
		t.Fatalf("BusyBox sync_track fixture drifted:\n got %v\nwant %v", want, wantRows)
	}

	t0 := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, RateWin: 2 * time.Second})
	a.ratePollSeconds = 4
	a.UpdateTC(TCResult{SampledAt: t0, RXBytes: uintPtr(1000), TXBytes: uintPtr(1000)})
	assertState := func(label string, initialized bool, staleRun time.Duration, effectiveWindow time.Duration) {
		t.Helper()
		if a.rateSyncInitialized != initialized || a.rateStaleRun != staleRun || a.rateWinEffective != effectiveWindow {
			t.Fatalf("%s: gd_init=%t staleRun=%s win_eff=%s; want gd_init=%t staleRun=%s win_eff=%s",
				label, a.rateSyncInitialized, a.rateStaleRun, a.rateWinEffective,
				initialized, staleRun, effectiveWindow)
		}
	}
	assertState("baseline", true, 0, 2*time.Second)

	a.UpdateTC(TCResult{SampledAt: t0.Add(4 * time.Second), RXBytes: uintPtr(201000)})
	assertState("partial", false, 0, 2*time.Second)

	a.UpdateTC(TCResult{SampledAt: t0.Add(8 * time.Second), RXBytes: uintPtr(401000), TXBytes: uintPtr(401000)})
	assertState("first complete after partial", true, 0, 2*time.Second)

	a.UpdateTC(TCResult{SampledAt: t0.Add(12 * time.Second), RXBytes: uintPtr(501000), TXBytes: uintPtr(501000)})
	assertState("second complete after partial", true, 4*time.Second, 20*time.Second)

	a.Reset(t0.Add(16 * time.Second))
	assertState("history reset", false, 0, 2*time.Second)
	a.ratePollSeconds = 4
	a.UpdateTC(TCResult{SampledAt: t0.Add(16 * time.Second), RXBytes: uintPtr(601000), TXBytes: uintPtr(601000)})
	assertState("first complete after history reset", true, 0, 2*time.Second)

}
