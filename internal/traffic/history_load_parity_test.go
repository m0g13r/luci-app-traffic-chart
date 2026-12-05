package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func historyLoadReferenceProgram(t *testing.T, root string) string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	var functions strings.Builder
	for _, name := range []string{"hist_map_valid", "rel_strip", "hist_t", "hist_valid", "hist_load"} {
		function, err := extractAWKFunction(string(source), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(function)
		functions.WriteByte('\n')
	}
	return functions.String()
}

func TestHistoryLoadUsesFreshUptimePerTierAndSalvagesValidLinesLikeAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	base := int64(1_800_000_000)
	row := func(stamp int64) string {
		return fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, stamp)
	}
	out := t.TempDir()
	for tier := 0; tier < 3; tier++ {
		contents := "[\n" + row(base+3) + ",\nnot-json,\n" + row(base+6) + "\n]\n"
		if err := os.WriteFile(filepath.Join(out, historyFileName(tier)), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// wall_off = base - 100.00. The shell's three hist_load() calls then
	// observe wall_ep values base, base+1 and base+1 respectively.
	awkPath := filepath.Join(t.TempDir(), "hist-load.awk")
	program := historyLoadReferenceProgram(t, root) + `
function uptime(   n) { n = ++uptime_count; return uptime_value[n] + 0 }
function wall_ep(t) { return int(t + wall_off + 0.5) }
function hist_trim(T) {}
BEGIN {
  wall_ok = 1; wall_off = wall_offset
  uptime_value[1] = 100.00; uptime_value[2] = 100.60; uptime_value[3] = 101.20
  hfile[1] = file1; hfile[2] = file2; hfile[3] = file3
  hkeep[1] = 100; hkeep[2] = 100; hkeep[3] = 100
  for (T = 1; T <= 3; T++) hist_load(T)
  printf "%d:%d:%d:%d:%d\n", hn[1], hn[2], hn[3], last_t, uptime_count
}`
	if err := os.WriteFile(awkPath, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	wallOffset := base - 100
	cmd := referenceAWKCommand(t, "-v", "wall_offset="+strconv.FormatInt(wallOffset, 10),
		"-v", "file1="+filepath.Join(out, historyFileName(0)),
		"-v", "file2="+filepath.Join(out, historyFileName(1)),
		"-v", "file3="+filepath.Join(out, historyFileName(2)), "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original hist_load() under BusyBox-AWK: %v\n%s", err, output)
	}
	wantAWK := fmt.Sprintf("1:2:2:%d:3\n", base+6)
	if string(output) != wantAWK {
		t.Fatalf("original hist_load()=%q, want %q", output, wantAWK)
	}

	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	var samples = []int64{10_000, 10_060, 10_120}
	calls := 0
	if err := a.InitHistoryWallClockWithUptimeReader(time.Unix(base, 0), 10_000, func() (int64, bool) {
		if calls >= len(samples) {
			return 0, false
		}
		value := samples[calls]
		calls++
		return value, true
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("Go hist_load uptime samples=%d, want one per tier including each independent read", calls)
	}
	if !a.historyWall.wallOK {
		t.Fatal("startup wall clock should be valid before loading tiers")
	}
	if a.historyLastT != base+6 {
		t.Fatalf("Go last_t=%d, original hist_load last_t=%d; a valid row after the malformed line was lost or a tier reused a stale uptime sample", a.historyLastT, base+6)
	}

	// The same source function must not sample uptime or reject future rows
	// while wall_ok is false, matching the ternary in hist_load().
	var blockedCalls int
	last, err := a.historyHighWaterFromFiles(false, a.historyWall.offsetNS, func() (int64, bool) {
		blockedCalls++
		return 0, true
	})
	if err != nil {
		t.Fatal(err)
	}
	if blockedCalls != 0 || last != base+6 {
		t.Fatalf("wall_ok=0 load sampled uptime %d times and produced last_t=%d, want 0 and %d", blockedCalls, last, base+6)
	}
}

func TestHistoryWallRefreshBelowPlausibleEpochPreservesLastTLikeAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	wallRefresh, err := extractAWKFunction(string(source), "wall_refresh")
	if err != nil {
		t.Fatal(err)
	}

	fakeBin := t.TempDir()
	datePath := filepath.Join(fakeBin, "date")
	if err := os.WriteFile(datePath, []byte("#!/bin/sh\nprintf '1699999999 +0000\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	awkPath := filepath.Join(t.TempDir(), "wall-refresh.awk")
	program := `function uptime() { return 100.00 }
` + wallRefresh + `
BEGIN { last_t = 1800000010; wall_refresh(200); printf "%.0f:%d\n", last_t, wall_ok }
`
	if err := os.WriteFile(awkPath, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	cmd.Env = append(os.Environ(), "PATH="+fakeBin+":"+os.Getenv("PATH"))
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original wall_refresh() with an implausible date: %v\n%s", err, output)
	}
	if got, want := string(output), "1800000010:0\n"; got != want {
		t.Fatalf("original wall_refresh()=%q, want %q", got, want)
	}

	out := t.TempDir()
	const previousLastT = int64(1_800_000_010)
	writeHistoryWallFixture(t, out, 0, 1_800_000_001)
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	a.historyLastT = previousLastT
	a.historyWall = historyWallClock{initialized: true, wallOK: true, refreshAtHalfCS: 0}
	_, _, wallOK, err := a.refreshHistoryWallClockAt(time.Unix(1_699_999_999, 0), 10_000, 12_000, false)
	if err != nil {
		t.Fatal(err)
	}
	if wallOK {
		t.Fatal("Go wall clock remained valid below the plausibility threshold")
	}
	if a.historyLastT != previousLastT {
		t.Fatalf("Go recomputed last_t=%d below the plausibility threshold, original wall_refresh() preserves %d", a.historyLastT, previousLastT)
	}
}

func TestHistoryFuturePruneSalvagesAndRewritesRowsLikeAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	var functions strings.Builder
	for _, name := range []string{"hist_map_valid", "rel_strip", "hist_t", "hist_valid", "hist_load", "hist_prune_future", "hist_write"} {
		function, err := extractAWKFunction(string(source), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(function)
		functions.WriteByte('\n')
	}

	const base int64 = 1_800_000_000
	row := func(stamp int64) string {
		return fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, stamp)
	}
	fixture := func(dir string) string {
		t.Helper()
		path := filepath.Join(dir, historyFileName(0))
		contents := "[\n" + row(base-2) + ",\nnot-json,\n" + row(base+10) + "\n]\n"
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	awkDir := t.TempDir()
	awkFile := fixture(awkDir)
	awkPath := filepath.Join(t.TempDir(), "hist-prune.awk")
	program := functions.String() + `
function uptime() { return 100.00 }
function hist_trim(T) {}
BEGIN {
  wall_ok = 0; hfile[1] = file1; hfile[2] = file2; hfile[3] = file3
  hkeep[1] = 100; hkeep[2] = 100; hkeep[3] = 100
  hist_load(1)
  hist_prune_future(now_epoch)
  printf "%.0f\n", last_t
}`
	if err := os.WriteFile(awkPath, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-v", "file1="+awkFile,
		"-v", "file2="+filepath.Join(awkDir, historyFileName(1)),
		"-v", "file3="+filepath.Join(awkDir, historyFileName(2)),
		"-v", fmt.Sprintf("now_epoch=%d", base), "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original hist_load()/hist_prune_future() under BusyBox-AWK: %v\n%s", err, output)
	}
	if got, want := string(output), fmt.Sprintf("%d\n", base-2); got != want {
		t.Fatalf("original AWK last_t=%q, want %q", got, want)
	}
	awkBytes, err := os.ReadFile(awkFile)
	if err != nil {
		t.Fatal(err)
	}

	goDir := t.TempDir()
	goFile := fixture(goDir)
	a := NewAggregator(Config{OutputDir: goDir})
	goLast, err := a.pruneFutureHistoryFiles(base)
	if err != nil {
		t.Fatal(err)
	}
	if goLast != base-2 {
		t.Fatalf("Go hist_prune_future last_t=%d, want %d", goLast, base-2)
	}
	goBytes, err := os.ReadFile(goFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(goBytes) != string(awkBytes) {
		t.Fatalf("Go hist_prune_future rewrite differs from BusyBox-AWK\nGo:  %q\nAWK: %q", goBytes, awkBytes)
	}
}

func TestHistoryWallStartupKeepsSeparateHt0DateAndWallRefreshSamples(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	const base int64 = 1_800_000_000
	startupNow := time.Unix(base, 0).Add(-20 * time.Millisecond)
	wallNow := time.Unix(base, 0).Add(300 * time.Millisecond)
	const startupUptimeCS int64 = 10_000
	const wallRefreshUptimeCS int64 = 10_025
	var samples []int64 = []int64{10_030, 10_040, 10_050}
	calls := 0
	if err := a.InitHistoryWallClockWithStartupSamples(startupNow, wallNow, startupUptimeCS, wallRefreshUptimeCS, func() (int64, bool) {
		if calls >= len(samples) {
			return 0, false
		}
		value := samples[calls]
		calls++
		return value, true
	}); err != nil {
		t.Fatal(err)
	}
	wantOffset := base*int64(time.Second) - wallRefreshUptimeCS*int64(10*time.Millisecond)
	if a.historyWall.offsetNS != wantOffset {
		t.Fatalf("cached wall offset=%d, want the post-date wall_refresh uptime offset %d", a.historyWall.offsetNS, wantOffset)
	}
	if a.historyWall.refreshAtHalfCS != startupUptimeCS*2 {
		t.Fatalf("wall_at sample=%d, want original ht0[1] sample %d", a.historyWall.refreshAtHalfCS, startupUptimeCS*2)
	}
	if !a.histStarted.Equal(startupNow) || !a.histHour.started.Equal(startupNow) || !a.histDay.started.Equal(startupNow) {
		t.Fatalf("history tier elapsed origins were not based on startup ht0 time: 5m=%v hour=%v day=%v want=%v", a.histStarted, a.histHour.started, a.histDay.started, startupNow)
	}
	if calls != 3 {
		t.Fatalf("hist_load uptime reads=%d, want one fresh read per tier", calls)
	}
	wantSaved := historyAWKTimestampNS(startupUptimeCS*int64(10*time.Millisecond) + wantOffset)
	if got := a.persistenceSavedTimestampHalfCS(startupNow, startupUptimeCS*2); got != wantSaved {
		t.Fatalf("startup persist_attach timestamp=%d, want wall_ep(original ht0[1])=%d", got, wantSaved)
	}
}
