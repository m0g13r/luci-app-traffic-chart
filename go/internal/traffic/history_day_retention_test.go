package traffic

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func retentionTestBucket(at time.Time, value uint64) HistoryBucket {
	return HistoryBucket{
		T: at.Unix(), DT: 300, In: value, Out: value * 2,
		A: map[string][]any{"app": {value, value * 2}},
		D: map[string][]any{"device": {value, value * 2, "device"}},
		H: map[string][]any{"host.example": {value, value * 2}},
	}
}

func writeRetentionTestRows(t *testing.T, path string, rows []HistoryBucket) {
	t.Helper()
	data := []byte("[\n")
	for i, row := range rows {
		encoded, err := json.Marshal(row)
		if err != nil {
			t.Fatalf("marshal history row %d: %v", i, err)
		}
		if i > 0 {
			data = append(data, []byte(",\n")...)
		}
		data = append(data, encoded...)
	}
	data = append(data, []byte("\n]\n")...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write history rows: %v", err)
	}
}

func readRetentionTestRows(t *testing.T, path string) []HistoryBucket {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read history rows: %v", err)
	}
	var rows []HistoryBucket
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatalf("decode history rows: %v", err)
	}
	return rows
}

func TestHistoryDayRetentionUsesCalendarDaysNotPartialBucketCount(t *testing.T) {
	loc := time.Local
	today := time.Date(2026, time.December, 8, 23, 59, 0, 0, loc)
	cutoff := historyCalendarDayStart(today).AddDate(0, 0, -399)
	stale := cutoff.AddDate(0, 0, -1).Add(12 * time.Hour)

	rows := []HistoryBucket{retentionTestBucket(stale, 1)}
	for day := 0; day < 400; day++ {
		date := cutoff.AddDate(0, 0, day)
		for part, hour := range []int{3, 10, 18} {
			at := time.Date(date.Year(), date.Month(), date.Day(), hour, 0, 0, 0, loc)
			rows = append(rows, retentionTestBucket(at, uint64(day*3+part+1)))
		}
	}
	path := filepath.Join(t.TempDir(), "history_1d.json")
	writeRetentionTestRows(t, path, rows)

	latest := retentionTestBucket(today, 999999)
	dropped, safetyTrimmed, err := appendHistoryDayArrayWithRetentionLimits(path, latest, 400, 10000, 8<<20)
	if err != nil {
		t.Fatalf("append daily history: %v", err)
	}
	if safetyTrimmed {
		t.Fatal("calendar retention unexpectedly reached a safety ceiling")
	}
	if len(dropped) != 1 || dropped[0] != stale.Unix() {
		t.Fatalf("dropped timestamps = %v, want only the row one calendar day outside retention (%d)", dropped, stale.Unix())
	}
	got := readRetentionTestRows(t, path)
	if len(got) != 1201 { // 400 days × 3 partial intervals + the just-closed interval
		t.Fatalf("retained %d buckets, want 1201 despite the old 400-record threshold", len(got))
	}
	if got[0].T != rows[1].T || got[len(got)-1].T != latest.T {
		t.Fatalf("retained range [%d,%d], want [%d,%d]", got[0].T, got[len(got)-1].T, rows[1].T, latest.T)
	}
}

func TestHistoryDayRetentionHardBucketAndByteCapsAreIndependent(t *testing.T) {
	base := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.Local)
	t.Run("bucket-count", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "history_1d.json")
		rows := make([]HistoryBucket, 20)
		for i := range rows {
			rows[i] = retentionTestBucket(base.AddDate(0, 0, i), uint64(i+1))
		}
		writeRetentionTestRows(t, path, rows)
		latest := retentionTestBucket(base.AddDate(0, 0, 20), 1000)
		dropped, safetyTrimmed, err := appendHistoryDayArrayWithRetentionLimits(path, latest, 400, 5, 1<<20)
		if err != nil {
			t.Fatalf("append with count cap: %v", err)
		}
		if !safetyTrimmed || len(dropped) != 16 {
			t.Fatalf("safety trim=%v dropped=%d, want true/16", safetyTrimmed, len(dropped))
		}
		got := readRetentionTestRows(t, path)
		if len(got) != 5 || got[0].T != rows[16].T || got[4].T != latest.T {
			t.Fatalf("bucket cap retained range/count incorrectly: count=%d first=%d last=%d", len(got), got[0].T, got[len(got)-1].T)
		}
	})

	t.Run("byte-budget", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "history_1d.json")
		rows := make([]HistoryBucket, 8)
		for i := range rows {
			rows[i] = retentionTestBucket(base.AddDate(0, 0, i), uint64(i+1))
		}
		writeRetentionTestRows(t, path, rows)
		latest := retentionTestBucket(base.AddDate(0, 0, 8), 1000)
		// One compact row is comfortably below this budget, but all nine are not.
		maxBytes := historyRowsEncodedSize([]json.RawMessage{mustMarshalHistoryBucket(t, latest)}) + 120
		dropped, safetyTrimmed, err := appendHistoryDayArrayWithRetentionLimits(path, latest, 400, 100, maxBytes)
		if err != nil {
			t.Fatalf("append with byte cap: %v", err)
		}
		if !safetyTrimmed || len(dropped) == 0 {
			t.Fatalf("byte safety cap did not trim: safety=%v dropped=%d", safetyTrimmed, len(dropped))
		}
		got := readRetentionTestRows(t, path)
		if len(got) == 0 || got[len(got)-1].T != latest.T || historyRowsEncodedSize(rawHistoryRows(t, path)) > maxBytes {
			t.Fatalf("byte cap failed to preserve latest row within budget: rows=%d size=%d max=%d", len(got), historyRowsEncodedSize(rawHistoryRows(t, path)), maxBytes)
		}
	})
}

func mustMarshalHistoryBucket(t *testing.T, bucket HistoryBucket) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(bucket)
	if err != nil {
		t.Fatalf("marshal bucket: %v", err)
	}
	return data
}

func rawHistoryRows(t *testing.T, path string) []json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read rows: %v", err)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatalf("decode raw rows: %v", err)
	}
	return rows
}

func TestHistoryCalendarDayStartUsesLocalCalendarAcrossDST(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skipf("timezone database unavailable: %v", err)
	}
	at := time.Date(2026, time.March, 30, 12, 0, 0, 0, loc)
	got := historyCalendarDayStartAt(at, loc)
	previous := got.AddDate(0, 0, -1)
	if got.Sub(previous) != 23*time.Hour {
		t.Fatalf("DST transition day length = %v, want 23 hours", got.Sub(previous))
	}
}

func TestAggregatorDailyCloseUsesCalendarRetention(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().In(time.Local).Truncate(time.Second)
	cutoff := historyCalendarDayStart(now).AddDate(0, 0, -399)
	rows := make([]HistoryBucket, 0, 403)
	for day := 0; day < 400; day++ {
		at := cutoff.AddDate(0, 0, day).Add(12 * time.Hour)
		rows = append(rows, retentionTestBucket(at, uint64(day+1)))
	}
	rows = append(rows,
		retentionTestBucket(historyCalendarDayStart(now).Add(15*time.Hour), 500),
		retentionTestBucket(historyCalendarDayStart(now).Add(18*time.Hour), 600),
		retentionTestBucket(cutoff.AddDate(0, 0, -1).Add(12*time.Hour), 700),
	)
	path := filepath.Join(dir, historyFileName(2))
	writeRetentionTestRows(t, path, rows)

	a := NewAggregator(Config{OutputDir: dir, Interval: time.Second, HistoryDayKeep: 400})
	a.histDay.started = now.Add(-time.Hour)
	a.histDay.in, a.histDay.out = 900, 1800
	a.histDay.apps["fresh-app"] = &Counts{InBytes: 900, OutBytes: 1800}
	if err := a.writeHistoryAccumulatorAt(2, a.histDay, now, now.Unix()); err != nil {
		t.Fatalf("close daily accumulator: %v", err)
	}
	got := readRetentionTestRows(t, path)
	if len(got) != 403 {
		t.Fatalf("aggregator retained %d daily intervals, want 403 (400 calendar dates with partial intervals)", len(got))
	}
	if got[len(got)-1].T != now.Unix() {
		t.Fatalf("latest closed daily bucket timestamp=%d, want %d", got[len(got)-1].T, now.Unix())
	}
	if a.histDay.started != now {
		t.Fatalf("daily accumulator start after close=%s, want %s", a.histDay.started, now)
	}
}

func TestPersistenceAttachDailyArchivePreservesPartialBucketsByCalendarRetention(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "persist")
	outDir := filepath.Join(root, "runtime")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_PERSIST_ROOTS", root)

	now := time.Date(2026, time.December, 8, 23, 0, 0, 0, time.Local)
	cutoff := historyCalendarDayStart(now).AddDate(0, 0, -399)
	stale := cutoff.AddDate(0, 0, -1).Add(12 * time.Hour)
	archivePath := filepath.Join(targetDir, historyArchiveName(2))
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	writeRow := func(bucket HistoryBucket) {
		t.Helper()
		data, marshalErr := json.Marshal(bucket)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, writeErr := f.Write(append(data, '\n')); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	writeRow(retentionTestBucket(stale, 1))
	for day := 0; day < 400; day++ {
		date := cutoff.AddDate(0, 0, day)
		for part, hour := range []int{3, 10, 18} {
			writeRow(retentionTestBucket(time.Date(date.Year(), date.Month(), date.Day(), hour, 0, 0, 0, time.Local), uint64(day*3+part+2)))
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		OutputDir:      outDir,
		HistoryDayKeep: 400,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{false, false, true}}},
	}
	a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatalf("ensure runtime history: %v", err)
	}
	target := a.historyStore.targets[0]
	target.mount = ""
	if err := a.attachHistoryTargetWithWall(target, now, 0, true, now.Unix()); err != nil {
		t.Fatalf("attach daily archive: %v", err)
	}
	currentPath := filepath.Join(outDir, historyFileName(2))
	merged := readRetentionTestRows(t, currentPath)
	if len(merged) != 1200 {
		t.Fatalf("daily archive attach restored %d intervals; want 400 calendar days × 3 partial buckets = 1200", len(merged))
	}
	if !target.conflict[2] {
		t.Fatal("attach did not mark the archive for compaction after dropping an expired row")
	}
	if len(target.savedTime[2]) != 1200 || target.savedTime[2][stale.Unix()] {
		t.Fatalf("daily saved timestamp set has %d entries; want 1200 retained and no expired timestamp", len(target.savedTime[2]))
	}

	// The next flush must replace the physical archive with the calendar-
	// retained runtime mirror, not leave the expired JSONL row behind.
	if err := a.flushHistoryTarget(target, now); err != nil {
		t.Fatalf("compact attached daily archive: %v", err)
	}
	persisted, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(persisted), "\n"); got != 1200 {
		t.Fatalf("compacted daily archive contains %d rows, want 1200", got)
	}
}

func TestDailyPersistenceCompactionThresholdUsesBucketCapNotCalendarDays(t *testing.T) {
	if got, want := historyPersistenceCompactLimit(2, 400), 2*historyDayMaxBuckets+16; got != want {
		t.Fatalf("daily compaction threshold=%d; want %d based on the independent bucket cap", got, want)
	}
	if got, want := historyPersistenceCompactLimit(1, 744), 2*744+16; got != want {
		t.Fatalf("hourly compaction threshold=%d; want %d", got, want)
	}
}

func TestPersistenceAttachDailyArchiveDoesNotCalendarPruneUntilWallClockValid(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "persist")
	outDir := filepath.Join(root, "runtime")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_PERSIST_ROOTS", root)

	// Simulate boot before NTP/high-water validation: the OS date is in 1970,
	// while the archive contains valid 2026 timestamps.
	now := time.Unix(100, 0).In(time.Local)
	row1 := retentionTestBucket(time.Date(2026, time.December, 7, 12, 0, 0, 0, time.Local), 1)
	row2 := retentionTestBucket(time.Date(2026, time.December, 8, 12, 0, 0, 0, time.Local), 2)
	archivePath := filepath.Join(targetDir, historyArchiveName(2))
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []HistoryBucket{row1, row2} {
		data, marshalErr := json.Marshal(row)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, writeErr := f.Write(append(data, '\n')); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		OutputDir:      outDir,
		HistoryDayKeep: 400,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{false, false, true}}},
	}
	a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatalf("ensure runtime history: %v", err)
	}
	target := a.historyStore.targets[0]
	target.mount = ""
	if err := a.attachHistoryTargetWithWall(target, now, 0, false, 0); err != nil {
		t.Fatalf("attach archive while wall clock invalid: %v", err)
	}
	got := readRetentionTestRows(t, filepath.Join(outDir, historyFileName(2)))
	if len(got) != 2 || got[0].T != row1.T || got[1].T != row2.T {
		t.Fatalf("invalid wall clock pruned valid persisted rows: got %d rows, want both 2026 buckets", len(got))
	}
	if len(target.savedTime[2]) != 2 {
		t.Fatalf("saved timestamps after invalid-clock attach=%d, want 2", len(target.savedTime[2]))
	}
}
