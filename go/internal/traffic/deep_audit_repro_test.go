package traffic

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDeepAuditReproDamagedHistoryDoesNotDiscardValidRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	now := time.Unix(1800000000, 0)
	valid := func(stamp int64) []byte {
		row := HistoryBucket{T: stamp, DT: 300, In: 1, Out: 2, A: map[string][]any{}, D: map[string][]any{}, H: map[string][]any{}}
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	old1, old2 := valid(now.Unix()-600), valid(now.Unix()-300)
	data := append([]byte("[\n"), old1...)
	data = append(data, []byte(",\n{damaged-row},\n")...)
	data = append(data, old2...)
	data = append(data, []byte("\n]\n")...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	next := HistoryBucket{T: now.Unix(), DT: 300, In: 3, Out: 4, A: map[string][]any{}, D: map[string][]any{}, H: map[string][]any{}}
	if _, err := appendHistoryArrayWithTrim(path, next, 10); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := runtimeHistoryRows(got)
	if len(rows) != 3 {
		t.Fatalf("retained %d valid history rows, want 3 (2 old valid + new)", len(rows))
	}
}

func TestDeepAuditReproPersistenceReadRecoversValidRowsAroundDamage(t *testing.T) {
	now := time.Unix(1800000000, 0)
	makeRow := func(stamp int64) []byte {
		row := HistoryBucket{T: stamp, DT: 300, In: 1, Out: 2, A: map[string][]any{}, D: map[string][]any{}, H: map[string][]any{}}
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one, two := makeRow(now.Unix()-600), makeRow(now.Unix()-300)
	path := filepath.Join(t.TempDir(), "history.json")
	data := append([]byte("[\n"), one...)
	data = append(data, []byte(",\n{damaged-row},\n")...)
	data = append(data, two...)
	data = append(data, []byte("\n]\n")...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := readHistoryArrayAtWall(path, true, now.Unix())
	if err != nil {
		t.Fatalf("read should recover line-valid rows like hist_load(): %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("recovered %d rows, want 2", len(rows))
	}
}

func TestDeepAuditReproIncompleteConntrackPollDoesNotCountTCOnlyAsUnattributed(t *testing.T) {
	t0 := time.Unix(1800000000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, L2Overhead: "14"})
	ptr := func(v uint64) *uint64 { return &v }

	// Establish the first TC baseline, as the daemon does after its first poll.
	a.UpdateTC(TCResult{
		SampledAt: t0, AccountingAt: t0,
		RXBytes: ptr(10_000), TXBytes: ptr(20_000),
		RXPackets: ptr(100), TXPackets: ptr(200),
	})

	// Reproduce main.go: ReadInto() fails, PollIncompleteAtEpoch() runs, then
	// the outer loop still collects TC and calls UpdateTC() for the same poll.
	a.PollIncompleteAtEpoch(nil, false, t0.Add(time.Second), 0)
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(2 * time.Second), AccountingAt: t0.Add(2 * time.Second),
		RXBytes: ptr(10_700), TXBytes: ptr(20_600),
		RXPackets: ptr(105), TXPackets: ptr(204),
	})

	if a.linkAccount.cumRX != 0 || a.linkAccount.cumTX != 0 {
		t.Fatalf("failed conntrack poll was counted as TC-only traffic: unattributed RX=%.0f TX=%.0f, want 0/0", a.linkAccount.cumRX, a.linkAccount.cumTX)
	}
	if a.linkAccount.window.complete {
		t.Fatal("failed conntrack poll did not invalidate the active calibration window")
	}

	// A subsequent complete (even empty) conntrack dump must re-enable the
	// normal reconciliation path; the invalid flag is scoped to one outer poll.
	a.PollWithWiFiAtEpoch(nil, nil, false, t0.Add(3*time.Second), 0)
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(4 * time.Second), AccountingAt: t0.Add(4 * time.Second),
		RXBytes: ptr(10_900), TXBytes: ptr(20_800),
		RXPackets: ptr(107), TXPackets: ptr(206),
	})
	a.PollWithWiFiAtEpoch(nil, nil, false, t0.Add(5*time.Second), 0)
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(6 * time.Second), AccountingAt: t0.Add(6 * time.Second),
		RXBytes: ptr(11_100), TXBytes: ptr(21_000),
		RXPackets: ptr(109), TXPackets: ptr(208),
	})
	if a.linkAccount.cumRX <= 0 || a.linkAccount.cumTX <= 0 {
		t.Fatalf("complete conntrack polls did not resume link accounting: RX=%.0f TX=%.0f", a.linkAccount.cumRX, a.linkAccount.cumTX)
	}
}

func TestDeepAuditReproPersistDirectorySyncFailureIsReported(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	dir := filepath.Join(root, "history")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target, err := openStorageTarget(filepath.Join(dir, "history-5m.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.dir.Close()
	sourcePath := filepath.Join(t.TempDir(), "new.jsonl")
	const row = "{\"t\":1800000000}\n"
	if err := os.WriteFile(sourcePath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	syncErr := syscall.EIO
	err = publishStorageFileWithDirectorySync(target, source, false, func() error { return syncErr })
	if !errors.Is(err, syncErr) {
		t.Fatalf("directory fsync failure was not reported after publish: %v", err)
	}
	// The rename already happened. Returning the durability error is important:
	// the caller must keep the archive pending and retry/reconcile instead of
	// marking the row as safely saved.
	got, readErr := os.ReadFile(target.fullPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != row {
		t.Fatalf("published archive contents=%q, want source bytes %q", got, row)
	}
}

func TestDeepAuditPersistDirectorySyncUnsupportedFilesystemRemainsUsable(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	dir := filepath.Join(root, "history")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target, err := openStorageTarget(filepath.Join(dir, "history-5m.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.dir.Close()
	sourcePath := filepath.Join(t.TempDir(), "new.jsonl")
	if err := os.WriteFile(sourcePath, []byte("row\n"), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	err = publishStorageFileWithDirectorySync(target, source, false, func() error { return syscall.EINVAL })
	if err != nil {
		t.Fatalf("unsupported directory fsync must not make removable storage unusable: %v", err)
	}
}
