package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testHistoryTargetState(config HistoryTarget) *historyTargetState {
	target := &historyTargetState{config: config, state: "wait"}
	for tier := range target.savedTime {
		target.savedTime[tier] = make(map[int64]bool)
	}
	return target
}

func TestPersistenceMountRetryIsIndependentOfPersistInterval(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	cfg := Config{PersistSec: time.Hour}
	target := testHistoryTargetState(HistoryTarget{Dir: filepath.Join(t.TempDir(), "unused"), Tiers: [3]bool{true}})
	target.mount = filepath.Join(t.TempDir(), "not-mounted")
	target.nextTry = base
	s := &historyStore{cfg: cfg, targets: []*historyTargetState{target}, lastRun: base}
	a := &Aggregator{cfg: cfg, historyStore: s}

	// The normal persistence flush is not due for another 59 minutes and
	// 29 seconds, but persist_tick() retries an unavailable mount every 30s.
	now := base.Add(31 * time.Second)
	a.FlushPersistence(now, false)
	want := now.Add(30 * time.Second)
	if !target.nextTry.Equal(want) {
		t.Fatalf("mount retry deadline=%v, want %v (retry must not wait for PERSIST_SEC)", target.nextTry, want)
	}
	if target.state != "wait" {
		t.Fatalf("mount state=%q, want wait", target.state)
	}
	if !s.lastRun.Equal(base) {
		t.Fatalf("retry advanced periodic flush clock to %v, want %v", s.lastRun, base)
	}
}

func TestPersistenceAttachFilesystemFailureUsesFiveMinuteRetry(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	base := time.Unix(1_800_000_000, 0)
	cfg := Config{PersistSec: time.Hour, OutputDir: t.TempDir()}
	target := testHistoryTargetState(HistoryTarget{Dir: filepath.Join(root, "not-created"), Tiers: [3]bool{true}})
	s := &historyStore{cfg: cfg, targets: []*historyTargetState{target}, lastRun: base}
	a := &Aggregator{cfg: cfg, historyStore: s}

	if err := a.attachHistoryTarget(target, base); err == nil {
		t.Fatal("attach unexpectedly accepted a missing persistence directory")
	}
	want := base.Add(300 * time.Second)
	if !target.nextTry.Equal(want) {
		t.Fatalf("filesystem attach retry=%v, want %v", target.nextTry, want)
	}
	if target.state != "err" {
		t.Fatalf("filesystem attach state=%q, want err", target.state)
	}

	// A retry at the 300-second deadline must run even though the configured
	// periodic persistence interval is one hour.
	a.FlushPersistence(base.Add(299*time.Second), false)
	if !target.nextTry.Equal(want) {
		t.Fatalf("early call changed retry deadline to %v, want %v", target.nextTry, want)
	}
	a.FlushPersistence(want, false)
	if got, wantNext := target.nextTry, want.Add(300*time.Second); !got.Equal(wantNext) {
		t.Fatalf("second filesystem retry deadline=%v, want %v", got, wantNext)
	}
}

func TestPersistenceWriteFailureUsesOneMinuteRetry(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	output := t.TempDir()
	base := time.Unix(1_800_000_000, 0)
	cfg := Config{PersistSec: time.Hour, OutputDir: output}
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := testHistoryTargetState(HistoryTarget{Dir: targetDir, Tiers: [3]bool{true}})
	target.attached = true
	target.state = "ok"
	s := &historyStore{cfg: cfg, targets: []*historyTargetState{target}, lastRun: base}
	a := &Aggregator{cfg: cfg, historyStore: s}

	row := `{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	if err := os.WriteFile(filepath.Join(output, historyFileName(0)), []byte("["+row+"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Simulate removable media disappearing after attachment but before the
	// append. The write must fail and schedule persist_fail(..., "fs", 60).
	if err := os.Remove(targetDir); err != nil {
		t.Fatal(err)
	}
	a.FlushPersistence(base, true)
	want := base.Add(60 * time.Second)
	if !target.nextTry.Equal(want) {
		t.Fatalf("write failure retry=%v, want %v", target.nextTry, want)
	}
	if target.attached || target.state != "err" {
		t.Fatalf("write failure state attached=%v state=%q, want detached/err", target.attached, target.state)
	}
}

func TestPersistenceRetryCadenceMatchesShippedBusyBoxAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	persistTick, err := extractAWKFunction(string(source), "persist_tick")
	if err != nil {
		t.Fatal(err)
	}
	persistFail, err := extractAWKFunction(string(source), "persist_fail")
	if err != nil {
		t.Fatal(err)
	}

	// Keep the original scheduler function intact. Stub only storage effects so
	// the test observes when the shipped AWK retries and performs its immediate
	// post-attach flush, with PERSIST_SEC deliberately set to one hour.
	program := `
function persist_attach1(i, t) { attach_calls++; p_att[i] = 1; return 1 }
function persist_flush_one(i, t) { immediate_flushes++ }
function persist_flush(t) { periodic_flushes++ }
` + persistFail + "\n" + persistTick + `
BEGIN {
  NP = 1; PERSIST_SEC = 3600; p_last = 0; wall_ok = 0
  p_att[1] = 0; p_next[1] = 0
  persist_tick(31)
  printf "%d:%d:%d\n", attach_calls, immediate_flushes, periodic_flushes
  p_att[1] = 0; p_next[1] = 61
  persist_tick(60)
  printf "%d:%d:%d\n", attach_calls, immediate_flushes, periodic_flushes
  persist_tick(61)
  printf "%d:%d:%d\n", attach_calls, immediate_flushes, periodic_flushes
  persist_fail(1, 61, "mount", 30)
  printf "%s:%d\n", p_st[1], p_next[1] - 61
  persist_fail(1, 61, "fs", 300)
  printf "%s:%d\n", p_st[1], p_next[1] - 61
}`
	awkPath := filepath.Join(t.TempDir(), "persistence-retry.awk")
	if err := os.WriteFile(awkPath, []byte(program), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original persistence scheduler under BusyBox-AWK: %v\n%s", err, output)
	}
	want := "1:1:0\n1:1:0\n2:2:0\nwait:30\nerr:300\n"
	if string(output) != want {
		t.Fatalf("original persistence scheduler output=%q, want %q", output, want)
	}
}

func TestPersistenceInitialAttachFailureRetryMatchesShippedBusyBoxAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	attach, err := extractAWKFunction(string(source), "persist_attach1")
	if err != nil {
		t.Fatal(err)
	}
	fail, err := extractAWKFunction(string(source), "persist_fail")
	if err != nil {
		t.Fatal(err)
	}
	tick, err := extractAWKFunction(string(source), "persist_tick")
	if err != nil {
		t.Fatal(err)
	}

	// Model the first daemon tick: the target directory check succeeds, but
	// reading its archive fails. The shipped attach path must schedule the
	// filesystem retry for 300 seconds, even before the first normal flush.
	program := `
function mount_is_exact(path) { return 1 }
function pname(i, T) { return "archive" }
function shq(s) { return s }
function sh_t(op, a, b, c) { return (op == "read" ? 1 : 0) }
` + fail + "\n" + attach + "\n" + tick + `
BEGIN {
  NP = 1; PERSIST_SEC = 3600; p_last = 100; wall_ok = 0; OUT = "/dev/null"
  pmt[1] = ""; ptd[1] = "/storage"; pten[1, 1] = 1
  p_att[1] = 0; p_next[1] = 0
  persist_tick(100)
  printf "%s:%d\n", p_st[1], p_next[1] - 100
}`
	awkPath := filepath.Join(t.TempDir(), "persistence-initial-attach.awk")
	if err := os.WriteFile(awkPath, []byte(program), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original initial persistence attach under BusyBox-AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "err:300\n"; got != want {
		t.Fatalf("original initial attach retry=%q, want %q", got, want)
	}

	// Exercise the real Go startup path with an existing writable target whose
	// archive operand is a directory. The directory check succeeds; archive
	// reading fails as a filesystem error, exactly like the AWK check/read split.
	storageRoot := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", storageRoot)
	targetDir := filepath.Join(storageRoot, "disk")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(targetDir, historyArchiveName(0)), 0700); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{
		OutputDir:      t.TempDir(),
		PersistSec:     time.Hour,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{true, false, false}}},
	})
	a.initPersistenceAt(base)
	if len(a.historyStore.targets) != 1 {
		t.Fatalf("initialized persistence targets=%d, want 1", len(a.historyStore.targets))
	}
	got := a.historyStore.targets[0]
	wantNext := base.Add(300 * time.Second)
	if got.state != "err" || !got.nextTry.Equal(wantNext) {
		t.Fatalf("Go initial attach state=%q retry=%v; want err and %v", got.state, got.nextTry, wantNext)
	}
}

func TestFinalPersistenceFlushAttachRulesMatchShippedBusyBoxAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	histFinal, err := extractAWKFunction(string(source), "hist_final")
	if err != nil {
		t.Fatal(err)
	}
	program := `
function wall_refresh(t) { wall_ok = 0 }
function hist_close(T, duration) { }
function persist_attach1(i, t) { attach_calls[i]++; return 0 }
function persist_flush(t) { flush_calls++ }
` + histFinal + `
BEGIN {
  NP = 2; wall_ok = 0
  p_att[1] = 0; p_why[1] = "mount"
  p_att[2] = 0; p_why[2] = "fs"
  hist_final(100)
  printf "%d:%d:%d\n", attach_calls[1], attach_calls[2], flush_calls
}`
	awkPath := filepath.Join(t.TempDir(), "persistence-final.awk")
	if err := os.WriteFile(awkPath, []byte(program), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original final persistence flush under BusyBox-AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "1:0:1\n"; got != want {
		t.Fatalf("original final attach decisions=%q, want %q", got, want)
	}

	// The Go final flush must immediately retry a mount-waiting target despite
	// its 30-second deadline, while it must not retry a filesystem-failed
	// target even when its ordinary 60/300-second deadline has expired.
	storageRoot := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", storageRoot)
	base := time.Unix(1_800_000_000, 0)
	mountTarget := testHistoryTargetState(HistoryTarget{Dir: filepath.Join(storageRoot, "mount-disk"), Tiers: [3]bool{true}})
	mountTarget.mount = filepath.Join(storageRoot, "not-mounted")
	mountTarget.nextTry = base.Add(90 * time.Second)
	fsTarget := testHistoryTargetState(HistoryTarget{Dir: filepath.Join(storageRoot, "fs-disk"), Tiers: [3]bool{true}})
	fsTarget.state = "err"
	fsTarget.nextTry = base.Add(-time.Second)
	s := &historyStore{cfg: Config{PersistSec: time.Hour}, targets: []*historyTargetState{mountTarget, fsTarget}, lastRun: base}
	a := &Aggregator{cfg: s.cfg, historyStore: s, finalFlush: true}
	a.FlushPersistence(base, true)
	if mountTarget.state != "wait" || !mountTarget.nextTry.Equal(base.Add(30*time.Second)) {
		t.Fatalf("final flush did not make immediate mount retry: state=%q nextTry=%v", mountTarget.state, mountTarget.nextTry)
	}
	if fsTarget.state != "err" || !fsTarget.nextTry.Equal(base.Add(-time.Second)) {
		t.Fatalf("final flush retried filesystem-failed target: state=%q nextTry=%v", fsTarget.state, fsTarget.nextTry)
	}
}

func TestPersistencePartialTierFailureRecountsAllPendingLikeShippedAWK(t *testing.T) {
	referenceAWK(t)
	referenceRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(referenceRoot, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	flush, err := extractAWKFunction(string(source), "persist_flush_one")
	if err != nil {
		t.Fatal(err)
	}
	count, err := extractAWKFunction(string(source), "persist_count")
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	outDir := filepath.Join(root, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	awkProgram := `
function shq(s) { return sprintf("%c%s%c", 34, s, 34) }
function sh_t(op, a, b, c) { return (b ~ /history-1h.jsonl$/) ? 1 : 0 }
function pname(i, T) { return ptd[i] "/history-" tname[T] ".jsonl" }
function hist_t(line) { return line + 0 }
function wall_ep(t) { return t }
function glog_msg(message) { }
` + flush + "\n" + count + `
BEGIN {
  NP = 1; OUT = out_dir; ptd[1] = "/storage"
  p_att[1] = 1; pmt[1] = ""; p_st[1] = "ok"
  pten[1,1] = 1; pten[1,2] = 1; pten[1,3] = 1
  tname[1] = "5m"; tname[2] = "1h"; tname[3] = "1d"
  hn[1] = 1; hj[1,1] = "100"
  hn[2] = 1; hj[2,1] = "200"
  hn[3] = 1; hj[3,1] = "300"
  hkeep[1] = 100; hkeep[2] = 100; hkeep[3] = 100
  wall_ok = 1; l2_auto = 0; final_flush = 0; pend_dirty = 1
  persist_flush_one(1, 100)
  persist_count()
  printf "%d:%d:%s:%s:%d\n", ((1,1,100) in psv), ppend[1], p_st[1], p_why[1], p_next[1]
}`
	awkProgram = strings.ReplaceAll(awkProgram, "out_dir", fmt.Sprintf("%q", outDir))
	awkPath := filepath.Join(root, "partial-tier-flush.awk")
	if err := os.WriteFile(awkPath, []byte(awkProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := referenceAWKCommand(t, "-f", awkPath).CombinedOutput()
	if err != nil {
		t.Fatalf("run shipped partial multi-tier flush under BusyBox-AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "1:2:err:fs:160\n"; got != want {
		t.Fatalf("shipped partial flush status=%q, want %q", got, want)
	}

	// The Go target starts attached. Its first tier can be appended, the second
	// tier fails because the archive path becomes a directory, and the third
	// tier is never visited. persist_count() in AWK nevertheless counts every
	// unsaved bucket, including the unvisited third tier.
	storageRoot := filepath.Join(root, "storage")
	if err := os.Mkdir(storageRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_PERSIST_ROOTS", storageRoot)
	base := time.Unix(1_800_000_000, 0)
	rows := []string{
		`{"t":1799999700,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
		`{"t":1799996400,"dt":3600,"in":3,"out":4,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
		`{"t":1799913600,"dt":86400,"in":5,"out":6,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
	}
	for i, row := range rows {
		if !validHistoryRowShape([]byte(row)) {
			t.Fatalf("invalid history fixture for tier %d: %s", i, row)
		}
		path := filepath.Join(outDir, historyFileName(i))
		if err := os.WriteFile(path, []byte("["+row+"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	targetDir := filepath.Join(storageRoot, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(targetDir, historyArchiveName(1)), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir:      outDir,
		PersistSec:     time.Hour,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{true, true, true}}},
	}
	a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
	target := a.historyStore.targets[0]
	target.mount = ""
	target.attached = true
	target.state = "ok"
	a.FlushPersistence(base, true)
	if target.attached || target.state != "err" || !target.nextTry.Equal(base.Add(60*time.Second)) {
		t.Fatalf("Go partial flush state attached=%v state=%q retry=%v; want detached/err and 60s retry", target.attached, target.state, target.nextTry)
	}
	if got, want := a.persistenceStatus().Targets[0].Pending, 2; got != want {
		t.Fatalf("Go pending count after partial multi-tier failure=%d, want %d (AWK persist_count counts unvisited tiers too)", got, want)
	}
}
