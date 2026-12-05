package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testCal = "L2CAL 1 3 1 18 18 18\n"

func newPersistAggregator(t *testing.T, tiers [3]bool) (*Aggregator, string, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	target := filepath.Join(root, "disk")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cfg := Config{
		OutputDir:      out,
		PersistSec:     time.Hour,
		L2Overhead:     "auto",
		PersistTargets: []HistoryTarget{{Dir: target, Tiers: tiers}},
	}
	return NewAggregator(cfg), target, out
}

func TestCalibrationIsRestoredFromPersistenceTarget(t *testing.T) {
	// Pre-create the target file, then start with an empty runtime directory.
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	target := filepath.Join(root, "disk")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "l2.cal"), []byte(testCal), 0600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, PersistSec: time.Hour,
		L2Overhead:     "auto",
		PersistTargets: []HistoryTarget{{Dir: target, Tiers: [3]bool{true, true, true}}}})
	if a.linkAccount.hasCalibration() {
		t.Fatal("fresh aggregator unexpectedly has calibration")
	}
	a.InitPersistence()
	if !a.linkAccount.hasCalibration() || len(a.linkAccount.l2Samples) != 3 {
		t.Fatalf("calibration not restored: %v", a.linkAccount.l2Samples)
	}
	got, err := os.ReadFile(filepath.Join(out, "l2.cal"))
	if err != nil || !strings.HasPrefix(string(got), "L2CAL 1 3 ") {
		t.Fatalf("restored calibration not saved locally: %q err=%v", got, err)
	}
}

func TestLocalCalibrationIsNotOverwrittenByTarget(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	target := filepath.Join(root, "disk")
	_ = os.Mkdir(target, 0700)
	_ = os.WriteFile(filepath.Join(target, "l2.cal"), []byte("L2CAL 1 2 1 26 26\n"), 0600)
	out := t.TempDir()
	_ = os.WriteFile(filepath.Join(out, "l2.cal"), []byte(testCal), 0600)
	a := NewAggregator(Config{OutputDir: out, PersistSec: time.Hour,
		L2Overhead:     "auto",
		PersistTargets: []HistoryTarget{{Dir: target, Tiers: [3]bool{true, true, true}}}})
	a.InitPersistence()
	if len(a.linkAccount.l2Samples) != 3 {
		t.Fatalf("local calibration was replaced: %v", a.linkAccount.l2Samples)
	}
}

func TestCalibrationMirroredToFastTierTarget(t *testing.T) {
	a, target, out := newPersistAggregator(t, [3]bool{true, false, false})
	_ = os.WriteFile(filepath.Join(out, "l2.cal"), []byte(testCal), 0600)
	a.linkAccount.l2Samples = []float64{18, 18, 18}
	a.InitPersistence()
	a.FlushPersistence(time.Now(), true)
	got, err := os.ReadFile(filepath.Join(target, "l2.cal"))
	if err != nil || string(got) != testCal {
		t.Fatalf("calibration not mirrored: %q err=%v", got, err)
	}
}

func TestDailyOnlyTargetGetsCalibrationOnlyOnFinalFlush(t *testing.T) {
	a, target, out := newPersistAggregator(t, [3]bool{false, false, true})
	_ = os.WriteFile(filepath.Join(out, "l2.cal"), []byte(testCal), 0600)
	a.linkAccount.l2Samples = []float64{18, 18, 18}
	a.InitPersistence()
	a.FlushPersistence(time.Now(), true) // nothing written for the daily tier
	if _, err := os.Stat(filepath.Join(target, "l2.cal")); !os.IsNotExist(err) {
		t.Fatalf("daily-only target was written on an ordinary flush: %v", err)
	}
	a.finalFlush = true
	a.FlushPersistence(time.Now(), true)
	got, err := os.ReadFile(filepath.Join(target, "l2.cal"))
	if err != nil || string(got) != testCal {
		t.Fatalf("final flush did not write calibration: %q err=%v", got, err)
	}
}

func TestFixedL2OverheadNeverMirrors(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	target := filepath.Join(root, "disk")
	_ = os.Mkdir(target, 0700)
	out := t.TempDir()
	_ = os.WriteFile(filepath.Join(out, "l2.cal"), []byte(testCal), 0600)
	a := NewAggregator(Config{OutputDir: out, PersistSec: time.Hour,
		L2Overhead:     "18",
		PersistTargets: []HistoryTarget{{Dir: target, Tiers: [3]bool{true, true, true}}}})
	a.InitPersistence()
	a.FlushPersistence(time.Now(), true)
	if _, err := os.Stat(filepath.Join(target, "l2.cal")); !os.IsNotExist(err) {
		t.Fatalf("fixed overhead must not mirror calibration: %v", err)
	}
}

func TestMissingLocalCalibrationMirrorFailsLikeShippedBusyBoxAWK(t *testing.T) {
	referenceAWK(t)
	referenceRoot := filepath.Join("..", "..", "..", "traffic-chart_original")
	reference, err := os.ReadFile(filepath.Join(referenceRoot, "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	flush, err := extractAWKFunction(string(reference), "persist_flush_one")
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	awkProgram := `
function shq(s) { return sprintf("%c%s%c", 34, s, 34) }
function sh_t(op, a, b, c) {
  # The source file is deliberately absent; trafficchart-persist-exec rejects
  # replace before publishing anything.
  if (op == "replace") return 1
  return 0
}
function pname(i, T) { return ptd[i] "/history-" tname[T] ".jsonl" }
function hist_t(line) { return 100 }
function wall_ep(t) { return t }
function glog_msg(message) { }
` + flush + `
BEGIN {
  NP = 1; OUT = "/tmp/out"; ptd[1] = "/tmp/target"; pmt[1] = ""
  p_att[1] = 1; p_st[1] = "ok"
  pten[1,1] = 0; pten[1,2] = 0; pten[1,3] = 1
  tname[1] = "5m"; tname[2] = "1h"; tname[3] = "1d"
  l2_auto = 1; cal_n = 1; final_flush = 1
  persist_flush_one(1, 100)
  printf "%d:%s:%s:%d\n", p_att[1], p_st[1], p_why[1], p_next[1]
}`
	awkProgram = strings.ReplaceAll(awkProgram, `OUT = "/tmp/out"`, `OUT = "`+root+`"`)
	awkPath := filepath.Join(root, "persist-missing-calibration.awk")
	if err := os.WriteFile(awkPath, []byte(awkProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := referenceAWKCommand(t, "-f", awkPath).CombinedOutput()
	if err != nil {
		t.Fatalf("run shipped calibration flush under reference AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "0:err:fs:160\n"; got != want {
		t.Fatalf("shipped calibration flush state=%q, want %q", got, want)
	}

	// Exercise the real Go transition. The in-memory L2 sample count is
	// non-zero, but OUT/l2.cal is missing, so native replace must fail exactly
	// as trafficchart-persist-exec does for the shell implementation.
	persistRoot := filepath.Join(root, "storage")
	if err := os.Mkdir(persistRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_PERSIST_ROOTS", persistRoot)
	targetDir := filepath.Join(persistRoot, "disk")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(root, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir:      outDir,
		L2Overhead:     "auto",
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{false, false, true}}},
	}
	a := NewAggregator(cfg)
	a.historyStore = newHistoryStore(cfg)
	a.linkAccount.l2Samples = []float64{18}
	a.finalFlush = true
	target := a.historyStore.targets[0]
	target.attached = true
	target.state = "ok"
	base := time.Unix(100, 0)
	a.FlushPersistence(base, true)
	if target.attached || target.state != "err" || !target.nextTry.Equal(base.Add(60*time.Second)) {
		t.Fatalf("Go missing-calibration state attached=%v state=%q nextTry=%v; want detached/err and %v", target.attached, target.state, target.nextTry, base.Add(60*time.Second))
	}
}
