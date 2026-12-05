package traffic

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPersistenceAttachReadsAllEnabledArchivesBeforeMerging(t *testing.T) {
	referenceAWK(t)
	referenceRoot := filepath.Join("..", "..", "..", "traffic-chart_original")
	reference, err := os.ReadFile(filepath.Join(referenceRoot, "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	attach, err := extractAWKFunction(string(reference), "persist_attach1")
	if err != nil {
		t.Fatal(err)
	}
	fail, err := extractAWKFunction(string(reference), "persist_fail")
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(root, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	row := fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, base.Unix()-300)
	if !validHistoryRowShape([]byte(row)) {
		t.Fatalf("fixture row is not a valid persisted history record: %s", row)
	}
	firstArchive := filepath.Join(targetDir, "history-5m.jsonl")
	secondArchive := filepath.Join(targetDir, "history-1h.jsonl")
	if err := os.WriteFile(firstArchive, []byte(row+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The second enabled tier is deliberately not a regular file. The first
	// tier can be read, but attachment must fail before either tier is merged.
	if err := os.Mkdir(secondArchive, 0o700); err != nil {
		t.Fatal(err)
	}

	// Execute the actual shipped persist_attach1()/persist_fail() functions
	// under the reference AWK, stubbing only the fixed persistence helper and
	// the merge side effect so we can count whether any tier was committed.
	awkProgram := `
function shq(s) { return sprintf("%c%s%c", 34, s, 34) }
function sh_t(op, a, b, c) {
  if (op == "check") return 0
  if (a == fail_path) return 1
  return system("cp " shq(a) " " shq(b))
}
function pname(i, T) { return ptd[i] "/history-" tname[T] ".jsonl" }
function hist_valid(line) { return 1 }
function hist_t(line) { return 0 }
function mount_is_exact(path) { return 1 }
function persist_merge(i, T) { merge_calls++ }
` + fail + "\n" + attach + `
BEGIN {
  NP = 1; wall_ok = 0; l2_auto = 0
  OUT = out_dir; ptd[1] = target_dir; pmt[1] = ""
  fail_path = second_archive
  tname[1] = "5m"; tname[2] = "1h"; tname[3] = "1d"
  pten[1,1] = 1; pten[1,2] = 1; pten[1,3] = 0
  persist_attach1(1, 100)
  printf "%d:%d:%s:%s:%d\n", merge_calls, p_att[1], p_st[1], p_why[1], p_next[1]
}`
	awkPath := filepath.Join(root, "persist-attach.awk")
	awkProgram = strings.ReplaceAll(awkProgram, "out_dir", fmt.Sprintf("%q", outDir))
	awkProgram = strings.ReplaceAll(awkProgram, "target_dir", fmt.Sprintf("%q", targetDir))
	awkProgram = strings.ReplaceAll(awkProgram, "second_archive", fmt.Sprintf("%q", secondArchive))
	if err := os.WriteFile(awkPath, []byte(awkProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run shipped persistence attach under reference AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "0:0:err:fs:400\n"; got != want {
		t.Fatalf("shipped attach result=%q, want %q", got, want)
	}

	// Run the production Go attach path against the same archive layout.
	t.Setenv("TC_PERSIST_ROOTS", root)
	cfg := Config{
		OutputDir:      outDir,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{true, true, false}}},
	}
	a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatalf("prepare Go runtime history: %v", err)
	}
	goTarget := a.historyStore.targets[0]
	goTarget.mount = "" // The shell fixture has no separately configured mount.
	attachErr := a.attachHistoryTarget(goTarget, base)
	if attachErr == nil {
		t.Fatal("Go attach unexpectedly succeeded with a directory as the 1h archive")
	}
	if goTarget.attached || goTarget.state != "err" || !goTarget.nextTry.Equal(base.Add(300*time.Second)) {
		t.Fatalf("Go attach status attached=%v state=%q nextTry=%v; want detached/err and %v", goTarget.attached, goTarget.state, goTarget.nextTry, base.Add(300*time.Second))
	}
	gotHistory, err := os.ReadFile(filepath.Join(outDir, historyFileName(0)))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(gotHistory), "[]\n"; got != want {
		t.Fatalf("Go partially restored the first tier before the second-tier read failed: got %q, want unchanged %q", got, want)
	}
}

func TestPersistenceAppendRetainsPhysicalJSONLRowCountLikeShippedAWK(t *testing.T) {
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
	outDir := filepath.Join(root, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	awkProgram := `
function shq(s) { return sprintf("%c%s%c", 34, s, 34) }
function sh_t(op, a, b, c) { last_op = op; return 0 }
function pname(i, T) { return ptd[i] "/history-" tname[T] ".jsonl" }
function hist_t(line) { return line == "old" ? 100 : 200 }
function wall_ep(t) { return t }
` + flush + `
BEGIN {
  NP = 1; OUT = out_dir; ptd[1] = "/tmp/persist-target"
  p_att[1] = 1; pmt[1] = ""
  pten[1,1] = 1; pten[1,2] = 0; pten[1,3] = 0
  tname[1] = "5m"; tname[2] = "1h"; tname[3] = "1d"
  hn[1] = 2; hj[1,1] = "old"; hj[1,2] = "new"
  psv[1,1,100] = 1; hpfile[1,1] = 20; hkeep[1] = 288
  wall_ok = 1; l2_auto = 0; final_flush = 0
  persist_flush_one(1, 1800000000)
  printf "%d:%s:%s:%d\n", hpfile[1,1], p_st[1], last_op, p_saved[1]
}`
	awkProgram = strings.ReplaceAll(awkProgram, "out_dir", fmt.Sprintf("%q", outDir))
	awkPath := filepath.Join(root, "persist-flush.awk")
	if err := os.WriteFile(awkPath, []byte(awkProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run shipped persistence flush under reference AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "21:ok:append:1800000000\n"; got != want {
		t.Fatalf("shipped flush row count=%q, want %q", got, want)
	}

	// A persisted archive may contain several physical lines for one timestamp.
	// AWK keeps that physical line count in hpfile while psv remains a timestamp
	// set. After an append those two counts must still be distinct in Go.
	t.Setenv("TC_PERSIST_ROOTS", root)
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	oldRow := fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, base.Unix()-300)
	newRow := fmt.Sprintf(`{"t":%d,"dt":300,"in":3,"out":4,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, base.Unix())
	if !validHistoryRowShape([]byte(oldRow)) || !validHistoryRowShape([]byte(newRow)) {
		t.Fatal("Go flush fixture contains an invalid history row")
	}
	var archive strings.Builder
	for i := 0; i < 20; i++ {
		archive.WriteString(oldRow)
		archive.WriteByte('\n')
	}
	archivePath := filepath.Join(targetDir, historyArchiveName(0))
	if err := os.WriteFile(archivePath, []byte(archive.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir:      outDir,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{true, false, false}}},
	}
	a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatalf("prepare Go runtime history: %v", err)
	}
	target := a.historyStore.targets[0]
	target.mount = ""
	if err := a.attachHistoryTarget(target, base); err != nil {
		t.Fatalf("attach duplicate-row persistence archive: %v", err)
	}
	if target.rows[0] != 20 || len(target.savedTime[0]) != 1 {
		t.Fatalf("initial archive bookkeeping rows=%d unique timestamps=%d; want 20 physical rows and 1 timestamp", target.rows[0], len(target.savedTime[0]))
	}
	currentPath := filepath.Join(outDir, historyFileName(0))
	if err := os.WriteFile(currentPath, []byte("["+oldRow+","+newRow+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.flushHistoryTarget(target, base); err != nil {
		t.Fatalf("append pending Go history bucket: %v", err)
	}
	if target.rows[0] != 21 {
		t.Fatalf("Go physical JSONL row count after append=%d, want 21 (saved timestamp set has %d entries)", target.rows[0], len(target.savedTime[0]))
	}
	if len(target.savedTime[0]) != 2 {
		t.Fatalf("Go saved timestamp count after append=%d, want 2", len(target.savedTime[0]))
	}
	persisted, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(persisted), "\n"); got != 21 {
		t.Fatalf("target JSONL physical line count=%d, want 21", got)
	}
}

func TestPersistenceSavedTimestampMarkersFollowHistoryTrimLikeShippedAWK(t *testing.T) {
	referenceAWK(t)
	referenceRoot := filepath.Join("..", "..", "..", "traffic-chart_original")
	reference, err := os.ReadFile(filepath.Join(referenceRoot, "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	trim, err := extractAWKFunction(string(reference), "hist_trim")
	if err != nil {
		t.Fatal(err)
	}

	// Exercise hist_trim() as shipped. The first call represents an attach-time
	// persist_merge() whose archive has two rows but the runtime keep limit is 1.
	// The second represents a later history close that trims the prior row.
	awkProgram := `
function hist_t(line) { return line + 0 }
` + trim + `
BEGIN {
  NP = 1; hkeep[1] = 1
  hn[1] = 2; hj[1,1] = 100; hj[1,2] = 200
  psv[1,1,100] = 1; psv[1,1,200] = 1
  hist_trim(1)
  printf "%d:%d:%d\n", hn[1], ((1,1,100) in psv), ((1,1,200) in psv)

  hn[1] = 2; hj[1,1] = 200; hj[1,2] = 300
  psv[1,1,200] = 1
  hist_trim(1)
  printf "%d:%d:%d\n", hn[1], ((1,1,200) in psv), ((1,1,300) in psv)

  # hist_trim deletes the marker for a dropped row even when a duplicate
  # with the same timestamp remains in the retained window.
  hkeep[1] = 2
  hn[1] = 3; hj[1,1] = 200; hj[1,2] = 200; hj[1,3] = 300
  psv[1,1,200] = 1
  hist_trim(1)
  printf "%d:%d:%d\n", hn[1], ((1,1,200) in psv), ((1,1,300) in psv)
}`
	awkPath := filepath.Join(t.TempDir(), "history-trim.awk")
	if err := os.WriteFile(awkPath, []byte(awkProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run shipped hist_trim under BusyBox-AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "1:0:1\n1:0:0\n2:0:0\n"; got != want {
		t.Fatalf("shipped hist_trim marker state=%q, want %q", got, want)
	}

	// Attach two valid persisted rows with a one-row runtime keep window. The
	// archive keeps both physical JSONL rows, but persist_merge()+hist_trim()
	// must leave only the newer timestamp marked as already saved.
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	base := time.Unix(1_800_000_000, 0)
	makeRow := func(stamp int64) string {
		return fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, stamp)
	}
	oldStamp, keptStamp, newStamp := base.Unix()-600, base.Unix()-300, base.Unix()
	archive := makeRow(oldStamp) + "\n" + makeRow(keptStamp) + "\n"
	if err := os.WriteFile(filepath.Join(targetDir, historyArchiveName(0)), []byte(archive), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir:      outDir,
		HistoryKeep:    1,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{true, false, false}}},
	}
	a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatalf("prepare Go runtime history: %v", err)
	}
	target := a.historyStore.targets[0]
	target.mount = ""
	if err := a.attachHistoryTarget(target, base); err != nil {
		t.Fatalf("attach Go history target: %v", err)
	}
	if target.rows[0] != 2 {
		t.Fatalf("physical target rows=%d, want 2 (trim must not rewrite the archive)", target.rows[0])
	}
	if len(target.savedTime[0]) != 1 || !target.savedTime[0][keptStamp] || target.savedTime[0][oldStamp] {
		t.Fatalf("attach saved markers=%v, want only retained timestamp %d", target.savedTime[0], keptStamp)
	}

	// Append one new valid bucket. Trimming the previous runtime row must also
	// delete its psv marker, just as hist_trim() does during hist_close().
	bucket := HistoryBucket{
		T: newStamp, DT: 300, In: 3, Out: 4,
		A: map[string][]any{}, D: map[string][]any{}, H: map[string][]any{},
	}
	encoded, err := json.Marshal(bucket)
	if err != nil {
		t.Fatal(err)
	}
	if !validHistoryRowShape(encoded) {
		t.Fatalf("new history bucket is not a valid row: %s", encoded)
	}
	dropped, err := appendHistoryArrayWithTrim(filepath.Join(outDir, historyFileName(0)), bucket, 1)
	if err != nil {
		t.Fatalf("append and trim runtime history: %v", err)
	}
	if len(dropped) != 1 || dropped[0] != keptStamp {
		t.Fatalf("runtime trim dropped timestamps=%v, want [%d]", dropped, keptStamp)
	}
	a.forgetTrimmedPersistenceTimestamps(0, dropped)
	if len(target.savedTime[0]) != 0 {
		t.Fatalf("saved markers after runtime trim=%v, want empty", target.savedTime[0])
	}
	if target.rows[0] != 2 {
		t.Fatalf("physical target row count changed after runtime trim: got %d, want 2", target.rows[0])
	}
	live, err := readHistoryArray(filepath.Join(outDir, historyFileName(0)), base)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || historyTimestamp(live[0]) != newStamp {
		t.Fatalf("runtime rows after trim=%v, want only timestamp %d", live, newStamp)
	}

	// Preserve an AWK edge case: psv is keyed by timestamp, not row position.
	// If the first of two duplicate-timestamp rows is trimmed, hist_trim deletes
	// the marker even though the second duplicate remains in the runtime mirror.
	target.savedTime[0][newStamp] = true
	currentPath := filepath.Join(outDir, historyFileName(0))
	duplicateRow := makeRow(newStamp)
	if err := os.WriteFile(currentPath, []byte("["+duplicateRow+","+duplicateRow+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	duplicateBucket := bucket
	duplicateBucket.T = newStamp + 300
	dropped, err = appendHistoryArrayWithTrim(currentPath, duplicateBucket, 2)
	if err != nil {
		t.Fatalf("append duplicate-timestamp history: %v", err)
	}
	if len(dropped) != 1 || dropped[0] != newStamp {
		t.Fatalf("duplicate trim dropped timestamps=%v, want [%d]", dropped, newStamp)
	}
	a.forgetTrimmedPersistenceTimestamps(0, dropped)
	if target.savedTime[0][newStamp] {
		t.Fatal("trimmed duplicate timestamp marker survived although hist_trim() deletes it")
	}
	live, err = readHistoryArray(currentPath, base.Add(600*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 2 || historyTimestamp(live[0]) != newStamp || historyTimestamp(live[1]) != newStamp+300 {
		t.Fatalf("duplicate runtime rows after trim=%v, want retained duplicate %d and new row %d", live, newStamp, newStamp+300)
	}
}

func TestPersistenceAttachPreservesPendingConflictCompactionLikeShippedAWK(t *testing.T) {
	referenceAWK(t)
	referenceRoot := filepath.Join("..", "..", "..", "traffic-chart_original")
	reference, err := os.ReadFile(filepath.Join(referenceRoot, "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	attach, err := extractAWKFunction(string(reference), "persist_attach1")
	if err != nil {
		t.Fatal(err)
	}
	fail, err := extractAWKFunction(string(reference), "persist_fail")
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	targetDir := filepath.Join(root, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(targetDir, historyArchiveName(0))
	base := time.Unix(1_800_000_000, 0)
	staleRow := fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, base.Unix()-600)
	currentRow := fmt.Sprintf(`{"t":%d,"dt":300,"in":3,"out":4,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, base.Unix()-300)
	if err := os.WriteFile(archive, []byte(staleRow+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(root, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, historyFileName(0)), []byte("["+currentRow+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The shipped attach path deliberately does not clear pconflict[i,T].
	// A failed previous compaction therefore remains pending across reattach,
	// even when the conflicting timestamp has since fallen out of RAM and the
	// current archive no longer overlaps it. Stub only the merge side effect;
	// keep persist_attach1()/persist_fail() themselves unmodified.
	awkProgram := `
function shq(s) { return sprintf("%c%s%c", 34, s, 34) }
function sh_t(op, a, b, c,   l) {
  if (op == "check") return 0
  if (op == "read") {
    while ((getline l < a) > 0) print l > b
    close(a)
    close(b)
    return 0
  }
  return 0
}
function pname(i, T) { return ptd[i] "/history-" tname[T] ".jsonl" }
function mount_is_exact(path) { return 1 }
function hist_valid(line) { return 1 }
function hist_t(line) { return 0 }
function glog_msg(message) { }
function persist_merge(i, T) { }
` + fail + "\n" + attach + `
BEGIN {
  NP = 1; wall_ok = 0; l2_auto = 0
  OUT = out_dir; ptd[1] = target_dir; pmt[1] = ""
  tname[1] = "5m"; tname[2] = "1h"; tname[3] = "1d"
  pten[1,1] = 1; pten[1,2] = 0; pten[1,3] = 0
  pconflict[1,1] = 1
  persist_attach1(1, 100)
  printf "%d:%d:%s:%d\n", pconflict[1,1], p_att[1], p_st[1], hpfile[1,1]
}`
	awkProgram = strings.ReplaceAll(awkProgram, "out_dir", fmt.Sprintf("%q", outDir))
	awkProgram = strings.ReplaceAll(awkProgram, "target_dir", fmt.Sprintf("%q", targetDir))
	awkPath := filepath.Join(root, "persist-conflict-reattach.awk")
	if err := os.WriteFile(awkPath, []byte(awkProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run shipped persistence attach under reference AWK: %v\n%s", err, output)
	}
	if got, want := string(output), "1:1:ok:1\n"; got != want {
		t.Fatalf("shipped attach conflict state=%q, want %q", got, want)
	}

	// Exercise the real Go attach path against the same empty archive. The
	// pending compaction marker represents a prior conflict whose first rewrite
	// failed; reattaching must not silently discard that pending repair.
	t.Setenv("TC_PERSIST_ROOTS", root)
	cfg := Config{
		OutputDir:      outDir,
		HistoryKeep:    1,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{true, false, false}}},
	}
	a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
	target := a.historyStore.targets[0]
	target.mount = ""
	target.conflict[0] = true
	if err := a.attachHistoryTarget(target, base); err != nil {
		t.Fatalf("reattach Go history target: %v", err)
	}
	if !target.conflict[0] {
		t.Fatal("Go attach discarded pending conflict compaction marker; shipped AWK preserves pconflict across reattach")
	}
	if !target.attached || target.state != "ok" {
		t.Fatalf("Go reattach state attached=%v state=%q, want attached/ok", target.attached, target.state)
	}
	if err := a.flushHistoryTarget(target, base); err != nil {
		t.Fatalf("flush pending conflict compaction: %v", err)
	}
	archiveData, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(archiveData), currentRow+"\n"; got != want {
		t.Fatalf("reattach did not compact away stale conflicting archive row: got %q, want %q", got, want)
	}
	if target.conflict[0] || target.rows[0] != 1 {
		t.Fatalf("post-compaction conflict=%v physical rows=%d, want cleared conflict and one row", target.conflict[0], target.rows[0])
	}
}
