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

func TestPersistenceAttachFutureRowsAreGatedByWallOKLikeShippedAWK(t *testing.T) {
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

	base := int64(1_800_000_000)
	for _, tc := range []struct {
		name        string
		wallOK      bool
		stamp       int64
		wantMerged  bool
		wantFuture  bool
		wantFutureT int64
	}{
		{name: "wallclock blocked", wallOK: false, stamp: base + 1_000, wantMerged: true},
		{name: "wallclock valid at inclusive plus-five boundary", wallOK: true, stamp: base + 5, wantMerged: true},
		{name: "wallclock valid beyond plus-five boundary", wallOK: true, stamp: base + 6, wantFuture: true, wantFutureT: base + 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := fmt.Sprintf(`{"t":%d,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`, tc.stamp)
			if !validHistoryRowShape([]byte(row)) {
				t.Fatalf("fixture row is not a valid persisted history record: %s", row)
			}
			root := t.TempDir()
			targetDir := filepath.Join(root, "target")
			outDir := filepath.Join(root, "out")
			if err := os.Mkdir(targetDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(outDir, 0o700); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(targetDir, historyArchiveName(0))
			if err := os.WriteFile(archive, []byte(row+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			// Run the actual shipped persist_attach1()/persist_fail() functions
			// under the reference AWK. Only mount, storage I/O and persist_merge
			// are stubbed; row validation/timestamp/future classification remains
			// the original implementation.
			awkProgram := `
function shq(s) { return sprintf("%c%s%c", 34, s, 34) }
function sh_t(op, a, b, c) {
  if (op == "check") return 0
  if (op == "read") return system("cp " shq(a) " " shq(b))
  return 0
}
function pname(i, T) { return ptd[i] "/history-" tname[T] ".jsonl" }
function hist_valid(line) { return 1 }
function hist_t(line, s) { s = line; sub(/^\{"t":/, "", s); sub(/,.*/, "", s); return s + 0 }
function wall_ep(t) { return wall_base + t }
function mount_is_exact(path) { return 1 }
function persist_merge(i, T) { merged[T] = pn2[T]; merged_row[T] = prl[T,1] }
function glog_msg(message) {}
` + fail + "\n" + attach + `
BEGIN {
  NP = 1; wall_ok = wall_ok_arg; l2_auto = 0
  OUT = out_dir; ptd[1] = target_dir; pmt[1] = ""
  wall_base = wall_base_arg
  tname[1] = "5m"; tname[2] = "1h"; tname[3] = "1d"
  pten[1,1] = 1; pten[1,2] = 0; pten[1,3] = 0
  persist_attach1(1, 0)
  printf "%d:%d:%s:%d:%d:%d:%s\n", p_att[1], merged[1], p_st[1], pfuture[1,1], pfuture_max[1,1], pn2[1], merged_row[1]
}`
			awkProgram = strings.ReplaceAll(awkProgram, "out_dir", fmt.Sprintf("%q", outDir))
			awkProgram = strings.ReplaceAll(awkProgram, "target_dir", fmt.Sprintf("%q", targetDir))
			awkProgram = strings.ReplaceAll(awkProgram, "wall_ok_arg", map[bool]string{true: "1", false: "0"}[tc.wallOK])
			awkProgram = strings.ReplaceAll(awkProgram, "wall_base_arg", fmt.Sprint(base))
			awkPath := filepath.Join(root, "persist-attach-wall.awk")
			if err := os.WriteFile(awkPath, []byte(awkProgram), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := referenceAWKCommand(t, "-f", awkPath)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run shipped persistence attach under reference AWK: %v\n%s", err, output)
			}
			wantAWK := fmt.Sprintf("1:%d:ok:%d:%d:%d:%s\n", boolInt(tc.wantMerged), boolInt(tc.wantFuture), tc.wantFutureT, boolInt(tc.wantMerged), map[bool]string{true: row, false: ""}[tc.wantMerged])
			if got := string(output); got != wantAWK {
				t.Fatalf("shipped persist_attach1 result=%q, want %q", got, wantAWK)
			}

			t.Setenv("TC_PERSIST_ROOTS", root)
			cfg := Config{
				OutputDir:      outDir,
				PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{true, false, false}}},
			}
			a := &Aggregator{cfg: cfg, historyStore: newHistoryStore(cfg)}
			a.historyWall = historyWallClock{
				initialized: tc.wallOK,
				wallOK:      tc.wallOK,
				offsetNS:    base * int64(time.Second),
			}
			if err := a.EnsureHistoryFiles(); err != nil {
				t.Fatalf("prepare Go runtime history: %v", err)
			}
			goTarget := a.historyStore.targets[0]
			goTarget.mount = ""
			if err := a.attachHistoryTargetWithWall(goTarget, time.Unix(base, 0), cfg.PersistTimeout, tc.wallOK, base); err != nil {
				t.Fatalf("Go attach failed: %v", err)
			}
			if goTarget.attached != true || goTarget.state != "ok" {
				t.Fatalf("Go attach state attached=%v state=%q", goTarget.attached, goTarget.state)
			}
			if goTarget.future[0] != tc.wantFuture || goTarget.futureMax[0] != tc.wantFutureT {
				t.Fatalf("Go future metadata future=%v max=%d, want %v/%d", goTarget.future[0], goTarget.futureMax[0], tc.wantFuture, tc.wantFutureT)
			}

			runtimePath := filepath.Join(outDir, historyFileName(0))
			runtimeBytes, err := os.ReadFile(runtimePath)
			if err != nil {
				t.Fatal(err)
			}
			var runtimeRows []json.RawMessage
			if err := json.Unmarshal(runtimeBytes, &runtimeRows); err != nil {
				t.Fatalf("decode Go runtime history mirror: %v", err)
			}
			if len(runtimeRows) != boolInt(tc.wantMerged) {
				t.Fatalf("Go restored %d rows, want %d; content=%s", len(runtimeRows), boolInt(tc.wantMerged), runtimeBytes)
			}
			if tc.wantMerged && string(runtimeRows[0]) != row {
				t.Fatalf("Go restored row=%s, want %s", runtimeRows[0], row)
			}
		})
	}
}
