package traffic

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPersistenceSavedTimestampHonorsWallClockGateLikeShippedAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	flush, err := extractAWKFunction(string(source), "persist_flush_one")
	if err != nil {
		t.Fatal(err)
	}
	awkPath := filepath.Join(t.TempDir(), "persist-saved-wall.awk")
	program := `
function shq(s) { return s }
function glog_msg(message) { }
function wall_ep(t) { return int(t + wall_off + 0.5) }
` + flush + `
BEGIN {
  NP = 1; OUT = out_dir; PERSIST_SEC = 3600
  ptd[1] = "/mnt/archive"; pmt[1] = ""
  p_att[1] = 1; p_st[1] = "ok"; pten[1,1] = 1
  wall_ok = wall_gate; l2_auto = 0; final_flush = 0
  hn[1] = 0; hkeep[1] = 100
  local_t = (uptime_start + uptime_end) / 2
  persist_flush_one(1, local_t)
  printf "%.0f\n", p_saved[1]
}`
	if err := os.WriteFile(awkPath, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}

	base := time.Unix(1_800_000_000, 0)
	const startUptimeCS int64 = 12_340                   // 123.40 seconds, as read from /proc/uptime
	const endUptimeCS int64 = 12_341                     // 123.41 seconds after parse_pass()
	const tickUptimeHalfCS = startUptimeCS + endUptimeCS // 123.405 seconds
	const shellStartUptime = "123.4"
	const shellEndUptime = "123.41"
	const shellWallOffset = "1799999878.095"
	const wallOffsetNS int64 = 1_799_999_878_095_000_000
	for _, wallOK := range []bool{false, true} {
		name := "blocked-wall-clock"
		gate := "0"
		wantSaved := int64(0)
		if wallOK {
			name = "valid-wall-clock-cached-epoch"
			gate = "1"
			// AWK computes int(123.405 + 1799999878.095 + 0.5),
			// preserving the 5ms midpoint rather than either endpoint.
			wantSaved = 1_800_000_002
		}
		t.Run(name, func(t *testing.T) {
			outDir := t.TempDir()
			cmd := referenceAWKCommand(t, "-v", "out_dir="+outDir, "-v", "wall_gate="+gate,
				"-v", "uptime_start="+shellStartUptime, "-v", "uptime_end="+shellEndUptime,
				"-v", "wall_off="+shellWallOffset, "-f", awkPath)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run shipped persist_flush_one(): %v\n%s", err, output)
			}
			fields := strings.Fields(string(output))
			if len(fields) != 1 {
				t.Fatalf("unexpected BusyBox-AWK saved output %q", output)
			}
			awkSaved, err := strconv.ParseInt(fields[0], 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox-AWK saved value %q: %v", fields[0], err)
			}
			if awkSaved != wantSaved {
				t.Fatalf("fixture expected AWK saved=%d, got %d", wantSaved, awkSaved)
			}

			cfg := Config{
				OutputDir:      t.TempDir(),
				PersistSec:     time.Hour,
				PersistTargets: []HistoryTarget{{Dir: filepath.Join(t.TempDir(), "archive"), Tiers: [3]bool{true}}},
			}
			a := NewAggregator(cfg)
			a.historyWall = historyWallClock{initialized: true, wallOK: wallOK, offsetNS: wallOffsetNS}
			a.historyStore = newHistoryStore(cfg)
			target := a.historyStore.targets[0]
			target.attached = true
			target.state = "ok"
			a.FlushPersistenceAtPollMidpoint(base, tickUptimeHalfCS, true)
			if target.saved != awkSaved {
				t.Fatalf("Go saved timestamp=%d, BusyBox-AWK=%d (wall_ok=%v)", target.saved, awkSaved, wallOK)
			}
		})
	}
}
