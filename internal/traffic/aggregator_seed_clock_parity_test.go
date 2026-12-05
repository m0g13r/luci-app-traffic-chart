package traffic

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Wall-clock dependent behaviour (APP_HOLD, GONE_GRACE) under a controlled
// clock. The shipped trafficchart-agg runs from a copy whose /proc/uptime reads
// are redirected to a test file (runShippedAggSequenceFull); the Go aggregator
// is polled with the same instants. Flows are partly unlabelled (held until
// APP_HOLD expires) and partly missing for a few polls (state kept until
// GONE_GRACE expires, then re-adopted).

// genSeedSnapshotsGaps removes random runs of polls from random flows.
func genSeedSnapshotsGaps(seed int64, polls int) []string {
	snaps := genSeedSnapshots(seed, polls)
	rng := rand.New(rand.NewSource(seed * 104729))
	type gap struct{ from, to int }
	gaps := map[string]gap{}
	for _, snap := range snaps {
		for _, line := range strings.Split(snap, "\n") {
			m := seedTupleRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			key := strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, "|")
			if _, ok := gaps[key]; ok {
				continue
			}
			if rng.Intn(3) == 0 {
				from := 1 + rng.Intn(polls-3)
				gaps[key] = gap{from, from + 1 + rng.Intn(6)}
			} else {
				gaps[key] = gap{-1, -1}
			}
		}
	}
	out := make([]string, len(snaps))
	for p, snap := range snaps {
		var b strings.Builder
		for _, line := range strings.Split(snap, "\n") {
			if m := seedTupleRE.FindStringSubmatch(line); m != nil {
				key := strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, "|")
				if g := gaps[key]; p >= g.from && p < g.to {
					continue
				}
			}
			if line != "" {
				b.WriteString(line)
				b.WriteByte('\n')
			}
		}
		out[p] = b.String()
	}
	return out
}

// halfLabelled keeps every second apps.map row so the other flows have to wait
// for APP_HOLD.
func halfLabelled(appsMap string) string {
	var b strings.Builder
	for i, line := range strings.Split(strings.TrimRight(appsMap, "\n"), "\n") {
		if i%2 == 0 && line != "" {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func TestAggregatorSeedHoldAndGoneGraceMatchShippedTrafficchartAggUnderControlledClock(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	variants := []struct {
		name        string
		hold, grace string
		seeds       []int64
	}{
		{"default", "", "", sweepSeeds([]int64{71, 72, 73})},
		{"hold1", "1", "", []int64{71}},
		{"hold5", "5", "", []int64{71}},
		{"grace1", "", "1", []int64{71}},
		{"grace2", "", "2", []int64{71}},
		{"fractional", "2.5", "2.5", []int64{71}},
		{"negativehold", "-2", "3", []int64{71}},
	}
	const polls = 10
	for _, v := range variants {
		for _, seed := range v.seeds {
			v, seed := v, seed
			t.Run(fmt.Sprintf("%s_seed%d", v.name, seed), func(t *testing.T) {
				snapshots := genSeedSnapshotsGaps(seed, polls)
				dir := t.TempDir()
				appsMap := filepath.Join(dir, "apps.map")
				if err := os.WriteFile(appsMap, []byte(halfLabelled(seedAppsMap(snapshots))), 0o600); err != nil {
					t.Fatal(err)
				}
				var env []string
				if v.hold != "" {
					env = append(env, "APP_HOLD="+v.hold)
					t.Setenv("APP_HOLD", v.hold)
				}
				if v.grace != "" {
					env = append(env, "GONE_GRACE="+v.grace)
					t.Setenv("GONE_GRACE", v.grace)
				}
				clock := func(poll int) string { return fmt.Sprintf("%d.00 100.00", 5000+poll) }
				want := runShippedAggSequenceFull(t, bb, origDir, snapshots, seedHostsOut, dir, false, shippedRunOptions{Clock: clock}, env...)
				compareGoWithShipped(t, snapshots, want, appsMap, "")
			})
		}
	}
}
