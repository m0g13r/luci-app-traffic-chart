package traffic

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Labels that arrive (or change, or disappear) while flows are held. The map
// content changes between polls like trafficchart-apps does it: apps.map is
// replaced first, then apps.map.ver is bumped. Both aggregators run on the same
// controlled clock; the shipped one only re-reads the map when the version
// changed, and flows without a label wait APP_HOLD unless the map is empty.

type lateLabelPlan struct {
	maps []string // apps.map content before poll i
	vers []string // apps.map.ver content before poll i
}

func genLateLabelPlan(snapshots []string, seed int64, polls int, startEmpty bool) lateLabelPlan {
	rng := rand.New(rand.NewSource(seed * 15485863))
	apps := []string{"YouTube", "Netflix", "Zoom", "Spotify", "Steam", "WhatsApp", "Dropbox"}
	generics := []string{"HTTP/S", "SSL/TLS", "QUIC"}
	seen := map[string]bool{}
	var keys []string
	for _, snap := range snapshots {
		for _, line := range strings.Split(snap, "\n") {
			if m := seedTupleRE.FindStringSubmatch(line); m != nil {
				key := strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, "|")
				if !seen[key] {
					seen[key] = true
					keys = append(keys, key)
				}
			}
		}
	}
	sort.Strings(keys)

	type row struct{ app, host string }
	// per key: label before each poll (nil = no row)
	labels := make(map[string][]*row, len(keys))
	first := 0
	if startEmpty {
		first = 1
	}
	at := func(lo int) int { return lo + rng.Intn(polls-lo-1) }
	for _, key := range keys {
		seq := make([]*row, polls)
		app := apps[rng.Intn(len(apps))]
		other := apps[(rng.Intn(len(apps)-1)+1+indexOf(apps, app))%len(apps)]
		host := ""
		fill := func(from, to int, r *row) {
			for p := from; p < to && p < polls; p++ {
				seq[p] = r
			}
		}
		switch rng.Intn(10) {
		case 0, 1, 2: // specific label arrives late
			fill(at(first), polls, &row{app, ""})
		case 3: // present from the start
			fill(first, polls, &row{app, ""})
		case 4: // generic first, refined later
			l1 := at(first)
			l2 := l1 + 1 + rng.Intn(3)
			fill(l1, l2, &row{generics[rng.Intn(len(generics))], ""})
			fill(l2, polls, &row{app, ""})
		case 5: // DPI update: one specific app replaced by another
			l1 := at(first)
			fill(l1, l1+1+rng.Intn(3), &row{app, ""})
			fill(l1+1+rng.Intn(3), polls, &row{other, ""})
		case 6: // never labelled
		case 7: // label with a host
			host = fmt.Sprintf("cdn%d.example.com", rng.Intn(4))
			fill(at(first), polls, &row{app, host})
		case 8: // generic only
			fill(at(first), polls, &row{generics[rng.Intn(len(generics))], ""})
		case 9: // label disappears again
			l1 := at(first)
			fill(l1, l1+1+rng.Intn(3), &row{app, ""})
		}
		labels[key] = seq
	}
	var plan lateLabelPlan
	prev, ver := "", 0
	for p := 0; p < polls; p++ {
		var b strings.Builder
		for _, key := range keys {
			if r := labels[key][p]; r != nil {
				fmt.Fprintf(&b, "%s\t%s\t%s\tflow\n", key, r.app, r.host)
			}
		}
		content := b.String()
		if content != prev || p == 0 {
			ver++
		}
		prev = content
		plan.maps = append(plan.maps, content)
		plan.vers = append(plan.vers, strconv.Itoa(ver)+"\n")
	}
	return plan
}

func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return 0
}

// apply publishes poll p's map like trafficchart-apps: map first, then version.
func (lp lateLabelPlan) apply(t *testing.T, dir string, p int) {
	t.Helper()
	write := func(name, content string) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path+".new", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	write("apps.map", lp.maps[p])
	write("apps.map.ver", lp.vers[p])
}

func TestAggregatorSeedLateLabelsMatchShippedTrafficchartAggUnderControlledClock(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	variants := []struct {
		name       string
		hold       string
		startEmpty bool
		seeds      []int64
	}{
		{"default", "", false, sweepSeeds([]int64{81, 82, 83})},
		{"hold5", "5", false, []int64{81}},
		{"hold1", "1", false, []int64{81}},
		{"startempty", "", true, []int64{81, 82}},
	}
	const polls = 10
	for _, v := range variants {
		for _, seed := range v.seeds {
			v, seed := v, seed
			t.Run(fmt.Sprintf("%s_seed%d", v.name, seed), func(t *testing.T) {
				snapshots := genSeedSnapshotsGaps(seed, polls)
				plan := genLateLabelPlan(snapshots, seed, polls, v.startEmpty)
				dir := t.TempDir()
				var env []string
				if v.hold != "" {
					env = append(env, "APP_HOLD="+v.hold)
					t.Setenv("APP_HOLD", v.hold)
				}
				clock := func(poll int) string { return fmt.Sprintf("%d.00 100.00", 5000+poll) }
				want := runShippedAggSequenceFull(t, bb, origDir, snapshots, seedHostsOut, dir, false,
					shippedRunOptions{Clock: clock, Prepare: func(p int) { plan.apply(t, dir, p) }}, env...)
				compareGoWithShippedHooks(t, snapshots, want, filepath.Join(dir, "apps.map"), "", nil,
					func(p int) { plan.apply(t, dir, p) })
			})
		}
	}
}
