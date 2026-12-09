package traffic

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

// The ring-backed host snapshots must behave exactly like one map per sample
// that is copied from a.hosts and folded into (other) host by host.
func TestHostRateRingMatchesPerSampleMaps(t *testing.T) {
	for seed := int64(0); seed < 60; seed++ {
		rng := rand.New(rand.NewSource(seed))
		a := &Aggregator{hosts: map[string]*HostRow{}, rateK: 4 + rng.Intn(12), rateWinEffective: 5 * time.Second}
		a.cfg.RateWin = 5 * time.Second
		var model []map[string]rateCounters // models rateSnapshots[1:] hosts
		now := time.Unix(1_800_000_000, 0)
		for step := 0; step < 400; step++ {
			// traffic
			for i := 0; i < rng.Intn(6); i++ {
				k := fmt.Sprintf("h%d", rng.Intn(40))
				r := a.hosts[k]
				if r == nil {
					r = &HostRow{Name: k}
					a.hosts[k] = r
				}
				r.InBytes += uint64(rng.Intn(5000))
				r.OutBytes += uint64(rng.Intn(5000))
				if rng.Intn(4) == 0 {
					r.proxyRemainders.inBytes = rng.Float64()
				}
			}
			// folds (with the (other) host row, like foldHost)
			if rng.Intn(3) == 0 && len(a.hosts) > 3 {
				var vs []string
				for k := range a.hosts {
					if k != otherHostKey && rng.Intn(5) == 0 {
						vs = append(vs, k)
					}
				}
				for _, v := range vs {
					row := a.hosts[v]
					o := a.hosts[otherHostKey]
					if o == nil {
						o = &HostRow{Name: otherHostKey}
						a.hosts[otherHostKey] = o
					}
					o.InBytes += row.InBytes
					o.OutBytes += row.OutBytes
					delete(a.hosts, v)
					for _, m := range model { // reference fold
						r, ok := m[v]
						if !ok {
							continue
						}
						delete(m, v)
						if r.in == 0 && r.out == 0 {
							continue
						}
						x := m[otherHostKey]
						x.in += r.in
						x.out += r.out
						m[otherHostKey] = x
					}
				}
				a.foldRateSnapshotHosts(vs)
			}
			if rng.Intn(40) == 0 { // ring geometry change mid-run
				a.rateK = 4 + rng.Intn(12)
			}
			if rng.Intn(120) == 0 { // history reset
				a.rateSnapshots, a.rateSequence, model = nil, 0, nil
				a.resetHostRates()
			}
			now = now.Add(time.Second)
			first := len(a.rateSnapshots) == 0
			a.updateEntityRates(now)
			if !first {
				model = append(model, snapshotHosts(a.hosts))
				ringed := 0
				for i := range a.rateSnapshots {
					if a.rateSnapshots[i].apps != nil { // not the zero-baseline sample
						ringed++
					}
				}
				if ringed < len(model) { // updateEntityRates already trimmed the ring
					model = model[len(model)-ringed:]
				}
			}
			// compare every retained ring-backed sample with its reference map
			off := len(a.rateSnapshots) - len(model)
			if off < 0 || off > 1 {
				t.Fatalf("seed %d step %d: snapshots=%d model=%d", seed, step, len(a.rateSnapshots), len(model))
			}
			for i, m := range model {
				got := a.rateSnapshotHostsView(i + off)
				if len(got) != len(m) || (len(m) > 0 && !reflect.DeepEqual(got, m)) {
					t.Fatalf("seed %d step %d sample %d differ:\n got  %v\n want %v", seed, step, i, got, m)
				}
			}
		}
	}
}

// Map-backed samples (fixtures, partial runtime state) keep the old fold.
func TestHostRateFoldHandlesMapBackedSnapshots(t *testing.T) {
	a := &Aggregator{hosts: map[string]*HostRow{}, rateK: 6}
	a.rateSnapshots = []rateSnapshot{
		{hosts: map[string]rateCounters{"a": {in: 5, out: 7}, "z": {}}},
		{hosts: map[string]rateCounters{"a": {in: 1}, otherHostKey: {in: 9, inRemainder: 0.5}}},
		{},
	}
	a.foldRateSnapshotHosts([]string{"a", "z", "missing"})
	want0 := map[string]rateCounters{otherHostKey: {in: 5, out: 7}}
	want1 := map[string]rateCounters{otherHostKey: {in: 10, inRemainder: 0.5}}
	if !reflect.DeepEqual(a.rateSnapshots[0].hosts, want0) || !reflect.DeepEqual(a.rateSnapshots[1].hosts, want1) || a.rateSnapshots[2].hosts != nil {
		t.Fatalf("map-backed fold wrong: %v %v %v", a.rateSnapshots[0].hosts, a.rateSnapshots[1].hosts, a.rateSnapshots[2].hosts)
	}
}
