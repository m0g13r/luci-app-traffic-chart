package traffic

import (
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"
)

// oldestHostVictimsBatchReference is the pre-optimization implementation
// (full candidate sort), kept to prove the top-k selection is identical.
func oldestHostVictimsBatchReference(a *Aggregator, count int) []string {
	var candidates []hostGCCandidate
	walk := 0
	a.hostAWKOrder.Range(func(key string) bool {
		if key != otherHostKey {
			if last := a.hostLastSeenPoll[key]; last < a.pollSequence+1 {
				candidates = append(candidates, hostGCCandidate{key, last, walk})
			}
		}
		walk++
		return true
	})
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].last != candidates[j].last {
			return candidates[i].last < candidates[j].last
		}
		return candidates[i].walk < candidates[j].walk
	})
	if count > len(candidates) {
		count = len(candidates)
	}
	out := make([]string, count)
	for i := range out {
		out[i] = candidates[i].key
	}
	return out
}

func TestOldestHostVictimsBatchMatchesFullSort(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 3000; iter++ {
		a := &Aggregator{hostLastSeenPoll: map[string]uint64{}, hostAWKOrder: newBusyBoxAWKArray()}
		a.pollSequence = uint64(rng.Intn(50))
		n := rng.Intn(400)
		spread := uint64(1 + rng.Intn(60))
		for i := 0; i < n; i++ {
			key := fmt.Sprintf("host-%d.example", rng.Intn(1000000))
			if rng.Intn(25) == 0 {
				key = otherHostKey
			}
			a.hostAWKOrder.Insert(key)
			if rng.Intn(10) != 0 {
				a.hostLastSeenPoll[key] = uint64(rng.Intn(int(spread))) + uint64(rng.Intn(3))*a.pollSequence/2
			}
		}
		count := rng.Intn(45) - 2
		got, ok := a.oldestHostVictimsBatch(count)
		if count <= 0 {
			if !ok || len(got) != 0 {
				t.Fatalf("iter %d: count=%d got=%v ok=%v", iter, count, got, ok)
			}
			continue
		}
		if !ok {
			continue
		}
		want := oldestHostVictimsBatchReference(a, count)
		if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual([]string(got), want)) {
			t.Fatalf("iter %d (n=%d count=%d): victims differ\n got  %v\n want %v", iter, n, count, got, want)
		}
	}
}

func TestScanHostGCMatchesSeparatePasses(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for iter := 0; iter < 4000; iter++ {
		a := &Aggregator{hostLastSeenPoll: map[string]uint64{}, hostAWKOrder: newBusyBoxAWKArray()}
		a.pollSequence = uint64(rng.Intn(100))
		for i, n := 0, rng.Intn(500); i < n; i++ {
			key := fmt.Sprintf("h%d", rng.Intn(100000))
			if rng.Intn(40) == 0 {
				key = otherHostKey
			}
			a.hostAWKOrder.Insert(key)
			if rng.Intn(8) != 0 {
				if rng.Intn(4) == 0 {
					a.hostLastSeenPoll[key] = uint64(rng.Intn(130))
				} else {
					a.hostLastSeenPoll[key] = a.pollSequence - uint64(rng.Intn(int(a.pollSequence)/4+1))
				}
			}
		}
		thr := uint64(rng.Intn(60))
		if rng.Intn(2) == 0 {
			thr = 1 << 40
		}
		count := 1 + rng.Intn(45)
		wantIdle := false
		for _, key := range a.hostAWKOrder.Keys() {
			last := a.hostLastSeenPoll[key]
			if key == otherHostKey || a.pollSequence < last || a.pollSequence-last < thr {
				continue
			}
			wantIdle = true
			break
		}
		allowed := a.hostGCBatchAllowed()
		anyIdle, got, have := a.scanHostGC(thr, count)
		if anyIdle != wantIdle {
			t.Fatalf("iter %d: anyIdle=%v want %v", iter, anyIdle, wantIdle)
		}
		if anyIdle {
			if have {
				t.Fatalf("iter %d: victims returned although a key is idle", iter)
			}
			continue
		}
		if have != allowed {
			t.Fatalf("iter %d: have=%v but batch allowed=%v", iter, have, allowed)
		}
		if have {
			want := oldestHostVictimsBatchReference(a, count)
			if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual([]string(got), want)) {
				t.Fatalf("iter %d: victims differ\n got  %v\n want %v", iter, got, want)
			}
		}
	}
}
