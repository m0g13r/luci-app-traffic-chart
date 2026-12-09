package traffic

import (
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"testing"
)

// sortTopFlowsSelect must leave exactly the state sortTopFlowsFull leaves, for
// every input (it may decline by returning false, then the full path runs).
func TestSortTopFlowsSelectMatchesFullSort(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	declined, used := 0, 0
	for iter := 0; iter < 20000; iter++ {
		n := rng.Intn(120)
		if rng.Intn(10) == 0 {
			n = rng.Intn(3000)
		}
		levels := 1 + rng.Intn(40) // few distinct scores => many ties
		mk := func() *Aggregator {
			a := &Aggregator{}
			if rng.Intn(5) != 0 {
				a.flowAWKOrder = newBusyBoxAWKArray()
			}
			return a
		}
		a, b := mk(), mk()
		b.flowAWKOrder = nil
		if a.flowAWKOrder != nil {
			b.flowAWKOrder = newBusyBoxAWKArray()
		}
		idPool := 1 + rng.Intn(n+5)
		for i := 0; i < n; i++ {
			in := float64(rng.Intn(levels)) * 100
			out := float64(rng.Intn(3)) * 50
			switch rng.Intn(400) {
			case 0:
				in = math.NaN()
			case 1:
				in, out = math.Inf(1), math.Inf(-1)
			case 2:
				in = math.Inf(1)
			case 3:
				in, out = math.Copysign(0, -1), 0
			}
			row := FlowRow{Host: fmt.Sprint("h", i), InBPS: in, OutBPS: out, Bytes: uint64(i)}
			id := fmt.Sprintf("id%d", rng.Intn(idPool))
			key := fmt.Sprintf("k%d", i)
			if rng.Intn(60) == 0 {
				id = "" // flow without id
			}
			for _, x := range []*Aggregator{a, b} {
				x.flows = append(x.flows, row)
				x.flowKeys = append(x.flowKeys, key)
				x.flowIDs = append(x.flowIDs, id)
			}
			if a.flowAWKOrder != nil && rng.Intn(30) != 0 { // sometimes missing from the walk
				a.flowAWKOrder.Insert(id)
				b.flowAWKOrder.Insert(id)
			}
		}
		if rng.Intn(8) == 0 && len(a.flowKeys) > 3 { // short key/id slices
			cut := rng.Intn(len(a.flowKeys))
			a.flowKeys, b.flowKeys = a.flowKeys[:cut], b.flowKeys[:cut]
			a.flowIDs, b.flowIDs = a.flowIDs[:cut], b.flowIDs[:cut]
		}
		if len(a.flows) <= 1 {
			continue
		}
		if a.sortTopFlowsSelect() {
			used++
		} else {
			declined++
			a.sortTopFlowsFull()
		}
		b.sortTopFlowsFull()
		if fmt.Sprintf("%#v", a.flows) != fmt.Sprintf("%#v", b.flows) || !reflect.DeepEqual(a.flowKeys, b.flowKeys) || !reflect.DeepEqual(a.flowIDs, b.flowIDs) {
			t.Fatalf("iter %d (n=%d): results differ\n got  %v\n want %v", iter, n, a.flows, b.flows)
		}
	}
	t.Logf("select path used %d times, declined %d times", used, declined)
	if used < 1000 {
		t.Fatalf("select path barely exercised: %d", used)
	}
}
