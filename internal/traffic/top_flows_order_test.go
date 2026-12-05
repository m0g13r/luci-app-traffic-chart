package traffic

import (
	"fmt"
	"strings"
	"testing"
)

func TestSortTopFlowsPreservesAWKStrictTieOrder(t *testing.T) {
	a := &Aggregator{}
	for i := 0; i < 30; i++ {
		a.flows = append(a.flows, FlowRow{
			Dev: string(rune('A' + i)), InBPS: 10, OutBPS: 5,
		})
		a.flowKeys = append(a.flowKeys, "key-"+string(rune('A'+i)))
		a.flowIDs = append(a.flowIDs, "id-"+string(rune('A'+i)))
	}
	a.sortTopFlows()
	if len(a.flows) != 25 || len(a.flowKeys) != 25 || len(a.flowIDs) != 25 {
		t.Fatalf("top flow lengths = %d/%d/%d, want 25/25/25", len(a.flows), len(a.flowKeys), len(a.flowIDs))
	}
	for i := range a.flows {
		want := string(rune('A' + i))
		if a.flows[i].Dev != want || a.flowKeys[i] != "key-"+want || a.flowIDs[i] != "id-"+want {
			t.Fatalf("tie order/alignment at %d: flow=%#v key=%q id=%q, want %q", i, a.flows[i], a.flowKeys[i], a.flowIDs[i], want)
		}
	}
}

func TestSortTopFlowsRanksHigherSmoothedRateBeforeTies(t *testing.T) {
	a := &Aggregator{
		flows: []FlowRow{
			{Dev: "tie-a", InBPS: 4, OutBPS: 6},
			{Dev: "higher", InBPS: 8, OutBPS: 7},
			{Dev: "tie-b", InBPS: 5, OutBPS: 5},
		},
		flowKeys: []string{"a", "h", "b"},
		flowIDs:  []string{"1", "2", "3"},
	}
	a.sortTopFlows()
	want := []string{"higher", "tie-a", "tie-b"}
	for i, name := range want {
		if a.flows[i].Dev != name {
			t.Fatalf("flow[%d]=%q, want %q", i, a.flows[i].Dev, name)
		}
	}
	if a.flowKeys[0] != "h" || a.flowIDs[0] != "2" || a.flowKeys[1] != "a" || a.flowIDs[1] != "1" || a.flowKeys[2] != "b" || a.flowIDs[2] != "3" {
		t.Fatalf("flow metadata lost alignment: keys=%v ids=%v", a.flowKeys, a.flowIDs)
	}
}

func TestSortTopFlowsUsesBusyBoxFactHashWalkForTies(t *testing.T) {
	keys := []string{"tcp|192.0.2.1|198.51.100.1|dport=443|zone=0", "udp|192.0.2.2|198.51.100.2|dport=53|zone=0", "tcp|192.0.2.3|198.51.100.3|dport=80|zone=0"}
	order := newBusyBoxAWKArray()
	for _, key := range keys {
		order.Insert(key)
	}
	walk := order.Keys()
	if len(walk) != len(keys) {
		t.Fatalf("hash walk = %v", walk)
	}
	a := &Aggregator{flowAWKOrder: order}
	// Deliberately reverse conntrack order: tie order must come from fact's
	// persistent BusyBox hash walk, not the current input slice.
	for i := len(keys) - 1; i >= 0; i-- {
		a.flows = append(a.flows, FlowRow{Dev: keys[i], InBPS: 20})
		a.flowKeys = append(a.flowKeys, "device")
		a.flowIDs = append(a.flowIDs, keys[i])
	}
	a.sortTopFlows()
	for i, key := range walk {
		if a.flowIDs[i] != key {
			t.Fatalf("tie order[%d]=%q, want AWK hash walk %q (walk=%v)", i, a.flowIDs[i], key, walk)
		}
	}
}

func TestSyncTopFlowFactDeletesBelowAWKRateFloor(t *testing.T) {
	a := &Aggregator{}
	a.syncTopFlowFact("flow", 64)
	if a.flowAWKOrder == nil || !a.flowAWKOrder.Contains("flow") {
		t.Fatal("active flow missing from fact order")
	}
	a.syncTopFlowFact("flow", 31.99)
	if a.flowAWKOrder.Contains("flow") {
		t.Fatal("sub-32 B/s flow retained in fact order")
	}
}

func TestTopFlowsSelectionMatchesBusyBoxAWKAcrossMutationAndTies(t *testing.T) {
	// Keep this seed fixed: a failure is directly reproducible and the AWK
	// program below executes the original top-25 insertion algorithm.
	const keyCount = 180
	order := newBusyBoxAWKArray()
	scores := make(map[string]int, keyCount)
	var source strings.Builder
	source.WriteString("BEGIN {\n")
	for i := 0; i < keyCount; i++ {
		key := fmt.Sprintf("tcp|192.0.2.%d|198.51.100.%d|dport=%d|zone=0", i%250+1, (i*7)%250+1, 1000+i)
		score := (i*13 + i/7) % 19 // deliberately produce many ties
		scores[key] = score
		order.Insert(key)
		fmt.Fprintf(&source, "fact[%q]=1; fei[%q]=%d; feo[%q]=0\n", key, key, score, key)
	}
	// Exercise deletion and re-insertion after the table has grown. This
	// changes chain order without changing the logical score distribution.
	for _, index := range []int{2, 19, 47, 83, 111, 159} {
		key := fmt.Sprintf("tcp|192.0.2.%d|198.51.100.%d|dport=%d|zone=0", index%250+1, (index*7)%250+1, 1000+index)
		order.Delete(key)
		fmt.Fprintf(&source, "delete fact[%q]; delete fei[%q]; delete feo[%q]\n", key, key, key)
		order.Insert(key)
		scores[key] = (scores[key] + 5) % 19
		fmt.Fprintf(&source, "fact[%q]=1; fei[%q]=%d; feo[%q]=0\n", key, key, scores[key], key)
	}
	// Add deterministic new keys after the mutations.
	for i := 0; i < 37; i++ {
		key := fmt.Sprintf("udp|203.0.113.%d|192.0.2.%d|dport=%d|zone=0", i+1, i+2, 5000+i)
		score := (i*11 + 3) % 19
		scores[key] = score
		order.Insert(key)
		fmt.Fprintf(&source, "fact[%q]=1; fei[%q]=%d; feo[%q]=0\n", key, key, score, key)
	}
	// The original's strict `>` insertion preserves for-in order for ties;
	// candidates tied with the 25th score do not displace it.
	source.WriteString(`
nt=0
for (k in fact) {
  sc=fei[k]+feo[k]
  if (nt<25 || sc>tsc[nt]) {
    if (nt<25) nt++
    i=nt
    while (i>1 && tsc[i-1]<sc) { tsc[i]=tsc[i-1]; tky[i]=tky[i-1]; i-- }
    tsc[i]=sc; tky[i]=k
  }
}
for (i=1; i<=nt; i++) print tky[i]
}
`)
	want := runBusyBoxAWK(t, source.String())

	// Exercise the production sorter using exactly the same persistent fact
	// order and scores; IDs carry the original conntrack key through sorting.
	a := &Aggregator{flowAWKOrder: order}
	for key, score := range scores {
		a.flows = append(a.flows, FlowRow{Dev: key, InBPS: float64(score)})
		a.flowKeys = append(a.flowKeys, "device")
		a.flowIDs = append(a.flowIDs, key)
	}
	a.sortTopFlows()
	got := append([]string(nil), a.flowIDs...)

	if len(got) != len(want) {
		t.Fatalf("top-25 size Go=%d BusyBox awk=%d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("top-25 row %d differs: Go=%q BusyBox awk=%q", i, got[i], want[i])
		}
	}
}
