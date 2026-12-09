package traffic

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func goneSweepTestFlow(index int) Flow {
	src := netip.MustParseAddr(fmt.Sprintf("192.168.1.%d", index+2))
	dst := netip.MustParseAddr("203.0.113.9")
	port := uint16(40000 + index)
	return Flow{
		Protocol: "tcp", State: "ESTABLISHED",
		Src: src, Dst: dst, SrcPort: port, DstPort: 443,
		ReplySrc: dst, ReplyDst: src, ReplySPort: 443, ReplyDPort: port,
	}
}

func goneSweepTestFlows(count int) []Flow {
	flows := make([]Flow, count)
	for i := range flows {
		flows[i] = goneSweepTestFlow(i)
	}
	return flows
}

func TestGoneSweepRequiresBothAWKGenerationAndElapsedThresholds(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		GoneGraceIntervals: 1, GoneGraceSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	flow := goneSweepTestFlow(0)
	key := flow.Key()
	t0 := time.Unix(1_800_000_000, 0)
	a.Poll([]Flow{flow}, t0) // gen[key] = 1

	// Each missing poll is separated by far more than GONE_GRACE. The AWK
	// source still retains the baseline until n-gen[key] is strictly > 3.
	for missing := 1; missing <= 3; missing++ {
		a.Poll(nil, t0.Add(time.Duration(missing)*10*time.Second))
		if _, exists := a.previous[key]; !exists {
			t.Fatalf("flow baseline was removed after only %d missing polls; AWK requires n-gen[key] > 3", missing)
		}
	}
	a.Poll(nil, t0.Add(40*time.Second))
	if _, exists := a.previous[key]; exists {
		t.Fatal("flow baseline survived the fourth missing poll after GONE_GRACE elapsed")
	}
}

func TestGoneSweepGenerationIncludesFailedOuterPolls(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		GoneGraceIntervals: 1, GoneGraceSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	flow := goneSweepTestFlow(0)
	key := flow.Key()
	t0 := time.Unix(1_800_000_050, 0)
	a.Poll([]Flow{flow}, t0) // outer generation 1

	for failed := 1; failed <= 3; failed++ {
		a.PollIncomplete(nil, false, t0.Add(time.Duration(failed)*10*time.Second))
		if _, exists := a.previous[key]; !exists {
			t.Fatalf("failed parse pass %d changed the conntrack baseline", failed)
		}
	}
	if got := a.previous[key].LastSeenPoll; got != 1 {
		t.Fatalf("failed reads refreshed gen[key] to %d; AWK returns before touching gen[]", got)
	}

	// The next successful empty parse runs GONE_SWEEP at outer generation 5.
	// Failed reads advanced n but did not touch gen[key], so n-gen[key] > 3.
	a.Poll(nil, t0.Add(40*time.Second))
	if _, exists := a.previous[key]; exists {
		t.Fatal("flow baseline survived GONE_SWEEP after three failed reads plus the next successful parse")
	}
}

func TestGoneSweepProtectsBaselinesAfterShortConntrackRead(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		GoneGraceIntervals: 2, GoneGraceSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	all := goneSweepTestFlows(60)
	missingKey := all[0].Key()
	t0 := time.Unix(1_800_000_100, 0)
	a.Poll(all, t0)
	a.Poll(all, t0.Add(time.Second))

	// Leave one flow out for four completed generations. The ordinary flow
	// count stays above half of the previous table so this is not classified as
	// a short read before the intentionally truncated sample below.
	withoutFirst := append([]Flow(nil), all[1:]...)
	for i := 2; i <= 4; i++ {
		a.Poll(withoutFirst, t0.Add(time.Duration(i)*time.Second))
	}
	if _, exists := a.previous[missingKey]; !exists {
		t.Fatal("flow was removed before the short-read protection scenario")
	}

	// 20 rows is less than half of the prior 59-row pass. AWK breaks out of
	// the entire generation cleanup loop for this one parse_pass().
	a.Poll(withoutFirst[:20], t0.Add(5*time.Second))
	if _, exists := a.previous[missingKey]; !exists {
		t.Fatal("short conntrack pass removed an old flow baseline; AWK preserves all gen[] entries")
	}

	// A subsequent non-short pass is allowed to forget the absent flow because
	// both AWK thresholds are now met.
	a.Poll(withoutFirst, t0.Add(6*time.Second))
	if _, exists := a.previous[missingKey]; exists {
		t.Fatal("old flow baseline survived the next complete pass after the short-read guard cleared")
	}
}
