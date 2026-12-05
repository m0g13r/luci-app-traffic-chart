package traffic

import (
	"testing"
	"time"
)

func TestGo393SCTPReassemblyAllowsBeginFragmentToArriveLate(t *testing.T) {
	b, m, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_300_000, 0)

	// The end and middle chunks are observed before the B chunk. Neither may
	// classify the flow while the start of the user message is still unknown.
	first := go391Send(r, now, 31, sctpDataFlagEnd, 102, e)
	go391Send(r, now.Add(time.Millisecond), 31, 0, 101, m)
	if go365DiameterRecorded(r, first) {
		t.Fatal("pre-B fragments were classified before the B fragment arrived")
	}
	if len(r.sctpMessages) != 1 {
		t.Fatalf("pre-B holding state count=%d, want 1", len(r.sctpMessages))
	}

	go391Send(r, now.Add(2*time.Millisecond), 31, sctpDataFlagBegin, 100, b)
	if !go365DiameterRecorded(r, first) {
		t.Fatal("late B fragment did not release and reassemble the held M/E fragments")
	}
	if len(r.sctpMessages) != 0 {
		t.Fatalf("completed late-B message left state: %d", len(r.sctpMessages))
	}
}

func TestGo393SCTPPreBeginHoldingAreaIsBounded(t *testing.T) {
	t.Run("TSN span", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_300_100, 0)
		_, _, e := go391Fragments()
		go391Send(r, now, 32, sctpDataFlagEnd, 200, e)
		go391Send(r, now.Add(time.Millisecond), 32, 0, 200+nativeDPIMaxSCTPPendingFragments+1, e)
		if len(r.sctpMessages) != 0 {
			t.Fatalf("out-of-window pre-B fragment retained state: %d", len(r.sctpMessages))
		}
	})

	t.Run("bytes", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_300_200, 0)
		large := make([]byte, nativeDPIMaxSCTPBytes-8)
		go391Send(r, now, 33, 0, 300, large)
		go391Send(r, now.Add(time.Millisecond), 33, sctpDataFlagEnd, 301, large)
		if len(r.sctpMessages) != 0 {
			t.Fatalf("over-limit pre-B fragments retained state: %d", len(r.sctpMessages))
		}
	})
}
