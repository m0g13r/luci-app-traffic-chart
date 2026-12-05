package traffic

import (
	"fmt"
	"testing"
	"time"
)

func TestDailyHistoryBucketsRetainMoreCandidatesForYearRanking(t *testing.T) {
	started := time.Unix(1_800_000_000, 0)
	h := newHistoryAccumulator(started)
	for i := 0; i < 80; i++ {
		key := fmt.Sprintf("entry-%03d", i)
		bytes := uint64(1000 - i)
		h.apps[key] = &Counts{InBytes: bytes}
		h.devices[key] = &DeviceRow{Name: key, Counts: Counts{InBytes: bytes}}
		h.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: bytes}}
	}
	now := started.Add(24 * time.Hour)

	// Hourly history keeps the legacy top-K because the 7d/30d views use
	// hourly buckets and already have one independent candidate set per hour.
	hour := h.bucketOrderedForTier(now, false, awkKeyOrders{}, 1)
	if len(hour.A) != historyAppTopK+1 || len(hour.D) != historyDeviceTopK+1 || len(hour.H) != historyHostTopK+1 {
		t.Fatalf("hourly bucket changed legacy candidate limits: apps=%d devices=%d hosts=%d", len(hour.A), len(hour.D), len(hour.H))
	}

	// Daily history feeds the Year view. Keep a wider candidate set so apps,
	// devices and destinations that are not in the top few of every single day
	// can still compete after the UI sums the last 365 daily buckets.
	day := h.bucketOrderedForTier(now, false, awkKeyOrders{}, 2)
	if len(day.A) != historyDayAppTopK+1 || len(day.D) != historyDayDeviceTopK+1 || len(day.H) != historyDayHostTopK+1 {
		t.Fatalf("daily bucket did not retain the wider candidate limits: apps=%d devices=%d hosts=%d", len(day.A), len(day.D), len(day.H))
	}
	if _, ok := day.A["entry-079"]; ok {
		t.Fatal("smallest daily app unexpectedly escaped the folded remainder")
	}
	if _, ok := day.A["entry-000"]; !ok {
		t.Fatal("largest daily app missing from the stored candidate set")
	}
}
