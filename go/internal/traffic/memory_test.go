package traffic

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadRSSKB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status")
	if err := os.WriteFile(path, []byte("Name:\ttest\nVmPeak:\t30000 kB\nVmRSS:\t12345 kB\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, ok := readRSSKB(path)
	if !ok || got != 12345 {
		t.Fatalf("readRSSKB = (%d, %t), want (12345, true)", got, ok)
	}
}

func TestMemoryGuardSettlesBaselineAndEnforcesLimit(t *testing.T) {
	start := time.Unix(1000, 0)
	g := NewMemoryGuard(true, 8, start)
	g.SampleEvery = 30 * time.Second
	g.Age = 30 * time.Second
	if restart, rss, base := g.shouldRestartWithRSS(20*1024, true, start.Add(30*time.Second)); restart || rss != 20*1024 || base != 0 {
		t.Fatalf("initial sample = (%t,%d,%d)", restart, rss, base)
	}
	g.Age = 60 * time.Second
	baseline := uint64(20*1024 + 512)
	if restart, rss, base := g.shouldRestartWithRSS(baseline, true, start.Add(60*time.Second)); restart || rss != baseline || base != baseline {
		t.Fatalf("settled baseline = (%t,%d,%d)", restart, rss, base)
	}
	if restart, rss, base := g.shouldRestartWithRSS(baseline+8*1024+1, true, start.Add(90*time.Second)); !restart || rss != baseline+8*1024+1 || base != baseline {
		t.Fatalf("over-limit sample = (%t,%d,%d)", restart, rss, base)
	}
}

func TestMemoryGuardSamplingIntervalAndDisabled(t *testing.T) {
	start := time.Unix(2000, 0)
	g := NewMemoryGuard(true, 16, start)
	g.LastSample = start
	if restart, rss, _ := g.ShouldRestart(os.Getpid(), start.Add(10*time.Second)); restart || rss != 0 {
		t.Fatalf("sample before interval should be skipped: (%t,%d)", restart, rss)
	}
	disabled := NewMemoryGuard(false, 16, start)
	if restart, rss, _ := disabled.ShouldRestart(os.Getpid(), start.Add(time.Hour)); restart || rss != 0 {
		t.Fatalf("disabled guard sampled: (%t,%d)", restart, rss)
	}
}
