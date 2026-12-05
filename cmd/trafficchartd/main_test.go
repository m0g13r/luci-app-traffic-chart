package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestPollWorkDurationUsesProcUptimeCentiseconds(t *testing.T) {
	start := time.Unix(100, 0)
	got := pollWorkDuration(start, 12345, 12402, start.Add(10*time.Second))
	if got != 570*time.Millisecond {
		t.Fatalf("poll work duration=%s, want 570ms from /proc/uptime", got)
	}
}

func TestPollWorkDurationFallsBackToMonotonicDuration(t *testing.T) {
	start := time.Unix(100, 0)
	got := pollWorkDuration(start, 0, 0, start.Add(725*time.Millisecond))
	if got != 725*time.Millisecond {
		t.Fatalf("poll work fallback=%s, want 725ms", got)
	}
}

func TestPollWorkDurationIgnoresRegressingUptimeSample(t *testing.T) {
	start := time.Unix(100, 0)
	got := pollWorkDuration(start, 12345, 12340, start.Add(500*time.Millisecond))
	if got != 500*time.Millisecond {
		t.Fatalf("poll work regression fallback=%s, want 500ms", got)
	}
}

func TestWaitForPreviousAggregatorWaitsForLegacyOrGoGeneration(t *testing.T) {
	pidFile := t.TempDir() + "/agg.pid"
	if err := os.WriteFile(pidFile, []byte("4242\n"), 0600); err != nil {
		t.Fatal(err)
	}
	checks := 0
	var sleeps []time.Duration
	waitForPreviousAggregator(pidFile, 99, func(pid int) bool {
		if pid != 4242 {
			t.Fatalf("process match pid=%d, want 4242", pid)
		}
		checks++
		return checks <= 2
	}, func(d time.Duration) { sleeps = append(sleeps, d) })
	if checks != 3 || len(sleeps) != 2 {
		t.Fatalf("checks=%d sleeps=%v, want 3 checks and 2 waits", checks, sleeps)
	}
	for i, d := range sleeps {
		if d != time.Second {
			t.Errorf("sleep[%d]=%s, want 1s", i, d)
		}
	}
}

func TestWaitForPreviousAggregatorUsesShellDecimalPIDValidation(t *testing.T) {
	for _, raw := range []string{"", " 4242\n", "4242 \n", "4242\r\n", "+4242\n", "42x\n", "0\n"} {
		t.Run(strconv.Quote(raw), func(t *testing.T) {
			pidFile := t.TempDir() + "/agg.pid"
			if err := os.WriteFile(pidFile, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			called := false
			waitForPreviousAggregator(pidFile, 99, func(int) bool { called = true; return true }, func(time.Duration) {
				t.Fatal("invalid pid must not wait")
			})
			if called {
				t.Fatal("invalid shell pid unexpectedly queried process")
			}
		})
	}
}

func TestWaitForPreviousAggregatorSkipsCurrentPIDAndStopsAfter20Seconds(t *testing.T) {
	pidFile := t.TempDir() + "/agg.pid"
	if err := os.WriteFile(pidFile, []byte("99\n"), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	waitForPreviousAggregator(pidFile, 99, func(int) bool { called = true; return true }, func(time.Duration) {
		t.Fatal("current pid must not wait")
	})
	if called {
		t.Fatal("current pid was checked as previous generation")
	}
	if err := os.WriteFile(pidFile, []byte("4242\n"), 0600); err != nil {
		t.Fatal(err)
	}
	checks, waits := 0, 0
	waitForPreviousAggregator(pidFile, 99, func(int) bool { checks++; return true }, func(time.Duration) { waits++ })
	if checks != 20 || waits != 20 {
		t.Fatalf("checks=%d waits=%d, want 20 each", checks, waits)
	}
}

func TestClearAggregatorGenerationRequestsRemovesOnlyStopAndReset(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"stop.req", "reset.req", "reset.ack", "agg.pid"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	clearAggregatorGenerationRequests(dir)
	for _, name := range []string{"stop.req", "reset.req"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s remains after generation cleanup: %v", name, err)
		}
	}
	for _, name := range []string{"reset.ack", "agg.pid"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("unrelated %s was removed: %v", name, err)
		}
	}
}

func TestAggregatorStopRequestAcceptsEmptyReadableFile(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/stop.req"
	if aggregatorStopRequestExists(path) {
		t.Fatal("missing stop request was detected")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !aggregatorStopRequestExists(path) {
		t.Fatal("zero-byte stop.req must request final flush")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if aggregatorStopRequestExists(path) {
		t.Fatal("a directory is not a readable stop request file")
	}
}

func TestAggregatorCommandLineRecognizesOnlyAggregatorProcesses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cmdline string
		want    bool
	}{
		{name: "legacy shell backend", cmdline: "/bin/ash\x00/usr/libexec/trafficchart-agg\x00", want: true},
		{name: "Go aggregator", cmdline: "/usr/bin/trafficchartd\x00", want: true},
		{name: "Go aggregator with flags", cmdline: "/usr/bin/trafficchartd\x00--once\x00", want: true},
		{name: "apps helper", cmdline: "/usr/bin/trafficchartd\x00apps\x00", want: false},
		{name: "capture helper", cmdline: "/usr/bin/trafficchartd\x00capture\x00", want: false},
		{name: "different executable", cmdline: "/usr/bin/trafficchartd-helper\x00", want: false},
		{name: "empty command", cmdline: "", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAggregatorCommandLine([]byte(tc.cmdline)); got != tc.want {
				t.Fatalf("isAggregatorCommandLine(%q)=%v, want %v", tc.cmdline, got, tc.want)
			}
		})
	}
}

func TestAggregatorPIDOwnershipProtectsNewGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agg.pid")
	if err := os.WriteFile(path, []byte("101\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !aggregatorPIDIsOwned(path, 101) {
		t.Fatal("current pid file was not recognized as owned")
	}
	if aggregatorPIDIsOwned(path, 202) {
		t.Fatal("new generation incorrectly recognized old pid file as owned")
	}
	removeAggregatorPIDFileIfOwned(path, 202)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("old generation removed newer pid file: %v", err)
	}
	removeAggregatorPIDFileIfOwned(path, 101)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("owner did not remove its pid file: %v", err)
	}
}

func TestAggregatorStopRequestHasPriorityOverResetRequest(t *testing.T) {
	dir := t.TempDir()
	stopPath := filepath.Join(dir, "stop.req")
	resetPath := filepath.Join(dir, "reset.req")
	token := strconv.Itoa(os.Getpid()) + ".123.456"
	if err := os.WriteFile(stopPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resetPath, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stop, reset := consumeAggregatorRequests(dir, false)
	if !stop || reset != "" {
		t.Fatalf("requests = stop %v reset %q, want stop before reset", stop, reset)
	}
	if _, err := os.Stat(resetPath); err != nil {
		t.Fatalf("pending reset was consumed while stop was pending: %v", err)
	}
	if _, err := os.Stat(stopPath); err != nil {
		t.Fatalf("stop request should remain until final flush cleanup: %v", err)
	}
	if err := os.Remove(stopPath); err != nil {
		t.Fatal(err)
	}
	stop, reset = consumeAggregatorRequests(dir, false)
	if stop || reset != token {
		t.Fatalf("requests after stop removal = stop %v reset %q, want reset token %q", stop, reset, token)
	}
	if _, err := os.Stat(resetPath); !os.IsNotExist(err) {
		t.Fatalf("claimed reset request was not removed: %v", err)
	}
}

func TestAggregatorSignalHasPriorityOverResetRequest(t *testing.T) {
	dir := t.TempDir()
	resetPath := filepath.Join(dir, "reset.req")
	if err := os.WriteFile(resetPath, []byte(strconv.Itoa(os.Getpid())+".123.456\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stop, reset := consumeAggregatorRequests(dir, true)
	if !stop || reset != "" {
		t.Fatalf("signal request = stop %v reset %q, want final stop", stop, reset)
	}
	if _, err := os.Stat(resetPath); err != nil {
		t.Fatalf("signal path consumed reset unexpectedly: %v", err)
	}
}
