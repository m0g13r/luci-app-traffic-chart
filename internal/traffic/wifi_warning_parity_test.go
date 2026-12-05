package traffic

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const wifiUnavailableGuardMessage = "trafficchart: guard: Wi-Fi station counters unavailable (trafficchart-wifi failed); check iw dev <AP> station dump and the ppe-nss ath11k peer_stats patch"

func TestWiFiUnavailableWarningMatchesShellRateLimitAndGlobalGuardBudget(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second})
	var messages []string
	a.guardLogf = func(message string) { messages = append(messages, message) }
	start := time.Unix(1_700_000_000, 0)

	a.WarnWiFiCountersUnavailable(start)
	if len(messages) != 1 || messages[0] != wifiUnavailableGuardMessage {
		t.Fatalf("first Wi-Fi warning=%q, want %q", messages, wifiUnavailableGuardMessage)
	}
	a.WarnWiFiCountersUnavailable(start.Add(59 * time.Second))
	if len(messages) != 1 {
		t.Fatalf("Wi-Fi warning repeated before 60s: %q", messages)
	}
	a.WarnWiFiCountersUnavailable(start.Add(60 * time.Second))
	if len(messages) != 2 || messages[1] != wifiUnavailableGuardMessage {
		t.Fatalf("Wi-Fi warning not repeated at 60s: %q", messages)
	}

	// Wi-Fi diagnostics and table-full guards both route through glog_msg().
	// Fill the remaining slots with table warnings, then prove Wi-Fi cannot
	// exceed the shared process budget.
	for i := 0; i < 60; i++ {
		a.tableFullLog("synthetic-" + itoa(uint64(i)))
	}
	if len(messages) != 50 {
		t.Fatalf("shared guard log budget emitted %d messages, want 50", len(messages))
	}
	a.WarnWiFiCountersUnavailable(start.Add(120 * time.Second))
	if len(messages) != 50 {
		t.Fatalf("Wi-Fi warning exceeded shared glog_msg budget: %d", len(messages))
	}
}

func TestAggregatorGuardLoggerMatchesShellLoggerTagAndStreams(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	trace := filepath.Join(root, "logger-args")
	logger := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$TRACE\"\nprintf stdout-marker\nprintf stderr-marker >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "logger"), []byte(logger), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", trace)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = w
	logAggregatorGuardMessage("guard: probe message")
	_ = w.Close()
	os.Stdout = oldStdout
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if got := string(out); got != "stdout-marker" {
		t.Fatalf("logger stdout=%q, want inherited stdout marker", got)
	}
	args, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(args)), "-t trafficchart guard: probe message"; got != want {
		t.Fatalf("logger argv=%q, want %q", got, want)
	}
}
