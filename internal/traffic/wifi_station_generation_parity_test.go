package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWiFiStationGenerationLifecycleMatchesBusyBoxAWK(t *testing.T) {
	const (
		macA = "aa:bb:cc:dd:ee:41"
		macB = "aa:bb:cc:dd:ee:42"
		macC = "aa:bb:cc:dd:ee:43"
	)
	writeDump := func(name, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return "cat '" + strings.ReplaceAll(path, "'", "'\\''") + "'"
	}
	cmd1 := writeDump("sample-1.txt", macA+" 100 200 10 20\n"+macB+" 50 70 5 7\n")
	cmd2 := writeDump("sample-2.txt", macA+" 130 260 13 26\n"+macC+" 11 19 1 2\n")
	cmdEmpty := writeDump("sample-empty.txt", "")
	cmd3 := writeDump("sample-3.txt", macA+" 160 280 16 28\n"+macB+" 10 20 1 2\n"+macC+" 20 40 2 4\n")
	cmd4 := writeDump("sample-4.txt", macA+" 190 300 19 30\n"+macC+" 2 3 1 1\n")

	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	wifiPass, err := extractAWKFunction(string(reference), "wifi_pass")
	if err != nil {
		t.Fatal(err)
	}
	histReset, err := extractAWKFunction(string(reference), "hist_reset")
	if err != nil {
		t.Fatal(err)
	}
	pendClear, err := extractAWKFunction(string(reference), "pend_clear")
	if err != nil {
		t.Fatal(err)
	}
	macOK, err := extractAWKFunction(string(reference), "mac_ok")
	if err != nil {
		t.Fatal(err)
	}

	var awk strings.Builder
	awk.WriteString(`function glog_msg(s) {}
function hist_write(T) {}
function uptime() { return 123 }
`)
	awk.WriteString(macOK + "\n" + pendClear + "\n" + wifiPass + "\n" + histReset + "\n")
	awk.WriteString(`function state(tag, mac) {
  printf "%s %s %.0f %.0f %.0f %.0f %d %d %.0f %.0f %.0f %.0f\n", \
    tag, mac, dib[mac], dob[mac], dipk[mac], dopk[mac], \
    (mac in wifi_cur), (mac in wifi_prev_tx), wifi_prev_rx[mac], wifi_prev_tx[mac], \
    wifi_prev_rxp[mac], wifi_prev_txp[mac]
}
BEGIN {
`)
	fmt.Fprintf(&awk, `  WIFI_HELPER = %q; wifi_pass()
`, cmd1)
	fmt.Fprintf(&awk, `  WIFI_HELPER = %q; wifi_pass()
`, cmd2)
	awk.WriteString(`  state("after-leave", "` + macA + `")
  state("after-leave", "` + macB + `")
  state("after-leave", "` + macC + `")
`)
	fmt.Fprintf(&awk, `  WIFI_HELPER = %q; wifi_pass() # valid empty dump clears wifi_cur, but not wifi_prev
`, cmdEmpty)
	awk.WriteString(`  state("after-empty", "` + macA + `")
  state("after-empty", "` + macB + `")
  state("after-empty", "` + macC + `")
`)
	awk.WriteString(`  WIFI_HELPER = "false"; wifi_pass() # failed station dump preserves the empty wifi_cur and baselines
`)
	awk.WriteString(`  state("after-failure", "` + macA + `")
  state("after-failure", "` + macB + `")
  state("after-failure", "` + macC + `")
`)
	fmt.Fprintf(&awk, `  WIFI_HELPER = %q; wifi_pass()
`, cmd3)
	awk.WriteString(`  state("after-rejoin", "` + macA + `")
  state("after-rejoin", "` + macB + `")
  state("after-rejoin", "` + macC + `")
`)
	awk.WriteString(`  hist_reset()
  state("after-reset", "` + macA + `")
  state("after-reset", "` + macB + `")
  state("after-reset", "` + macC + `")
`)
	fmt.Fprintf(&awk, `  WIFI_HELPER = %q; wifi_pass()
`, cmd4)
	awk.WriteString(`  state("after-reset-sample", "` + macA + `")
  state("after-reset-sample", "` + macB + `")
  state("after-reset-sample", "` + macC + `")
}
`)

	want := runBusyBoxAWK(t, awk.String())
	if len(want) != 18 {
		t.Fatalf("BusyBox AWK emitted %d state rows, want 18: %v", len(want), want)
	}

	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second})
	parse := func(raw string) map[string]WiFiCounter {
		t.Helper()
		rows := make(map[string]WiFiCounter)
		for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var row WiFiCounter
			if _, err := fmt.Sscanf(line, "%s %d %d %d %d", &row.MAC, &row.RXBytes, &row.TXBytes, &row.RXPackets, &row.TXPackets); err != nil {
				t.Fatalf("parse Wi-Fi row %q: %v", line, err)
			}
			rows[row.MAC] = row
		}
		return rows
	}
	states := []struct {
		tag    string
		sample map[string]WiFiCounter
		failed bool
		reset  bool
	}{
		{tag: "baseline", sample: parse(macA + " 100 200 10 20\n" + macB + " 50 70 5 7\n")},
		{tag: "after-leave", sample: parse(macA + " 130 260 13 26\n" + macC + " 11 19 1 2\n")},
		{tag: "after-empty", sample: map[string]WiFiCounter{}},
		{tag: "after-failure", failed: true},
		{tag: "after-rejoin", sample: parse(macA + " 160 280 16 28\n" + macB + " 10 20 1 2\n" + macC + " 20 40 2 4\n")},
		{tag: "after-reset", reset: true},
		{tag: "after-reset-sample", sample: parse(macA + " 190 300 19 30\n" + macC + " 2 3 1 1\n")},
	}
	var got []string
	for _, step := range states {
		switch {
		case step.reset:
			a.Reset(time.Unix(1_800_000_000, 0))
		case step.failed:
			// The failed helper does not call applyWiFiSample: AWK returns before
			// replacing wifi_cur or advancing wifi_prev_*.
		default:
			a.applyWiFiSample(step.sample)
		}
		if step.tag == "baseline" {
			continue
		}
		for _, mac := range []string{macA, macB, macC} {
			var inB, outB, inP, outP, prevRX, prevTX, prevRXP, prevTXP uint64
			if row := a.devices[mac]; row != nil {
				inB, outB, inP, outP = row.InBytes, row.OutBytes, row.InPackets, row.OutPackets
			}
			prev, hasPrev := a.wifiPrev[mac]
			if hasPrev {
				prevRX, prevTX, prevRXP, prevTXP = prev.RXBytes, prev.TXBytes, prev.RXPackets, prev.TXPackets
			}
			got = append(got, fmt.Sprintf("%s %s %d %d %d %d %d %d %d %d %d %d", step.tag, mac,
				inB, outB, inP, outP, boolInt(a.wifiActive[mac]), boolInt(hasPrev), prevRX, prevTX, prevRXP, prevTXP))
		}
	}

	// AWK has no explicit baseline-only diagnostic row. Drop the baseline from
	// Go above, then compare every subsequent live/failed/reset generation.
	if len(got) != len(want) {
		t.Fatalf("Go emitted %d state rows, BusyBox AWK emitted %d:\nGo=%v\nAWK=%v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Wi-Fi lifecycle state row %d differs:\nGo:  %s\nAWK: %s", i, got[i], want[i])
		}
	}
}
