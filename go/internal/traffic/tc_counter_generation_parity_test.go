package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTCCounterGenerationsAcrossIndependentQdiscAndSysfsTransitionsMatchBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	tcUpdate, err := extractAWKFunction(string(reference), "tc_update")
	if err != nil {
		t.Fatal(err)
	}

	type sample struct {
		name   string
		line   string
		result TCResult
	}
	ptr := func(value uint64) *uint64 { return &value }
	samples := []sample{
		{
			name: "initial qdisc baselines",
			line: "10000 20000 10 20 30 40 1 2 100 200",
			result: TCResult{RXBytes: ptr(10000), TXBytes: ptr(20000), RXPackets: ptr(100), TXPackets: ptr(200),
				RXDropped: ptr(10), RXECN: ptr(20), TXDropped: ptr(30), TXECN: ptr(40)},
		},
		{
			name: "RX advances while TX byte counter temporarily unavailable",
			line: "12000 - 12 22 33 44 2 3 120 220",
			result: TCResult{RXBytes: ptr(12000), RXPackets: ptr(120), TXPackets: ptr(220),
				RXDropped: ptr(12), RXECN: ptr(22), TXDropped: ptr(33), TXECN: ptr(44)},
		},
		{
			name: "sysfs fallback starts a lower RX generation",
			line: "500 22000 13 23 34 45 3 4 130 240",
			result: TCResult{RXBytes: ptr(500), TXBytes: ptr(22000), RXPackets: ptr(130), TXPackets: ptr(240),
				RXDropped: ptr(13), RXECN: ptr(23), TXDropped: ptr(34), TXECN: ptr(45)},
		},
		{
			name: "RX bytes absent while TX qdisc is recreated and packet RX disappears",
			line: "- 50 14 24 35 46 4 5 - 3",
			result: TCResult{TXBytes: ptr(50), TXPackets: ptr(3),
				RXDropped: ptr(14), RXECN: ptr(24), TXDropped: ptr(35), TXECN: ptr(46)},
		},
		{
			name: "RX sysfs fallback returns and only re-establishes its packet baseline",
			line: "900 150 15 25 36 47 5 6 10 13",
			result: TCResult{RXBytes: ptr(900), TXBytes: ptr(150), RXPackets: ptr(10), TXPackets: ptr(13),
				RXDropped: ptr(15), RXECN: ptr(25), TXDropped: ptr(36), TXECN: ptr(47)},
		},
		{
			name: "RX qdisc generation resets while TX packet counter advances",
			line: "100 - 16 26 37 48 6 7 14 14",
			result: TCResult{RXBytes: ptr(100), RXPackets: ptr(14), TXPackets: ptr(14),
				RXDropped: ptr(16), RXECN: ptr(26), TXDropped: ptr(37), TXECN: ptr(48)},
		},
		{
			name: "both directions return after independent source changes",
			line: "250 400 17 27 38 49 7 8 20 20",
			result: TCResult{RXBytes: ptr(250), TXBytes: ptr(400), RXPackets: ptr(20), TXPackets: ptr(20),
				RXDropped: ptr(17), RXECN: ptr(27), TXDropped: ptr(38), TXECN: ptr(49)},
		},
	}

	tmp := t.TempDir()
	var program strings.Builder
	program.WriteString(`function uptime() { return now }
function lagk(w, k) { return 1 }
function wrate(cur, old, now, then) { return (now > then) ? (cur - old) / (now - then) : 0 }
BEGIN {
  RATE_K=4; RATE_WIN=4; win_eff=4; INTERVAL=1
  tc_have_prev=0; tc_rx_bytes_prev=0; tc_tx_bytes_prev=0
  tcpk_rx_prev=0; tcpk_tx_prev=0
  sh_prev_rxd=0; sh_prev_rxe=0; sh_prev_txd=0; sh_prev_txe=0
`)
	for i, s := range samples {
		path := filepath.Join(tmp, fmt.Sprintf("poll-%02d.txt", i))
		if err := os.WriteFile(path, []byte(s.line+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		program.WriteString(fmt.Sprintf("  TC_HELPER=\"cat '%s'\"; now=%d; tc_update(); ", path, i+1))
		program.WriteString(fmt.Sprintf("printf \"%%d %%.0f %%.0f %%.0f %%.0f %%d %%d %%d %%d %%d %%d\\n\", %d, tcc_rx, tcc_tx, tcc_rxp, tcc_txp, tcpk_ok, tc_rx_bytes_prev, tc_tx_bytes_prev, tcpk_rx_prev, tcpk_tx_prev, have_tc\n", i+1))
	}
	program.WriteString("}\n")
	program.WriteString(tcUpdate)
	awkRows := runBusyBoxAWK(t, program.String())
	if len(awkRows) != len(samples) {
		t.Fatalf("BusyBox tc_update emitted %d rows for %d polls: %v", len(awkRows), len(samples), awkRows)
	}

	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, RateWin: 4 * time.Second, L2Overhead: "14"})
	t0 := time.Unix(1_800_700_000, 0)
	for i, s := range samples {
		a.UpdateTC(TCResult{SampledAt: t0.Add(time.Duration(i+1) * time.Second),
			RXBytes: s.result.RXBytes, TXBytes: s.result.TXBytes,
			RXPackets: s.result.RXPackets, TXPackets: s.result.TXPackets,
			RXDropped: s.result.RXDropped, RXECN: s.result.RXECN,
			TXDropped: s.result.TXDropped, TXECN: s.result.TXECN})
		fields := strings.Fields(awkRows[i])
		if len(fields) != 11 {
			t.Fatalf("BusyBox row %d has %d fields: %q", i, len(fields), awkRows[i])
		}
		wantName := samples[i].name
		want := []string{
			strconv.FormatFloat(a.tcTotalRX, 'f', 0, 64),
			strconv.FormatFloat(a.tcTotalTX, 'f', 0, 64),
			strconv.FormatFloat(a.linkAccount.totalRX.tcPackets, 'f', 0, 64),
			strconv.FormatFloat(a.linkAccount.totalTX.tcPackets, 'f', 0, 64),
			strconv.Itoa(a.linkAccount.tcpk),
			boolToDigit(a.tcPrevRX != nil), boolToDigit(a.tcPrevTX != nil),
			boolToDigit(a.tcPrevRXPacketsValid), boolToDigit(a.tcPrevTXPacketsValid),
			strconv.Itoa(boolInt(a.tcHaveSample)),
		}
		if got := strings.Join(fields[1:], " "); got != strings.Join(want, " ") {
			t.Fatalf("poll %d (%s) AWK/Go state mismatch:\n AWK: %s\n Go:  %s", i+1, wantName, got, strings.Join(want, " "))
		}
	}
}

func boolToDigit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
