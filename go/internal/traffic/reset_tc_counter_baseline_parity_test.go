package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryResetPreservesIndependentCounterGenerationsLikeBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	histReset, err := extractAWKFunction(string(reference), "hist_reset")
	if err != nil {
		t.Fatal(err)
	}
	pendClear, err := extractAWKFunction(string(reference), "pend_clear")
	if err != nil {
		t.Fatal(err)
	}
	awk := `
function hist_write(t) {}
function uptime() { return 123.0 }
function glog_msg(s) {}
` + pendClear + "\n" + histReset + `
BEGIN {
  # hist_reset() clears accumulated shaper-history totals, but preserves
  # tc_update()'s independent byte, packet, drop and ECN baselines.
  tc_rx_bytes_prev=1; tc_tx_bytes_prev=1
  tcpk_rx_prev=1; tcpk_tx_prev=1
  sh_prev_rxd=1; sh_prev_rxe=1; sh_prev_txd=1; sh_prev_txe=1
  hist_reset()
  printf "%d %d %d %d %d %d %d %d\n", \
    sh_prev_rxd, sh_prev_rxe, sh_prev_txd, sh_prev_txe, \
    tc_rx_bytes_prev, tc_tx_bytes_prev, tcpk_rx_prev, tcpk_tx_prev
}
`
	awkRows := runBusyBoxAWK(t, awk)
	if len(awkRows) != 1 || strings.TrimSpace(awkRows[0]) != "1 1 1 1 1 1 1 1" {
		t.Fatalf("BusyBox hist_reset counter validity = %v, want all independent counter baselines retained", awkRows)
	}

	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, L2Overhead: "14"})
	t0 := time.Unix(1_800_500_000, 0)
	a.UpdateTC(TCResult{
		SampledAt: t0,
		RXBytes:   uintPtr(1_000), TXBytes: uintPtr(2_000),
		RXPackets: uintPtr(100), TXPackets: uintPtr(200),
		RXDropped: uintPtr(100), RXECN: uintPtr(200),
		TXDropped: uintPtr(300), TXECN: uintPtr(400),
	})
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(time.Second),
		RXBytes:   uintPtr(1_100), TXBytes: uintPtr(2_200),
		RXPackets: uintPtr(110), TXPackets: uintPtr(220),
		RXDropped: uintPtr(110), RXECN: uintPtr(220),
		TXDropped: uintPtr(330), TXECN: uintPtr(440),
	})
	if got := a.tcShaperTotals; got.RX[0] != 10 || got.RX[1] != 20 || got.TX[0] != 30 || got.TX[1] != 40 {
		t.Fatalf("pre-reset health totals = %#v, want RX 10/20 TX 30/40", got)
	}

	a.Reset(t0.Add(2 * time.Second))
	if a.tcPrevRXDrop == nil || *a.tcPrevRXDrop != 110 || a.tcPrevRXECN == nil || *a.tcPrevRXECN != 220 ||
		a.tcPrevTXDrop == nil || *a.tcPrevTXDrop != 330 || a.tcPrevTXECN == nil || *a.tcPrevTXECN != 440 {
		t.Fatalf("history reset changed independent health baselines retained by AWK: RX drop/ECN=%v/%v TX drop/ECN=%v/%v", a.tcPrevRXDrop, a.tcPrevRXECN, a.tcPrevTXDrop, a.tcPrevTXECN)
	}
	if a.tcPrevRX == nil || *a.tcPrevRX != 1_100 || a.tcPrevTX == nil || *a.tcPrevTX != 2_200 ||
		a.tcPrevRXPackets == nil || *a.tcPrevRXPackets != 110 || a.tcPrevTXPackets == nil || *a.tcPrevTXPackets != 220 ||
		!a.tcPrevRXPacketsValid || !a.tcPrevTXPacketsValid {
		t.Fatalf("history reset changed byte/packet baselines that AWK retains: RX=%v TX=%v RXpkt=%v/%v TXpkt=%v/%v", a.tcPrevRX, a.tcPrevTX, a.tcPrevRXPackets, a.tcPrevRXPacketsValid, a.tcPrevTXPackets, a.tcPrevTXPacketsValid)
	}

	// Counter values continue upwards after reset. AWK retains each sh_prev_*
	// baseline, so the first post-reset deltas are booked into the fresh
	// history generation while the independent byte and packet totals continue.
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(2 * time.Second),
		RXBytes:   uintPtr(1_150), TXBytes: uintPtr(2_250),
		RXPackets: uintPtr(115), TXPackets: uintPtr(225),
		RXDropped: uintPtr(117), RXECN: uintPtr(231),
		TXDropped: uintPtr(337), TXECN: uintPtr(446),
	})
	if got := a.tcShaperTotals; got.RX[0] != 7 || got.RX[1] != 11 || got.TX[0] != 7 || got.TX[1] != 6 {
		t.Fatalf("first post-reset health deltas = %#v, want RX 7/11 TX 7/6", got)
	}
	if a.tcTotalRX != 150 || a.tcTotalTX != 250 {
		t.Fatalf("byte totals did not continue across reset: RX=%v TX=%v, want 150/250", a.tcTotalRX, a.tcTotalTX)
	}

	// Each health field then advances independently: an absent RX ECN value
	// must not discard the valid RX drop and TX drop/ECN deltas or its own
	// last-valid baseline.
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(3 * time.Second),
		RXBytes:   uintPtr(1_160), TXBytes: uintPtr(2_270),
		RXPackets: uintPtr(116), TXPackets: uintPtr(227),
		RXDropped: uintPtr(120), TXDropped: uintPtr(342), TXECN: uintPtr(451),
	})
	if got := a.tcShaperTotals; got.RX[0] != 10 || got.RX[1] != 11 || got.TX[0] != 12 || got.TX[1] != 11 {
		t.Fatalf("independent post-reset health deltas = %#v, want RX 10/11 TX 12/11", got)
	}
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(4 * time.Second),
		RXBytes:   uintPtr(1_170), TXBytes: uintPtr(2_290),
		RXPackets: uintPtr(117), TXPackets: uintPtr(229),
		RXDropped: uintPtr(122), RXECN: uintPtr(235),
		TXECN: uintPtr(454),
	})
	if got := a.tcShaperTotals; got.RX[0] != 12 || got.RX[1] != 15 || got.TX[0] != 12 || got.TX[1] != 14 {
		t.Fatalf("reappearing independent health counters = %#v, want RX 12/15 TX 12/14", got)
	}
}
