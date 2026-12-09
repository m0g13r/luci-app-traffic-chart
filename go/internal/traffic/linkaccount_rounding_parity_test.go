package traffic

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestUnaccountedByteJSONRoundingMatchesBusyBoxAWK(t *testing.T) {
	values := []float64{0.49, 0.5, 0.74, 1.49, 1.5, 2.5, 3.5, 9.99, -0.5}
	var awk strings.Builder
	awk.WriteString("BEGIN {\n")
	for i, value := range values {
		fmt.Fprintf(&awk, " v[%d] = %.17g\n", i+1, value)
	}
	awk.WriteString(" for (i=1; i<=9; i++) printf \"%s%.0f\", (i == 1 ? \"\" : \" \"), (v[i] < 0 ? 0 : v[i]); printf \"\\n\"\n}\n")
	rows := runBusyBoxAWK(t, awk.String())
	if len(rows) != 1 {
		t.Fatalf("BusyBox awk emitted %d rows, want one: %v", len(rows), rows)
	}
	fields := strings.Fields(rows[0])
	if len(fields) != len(values) {
		t.Fatalf("BusyBox awk emitted %d values, want %d: %v", len(fields), len(values), fields)
	}
	for i, value := range values {
		var want uint64
		if value > 0 {
			if _, err := fmt.Sscan(fields[i], &want); err != nil {
				t.Fatalf("parse AWK value %q: %v", fields[i], err)
			}
		}
		if got := busyBoxPrintfUint64(value); got != want {
			t.Fatalf("BusyBox %.0f rounding for %.17g = %d, Go helper = %d", value, value, want, got)
		}
	}

	// Verify the exact production output path used by Snapshot.Rate fields.
	la := &linkAccounting{cumRX: 1.74, cumTX: 2.5, rxConf: 1, txConf: 1}
	_, _, rxBytes, txBytes, _, _, _, _, _, _, _, _, _, _ := la.output()
	if rxBytes != 2 || txBytes != 2 {
		t.Fatalf("linkAccounting.output() unaccounted bytes=%d/%d, want BusyBox %.0f/%.0f => 2/2", rxBytes, txBytes, 1.74, 2.5)
	}

}

func TestTCCounterDeltaUsesBusyBoxAWKDoublePrecision(t *testing.T) {
	const previous = uint64(1<<53 + 1)
	const current = uint64(1<<53 + 2)
	want := runBusyBoxAWK(t, `BEGIN {
  prev = 9007199254740993 + 0
  cur = 9007199254740994 + 0
  delta = cur - prev
  if (delta < 0) delta = cur
  total = 0
  total += delta
  printf "%.0f\n", total
}`)
	if len(want) != 1 {
		t.Fatalf("BusyBox AWK emitted %v, want one total", want)
	}

	la := newLinkAccounting("0")
	t0 := time.Unix(1_800_000_000, 0)
	la.update(t0, TCResult{SampledAt: t0, RXBytes: uintPtr(previous), TXBytes: uintPtr(previous)}, 0, 0, 0, 0, nil, nil, nil, nil)
	la.update(t0.Add(time.Second), TCResult{SampledAt: t0.Add(time.Second), RXBytes: uintPtr(current), TXBytes: uintPtr(current)}, 0, 0, 0, 0,
		uintPtr(previous), uintPtr(previous), nil, nil)
	_, _, gotRX, gotTX, _, _, _, _, _, _, _, _, _, _ := la.output()
	got := fmt.Sprintf("%d", gotRX)
	if got != want[0] || gotTX != gotRX {
		t.Fatalf("TC counter delta differs from BusyBox AWK double arithmetic: Go=%d/%d AWK=%s", gotRX, gotTX, want[0])
	}
}

func TestTCCumulativeRateUsesBusyBoxAWKDoubleCounterArithmetic(t *testing.T) {
	const previous = uint64(1<<53 + 1)
	const current = uint64(1<<53 + 2)
	want := runBusyBoxAWK(t, `BEGIN {
  prev = 9007199254740993 + 0
  cur = 9007199254740994 + 0
  delta = cur - prev
  if (delta < 0) delta = cur
  total = 0
  total += delta
  printf "%.0f %.0f\n", total, total / 1
}`)
	if len(want) != 1 {
		t.Fatalf("BusyBox AWK emitted %v, want one total/rate row", want)
	}
	fields := strings.Fields(want[0])
	if len(fields) != 2 {
		t.Fatalf("BusyBox AWK emitted %v, want total and rate", fields)
	}

	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, RateWin: time.Second})
	t0 := time.Unix(1_800_000_000, 0)
	a.UpdateTC(TCResult{SampledAt: t0, RXBytes: uintPtr(previous), TXBytes: uintPtr(previous)})
	a.UpdateTC(TCResult{SampledAt: t0.Add(time.Second), RXBytes: uintPtr(current), TXBytes: uintPtr(current)})
	if fmt.Sprintf("%.0f", a.tcTotalRX) != fields[0] || a.tcTotalTX != a.tcTotalRX {
		t.Fatalf("TC cumulative totals differ from BusyBox AWK: Go=%.0f/%.0f AWK=%s", a.tcTotalRX, a.tcTotalTX, fields[0])
	}
	if fmt.Sprintf("%.0f", a.tcRateRX) != fields[1] || a.tcRateTX != a.tcRateRX {
		t.Fatalf("TC paired rates differ from BusyBox AWK: Go=%.0f/%.0f AWK=%s", a.tcRateRX, a.tcRateTX, fields[1])
	}
}

func TestTCShaperHistoryCountersUseBusyBoxAWKDoubleArithmetic(t *testing.T) {
	const previous = uint64(1<<53 + 1)
	const current = uint64(1<<53 + 2)
	want := runBusyBoxAWK(t, `BEGIN {
  prev = 9007199254740993 + 0
  cur = 9007199254740994 + 0
  delta = cur - prev
  if (delta < 0) delta = cur
  dropped = 0; dropped += delta
  ecn = 0; ecn += delta
  backlog = cur
  printf "%.0f %.0f %.0f\n", dropped, ecn, backlog
}`)
	if len(want) != 1 {
		t.Fatalf("BusyBox AWK emitted %v, want one shaper row", want)
	}
	fields := strings.Fields(want[0])
	if len(fields) != 3 {
		t.Fatalf("BusyBox AWK emitted %v, want dropped/ECN/backlog", fields)
	}

	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second})
	t0 := time.Unix(1_800_000_000, 0)
	a.UpdateTC(TCResult{
		SampledAt: t0,
		RXDropped: uintPtr(previous), RXECN: uintPtr(previous), RXBacklog: uintPtr(previous),
		TXDropped: uintPtr(previous), TXECN: uintPtr(previous), TXBacklog: uintPtr(previous),
	})
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(time.Second),
		RXDropped: uintPtr(current), RXECN: uintPtr(current), RXBacklog: uintPtr(current),
		TXDropped: uintPtr(current), TXECN: uintPtr(current), TXBacklog: uintPtr(current),
	})
	got := fmt.Sprintf("%.0f %.0f %.0f", a.tcHistory.RX[0], a.tcHistory.RX[1], a.tcHistory.RX[2])
	if got != want[0] {
		t.Fatalf("TC RX shaper counters differ from BusyBox AWK: Go=%s AWK=%s", got, want[0])
	}
	got = fmt.Sprintf("%.0f %.0f %.0f", a.tcHistory.TX[0], a.tcHistory.TX[1], a.tcHistory.TX[2])
	if got != want[0] {
		t.Fatalf("TC TX shaper counters differ from BusyBox AWK: Go=%s AWK=%s", got, want[0])
	}
	encoded, err := json.Marshal(a.tcHistory)
	if err != nil {
		t.Fatalf("marshal TC history shaper: %v", err)
	}
	if !strings.Contains(string(encoded), `"rx":[2,2,9007199254740994]`) {
		t.Fatalf("serialized TC history shaper does not match AWK rounding: %s", encoded)
	}
	var roundTrip HistoryShaper
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("unmarshal TC history shaper: %v", err)
	}
	if roundTrip != a.tcHistory {
		t.Fatalf("TC history shaper JSON round-trip changed float accumulators: got=%#v want=%#v", roundTrip, a.tcHistory)
	}
}

func TestTCPacketCounterDeltaUsesBusyBoxAWKDoublePrecision(t *testing.T) {
	const previous = uint64(1<<53 + 1)
	const current = uint64(1<<53 + 2)
	want := runBusyBoxAWK(t, `BEGIN {
  prev = 9007199254740993 + 0
  cur = 9007199254740994 + 0
  delta = cur - prev
  if (delta < 0) delta = cur
  printf "%.0f\n", delta
}`)
	if len(want) != 1 || want[0] != "2" {
		t.Fatalf("BusyBox AWK packet delta=%v, want 2", want)
	}

	la := newLinkAccounting("0")
	t0 := time.Unix(1_800_000_000, 0)
	la.update(t0, TCResult{
		SampledAt: t0, RXBytes: uintPtr(10), TXBytes: uintPtr(10),
		RXPackets: uintPtr(previous), TXPackets: uintPtr(previous),
	}, 0, 0, 0, 0, nil, nil, nil, nil)
	la.update(t0.Add(time.Second), TCResult{
		SampledAt: t0.Add(time.Second), RXBytes: uintPtr(11), TXBytes: uintPtr(11),
		RXPackets: uintPtr(current), TXPackets: uintPtr(current),
	}, 0, 0, 0, 0, uintPtr(10), uintPtr(10), uintPtr(previous), uintPtr(previous))
	if la.window.rx.tcPackets != 2 || la.window.tx.tcPackets != 2 {
		t.Fatalf("TC packet deltas differ from BusyBox AWK double arithmetic: Go=%v/%v AWK=%s", la.window.rx.tcPackets, la.window.tx.tcPackets, want[0])
	}
}

func TestTCShaperHistoryBucketsSubtractGlobalAWKDoubleBaselines(t *testing.T) {
	want := runBusyBoxAWK(t, `BEGIN {
  total = 9007199254740992
  base = total
  total += 1
  first = total - base
  total += 1
  second = total - base
  printf "%.0f %.0f\n", first, second
}`)
	if len(want) != 1 || want[0] != "0 0" {
		t.Fatalf("BusyBox AWK global shaper baseline result=%v, want 0 0", want)
	}

	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second})
	baseline := float64(uint64(1 << 53))
	a.tcShaperTotals.RX[0] = baseline
	a.tcHistoryShaperBase.RX[0] = baseline
	a.histHour.shaperBase.RX[0] = baseline
	a.histDay.shaperBase.RX[0] = baseline
	t0 := time.Unix(1_800_000_000, 0)
	a.histHour.started = t0
	a.syncTCShaperHistory()
	a.UpdateTC(TCResult{SampledAt: t0, RXDropped: uintPtr(0)})
	a.UpdateTC(TCResult{SampledAt: t0.Add(time.Second), RXDropped: uintPtr(1)})
	first := a.tcHistory.RX[0]
	a.UpdateTC(TCResult{SampledAt: t0.Add(2 * time.Second), RXDropped: uintPtr(2)})
	second := a.tcHistory.RX[0]
	if first != 0 || second != 0 || a.histHour.shaper.RX[0] != 0 || a.histDay.shaper.RX[0] != 0 {
		t.Fatalf("TC shaper buckets sum local deltas instead of subtracting global AWK totals: short=%v/%v hour=%v day=%v, AWK=%s", first, second, a.histHour.shaper.RX[0], a.histDay.shaper.RX[0], want[0])
	}
	closeAt := t0.Add(3 * time.Second)
	if err := a.writeHistoryAccumulatorAt(1, a.histHour, closeAt, historyAWKTimestamp(closeAt)); err != nil {
		t.Fatalf("close hourly shaper bucket: %v", err)
	}
	a.UpdateTC(TCResult{SampledAt: closeAt, RXDropped: uintPtr(3)})
	if a.histHour.shaper.RX[0] != 0 {
		t.Fatalf("new hourly bucket did not subtract the saved global AWK baseline: got=%v want 0", a.histHour.shaper.RX[0])
	}
}

func TestLinkUnaccountedAndCalibrationSubtractGlobalAWKDoubleBaselines(t *testing.T) {
	want := runBusyBoxAWK(t, `BEGIN {
  tc = 9007199254740992
  ct = 9007199254740992
  tp = 9007199254740992
  pk = 9007199254740992
  up_tc = tc; up_ct = ct; up_tp = tp; up_pk = pk
  cs_tc = tc; cs_ct = ct; cs_tp = tp; cs_pk = pk
  un_cum = 0
  for (i = 1; i <= 2; i++) {
    # Each source counter advances by one, but each global AWK double total
    # rounds that increment away above 2^53.
    tc += 1; ct += 1; tp += 1; pk += 1
    un_cum += (tc - up_tc) - (ct - up_ct) - 14 * (tp - up_tp)
    up_tc = tc; up_ct = ct; up_tp = tp; up_pk = pk
    cal_tc = tc - cs_tc; cal_ct = ct - cs_ct
    cal_tp = tp - cs_tp; cal_pk = pk - cs_pk
    printf "%.0f %.0f %.0f %.0f %.0f\n", tc, un_cum, cal_tc, cal_ct, cal_tp
  }
}`)
	if len(want) != 2 || want[0] != "9007199254740992 0 0 0 0" || want[1] != "9007199254740992 0 0 0 0" {
		t.Fatalf("BusyBox AWK global link baselines=%v, want total 2^53 and zero deltas", want)
	}

	la := newLinkAccounting("0")
	t0 := time.Unix(1_800_000_000, 0)
	// First paired sample corresponds to !un_init: it establishes the up_*
	// and cs_* baselines without accounting any startup traffic.
	la.update(t0, TCResult{SampledAt: t0, RXBytes: uintPtr(0), TXBytes: uintPtr(0)}, 0, 0, 0, 0, nil, nil, nil, nil)
	baseline := float64(uint64(1 << 53))
	la.totalRX.tcBytes, la.totalTX.tcBytes = baseline, baseline
	la.totalRX.ctBytes, la.totalTX.ctBytes = baseline, baseline
	la.totalRX.tcPackets, la.totalTX.tcPackets = baseline, baseline
	la.totalRX.ctPackets, la.totalTX.ctPackets = baseline, baseline
	la.unBaseRX, la.unBaseTX = la.totalRX, la.totalTX
	la.window.baseRX, la.window.baseTX = la.totalRX, la.totalTX
	la.refreshWindowTotals()

	prev := uint64(0)
	for i := uint64(1); i <= 2; i++ {
		now := t0.Add(time.Duration(i) * time.Second)
		la.update(now, TCResult{
			SampledAt: now, RXBytes: uintPtr(i), TXBytes: uintPtr(i),
			RXPackets: uintPtr(i), TXPackets: uintPtr(i),
		}, 1, 1, 1, 1, uintPtr(prev), uintPtr(prev), uintPtr(prev), uintPtr(prev))
		prev = i
		if la.totalRX.tcBytes != baseline || la.totalTX.tcBytes != baseline ||
			la.totalRX.ctBytes != baseline || la.totalTX.ctBytes != baseline ||
			la.totalRX.tcPackets != baseline || la.totalTX.tcPackets != baseline ||
			la.totalRX.ctPackets != baseline || la.totalTX.ctPackets != baseline {
			t.Fatalf("global TC/CT byte/packet double totals advanced beyond 2^53 on poll %d: rx=%#v tx=%#v", i, la.totalRX, la.totalTX)
		}
		if la.cumRX != 0 || la.cumTX != 0 {
			t.Fatalf("un_update summed local deltas instead of subtracting global totals on poll %d: %.0f/%.0f, AWK=%v", i, la.cumRX, la.cumTX, want)
		}
		if la.window.rx.tcBytes != 0 || la.window.tx.tcBytes != 0 ||
			la.window.rx.ctBytes != 0 || la.window.tx.ctBytes != 0 ||
			la.window.rx.tcPackets != 0 || la.window.tx.tcPackets != 0 ||
			la.window.rx.ctPackets != 0 || la.window.tx.ctPackets != 0 {
			t.Fatalf("cal_update summed local deltas instead of subtracting global totals on poll %d: rx=%#v tx=%#v, AWK=%v", i, la.window.rx, la.window.tx, want)
		}
	}
}
