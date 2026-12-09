package traffic

import (
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAttrWindowPollCountUsesAWKIntBeforeDurationSaturation(t *testing.T) {
	for _, raw := range []string{"60", "4.5", "0", "-2", "1e12", "1e30", "inf", "nan"} {
		t.Run(raw, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
			t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
			t.Setenv("LAN_CIDRS", "192.0.2.0/24")
			t.Setenv("LAN_IFACES", "no-such-interface-for-test")
			t.Setenv("DNS_AUTO_RESOLVERS", "0")
			t.Setenv("INTERVAL", "4")
			t.Setenv("ATTR_WIN", raw)

			cfg, err := LoadConfig()
			if err != nil {
				t.Fatal(err)
			}

			cmd := referenceAWKCommand(t, `BEGIN {
				v = `+strconv.Quote(raw)+` + 0
				polls = int(v / 4) + 1
				if (polls < 2) polls = 2
				printf "%.0f", polls
			}`)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox ATTR_POLLS reference: %v", err)
			}
			want64, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox ATTR_POLLS %q: %v", out, err)
			}
			want := clampInt64ToInt(want64)
			if got := cfg.AttrPolls; got != want {
				t.Fatalf("ATTR_WIN=%q -> ATTR_POLLS=%d, BusyBox=%d (AttrWindow=%s)", raw, got, want, cfg.AttrWindow)
			}
		})
	}
}

func TestTooltipIdlePollThresholdsUseAWKIntBeforeDurationSaturation(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "large finite within native long", raw: "1e12"},
		{name: "finite native long overflow", raw: "1e30"},
		{name: "positive infinity", raw: "inf"},
		{name: "NaN", raw: "nan"},
		{name: "negative finite", raw: "-2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
			t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
			t.Setenv("LAN_CIDRS", "192.0.2.0/24")
			t.Setenv("LAN_IFACES", "no-such-interface-for-test")
			t.Setenv("DNS_AUTO_RESOLVERS", "0")
			t.Setenv("INTERVAL", "4")
			t.Setenv("TBL_IDLE_LONG", tc.raw)
			t.Setenv("TBL_IDLE_SHORT", tc.raw)

			cfg, err := LoadConfig()
			if err != nil {
				t.Fatal(err)
			}

			// Compare the exact source expressions. BusyBox int() overflows
			// finite values outside the native long range to LONG_MIN; Go must
			// not route those inputs through a saturated time.Duration first.
			q := strconv.Quote(tc.raw)
			cmd := referenceAWKCommand(t, `BEGIN {
				v = `+q+` + 0; interval = 4
				l = int(v / interval) + 5
				s = int(v / interval) + 5
				m = int(v / 5 / interval) + 2
				printf "%.0f %.0f %.0f", l, s, m
			}`)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox idle threshold reference: %v", err)
			}
			fields := strings.Fields(string(out))
			if len(fields) != 3 {
				t.Fatalf("BusyBox idle threshold output=%q", out)
			}
			want := make([]uint64, 3)
			for i, raw := range fields {
				n, err := strconv.ParseFloat(raw, 64)
				if err != nil {
					t.Fatalf("parse BusyBox threshold %q: %v", raw, err)
				}
				if n > 0 {
					want[i] = uint64(n)
				}
			}

			got := []uint64{cfg.TooltipIdleLongPolls, cfg.TooltipIdleShortPolls, cfg.TooltipIdleMinPolls}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("LoadConfig idle poll thresholds=%v, BusyBox=%v for %s", got, want, tc.raw)
				}
			}

			a := NewAggregator(cfg)
			if a.hostIdleLongPolls != want[0] || a.hostIdleShortPolls != want[1] || a.hostIdleMinPolls != want[2] {
				t.Fatalf("aggregator host idle thresholds=%d/%d/%d, BusyBox=%v", a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls, want)
			}
			h := newHistoryAccumulatorForConfig(time.Unix(1_800_000_000, 0), cfg)
			if h.idleLongPolls != want[0] || h.idleShortPolls != want[1] {
				t.Fatalf("history relation idle thresholds=%d/%d, BusyBox=%v/%v", h.idleLongPolls, h.idleShortPolls, want[0], want[1])
			}
		})
	}
}

func TestBusyBoxNaNThresholdsMatchAppHoldAndGoneGrace(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: 4 * time.Second,
		AppHoldIntervals: math.NaN(), AppHoldSet: true,
		GoneGraceIntervals: math.NaN(), GoneGraceSet: true,
	})
	if a.appHoldWindow != 0 {
		t.Fatalf("APP_HOLD=NaN produced hold window %s, want immediate release after BusyBox `< 0` clamp", a.appHoldWindow)
	}
	if a.goneGraceWindow != time.Duration(1<<63-1) {
		t.Fatalf("GONE_GRACE=NaN produced %s, want non-expiring >= threshold", a.goneGraceWindow)
	}

	cmd := referenceAWKCommand(t, `BEGIN {
		app = "nan" + 0; app_sec = (app - 1) * 4; if (app_sec < 0) app_sec = 0
		gone = "nan" + 0; gone_sec = gone * 4
		printf "%.0f %d", app_sec, (10 >= gone_sec)
	}`)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("BusyBox APP_HOLD/GONE_GRACE reference: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "0 0" {
		t.Fatalf("BusyBox APP_HOLD/GONE_GRACE=%q, want immediate release and never-expire", got)
	}
}

func TestHistoryBucketKeysClampNaNLikeBusyBoxAwk(t *testing.T) {
	now := time.Unix(1_800_000_123, 0).Add(375 * time.Millisecond)
	wantHour, wantDay := historyBucketKeys(now, Config{HistoryHourSeconds: 3600, HistoryDaySeconds: 86400})
	gotHour, gotDay := historyBucketKeys(now, Config{HistoryHourSeconds: math.NaN(), HistoryDaySeconds: math.NaN()})
	if gotHour != wantHour || gotDay != wantDay {
		t.Fatalf("NaN history bucket keys=%d/%d, finite defaults=%d/%d", gotHour, gotDay, wantHour, wantDay)
	}

	localEpoch := historyLocalEpochSeconds(now)
	cmd := referenceAWKCommand(t,
		"-v", "T="+strconv.FormatFloat(localEpoch, 'g', -1, 64),
		`BEGIN { h="nan"+0; d="nan"+0; if (h < 1) h=3600; if (d < 1) d=86400; printf "%.0f %.0f", int(T/h), int(T/d) }`,
	)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("BusyBox history bucket reference: %v", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		t.Fatalf("BusyBox history bucket output=%q", out)
	}
	wantHour, err = strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	wantDay, err = strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if gotHour != wantHour || gotDay != wantDay {
		t.Fatalf("history bucket keys=%d/%d, BusyBox=%d/%d", gotHour, gotDay, wantHour, wantDay)
	}
}

func TestLinkCalibrationNaNThresholdsMatchBusyBox(t *testing.T) {
	t.Run("minimum samples", func(t *testing.T) {
		la := newLinkAccounting("auto", Config{
			LinkCalibrationSet: true, CalKeep: 4, CalMin: math.NaN(), CalPolls: 2,
			CalTolerance: 1, CalMaxPacket: 400, CalMinPackets: 1,
			L2Init: 18, L2Candidates: []float64{14, 18, 22},
		})
		la.l2Samples = []float64{18, 18}
		la.l2Estimate = 18
		la.estimateL2()
		if la.l2Estimate != 18 || la.l2Raw != 0 {
			t.Fatalf("CAL_MIN=NaN estimated L2: estimate=%v raw=%v; BusyBox `cal_n < CAL_MIN` must return", la.l2Estimate, la.l2Raw)
		}
	})

	t.Run("minimum packet threshold", func(t *testing.T) {
		la := newLinkAccounting("auto", Config{
			LinkCalibrationSet: true, CalKeep: 4, CalMin: 1, CalPolls: 2,
			CalTolerance: 1, CalMaxPacket: 400, CalMinPackets: math.NaN(),
			L2Init: 18, L2Candidates: []float64{14, 18, 22},
		})
		got := la.calSample(linkDirectionDelta{tcBytes: 12000, ctBytes: 10000, ctPackets: 1000})
		if got >= 0 {
			t.Fatalf("CAL_MIN_PKTS=NaN accepted calibration sample %v; BusyBox `n < CAL_MIN_PKTS` must reject", got)
		}
	})

	t.Run("candidate tolerance", func(t *testing.T) {
		la := newLinkAccounting("auto", Config{
			LinkCalibrationSet: true, CalKeep: 4, CalMin: 1, CalPolls: 2,
			CalTolerance: math.NaN(), CalMaxPacket: 400, CalMinPackets: 1,
			L2Init: 18, L2Candidates: []float64{14, 18, 22},
		})
		la.l2Samples = []float64{18}
		la.estimateL2()
		if la.l2Estimate != 22 {
			t.Fatalf("CAL_TOL=NaN selected L2=%v, want last candidate 22 because BusyBox `candidate <= raw + NaN` is true", la.l2Estimate)
		}
		cmd := referenceAWKCommand(t, `BEGIN { raw=18; tol="nan"+0; split("14 18 22", c, " "); for(i=1;i<=3;i++) if(c[i] <= raw+tol) best=c[i]; printf "%s", best }`)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("BusyBox CAL_TOL reference: %v", err)
		}
		if strings.TrimSpace(string(out)) != "22" {
			t.Fatalf("BusyBox CAL_TOL selected %q, want 22", out)
		}
	})
}

func TestLoadConfigPreservesNaNHistoryAndHoldSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TC_CONF", filepath.Join(dir, "missing-config"))
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("HOUR_SEC", "nan")
	t.Setenv("DAY_SEC", "NaN(payload)")
	t.Setenv("APP_HOLD", "nan")
	t.Setenv("GONE_GRACE", "-NaN")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HistoryHourSeconds != 3600 || cfg.HistoryDaySeconds != 86400 {
		t.Fatalf("history NaN defaults hour/day=%v/%v, want 3600/86400", cfg.HistoryHourSeconds, cfg.HistoryDaySeconds)
	}
	if !math.IsNaN(cfg.AppHoldIntervals) || !math.IsNaN(cfg.GoneGraceIntervals) {
		t.Fatalf("non-finite hold settings were lost: APP_HOLD=%v GONE_GRACE=%v", cfg.AppHoldIntervals, cfg.GoneGraceIntervals)
	}
}

func TestNaNHelperComparisonTruthTableMatchesBusyBox(t *testing.T) {
	cmd := referenceAWKCommand(t, `BEGIN { n="nan"+0; x=1; print (n<0),(n<=0),(n>0),(n>=0),(x<n),(x<=n),(x>n),(x>=n) }`)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("BusyBox comparator reference: %v", err)
	}
	want := strings.Fields(strings.ReplaceAll(string(out), "\n", " "))
	if len(want) != 8 {
		t.Fatalf("BusyBox comparison output=%q", out)
	}
	got := []bool{
		awkLess(math.NaN(), 0), awkLessEqual(math.NaN(), 0),
		math.NaN() > 0, math.NaN() >= 0,
		awkLess(1, math.NaN()), awkLessEqual(1, math.NaN()),
		1 > math.NaN(), 1 >= math.NaN(),
	}
	for i, value := range got {
		wantBool := want[i] == "1"
		if value != wantBool {
			t.Errorf("comparison %d=%v, BusyBox=%v (output %q)", i, value, wantBool, out)
		}
	}
}

func TestAWKRingSizeDoesNotAddAnArbitraryCapacityCeiling(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	for _, tc := range []struct {
		name  string
		value float64
		want  int
	}{
		{name: "above old cap", value: (1 << 20) + 123, want: (1 << 20) + 123},
		{name: "very large finite", value: 1e30, want: maxInt},
		{name: "positive infinity", value: math.Inf(1), want: maxInt},
		{name: "NaN floors to minimum", value: math.NaN(), want: 4},
		{name: "negative infinity floors to minimum", value: math.Inf(-1), want: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := awkRingSize(tc.value, 4); got != tc.want {
				t.Fatalf("awkRingSize(%v)=%d, want %d", tc.value, got, tc.want)
			}
		})
	}
}

func TestPollWindowIntegerConversionsMatchBusyBoxOverflow(t *testing.T) {
	for _, window := range []float64{(1 << 20) + 123, 1e8, 1e12, 1e20, math.Inf(1), math.Inf(-1), math.NaN()} {
		name := strconv.FormatFloat(window, 'g', -1, 64)
		if math.IsNaN(window) {
			name = "NaN"
		} else if math.IsInf(window, 1) {
			name = "+Inf"
		} else if math.IsInf(window, -1) {
			name = "-Inf"
		}
		t.Run(name, func(t *testing.T) {
			expr := strconv.FormatFloat(window, 'g', -1, 64)
			if math.IsNaN(window) {
				expr = `("nan"+0)`
			} else if math.IsInf(window, 1) {
				expr = `("inf"+0)`
			} else if math.IsInf(window, -1) {
				expr = `-("inf"+0)`
			}
			cmd := referenceAWKCommand(t,
				`BEGIN { x=`+expr+`; n=int(x/4+0.5); if(n<2)n=2; printf "%.0f", n }`,
			)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox poll-count reference: %v", err)
			}
			want64, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox poll count %q: %v", out, err)
			}
			if got := unRatePollCount(window, 4); got != clampInt64ToInt(want64) {
				t.Fatalf("unRatePollCount(%v,4)=%d, BusyBox=%d", window, got, want64)
			}
			if got := calibrationPollCount(window, 4); got != clampInt64ToInt(want64) {
				t.Fatalf("calibrationPollCount(%v,4)=%d, BusyBox=%d", window, got, want64)
			}
		})
	}
}

func TestUnRateLagMatchesBusyBoxIntOverflow(t *testing.T) {
	for _, tc := range []struct {
		name string
		win  float64
		k    int
		dtp  float64
	}{
		{name: "large but representable", win: 1e8, k: 25_000_000, dtp: 4},
		{name: "int overflow clamps to one not capacity", win: 1e20, k: 25_000_000, dtp: 4},
		{name: "positive infinity clamps to one", win: math.Inf(1), k: 25_000_000, dtp: 4},
		{name: "NaN clamps to one", win: math.NaN(), k: 25_000_000, dtp: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expr := strconv.FormatFloat(tc.win, 'g', -1, 64)
			if math.IsInf(tc.win, 1) {
				expr = `("inf"+0)`
			} else if math.IsNaN(tc.win) {
				expr = `("nan"+0)`
			}
			cmd := referenceAWKCommand(t,
				`BEGIN { w=`+expr+`; k=`+strconv.Itoa(tc.k)+`; dtp=`+strconv.FormatFloat(tc.dtp, 'g', -1, 64)+`; l=int(w/((dtp>0)?dtp:1)+0.5); if(l<1)l=1; if(l>k)l=k; printf "%.0f", l }`,
			)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox lag reference: %v", err)
			}
			want64, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox lag %q: %v", out, err)
			}
			if got := unRateLag(tc.win, tc.k, tc.dtp); int64(got) != want64 {
				t.Fatalf("unRateLag(%v,%d,%v)=%d, BusyBox=%d", tc.win, tc.k, tc.dtp, got, want64)
			}
		})
	}
}

func TestUnRateRingUsesSparseStorageForLargeAWKCapacity(t *testing.T) {
	const capacity = 25_000_000
	t0 := time.Unix(1_800_000_000, 0)
	ring := unRateRing{
		capacity: capacity,
		n:        capacity - 1,
		sparse: map[int]unRateSample{
			capacity - 1: {at: t0, value: 100},
		},
	}
	got := ring.rate(capacity, 4, 4, 200, t0.Add(4*time.Second), t0)
	if math.Abs(got-25) > 1e-9 {
		t.Fatalf("sparse large-capacity rate=%.9f, want 25", got)
	}
	if len(ring.times) != 0 || len(ring.values) != 0 || ring.sparse == nil || len(ring.sparse) != 2 {
		t.Fatalf("large-capacity ring was not sparse: times=%d values=%d sparse=%d", len(ring.times), len(ring.values), len(ring.sparse))
	}
}

func TestBusyBoxAWKIntNativeOverflow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value float64
		expr  string
	}{
		{name: "fraction truncates", value: 3.9, expr: "3.9"},
		{name: "large representable", value: 1e12, expr: "1e12"},
		{name: "positive overflow", value: 1e20, expr: "1e20"},
		{name: "negative overflow", value: -1e20, expr: "-1e20"},
		{name: "positive infinity", value: math.Inf(1), expr: `("inf"+0)`},
		{name: "negative infinity", value: math.Inf(-1), expr: `-("inf"+0)`},
		{name: "NaN", value: math.NaN(), expr: `("nan"+0)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := referenceAWKCommand(t, `BEGIN { n=int(`+tc.expr+`); printf "%.0f", n }`)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox int reference: %v", err)
			}
			want, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox int %q: %v", out, err)
			}
			if got := busyBoxAWKInt(tc.value); got != want {
				t.Fatalf("busyBoxAWKInt(%v)=%d, BusyBox int()=%d", tc.value, got, want)
			}
		})
	}
}
