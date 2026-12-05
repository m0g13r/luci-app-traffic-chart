package traffic

import (
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPollSchedulerRaisesIntervalAndUsesShellSleepRounding(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 8*time.Second, 0.5)
	wait := s.Finish(3 * time.Second)
	status := s.Status()
	if status.Interval != 5 || status.IntervalMax != 8 || status.WorkMS != 3000 {
		t.Fatalf("status after expensive poll = %#v, want interval 5/max 8/work 3000ms", status)
	}
	if wait != 2*time.Second {
		t.Fatalf("next wait = %s, want ceil(5-3)=2s", wait)
	}
}

func TestPollSchedulerReducesIntervalByHalfGapLikeAWK(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 10*time.Second, 0.5)
	for i := 0; i < 6; i++ {
		s.Finish(5 * time.Second)
	}
	if got := s.Status().Interval; got != 10 {
		t.Fatalf("interval after sustained expensive polls = %d, want 10", got)
	}
	wait := s.Finish(time.Second)
	status := s.Status()
	if status.Interval != 8 {
		t.Fatalf("interval after cheap poll = %d, want 8 (half the gap to target 5)", status.Interval)
	}
	if wait != 7*time.Second {
		t.Fatalf("next wait = %s, want ceil(8-1)=7s", wait)
	}
}

func TestPollSchedulerClampsWaitAndReportsSaturationAfterThreePolls(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 5*time.Second, 0.5)
	for i := 0; i < 3; i++ {
		wait := s.Finish(4 * time.Second)
		if wait != time.Second {
			t.Fatalf("over-budget poll wait = %s, want minimum 1s", wait)
		}
		wantSaturated := 0
		if i >= 2 {
			wantSaturated = 1
		}
		if got := s.Status().Saturated; got != wantSaturated {
			t.Fatalf("saturated after poll %d = %d, want %d", i+1, got, wantSaturated)
		}
	}
}

func TestPollSchedulerUsesLegacyPlusPointNineNineNineSleepRule(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 4*time.Second, 0.45)
	// int(4 - 0.9999 + 0.999) is 3 in the AWK original; an exact ceil
	// implementation would incorrectly wait 4 seconds.
	wait := s.Finish(999900 * time.Microsecond)
	if wait != 3*time.Second {
		t.Fatalf("legacy rounded wait = %s, want 3s", wait)
	}
}

func TestPollSchedulerCentisecondWaitMatchesAwkExpression(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 4*time.Second, 10)
	if got := s.Finish(990 * time.Millisecond); got != 4*time.Second {
		t.Fatalf("wait after 990ms work = %s, want 4s", got)
	}
	if got := s.Finish(time.Second); got != 3*time.Second {
		t.Fatalf("wait after 1s work = %s, want 3s", got)
	}
}

func TestPollSchedulerNaNBudgetUsesBusyBoxLessThanBranch(t *testing.T) {
	// BusyBox's NaN comparison enters the cheap-poll branch. Its int(NaN)
	// result is LONG_MIN, so the computed half-gap step is enormous and the
	// final poll interval clamps directly to INTERVAL (not one second closer).
	s := NewPollScheduler(4*time.Second, 20*time.Second, math.NaN())
	s.current = 6 * time.Second
	if got := s.Finish(time.Second); got != 3*time.Second {
		t.Fatalf("sleep after NaN-budget reduction=%s, want 3s", got)
	}
	if got := s.Status().Interval; got != 4 {
		t.Fatalf("interval after NaN-budget poll=%d, want 4", got)
	}
}

func TestPollSchedulerCheapTargetMatchesBusyBoxAWK(t *testing.T) {
	for _, tc := range []struct {
		name       string
		budgetExpr string
		budget     float64
	}{
		{name: "ordinary target above base", budgetExpr: "0.5", budget: 0.5},
		{name: "target below base", budgetExpr: "4", budget: 4},
		{name: "positive infinity", budgetExpr: `("inf"+0)`, budget: math.Inf(1)},
		{name: "NaN overflow target", budgetExpr: `("nan"+0)`, budget: math.NaN()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := referenceAWKCommand(t, `BEGIN {
				work_elapsed=1; poll_interval=6; INTERVAL=4; INTERVAL_MAX=20
				ADAPT_BUDGET=`+tc.budgetExpr+`
				if(work_elapsed > poll_interval*ADAPT_BUDGET && poll_interval < INTERVAL_MAX) poll_interval++
				else if(work_elapsed < poll_interval*ADAPT_BUDGET*0.5 && poll_interval > INTERVAL) {
					tgt=int(work_elapsed/(ADAPT_BUDGET*0.5))+1
					step=int((poll_interval-tgt)/2); if(step<1)step=1
					poll_interval-=step; if(poll_interval<INTERVAL)poll_interval=INTERVAL
				}
				printf "%.0f", poll_interval
			}`)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("BusyBox adaptive-poll reference: %v", err)
			}
			want, err := strconv.Atoi(strings.TrimSpace(string(out)))
			if err != nil {
				t.Fatalf("parse BusyBox interval %q: %v", out, err)
			}
			s := NewPollScheduler(4*time.Second, 20*time.Second, tc.budget)
			s.current = 6 * time.Second
			s.Finish(time.Second)
			if got := s.Status().Interval; got != want {
				t.Fatalf("scheduler interval=%d, BusyBox AWK=%d (output %q)", got, want, out)
			}
		})
	}
}

func TestPollSchedulerKeepsZeroBudgetAWKCoercion(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 6*time.Second, 0)
	s.Finish(time.Second)
	if got := s.Status().Interval; got != 5 {
		t.Fatalf("zero-budget interval = %d, want 5", got)
	}
	// With a zero budget, neither the > nor < comparison is true at zero work.
	s.Finish(0)
	if got := s.Status().Interval; got != 5 {
		t.Fatalf("zero-budget second interval = %d, want 5", got)
	}
}

func TestBuildSnapshotPublishesZeroLoadIntervalBeforeFirstAdaptiveCycle(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second, IntervalMax: 20 * time.Second, RateWin: 20 * time.Second})
	got := a.BuildSnapshot(time.Now(), 99*time.Second).Load
	if got.Interval != 0 || got.WorkMS != 0 || got.IntervalMax != 20 || got.Saturated != 0 {
		t.Fatalf("initial snapshot load status = %#v, want AWK-initialized zeros and interval_max=20", got)
	}
}

func TestBuildSnapshotPublishesSchedulerIntervalNotRateWindow(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second, RateWin: 20 * time.Second})
	a.SetLoadStatus(Load{WorkMS: 1250, Interval: 6, IntervalMax: 20, Saturated: 1})
	got := a.BuildSnapshot(time.Now(), 99*time.Second).Load
	if got.Interval != 6 || got.IntervalMax != 20 || got.WorkMS != 1250 || got.Saturated != 1 {
		t.Fatalf("snapshot load status = %#v", got)
	}
}

func TestPollSchedulerSupportsFractionalCeilingLikeAWK(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 4500*time.Millisecond, 0.5)
	s.Finish(3 * time.Second)
	if got := s.Status(); got.Interval != 5 || got.IntervalMax != 4 {
		t.Fatalf("fractional-ceiling status = %#v, want interval=5 and printed max=4", got)
	}
}

func TestPollSchedulerRoundsWorkMSLikePrintf(t *testing.T) {
	s := NewPollScheduler(4*time.Second, 4*time.Second, 0.5)
	s.Finish(2500 * time.Microsecond)
	if got := s.Status().WorkMS; got != 2 {
		t.Fatalf("work_ms=%v, want 2 (printf ties-to-even)", got)
	}
}

func TestParseProcUptimeCentiseconds(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int64
	}{
		{input: "123.45 456.78", want: 12345},
		{input: "7.1 0.2", want: 710},
		{input: "7 0", want: 700},
		{input: "7.123 0", want: 712},
	} {
		got, ok := parseProcUptimeCentiseconds(tc.input)
		if !ok || got != tc.want {
			t.Errorf("parseProcUptimeCentiseconds(%q)=(%d,%v), want (%d,true)", tc.input, got, ok, tc.want)
		}
	}
	for _, input := range []string{"", "x.20 0", "-1.00 0", "92233720368547759.00 0"} {
		if got, ok := parseProcUptimeCentiseconds(input); ok {
			t.Errorf("parseProcUptimeCentiseconds(%q)=(%d,true), want invalid", input, got)
		}
	}
}

func TestPollSchedulerSleepIntUsesBusyBoxNativeWidth(t *testing.T) {
	s := NewPollScheduler(time.Second, time.Duration(1<<63-1), 0)
	s.current = time.Duration(1<<63 - 1)
	interval := strconv.FormatFloat(s.current.Seconds(), 'g', 17, 64)
	cmd := referenceAWKCommand(t, `BEGIN {
		poll_interval=`+interval+`; work_elapsed=0
		sleep_for=int(poll_interval-work_elapsed+0.999)
		if(sleep_for<1)sleep_for=1
		printf "%.0f", sleep_for
	}`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("BusyBox sleep-int reference: %v", err)
	}
	want, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		t.Fatalf("parse BusyBox sleep duration %q: %v", out, err)
	}
	if want < 1 {
		want = 1
	}
	wantDuration := time.Duration(want) * time.Second
	maxDurationSeconds := int64(^uint64(0)>>1) / int64(time.Second)
	if want > maxDurationSeconds {
		wantDuration = time.Duration(1<<63 - 1)
	}
	got := s.Finish(0)
	if got != wantDuration {
		t.Fatalf("scheduler wait=%s, representable BusyBox AWK wait=%s (raw %d seconds, output %q)", got, wantDuration, want, out)
	}
}
