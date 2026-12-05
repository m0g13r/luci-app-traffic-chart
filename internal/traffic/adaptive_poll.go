package traffic

import (
	"math"
	"time"
)

// PollScheduler ports trafficchart-agg's adaptive poll cadence. The interval
// is an integer number of seconds, and Finish returns the sleep AFTER the work
// completed (the shell implementation uses int(interval-work+0.999), minimum 1s).
type PollScheduler struct {
	base          time.Duration
	maxSeconds    float64
	current       time.Duration
	budget        float64
	saturatedRuns int
	lastWorkMS    float64
	maxDisplay    int
	maxDisplaySet bool
}

func NewPollScheduler(base, max time.Duration, budget float64) *PollScheduler {
	if base < time.Second {
		base = time.Second
	}
	base = time.Duration(math.Ceil(base.Seconds())) * time.Second
	if max < base {
		max = base
	}
	maxSeconds := max.Seconds()
	return &PollScheduler{base: base, maxSeconds: maxSeconds, current: base, budget: budget}
}

// Finish updates the interval using the same thresholds and half-gap
// convergence as the original AWK implementation, then returns its next wait.
// SetIntervalMaxDisplay preserves BusyBox awk's printf("%d") rendering for
// non-finite INTERVAL_MAX values while the scheduler uses a safe finite bound.
func (s *PollScheduler) SetIntervalMaxDisplay(value int) {
	if s == nil {
		return
	}
	s.maxDisplay, s.maxDisplaySet = value, true
}

func (s *PollScheduler) Finish(work time.Duration) time.Duration {
	if s == nil {
		return time.Second
	}
	workSeconds := work.Seconds()
	intervalSeconds := s.current.Seconds()
	if workSeconds > intervalSeconds*s.budget && s.current.Seconds() < s.maxSeconds {
		s.current += time.Second
	} else if awkLess(workSeconds, intervalSeconds*s.budget*0.5) && s.current > s.base {
		// The AWK loop computes tgt and step before clamping poll_interval
		// back to INTERVAL. Do not clamp tgt itself: when tgt is below the
		// base interval, or int() overflows for NaN/Inf, that larger step is
		// observable because the final interval is clamped only afterwards.
		targetSeconds := float64(busyBoxAWKInt(workSeconds/(s.budget*0.5))) + 1
		stepSeconds := busyBoxAWKInt((intervalSeconds - targetSeconds) / 2)
		if stepSeconds < 1 {
			stepSeconds = 1
		}
		// Avoid overflowing time.Duration when AWK's step is enormous. Any
		// step at least as large as the remaining interval gap clamps to base.
		if float64(stepSeconds) >= intervalSeconds-s.base.Seconds() {
			s.current = s.base
		} else {
			s.current -= time.Duration(stepSeconds) * time.Second
			if s.current < s.base {
				s.current = s.base
			}
		}
	}

	if s.current.Seconds() >= s.maxSeconds && workSeconds > s.current.Seconds()*s.budget {
		s.saturatedRuns++
	} else {
		s.saturatedRuns = 0
	}
	s.lastWorkMS = math.RoundToEven(float64(work) / float64(time.Millisecond))

	// Preserve the legacy int(interval - work_elapsed + 0.999) expression,
	// rather than replacing it with a mathematically exact ceil: this is the
	// timing rule used by the original BusyBox AWK service.
	waitSeconds := busyBoxAWKInt(s.current.Seconds() - workSeconds + 0.999)
	if waitSeconds < 1 {
		waitSeconds = 1
	}
	// time.Duration stores nanoseconds in int64. On 64-bit hosts the AWK
	// sleep counter can still fit in int64 while its seconds-to-nanoseconds
	// conversion does not; saturate to the largest representable timer value.
	maxDurationSeconds := int64(^uint64(0)>>1) / int64(time.Second)
	if uint64(waitSeconds) > uint64(maxDurationSeconds) {
		return time.Duration(1<<63 - 1)
	}
	return time.Duration(waitSeconds) * time.Second
}

// Status is the load object that the next snapshot publishes. In the legacy
// daemon, emit() runs before the current loop computes its work duration, so
// this intentionally describes the completed previous cycle.
func (s *PollScheduler) Status() Load {
	if s == nil {
		return Load{}
	}
	maxDisplay := int(s.maxSeconds)
	if s.maxDisplaySet {
		maxDisplay = s.maxDisplay
	}
	return Load{
		WorkMS:      s.lastWorkMS,
		Interval:    int(s.current / time.Second),
		IntervalMax: maxDisplay,
		Saturated:   boolInt(s.saturatedRuns >= 3),
	}
}

// SaturationLogDue matches the original one-shot warning at the fifth
// consecutive poll pinned at INTERVAL_MAX and still over its work budget.
func (s *PollScheduler) SaturationLogDue() bool {
	return s != nil && s.saturatedRuns == 5
}
