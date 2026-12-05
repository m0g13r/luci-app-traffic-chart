package traffic

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MemoryGuard mirrors trafficchart-common's tc_mem_watch policy for the Go
// processes: establish a settled RSS baseline (or a 10-minute fallback), then
// request a graceful process restart when RSS exceeds the baseline by the
// configured allowance. OpenWrt procd respawns the exited instance.
// ErrMemoryGuardRestart marks a supervised helper exit that must be surfaced
// with the restart status expected by procd. It is distinct from an ordinary
// helper failure so capture can finish its in-process stream cleanup first.
var ErrMemoryGuardRestart = errors.New("memory guard restart required")

type MemoryGuard struct {
	Enabled     bool
	LimitKB     uint64
	MinKB       uint64
	SampleEvery time.Duration
	Started     time.Time
	Age         time.Duration
	BaselineKB  uint64
	PreviousKB  uint64
	LastSample  time.Time
}

func NewMemoryGuard(enabled bool, limitMB int, now time.Time) *MemoryGuard {
	if limitMB < 8 {
		limitMB = 8
	}
	return &MemoryGuard{
		Enabled: enabled, LimitKB: uint64(limitMB) * 1024, MinKB: 8 * 1024,
		SampleEvery: 30 * time.Second, Started: now,
	}
}

func NewMemoryGuardFromUCI(now time.Time) *MemoryGuard {
	uci := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	enabled := strings.TrimSpace(env("MEM_GUARD", uciOr(uci, "mem_guard", "1"))) != "0"
	limit := positiveInt(env("MEM_LIMIT_MB", uciOr(uci, "mem_limit_mb", "48")), 48)
	return NewMemoryGuard(enabled, limit, now)
}

func uciOr(values map[string]string, key, fallback string) string {
	if v := strings.TrimSpace(values[key]); v != "" {
		return v
	}
	return fallback
}

// ShouldRestart samples /proc/<pid>/status when its interval is due. The
// baseline is accepted after two stable samples (<1 MiB growth), but never
// later than ten minutes after process startup.
func (g *MemoryGuard) ShouldRestart(pid int, now time.Time) (bool, uint64, uint64) {
	if g == nil || !g.Enabled {
		return false, 0, g.BaselineKB
	}
	if !g.LastSample.IsZero() && now.Sub(g.LastSample) < g.SampleEvery {
		return false, 0, g.BaselineKB
	}
	g.LastSample = now
	g.Age = now.Sub(g.Started)
	rss, ok := readRSSKB(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	return g.shouldRestartWithRSS(rss, ok, now)
}

func (g *MemoryGuard) shouldRestartWithRSS(rss uint64, ok bool, now time.Time) (bool, uint64, uint64) {
	if !ok {
		return false, 0, g.BaselineKB
	}
	if g.BaselineKB == 0 {
		stable := g.Age >= 2*g.SampleEvery && rss <= g.PreviousKB+1024
		if stable || g.Age >= 10*time.Minute {
			g.BaselineKB = rss
		}
		g.PreviousKB = rss
		return false, rss, g.BaselineKB
	}
	return rss > g.BaselineKB+g.LimitKB, rss, g.BaselineKB
}

// vmRSSLineRE is the sed expression of tc_mem_watch:
// sed -n 's/^VmRSS:[[:space:]]*\([0-9][0-9]*\).*/\1/p'
var vmRSSLineRE = regexp.MustCompile(`^VmRSS:[ \t\n\v\f\r]*([0-9]+)`)

func readRSSKB(path string) (uint64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	// sed prints every matching line; a VmRSS line without leading digits
	// prints nothing and the scan continues.
	for _, line := range strings.Split(string(b), "\n") {
		m := vmRSSLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, e := strconv.ParseUint(m[1], 10, 64)
		if e != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
