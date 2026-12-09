package traffic

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPollUsesPerFlowDeltasAndSkipsLANLocal(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	t0 := time.Now()
	outbound, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	local, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=192.168.1.1 sport=50001 dport=53 packets=5 bytes=500 src=192.168.1.1 dst=192.168.1.22 sport=53 dport=50001 packets=5 bytes=500")
	if err != nil {
		t.Fatal(err)
	}

	// First poll establishes baselines without counting pre-existing bytes.
	// parse_pass() only runs app_account() in resolve_only mode for flows
	// without a delta, which returns before acct(): no app row exists yet
	// (measured against the shipped trafficchart-agg under BusyBox).
	a.Poll([]Flow{outbound, local}, t0)
	if len(a.apps) != 0 {
		t.Fatalf("warm baseline must not create app rows: %#v", a.apps)
	}

	outbound.Bytes[0] += 200
	outbound.Bytes[1] += 100
	outbound.Packets[0] += 2
	outbound.Packets[1] += 1
	local.Bytes[0] += 300
	a.Poll([]Flow{outbound, local}, t0.Add(time.Second))
	if got := a.apps["HTTPS"].OutBytes; got != 200 {
		t.Fatalf("out bytes=%d", got)
	}
	if got := a.apps["HTTPS"].InBytes; got != 100 {
		t.Fatalf("in bytes=%d", got)
	}
	if len(a.apps) != 1 {
		t.Fatalf("LAN-router service should be excluded; apps=%v", a.apps)
	}
	if got := a.devices["192.168.1.22"].OutBytes; got != 200 {
		t.Fatalf("device out=%d", got)
	}
}

func TestIncompleteConntrackPollPreservesFlowsButAdvancesOtherPollStages(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, RateWin: 2 * time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	a.Poll([]Flow{flow}, t0)
	flow.Bytes[0] += 200
	flow.Bytes[1] += 100
	flow.Packets[0] += 2
	flow.Packets[1]++
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	key := flow.Key()
	before, ok := a.previous[key]
	if !ok || a.active != 1 || len(a.flows) == 0 {
		t.Fatalf("initial flow baseline missing: active=%d rows=%d baseline=%#v", a.active, len(a.flows), before)
	}
	beforeSnapshots := len(a.rateSnapshots)
	beforePoll := a.pollSequence
	beforeProxyPoll := a.proxyPoll

	// The shell parse_pass() returns early on a read error but the outer loop
	// still updates independent inputs/rates and publishes the previous flows.
	a.PollIncomplete(nil, false, t0.Add(2*time.Second))
	if a.active != 1 || len(a.flows) == 0 {
		t.Fatalf("incomplete poll dropped previous live flows: active=%d rows=%d", a.active, len(a.flows))
	}
	if got := a.previous[key]; got != before {
		t.Fatalf("incomplete poll changed conntrack baseline: got=%#v want=%#v", got, before)
	}
	if a.pollSequence != beforePoll+1 || a.proxyPoll != beforeProxyPoll+1 {
		t.Fatalf("poll counters did not advance: sequence=%d proxy=%d", a.pollSequence, a.proxyPoll)
	}
	if len(a.rateSnapshots) != beforeSnapshots+1 || !a.lastPoll.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("non-conntrack stages did not advance: snapshots=%d lastPoll=%s", len(a.rateSnapshots), a.lastPoll)
	}
}

func TestHistoryWritesOrderedOneBucketPerLine(t *testing.T) {
	cfg := Config{OutputDir: t.TempDir(), Interval: time.Second, HistoryEvery: time.Minute, HistoryKeep: 5}
	a := NewAggregator(cfg)
	a.histIn = 123
	a.histOut = 456
	a.histApps["HTTPS"] = &Counts{InBytes: 123, OutBytes: 456}
	now := time.Unix(1800000000, 0)
	if err := a.WriteHistory(now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(cfg.OutputDir + "/history.json")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 || lines[0] != "[" || lines[2] != "]" {
		t.Fatalf("unexpected history layout: %q", string(b))
	}
	if !strings.HasPrefix(lines[1], `{"t":1800000000,"dt":`) {
		t.Fatalf("bucket property order is not compatible with legacy reader: %s", lines[1])
	}
	if !strings.Contains(lines[1], `"sh":{"rx":[0,0,0],"tx":[0,0,0]}`) {
		t.Fatalf("missing shaper history tuple: %s", lines[1])
	}
}

func TestRouterOriginatedWANFlowUsesRouterDevice(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs: map[netip.Addr]bool{
			netip.MustParseAddr("192.168.1.1"):   true,
			netip.MustParseAddr("198.51.100.10"): true,
		},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 udp 17 20 src=198.51.100.10 dst=203.0.113.20 sport=50000 dport=443 packets=5 bytes=500 src=203.0.113.20 dst=198.51.100.10 sport=443 dport=50000 packets=4 bytes=400")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	a.Poll([]Flow{f}, t0)
	f.Bytes[0] += 50
	f.Bytes[1] += 10
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if got := a.devices["router"]; got == nil || got.OutBytes != 50 || got.Name != "Router" {
		t.Fatalf("router traffic not attributed: %#v", got)
	}
}

func TestHistoryUsesLegacyCustomHourAndDayDivisors(t *testing.T) {
	out := t.TempDir()
	start := time.Date(2026, 2, 3, 10, 0, 0, 0, time.Local)
	a := NewAggregator(Config{
		OutputDir: out, Interval: time.Second, HistoryEvery: 24 * time.Hour,
		HistoryHourSeconds: 1800, HistoryDaySeconds: 43200,
	})
	a.histStarted = start
	a.histHour.started = start
	a.histDay.started = start

	// The first valid hist_tick() only establishes hkey[2]/hkey[3]; it must
	// not emit a bucket even if the process started before the first poll.
	if err := a.TickHistory(start.Add(31 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "history_1h.json")); !os.IsNotExist(err) {
		t.Fatalf("first history tick unexpectedly closed hourly bucket: stat err=%v", err)
	}
	// 10:31 -> 11:00 crosses a 30-minute divisor boundary; the AWK tier
	// closes on that key transition rather than a hard-coded wall-hour.
	a.addTotals("HTTPS", trafficClass{deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "phone", remote: "203.0.113.8"}, 10, 20, 1, 2, true)
	if err := a.TickHistory(start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "history_1h.json")); err != nil {
		t.Fatalf("custom 1800-second hourly divisor did not close: %v", err)
	}

	dayOut := t.TempDir()
	day := NewAggregator(Config{
		OutputDir: dayOut, Interval: time.Second, HistoryEvery: 48 * time.Hour,
		HistoryHourSeconds: 3600, HistoryDaySeconds: 43200,
	})
	day.histStarted = start
	day.histHour.started = start
	day.histDay.started = start
	if err := day.TickHistory(start); err != nil {
		t.Fatal(err)
	}
	day.addTotals("HTTPS", trafficClass{deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "phone", remote: "203.0.113.8"}, 30, 40, 3, 4, true)
	if err := day.TickHistory(time.Date(2026, 2, 3, 12, 0, 0, 0, time.Local)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dayOut, "history_1d.json")); err != nil {
		t.Fatalf("custom 43200-second daily divisor did not close: %v", err)
	}
}

func TestHistoryWritesSubTenMinuteCustomHourBuckets(t *testing.T) {
	out := t.TempDir()
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("HOUR_SEC", "300")
	t.Setenv("LAN_CIDRS", "192.168.1.0/24")
	loaded, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.HistoryHourSeconds != 300 {
		t.Fatalf("HOUR_SEC=300 loaded as %v", loaded.HistoryHourSeconds)
	}
	start := time.Date(2026, 2, 3, 10, 0, 0, 0, time.Local)
	cfg := loaded
	cfg.OutputDir, cfg.Interval, cfg.HistoryEvery = out, time.Second, 24*time.Hour
	cfg.HistoryDaySeconds = 86400
	a := NewAggregator(cfg)
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	a.histStarted = start
	a.histHour.started = start
	a.histDay.started = start
	a.hourBucketKey, a.dayBucketKey = historyBucketKeys(start, cfg)
	a.historyBucketKeysSet = true
	a.addTotals("HTTPS", trafficClass{deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "phone", remote: "203.0.113.8"}, 300, 600, 3, 6, true)

	closeAt := start.Add(5 * time.Minute)
	startHourKey, _ := historyBucketKeys(start, cfg)
	closeHourKey, _ := historyBucketKeys(closeAt, cfg)
	if startHourKey == closeHourKey {
		t.Fatal("fixture did not cross the configured 300-second HOUR_SEC boundary")
	}
	if err := a.TickHistory(closeAt); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "history_1h.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []HistoryBucket
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DT != 300 || rows[0].In != 300 || rows[0].Out != 600 {
		t.Fatalf("custom short hourly bucket = %#v, want one 300-second bucket with 300/600 bytes", rows)
	}
}

func TestHistoryKeepsIndependentHourlyAndDailyWindows(t *testing.T) {
	out := t.TempDir()
	cfg := Config{OutputDir: out, Interval: time.Second, HistoryEvery: 10 * time.Minute, HistoryKeep: 12, HistoryHourKeep: 48, HistoryDayKeep: 10}
	a := NewAggregator(cfg)
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 2, 3, 10, 30, 0, 0, time.Local)
	a.histStarted = start
	a.histHour.started = start
	a.histDay.started = start
	a.hourBucketKey, a.dayBucketKey = historyBucketKeys(start, a.cfg)
	a.historyBucketKeysSet = true
	class := trafficClass{deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "phone", deviceIP: "192.0.2.2", remote: "203.0.113.8"}
	a.addTotals("HTTPS", class, 100, 200, 1, 2, true)

	// At the next hour, tier 1 and tier 2 close independently; the day remains open.
	hourBoundary := start.Add(30 * time.Minute)
	if err := a.TickHistory(hourBoundary); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []HistoryBucket {
		t.Helper()
		b, err := os.ReadFile(out + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var rows []HistoryBucket
		if err := json.Unmarshal(b, &rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	five := read("history.json")
	hour := read("history_1h.json")
	day := read("history_1d.json")
	if len(five) != 1 || five[0].In != 100 || five[0].Out != 200 {
		t.Fatalf("unexpected 5m tier: %#v", five)
	}
	if len(hour) != 1 || hour[0].In != 100 || hour[0].Out != 200 {
		t.Fatalf("unexpected hourly tier: %#v", hour)
	}
	if len(day) != 0 {
		t.Fatalf("daily tier closed before local midnight: %#v", day)
	}

	nextDay := time.Date(2026, 2, 4, 0, 0, 0, 0, time.Local)
	if err := a.TickHistory(nextDay); err != nil {
		t.Fatal(err)
	}
	day = read("history_1d.json")
	if len(day) != 1 || day[0].In != 100 || day[0].Out != 200 {
		t.Fatalf("unexpected daily tier: %#v", day)
	}
}

func TestResetClearsAllThreeRuntimeHistoryMirrors(t *testing.T) {
	out := t.TempDir()
	cfg := Config{OutputDir: out, Interval: time.Second}
	a := NewAggregator(cfg)
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"history.json", "history_1h.json", "history_1d.json"} {
		if err := os.WriteFile(out+"/"+name, []byte("[{}]"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.ResetHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"history.json", "history_1h.json", "history_1d.json"} {
		b, err := os.ReadFile(out + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(b)) != "[]" {
			t.Fatalf("%s not reset: %s", name, b)
		}
	}
}

func TestShaperHistoryAccumulatesIndependentlyAcrossAllTiers(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second, HistoryEvery: time.Second})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	v := func(n uint64) *uint64 { return &n }
	now := time.Unix(1800000000, 0)
	a.UpdateTC(TCResult{SampledAt: now, RXDropped: v(100), RXECN: v(200), TXDropped: v(300), TXECN: v(400), RXBacklog: v(4), TXBacklog: v(8)})
	a.UpdateTC(TCResult{SampledAt: now.Add(time.Second), RXDropped: v(107), RXECN: v(209), TXDropped: v(312), TXECN: v(415), RXBacklog: v(6), TXBacklog: v(12)})
	if a.tcHistory.RX != [3]float64{7, 9, 6} || a.histHour.shaper.RX != [3]float64{7, 9, 6} || a.histDay.shaper.RX != [3]float64{7, 9, 6} {
		t.Fatalf("RX shaper windows not independent: 5m=%#v 1h=%#v 1d=%#v", a.tcHistory.RX, a.histHour.shaper.RX, a.histDay.shaper.RX)
	}
	if err := a.WriteHistory(now.Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.tcHistory.RX != [3]float64{} || a.histHour.shaper.RX != [3]float64{7, 9, 6} || a.histDay.shaper.RX != [3]float64{7, 9, 6} {
		t.Fatalf("5m close incorrectly reset longer shaper windows: 5m=%#v 1h=%#v 1d=%#v", a.tcHistory.RX, a.histHour.shaper.RX, a.histDay.shaper.RX)
	}
}

func TestMergeHistoryRowsPreservesLegacyTooltipShapeAndRuntimeWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	now := time.Unix(1800000100, 0)
	external := json.RawMessage(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"HTTPS":[1,2,[["host.example",1,2]]]},"d":{"aa:bb:cc:dd:ee:ff":[1,2,"phone",[["HTTPS",1,2]]]},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`)
	if !validHistoryRow(external, now) {
		t.Fatal("legacy tooltip row rejected")
	}
	if err := os.WriteFile(path, []byte(`[{"t":1800000000,"dt":90,"in":9,"out":8,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := mergeHistoryRows(path, []json.RawMessage{external}, 10, now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"dt":90`) || strings.Contains(string(b), `"dt":300`) {
		t.Fatalf("runtime row did not win timestamp conflict: %s", b)
	}
}

func TestValidHistoryRowRejectsDamagedRowsButKeepsLegacyTooltips(t *testing.T) {
	now := time.Unix(1800000100, 0)
	valid := []byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"HTTPS":[1,2,[["host.example",1,2]]]},"d":{"aa:bb:cc:dd:ee:ff":[1,2,"phone",[["HTTPS",1,2]]]},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`)
	if !validHistoryRow(valid, now) {
		t.Fatal("valid legacy tooltip row was rejected")
	}
	invalid := [][]byte{
		[]byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"HTTPS":[1]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`),
		[]byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0],"tx":[0,0,0]}}`),
		[]byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]},"extra":1}`),
		[]byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"bad\\q":[1,2]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`),
		[]byte(`{"t":1800000000,"dt":300,"in":null,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`),
		[]byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{"HTTPS":[null,2]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`),
		[]byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,null,0],"tx":[0,0,0]}}`),
	}
	for i, row := range invalid {
		if validHistoryRow(row, now) {
			t.Errorf("invalid fixture %d accepted: %s", i, row)
		}
	}
}

func TestResetClearsPersistenceBookkeepingWithoutDeletingArchiveState(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), PersistSec: time.Hour})
	target := &historyTargetState{config: HistoryTarget{Dir: "/mnt/test", Tiers: [3]bool{true, true, true}}, state: "ok", attached: true, saved: 123}
	for i := 0; i < 3; i++ {
		target.savedTime[i] = map[int64]bool{1800000000: true}
		target.rows[i] = 99
		target.pending[i] = 7
		target.conflict[i], target.bad[i], target.future[i] = true, true, true
		target.futureMax[i] = 1800001000
	}
	a.historyStore = &historyStore{cfg: a.cfg, targets: []*historyTargetState{target}}
	a.Reset(time.Unix(1800000200, 0))
	if target.saved != 0 || !target.attached || target.state != "ok" {
		t.Fatalf("target availability should remain, only generation tracking resets: %#v", target)
	}
	for i := 0; i < 3; i++ {
		if len(target.savedTime[i]) != 0 || target.rows[i] != 0 || target.pending[i] != 0 || target.conflict[i] || target.bad[i] || target.future[i] || target.futureMax[i] != 0 {
			t.Fatalf("persistence tracking not reset for tier %d: %#v", i, target)
		}
	}
}

func TestHistoryRowsConflictDetectedForSameTimestamp(t *testing.T) {
	old := json.RawMessage(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`)
	newer := json.RawMessage(`{"t":1800000000,"dt":301,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`)
	if !historyRowsConflict([]json.RawMessage{newer}, []json.RawMessage{old}) {
		t.Fatal("different payloads at the same timestamp should trigger compaction")
	}
	if historyRowsConflict([]json.RawMessage{old}, []json.RawMessage{old}) {
		t.Fatal("identical rows must not be treated as a conflict")
	}
}

func TestHistoryRowsLoadBeforeNTPClockIsPlausible(t *testing.T) {
	row := []byte(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`)
	if !validHistoryRow(row, time.Unix(100, 0)) {
		t.Fatal("valid persisted row should not be rejected while system clock is pre-NTP")
	}
}

func TestHistoryClockBecomesValidAfterBootClosesElapsedStartupBucket(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second, HistoryEvery: 5 * time.Minute})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	// The daemon's uptime-based ht0 marker starts at process startup even while
	// realtime is pre-NTP. Once wall_ok becomes true, the shell closes this
	// already-due 5m bucket immediately; only the hour/day keys are seeded.
	now := time.Unix(1800000000, 0)
	startup := now.Add(-6 * time.Minute)
	a.historyClockReady = false
	a.histStarted = startup
	a.histHour.started = startup
	a.histDay.started = startup
	a.histIn, a.histOut = 1234, 5678
	a.histApps["HTTPS"] = &Counts{InBytes: 1234, OutBytes: 5678}
	a.histHour.in, a.histDay.in = 1234, 1234
	a.histHour.out, a.histDay.out = 5678, 5678
	if err := a.TickHistory(now); err != nil {
		t.Fatal(err)
	}
	if !a.historyClockReady || !a.historyBucketKeysSet {
		t.Fatalf("first plausible wall tick did not initialize wall bucket keys: ready=%v keys=%v", a.historyClockReady, a.historyBucketKeysSet)
	}
	if !a.histStarted.Equal(now) {
		t.Fatalf("5m bucket start was not advanced after close: %v", a.histStarted)
	}
	if a.histHour.started != startup || a.histDay.started != startup {
		t.Fatalf("hour/day elapsed origins unexpectedly rebased: hour=%v day=%v", a.histHour.started, a.histDay.started)
	}
	b, err := os.ReadFile(filepath.Join(out, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []HistoryBucket
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("expected immediate first due history row after NTP, rows=%d err=%v data=%s", len(rows), err, b)
	}
	if rows[0].DT != 360 || rows[0].In != 1234 || rows[0].Out != 5678 {
		t.Fatalf("unexpected startup-spanning bucket: %#v", rows[0])
	}
}

func TestHistoryBucketsIncludeRelatedTooltipMatrices(t *testing.T) {
	out := t.TempDir()
	cfg := Config{OutputDir: out, Interval: time.Second, Tooltips: true, HistoryDetail: true}
	a := NewAggregator(cfg)
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	class := trafficClass{deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "Living Room", deviceIP: "192.0.2.10", remote: "203.0.113.20"}
	a.addTotals("HTTPS", class, 100, 200, 1, 2, true, "video.example")
	a.addTotals("QUIC", class, 50, 75, 1, 1, true, "video.example")
	now := time.Unix(1800000000, 0)
	if err := a.WriteHistory(now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rawRows []json.RawMessage
	if err := json.Unmarshal(b, &rawRows); err != nil || len(rawRows) != 1 {
		t.Fatalf("decode history raw rows: len=%d err=%v", len(rawRows), err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("decode history rows: len=%d err=%v", len(rows), err)
	}
	var apps, devices, hosts map[string][]json.RawMessage
	for field, target := range map[string]*map[string][]json.RawMessage{"a": &apps, "d": &devices, "h": &hosts} {
		if err := json.Unmarshal(rows[0][field], target); err != nil {
			t.Fatalf("decode %s: %v", field, err)
		}
	}
	appRow := apps["HTTPS"]
	if len(appRow) != 3 {
		t.Fatalf("app history row lacks related destinations: %#v", appRow)
	}
	var appRelated [][]json.RawMessage
	if err := json.Unmarshal(appRow[2], &appRelated); err != nil || len(appRelated) != 1 || string(appRelated[0][0]) != `"video.example"` {
		t.Fatalf("unexpected app related list: %s err=%v", appRow[2], err)
	}
	deviceRow := devices["aa:bb:cc:dd:ee:ff"]
	if len(deviceRow) != 4 || string(deviceRow[2]) != `"Living Room"` {
		t.Fatalf("device history row lacks display label/details: %#v", deviceRow)
	}
	var deviceRelated [][]json.RawMessage
	if err := json.Unmarshal(deviceRow[3], &deviceRelated); err != nil || len(deviceRelated) != 2 {
		t.Fatalf("unexpected device related list: %s err=%v", deviceRow[3], err)
	}
	hostRow := hosts["video.example"]
	if len(hostRow) != 3 {
		t.Fatalf("host history row lacks related devices: %#v", hostRow)
	}
	var hostRelated [][]json.RawMessage
	if err := json.Unmarshal(hostRow[2], &hostRelated); err != nil || len(hostRelated) != 1 || len(hostRelated[0]) != 4 || string(hostRelated[0][3]) != `"Living Room"` {
		t.Fatalf("unexpected host related list: %s err=%v", hostRow[2], err)
	}
	if !validHistoryRow(rawRows[0], now) {
		t.Fatalf("history row with related tooltip tuples failed archive validation: %s", rawRows[0])
	}
}

func TestHistoryTooltipDetailsCanBeDisabled(t *testing.T) {
	out := t.TempDir()
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second, Tooltips: false, HistoryDetail: true})
	if err := a.EnsureHistoryFiles(); err != nil {
		t.Fatal(err)
	}
	class := trafficClass{deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "phone", remote: "203.0.113.10"}
	a.addTotals("HTTPS", class, 100, 200, 1, 2, true, "example.net")
	if err := a.WriteHistory(time.Unix(1800000000, 0)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("decode history: len=%d err=%v", len(rows), err)
	}
	var apps map[string][]json.RawMessage
	if err := json.Unmarshal(rows[0]["a"], &apps); err != nil {
		t.Fatalf("decode apps: %v", err)
	}
	appRow := apps["HTTPS"]
	if len(appRow) != 2 {
		t.Fatalf("disabled tooltips should leave plain app pair: %#v", appRow)
	}
}

func TestSnapshotPopulatesLiveTooltipRows(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, Tooltips: true})
	class := trafficClass{
		deviceKey:  "aa:bb:cc:dd:ee:ff",
		deviceName: "Living Room",
		deviceIP:   "192.0.2.10",
		remote:     "203.0.113.20",
	}
	a.addTotals("HTTPS", class, 120, 340, 2, 3, true, "video.example")
	// PollWithWiFi normally applies the resolved DNS/SNI name to the live host row.
	if a.hosts["video.example"] == nil {
		t.Fatal("resolved host is not used as the live destination key")
	}

	snapshot := a.BuildSnapshot(time.Unix(1800000000, 0), 0)
	if got := len(snapshot.Apps["HTTPS"].Top); got != 1 {
		t.Fatalf("app live tooltip rows=%d, want 1: %#v", got, snapshot.Apps["HTTPS"].Top)
	}
	appRow, ok := snapshot.Apps["HTTPS"].Top[0].([]any)
	if !ok || len(appRow) != 3 || appRow[0] != "video.example" {
		t.Fatalf("unexpected app live tooltip row: %#v", snapshot.Apps["HTTPS"].Top[0])
	}
	deviceTop := snapshot.Devices[class.deviceKey].Top
	if len(deviceTop) != 1 {
		t.Fatalf("device live tooltip rows=%d, want 1: %#v", len(deviceTop), deviceTop)
	}
	deviceRow, ok := deviceTop[0].([]any)
	if !ok || len(deviceRow) != 3 || deviceRow[0] != "HTTPS" {
		t.Fatalf("unexpected device live tooltip row: %#v", deviceTop[0])
	}
	hostTop := snapshot.Hosts["video.example"].Top
	if len(hostTop) != 1 {
		t.Fatalf("host live tooltip rows=%d, want 1: %#v", len(hostTop), hostTop)
	}
	hostRow, ok := hostTop[0].([]any)
	if !ok || len(hostRow) != 5 || hostRow[0] != "Living Room" || hostRow[4] != class.deviceKey {
		t.Fatalf("unexpected host live tooltip row: %#v", hostTop[0])
	}
}

func TestLiveTooltipRefreshUsesLegacyPollCadence(t *testing.T) {
	cfg := Config{OutputDir: t.TempDir(), Interval: time.Second, Tooltips: true, TooltipEvery: 2}
	a := NewAggregator(cfg)
	now := time.Unix(1800000000, 0)
	firstClass := trafficClass{deviceKey: "aa:bb:cc:dd:ee:01", deviceName: "first", remote: "203.0.113.1"}
	secondClass := trafficClass{deviceKey: "aa:bb:cc:dd:ee:02", deviceName: "second", remote: "203.0.113.2"}
	a.addTotals("HTTPS", firstClass, 100, 0, 1, 0, true, "first.example")
	a.Poll(nil, now)
	first := a.BuildSnapshot(now, 0).Apps["HTTPS"].Top
	if len(first) != 1 || first[0].([]any)[0] != "first.example" {
		t.Fatalf("initial tooltip snapshot=%#v", first)
	}

	// A new larger relationship arrives on the next poll, but the default
	// TOOLTIP_EVERY=2 cadence deliberately retains the previous materialized
	// tooltip until the following poll.
	a.addTotals("HTTPS", secondClass, 1000, 0, 1, 0, true, "second.example")
	a.Poll(nil, now.Add(time.Second))
	second := a.BuildSnapshot(now.Add(time.Second), 0).Apps["HTTPS"].Top
	if len(second) != 1 || second[0].([]any)[0] != "first.example" {
		t.Fatalf("tooltip refreshed before TOOLTIP_EVERY elapsed: %#v", second)
	}

	a.Poll(nil, now.Add(2*time.Second))
	third := a.BuildSnapshot(now.Add(2*time.Second), 0).Apps["HTTPS"].Top
	if len(third) != 2 || third[0].([]any)[0] != "second.example" {
		t.Fatalf("tooltip did not refresh on the second poll: %#v", third)
	}
}

func TestLiveTooltipAdaptiveRefreshCadenceMatchesLegacyThresholds(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, Tooltips: true, TooltipEvery: -1, TooltipOptionsSet: true})
	if got := a.liveTooltipRefreshPeriod(); got != 1 {
		t.Fatalf("empty adaptive table period=%d want=1", got)
	}
	a.liveRelations.mxNextSlot = 2001
	a.liveRelations.pairNextSlot = 1001
	if got := a.liveTooltipRefreshPeriod(); got != 5 {
		t.Fatalf("medium adaptive table period=%d want=5", got)
	}
	a.liveRelations.mxNextSlot = 6001
	a.liveRelations.pairNextSlot = 3001
	if got := a.liveTooltipRefreshPeriod(); got != 10 {
		t.Fatalf("large adaptive table period=%d want=10", got)
	}
	// AWK reuses freed slots but retains mxcnt/npair high-water marks. The
	// adaptive cadence therefore must not speed up immediately after idle GC.
	a.liveRelations.relationSize = [3]int{}
	if got := a.liveTooltipRefreshPeriod(); got != 10 {
		t.Fatalf("adaptive period lost slot high-water after GC: %d want=10", got)
	}
}

func TestSnapshotOmitsLiveTooltipRowsWhenDisabled(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, Tooltips: false})
	class := trafficClass{deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "phone", remote: "203.0.113.9"}
	a.addTotals("HTTPS", class, 10, 20, 1, 1, true, "example.net")
	snapshot := a.BuildSnapshot(time.Unix(1800000000, 0), 0)
	if got := snapshot.Apps["HTTPS"].Top; got != nil {
		t.Fatalf("app Top should be omitted when tooltips are disabled, got %#v", got)
	}
	if got := snapshot.Devices[class.deviceKey].Top; len(got) != 0 {
		t.Fatalf("device Top should be empty when tooltips are disabled, got %#v", got)
	}
}

func TestRouterProxyAttributionMovesWANBytesToMatchingLANDevice(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:21"
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true, Tooltips: true, HistoryDetail: true,
		AttrPorts: []uint16{3128}, AttrMinBytes: 100, AttrMinShare: 0.25, AttrTolerance: 0.6,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.21"] = mac
	a.macName[mac] = "stream-box"

	routerWAN, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.20 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.20 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}
	clientProxy, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.21 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.21 sport=3128 dport=51000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Now()
	a.Poll([]Flow{routerWAN, clientProxy}, t0)
	routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
	clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second))

	if got := a.apps["HTTPS"].InBytes; got != 1000 {
		t.Fatalf("global app total must remain unchanged: %d", got)
	}
	device := a.devices[mac]
	if device == nil || device.InBytes != 950 || device.InPackets != 10 {
		t.Fatalf("proxy bytes were not moved to client device: %#v", device)
	}
	if device.ViaIn != 950 || device.ViaOut != 0 {
		t.Fatalf("via counters wrong: in=%d out=%d", device.ViaIn, device.ViaOut)
	}
	if router := a.devices["router"]; router == nil || router.InBytes != 50 || router.InPackets != 0 {
		t.Fatalf("unmatched router remainder wrong: %#v", router)
	}
	if device.InBPS < 949 || device.InBPS > 951 {
		t.Fatalf("device live rate was not reassigned over RATE_WIN: %.2f", device.InBPS)
	}
	if got := a.histDevices[mac]; got == nil || got.InBytes != 950 {
		t.Fatalf("5m history device transfer missing: %#v", got)
	}
	if got := a.histHour.devices[mac]; got == nil || got.InBytes != 950 {
		t.Fatalf("hourly history device transfer missing: %#v", got)
	}
	if got := a.histDay.devices[mac]; got == nil || got.InBytes != 950 {
		t.Fatalf("daily history device transfer missing: %#v", got)
	}
	snapshot := a.BuildSnapshot(t0.Add(time.Second), time.Millisecond)
	if len(snapshot.Devices[mac].Top) == 0 {
		t.Fatalf("device proxy tooltip row was not created: %#v", snapshot.Devices[mac].Top)
	}
	tooltipJSON, err := json.Marshal(snapshot.Devices[mac].Top)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tooltipJSON), "Proxy-Stream (via Router)") {
		t.Fatalf("unexpected proxy tooltip rows: %#v", snapshot.Devices[mac].Top)
	}
	hostDevices := a.liveRelations.hostDevices[historyKey("203.0.113.20")]
	if hostDevices[historyKey("router")] == nil || hostDevices[historyKey("router")].InBytes != 1000 {
		t.Fatalf("host→device tooltip must retain the original Router relation: %#v", hostDevices)
	}
	if hostDevices[historyKey(mac)] != nil {
		t.Fatalf("proxy match must not rewrite host→device tooltip relations: %#v", hostDevices)
	}
}

func TestRouterProxyAttributionReassignsHistoricalRateSnapshots(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:31"
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, RateWin: 2 * time.Second,
		AttrTotals: true, AttrPorts: []uint16{3128}, AttrMinBytes: 100,
		AttrTolerance: 0.6,
		LANPrefixes:   []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:     map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.31"] = mac
	a.macName[mac] = "delayed-proxy-client"

	routerWAN, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.31 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.31 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}
	clientProxy, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.31 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.31 sport=3128 dport=51000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{routerWAN, clientProxy}, t0) // warm baseline
	routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second)) // WAN leg arrives first
	clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(2*time.Second)) // LAN leg matches one poll later
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(3*time.Second))

	device := a.devices[mac]
	if device == nil || device.InBytes != 950 {
		t.Fatalf("delayed proxy bytes were not reassigned: %#v", device)
	}
	if device.InBPS > 1 {
		t.Fatalf("historical rate baseline retained already-attributed bytes: device rate %.2f B/s", device.InBPS)
	}
	if router := a.devices["router"]; router == nil || router.InBPS > 1 {
		t.Fatalf("router rate baseline retained already-attributed bytes: %#v", router)
	}

	// The baseline snapshot from the poll where WAN bytes first appeared must
	// contain the transferred counters, just like the shell rate ring.
	var baseline *rateSnapshot
	for i := range a.rateSnapshots {
		if a.rateSnapshots[i].poll == 2 {
			baseline = &a.rateSnapshots[i]
			break
		}
	}
	if baseline == nil {
		t.Fatal("missing source-poll rate snapshot")
	}
	if got := baseline.devices[mac].in; got != 950 {
		t.Fatalf("source-poll device rate baseline not reassigned: %d", got)
	}
	if got := baseline.devices["router"].in; got != 50 {
		t.Fatalf("source-poll router rate baseline not reduced: %d", got)
	}
}

func TestRouterProxyAttributionDoesNotUseMatchedClientsDNSForHostAndHistory(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:41"
	dir := t.TempDir()
	dnsMap := filepath.Join(dir, "dns.map")
	t0 := time.Unix(1800000000, 0)
	expiry := t0.Add(time.Hour).Unix()
	line := "192.168.1.41\t203.0.113.41\tstream.cdn.example.net\t\t" +
		fmt.Sprint(expiry) + "\tcategory-video\t" + fmt.Sprint(expiry) + "\n"
	if err := os.WriteFile(dnsMap, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, DNSMap: dnsMap, DNSOldMap: filepath.Join(dir, "dns.old"), DNSAnyClient: false,
		Interval: time.Second, AttrTotals: true, Tooltips: true, HistoryDetail: true,
		AttrPorts: []uint16{3128}, AttrMinBytes: 100, AttrMinShare: 0.25, AttrTolerance: 0.6,
		AlertGroups: []string{"category-video"},
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.41"] = mac
	a.macName[mac] = "stream-client"

	routerWAN, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.41 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.41 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}
	clientProxy, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.41 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.41 sport=3128 dport=51000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}

	a.Poll([]Flow{routerWAN, clientProxy}, t0) // establish both baselines
	routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second)) // WAN leg first
	clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(2*time.Second)) // client identified one poll later

	// trafficchart-agg resolves the router-WAN flow with clientip=Router.
	// A DNS row scoped only to the LAN client is not eligible when
	// DNS_ANY_CLIENT=0, even after ATTR later identifies that client.
	if got := a.hosts["203.0.113.41"]; got == nil || got.InBytes != 1000 || got.Warn {
		t.Fatalf("router-WAN host row changed to a matched client's DNS scope: %#v; all hosts=%#v", got, a.hosts)
	}
	if got := a.hosts[withWarningMarker("example.net")]; got != nil {
		t.Fatalf("client DNS leaked into router-WAN host totals: %#v", got)
	}
	for label, rows := range map[string]map[string]*HostRow{
		"5m": a.histHosts, "hour": a.histHour.hosts, "day": a.histDay.hosts,
	} {
		if got := rows["203.0.113.41"]; got == nil || got.InBytes != 1000 {
			t.Fatalf("%s host history must retain router resolver scope: %#v", label, got)
		}
		if rows[withWarningMarker("example.net")] != nil {
			t.Fatalf("%s history leaked client DNS into router-WAN sample: %#v", label, rows)
		}
	}

	var source *rateSnapshot
	var sourceHosts map[string]rateCounters
	for i := range a.rateSnapshots {
		if a.rateSnapshots[i].poll == 2 {
			source = &a.rateSnapshots[i]
			sourceHosts = a.rateSnapshotHostsView(i)
			break
		}
	}
	if source == nil || sourceHosts["203.0.113.41"].in != 1000 || sourceHosts[withWarningMarker("example.net")].in != 0 {
		t.Fatalf("rate snapshot used matched-client DNS instead of router scope: %#v", source)
	}

	appDest := a.liveRelations.appDest["HTTPS"]
	if appDest[historyKey("203.0.113.41")] == nil || appDest[historyKey("203.0.113.41")].InBytes != 1000 {
		t.Fatalf("app→host tooltip must retain the original destination key: %#v", appDest)
	}
	hostDevices := a.liveRelations.hostDevices[historyKey("203.0.113.41")]
	if hostDevices[historyKey("router")] == nil || hostDevices[historyKey("router")].InBytes != 1000 {
		t.Fatalf("host→device tooltip must retain Router as the original device: %#v", hostDevices)
	}
	if hostDevices[historyKey(mac)] != nil {
		t.Fatalf("host→device tooltip leaked delayed client attribution: %#v", hostDevices)
	}

	// A later WAN increment must still use the resolver scope of the
	// router-originated tuple, not the client discovered by volume matching.
	routerWAN.Bytes[1] += 200
	routerWAN.Packets[1] += 2
	clientProxy.Bytes[1] += 190
	clientProxy.Packets[1] += 2
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(3*time.Second))
	for _, row := range a.flows {
		if row.Dst == "203.0.113.41" && row.Host == "stream.cdn.example.net" {
			t.Fatalf("live proxy flow used matched-client DNS outside DNS_ANY_CLIENT scope: %#v", row)
		}
	}
}

func TestRouterProxyAttributionDoesNotDoubleCountWiFiStationCounters(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:22"
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrPorts: []uint16{3128}, AttrMinBytes: 100,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.22"] = mac
	a.macName[mac] = "wifi-client"
	routerWAN, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.20 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.20 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
	clientProxy, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.22 sport=3128 dport=51000 packets=0 bytes=0")
	t0 := time.Now()
	baseline := map[string]WiFiCounter{mac: {MAC: mac, TXBytes: 1000, RXBytes: 500, TXPackets: 10, RXPackets: 5}}
	a.PollWithWiFi([]Flow{routerWAN, clientProxy}, baseline, true, t0)
	routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
	clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
	next := map[string]WiFiCounter{mac: {MAC: mac, TXBytes: 1950, RXBytes: 500, TXPackets: 20, RXPackets: 5}}
	a.PollWithWiFi([]Flow{routerWAN, clientProxy}, next, true, t0.Add(time.Second))
	if got := a.devices[mac].InBytes; got != 950 {
		t.Fatalf("Wi-Fi-covered proxy volume was counted twice: %d", got)
	}
	if got := a.histDevices[mac].InBytes; got != 950 {
		t.Fatalf("Wi-Fi history proxy volume was counted twice: %d", got)
	}
	if got := a.devices["router"].InBytes; got != 50 {
		t.Fatalf("router remainder=%d", got)
	}
}

func TestRouterProxyAttributionUsesSkipPortsAndTransparentRedirect(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrSkipPorts: []uint16{53, 443}, AttrMinBytes: 1,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	blockedDNS, _ := parseConntrackFixture("ipv4 2 udp 17 30 src=192.168.1.30 dst=192.168.1.1 sport=53000 dport=53 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.30 sport=53 dport=53000 packets=0 bytes=0")
	class, isService, eligible := a.classifyProxyService(blockedDNS)
	if !isService || eligible || class.deviceKey != "" {
		t.Fatalf("infrastructure port should be recognized without registering a device or entering the pool: %#v %v %v", class, isService, eligible)
	}
	if a.deviceAWKOrder != nil && a.deviceAWKOrder.Len() != 0 {
		t.Fatalf("proxy classification registered a device before a byte delta: %v", a.deviceAWKOrder.Keys())
	}
	redirect, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.31 dst=203.0.113.30 sport=52000 dport=80 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.31 sport=3128 dport=52000 packets=0 bytes=0")
	class, isService, eligible = a.classifyProxyService(redirect)
	if !isService || !eligible || class.port != 3128 || class.deviceKey != "" || class.deviceIP != "" {
		t.Fatalf("transparent proxy listener was not detected: %#v %v %v", class, isService, eligible)
	}
	blockedRedirect, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.32 dst=203.0.113.31 sport=52001 dport=80 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.32 sport=443 dport=52001 packets=0 bytes=0")
	if _, isService, eligible = a.classifyProxyService(blockedRedirect); isService || eligible {
		t.Fatalf("transparent redirect on a skipped listener must remain ordinary LAN->WAN traffic: service=%v eligible=%v", isService, eligible)
	}
}

func TestProxyServiceWarmupAndIdlePollsDoNotRegisterDevice(t *testing.T) {
	for _, fastPath := range []bool{false, true} {
		name := "fastpath-off"
		if fastPath {
			name = "fastpath-on"
		}
		t.Run(name, func(t *testing.T) {
			cfg := Config{
				OutputDir: t.TempDir(), Interval: time.Second, FastPath: fastPath,
				LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
				RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
			}
			a := NewAggregator(cfg)
			a.ipMAC["192.168.1.22"] = "aa:bb:cc:dd:ee:22"
			a.macName["aa:bb:cc:dd:ee:22"] = "proxy-client"
			f, err := parseConntrackFixture("ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.22 dst=192.168.1.1 sport=51000 dport=3128 packets=10 bytes=1000 src=192.168.1.1 dst=192.168.1.22 sport=3128 dport=51000 packets=10 bytes=2000")
			if err != nil {
				t.Fatal(err)
			}
			t0 := time.Now()
			key := "aa:bb:cc:dd:ee:22"

			// Poll 0 is the warm baseline. Classification must not invoke
			// dev_key()/noteDevice() before the reference vflow byte-delta gate.
			a.Poll([]Flow{f}, t0)
			if _, exists := a.devices[key]; exists {
				t.Fatalf("warm-up poll created device row: %#v", a.devices[key])
			}
			if a.deviceAWKOrder != nil && a.deviceAWKOrder.Contains(key) {
				t.Fatalf("warm-up poll inserted device into dseen order: %v", a.deviceAWKOrder.Keys())
			}

			// An unchanged idle poll (including the FASTPATH proxy hit) must
			// leave the device absent.
			f.snapshotUnchanged = fastPath
			a.Poll([]Flow{f}, t0.Add(time.Second))
			if _, exists := a.devices[key]; exists {
				t.Fatalf("zero-delta poll created device row: %#v", a.devices[key])
			}
			if a.deviceAWKOrder != nil && a.deviceAWKOrder.Contains(key) {
				t.Fatalf("zero-delta poll inserted device into dseen order: %v", a.deviceAWKOrder.Keys())
			}

			// A packet-only delta still does not call dev_key() in the vflow
			// branch; the device first appears with the following byte delta.
			f.snapshotUnchanged = false
			f.Packets[0]++
			a.Poll([]Flow{f}, t0.Add(2*time.Second))
			if _, exists := a.devices[key]; exists {
				t.Fatalf("packet-only proxy delta created device row: %#v", a.devices[key])
			}

			f.Bytes[0] += 300
			f.Bytes[1] += 700
			f.Packets[1]++
			a.Poll([]Flow{f}, t0.Add(3*time.Second))
			row := a.devices[key]
			if row == nil {
				t.Fatal("first positive byte delta did not create proxy device")
			}
			if row.Name != "proxy-client" || row.ViaIn != 700 || row.ViaOut != 300 {
				t.Fatalf("proxy device identity/Via totals = %#v, want name proxy-client and via 700/300", row)
			}

			// Subsequent idle polls retain the real device without changing its
			// totals; FASTPATH must not recreate or mutate it.
			before := *row
			f.snapshotUnchanged = fastPath
			a.Poll([]Flow{f}, t0.Add(4*time.Second))
			if got := a.devices[key]; got == nil || got.ViaIn != before.ViaIn || got.ViaOut != before.ViaOut {
				t.Fatalf("idle proxy poll changed persistent row: before=%#v after=%#v", before, got)
			}
		})
	}
}

func TestRouterProxyAttributionHandlesUploadDirection(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:23"
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrPorts: []uint16{3128}, AttrMinBytes: 100, AttrTopApps: true,
		Tooltips: true, HistoryDetail: true,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.23"] = mac
	a.macName[mac] = "upload-client"
	routerWAN, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.40 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.40 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
	clientProxy, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.23 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.23 sport=3128 dport=51000 packets=0 bytes=0")
	t0 := time.Now()
	a.Poll([]Flow{routerWAN, clientProxy}, t0)
	routerWAN.Bytes[0], routerWAN.Packets[0] = 800, 8
	clientProxy.Bytes[0], clientProxy.Packets[0] = 820, 8
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second))
	if got := a.devices[mac]; got == nil || got.OutBytes != 800 || got.OutPackets != 8 {
		t.Fatalf("upload was not moved to client: %#v", got)
	}
	if got := a.devices["router"]; got == nil || got.OutBytes != 0 {
		t.Fatalf("router upload remainder unexpected: %#v", got)
	}
	snapshot := a.BuildSnapshot(t0.Add(time.Second), time.Millisecond)
	rows, err := json.Marshal(snapshot.Devices[mac].Top)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rows), "HTTPS") || strings.Contains(string(rows), "Proxy-Stream") {
		t.Fatalf("attr_topapps should keep the real application label: %s", rows)
	}
}

func TestRouterProxyUploadAttributionDoesNotUseMatchedClientsDNS(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:42"
	dir := t.TempDir()
	dnsMap := filepath.Join(dir, "dns.map")
	t0 := time.Unix(1800000100, 0)
	expiry := t0.Add(time.Hour).Unix()
	line := "192.168.1.23\t203.0.113.40\tuploads.example.net\t\t" +
		fmt.Sprint(expiry) + "\tcategory-video\t" + fmt.Sprint(expiry) + "\n"
	if err := os.WriteFile(dnsMap, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, DNSMap: dnsMap, DNSOldMap: filepath.Join(dir, "dns.old"), DNSAnyClient: false,
		Interval: time.Second, AttrTotals: true, Tooltips: true, HistoryDetail: true,
		AttrPorts: []uint16{3128}, AttrMinBytes: 100,
		AlertGroups: []string{"category-video"},
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.23"] = mac
	a.macName[mac] = "upload-client"
	routerWAN, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.40 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.40 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}
	clientProxy, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.23 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.23 sport=3128 dport=51000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}

	a.Poll([]Flow{routerWAN, clientProxy}, t0)
	routerWAN.Bytes[0], routerWAN.Packets[0] = 1000, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second))
	clientProxy.Bytes[0], clientProxy.Packets[0] = 950, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(2*time.Second))

	// The AWK resolver scope for a router-originated WAN upload is Router,
	// not the LAN client found later by volume matching.  Client-scoped DNS
	// must not rename already-accounted host/history/tooltip rows.
	if got := a.hosts["203.0.113.40"]; got == nil || got.OutBytes != 1000 || got.Warn {
		t.Fatalf("router-WAN upload host row changed to matched-client DNS scope: %#v; all hosts=%#v", got, a.hosts)
	}
	if got := a.hosts[withWarningMarker("example.net")]; got != nil {
		t.Fatalf("client DNS leaked into router-WAN upload totals: %#v", got)
	}
	for label, rows := range map[string]map[string]*HostRow{
		"5m": a.histHosts, "hour": a.histHour.hosts, "day": a.histDay.hosts,
	} {
		if got := rows["203.0.113.40"]; got == nil || got.OutBytes != 1000 {
			t.Fatalf("%s upload history must retain router resolver scope: %#v", label, got)
		}
		if rows[withWarningMarker("example.net")] != nil {
			t.Fatalf("%s history leaked client DNS into router-WAN upload sample: %#v", label, rows)
		}
	}

	var source *rateSnapshot
	var sourceHosts map[string]rateCounters
	for i := range a.rateSnapshots {
		if a.rateSnapshots[i].poll == 2 {
			source = &a.rateSnapshots[i]
			sourceHosts = a.rateSnapshotHostsView(i)
			break
		}
	}
	if source == nil || sourceHosts["203.0.113.40"].out != 1000 || sourceHosts[withWarningMarker("example.net")].out != 0 {
		t.Fatalf("upload rate snapshot used matched-client DNS instead of router scope: %#v", source)
	}

	appDest := a.liveRelations.appDest["HTTPS"]
	if appDest[historyKey("203.0.113.40")] == nil || appDest[historyKey("203.0.113.40")].OutBytes != 1000 {
		t.Fatalf("upload app→host tooltip must retain original destination key: %#v", appDest)
	}
	hostDevices := a.liveRelations.hostDevices[historyKey("203.0.113.40")]
	if hostDevices[historyKey("router")] == nil || hostDevices[historyKey("router")].OutBytes != 1000 {
		t.Fatalf("upload host→device tooltip must retain Router as original device: %#v", hostDevices)
	}
	if hostDevices[historyKey(mac)] != nil {
		t.Fatalf("upload host→device tooltip leaked delayed client attribution: %#v", hostDevices)
	}
}

func TestRouterProxyAttributionUsesATTRPOLLSAndExpiresAfterFinalMatch(t *testing.T) {
	newFlows := func(t *testing.T) (Flow, Flow) {
		t.Helper()
		routerWAN, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.50 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.50 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
		if err != nil {
			t.Fatal(err)
		}
		clientProxy, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.50 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.50 sport=3128 dport=51000 packets=0 bytes=0")
		if err != nil {
			t.Fatal(err)
		}
		return routerWAN, clientProxy
	}
	newAggregator := func(t *testing.T) *Aggregator {
		t.Helper()
		cfg := Config{
			OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
			AttrPorts: []uint16{3128}, AttrMinBytes: 500, AttrWindow: 2 * time.Second,
			LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
			RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
		}
		a := NewAggregator(cfg)
		if a.cfg.AttrPolls != 3 {
			t.Fatalf("ATTR_POLLS=%d, want int(2s/1s)+1 = 3", a.cfg.AttrPolls)
		}
		return a
	}

	t.Run("last poll may still match despite wall-clock age", func(t *testing.T) {
		a := newAggregator(t)
		routerWAN, clientProxy := newFlows(t)
		t0 := time.Unix(1_800_000_000, 0)
		a.Poll([]Flow{routerWAN, clientProxy}, t0) // poll 1: baseline
		routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second))   // poll 2: router pool
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(2*time.Second)) // poll 3
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(3*time.Second)) // poll 4
		clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(4*time.Second)) // poll 5: n-sample.poll == 3

		if got := a.devices["192.168.1.50"]; got == nil || got.InBytes != 950 {
			t.Fatalf("last eligible poll failed to match a 3-second-old sample: %#v", got)
		}
		if got := a.devices["router"]; got == nil || got.InBytes != 50 {
			t.Fatalf("router remainder=%#v, want 50 bytes", got)
		}
		if len(a.proxyRouter[0]["HTTPS"]) != 0 {
			t.Fatalf("unmatched router remainder should expire after the final match poll: %#v", a.proxyRouter[0]["HTTPS"])
		}
	})

	t.Run("unmatched samples expire after final matching attempt", func(t *testing.T) {
		a := newAggregator(t)
		routerWAN, clientProxy := newFlows(t)
		t0 := time.Unix(1_800_000_100, 0)
		a.Poll([]Flow{routerWAN, clientProxy}, t0)
		routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second))   // sample poll 2
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(2*time.Second)) // diff 1
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(3*time.Second)) // diff 2
		if len(a.proxyRouter[0]["HTTPS"]) != 1 {
			t.Fatalf("sample expired before ATTR_POLLS boundary: %#v", a.proxyRouter[0]["HTTPS"])
		}
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(4*time.Second)) // diff 3: final try, then expire
		if len(a.proxyRouter[0]["HTTPS"]) != 0 {
			t.Fatalf("sample not expired after final matching attempt: %#v", a.proxyRouter[0]["HTTPS"])
		}

		clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
		a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(5*time.Second))
		if got := a.devices["192.168.1.50"]; got != nil && got.InBytes != 0 {
			t.Fatalf("late client sample matched an expired router pool: %#v", got)
		}
		if got := a.devices["router"]; got == nil || got.InBytes != 1000 {
			t.Fatalf("expired unmatched traffic left Router: %#v", got)
		}
	})
}

func TestRouterProxyAttributionMatchesAcrossPollsWithinWindow(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:24"
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrPorts: []uint16{3128}, AttrMinBytes: 100, AttrWindow: 10 * time.Second,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	a.ipMAC["192.168.1.24"] = mac
	a.macName[mac] = "delayed-client"
	routerWAN, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.1 dst=203.0.113.60 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.60 dst=192.168.1.1 sport=443 dport=50000 packets=0 bytes=0")
	clientProxy, _ := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.24 dst=192.168.1.1 sport=51000 dport=3128 packets=0 bytes=0 src=192.168.1.1 dst=192.168.1.24 sport=3128 dport=51000 packets=0 bytes=0")
	t0 := time.Now()
	a.Poll([]Flow{routerWAN, clientProxy}, t0)
	routerWAN.Bytes[1], routerWAN.Packets[1] = 1000, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(time.Second))
	if got := a.devices["router"].InBytes; got != 1000 {
		t.Fatalf("router flow should wait for a matching client sample: %d", got)
	}
	clientProxy.Bytes[1], clientProxy.Packets[1] = 950, 10
	a.Poll([]Flow{routerWAN, clientProxy}, t0.Add(2*time.Second))
	if got := a.devices[mac]; got == nil || got.InBytes != 950 {
		t.Fatalf("delayed attribution was not applied: %#v", got)
	}
	if got := a.devices["router"].InBytes; got != 50 {
		t.Fatalf("delayed router remainder=%d", got)
	}
}

func TestEntityRatesUseElapsedRATEWINWindow(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, RateWin: 3 * time.Second,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=0 bytes=0 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=0 bytes=0")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	a.Poll([]Flow{flow}, t0)
	flow.Bytes[0] = 1000
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	if got := a.apps["HTTPS"].OutBPS; got < 999 || got > 1001 {
		t.Fatalf("first cumulative window rate=%0.2f want 1000", got)
	}
	flow.Bytes[0] = 3000
	a.Poll([]Flow{flow}, t0.Add(2*time.Second))
	if got := a.apps["HTTPS"].OutBPS; got < 1499 || got > 1501 {
		t.Fatalf("partially filled 3s window rate=%0.2f want 1500", got)
	}
	flow.Bytes[0] = 5000
	a.Poll([]Flow{flow}, t0.Add(4*time.Second))
	if got := a.apps["HTTPS"].OutBPS; got < 1332 || got > 1335 {
		t.Fatalf("elapsed 3s window rate=%0.2f want about 1333", got)
	}
	snapshot := a.BuildSnapshot(t0.Add(4*time.Second), 0)
	if snapshot.Rate.Win != 3 {
		t.Fatalf("reported rate window=%d want 3", snapshot.Rate.Win)
	}
}

func TestAdaptiveRateWindowWidensForStaleConntrackCounters(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, RateWin: 20 * time.Second})
	v := func(n uint64) *uint64 { return &n }
	t0 := time.Now()
	a.UpdateTC(TCResult{SampledAt: t0, RXBytes: v(1_000_000), TXBytes: v(1_000_000)})
	for i := 1; i <= 10; i++ {
		a.lastCTIn, a.lastCTOut = 0, 0
		a.UpdateTC(TCResult{SampledAt: t0.Add(time.Duration(i) * time.Second), RXBytes: v(1_000_000 + uint64(i)*50_000), TXBytes: v(1_000_000 + uint64(i)*50_000)})
	}
	if a.rateWinEffective <= 20*time.Second || a.rateWinEffective > 60*time.Second {
		t.Fatalf("stale offload did not widen rate window safely: %s", a.rateWinEffective)
	}
	if a.rateWinEffective < 27*time.Second {
		t.Fatalf("effective window too short for 10s stale run: %s", a.rateWinEffective)
	}
}

func TestHostMaximumFoldsLRUWithoutLosingTrafficOrTooltipRelations(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second, HostMax: 20,
		Tooltips: true, HistoryDetail: true,
	})
	class := trafficClass{deviceKey: "aa:bb:cc:dd:ee:21", deviceName: "client", deviceIP: "192.0.2.21"}
	const totalHosts = 30
	const perHost = uint64(100)
	for i := 0; i < totalHosts; i++ {
		class.remote = netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String()
		name := fmt.Sprintf("destination-%02d.example", i)
		a.addTotals("HTTPS", class, perHost, 0, 1, 0, true, name)
	}
	if got := len(a.hosts); got > 20 {
		t.Fatalf("live host table exceeded HOST_MAX: %d", got)
	}
	if _, ok := a.hosts[otherHostKey]; !ok {
		t.Fatalf("LRU fold did not create (other): %#v", a.hosts)
	}
	sumRows := func(rows map[string]*HostRow) uint64 {
		var sum uint64
		for _, row := range rows {
			sum += row.InBytes + row.OutBytes
		}
		return sum
	}
	for name, rows := range map[string]map[string]*HostRow{
		"live": a.hosts, "5m": a.histHosts, "1h": a.histHour.hosts,
	} {
		if got := sumRows(rows); got != totalHosts*perHost {
			t.Errorf("%s host bytes=%d want %d", name, got, totalHosts*perHost)
		}
		if len(rows) > 20 {
			t.Errorf("%s host rows exceeded HOST_MAX: %d", name, len(rows))
		}
	}
	if got := sumRows(a.histDay.hosts); got != totalHosts*perHost || len(a.histDay.hosts) != totalHosts {
		t.Errorf("1d host history lost the original destination identities: rows=%d bytes=%d, want rows=%d bytes=%d", len(a.histDay.hosts), got, totalHosts, totalHosts*perHost)
	}
	if got := a.liveRelations.appDest["HTTPS"][otherHostKey]; got == nil || got.InBytes == 0 {
		t.Fatalf("app→destination tooltip volume was not folded: %#v", a.liveRelations.appDest["HTTPS"])
	}
	if got := a.liveRelations.hostDevices[otherHostKey][class.deviceKey]; got == nil || got.InBytes == 0 {
		t.Fatalf("destination→device tooltip volume was not folded: %#v", a.liveRelations.hostDevices[otherHostKey])
	}
}

func TestAppsMapUsesCommitMarkerAndLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.map")
	write := func(app string) {
		t.Helper()
		row := "tcp|192.0.2.10|198.51.100.20|52345|443\t" + app + "\twww.example.com\n"
		if err := os.WriteFile(path, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path+".ver", []byte("generation-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	write("FirstApp")
	a := NewAggregator(Config{AppsMap: path})
	key := "tcp|192.0.2.10|198.51.100.20|52345|443"
	a.loadAppsMap()
	a.rebuildNetifyIndex()
	firstIndex := a.L().idx
	if got := a.appMap[key].App; got != "FirstApp" {
		t.Fatalf("initial apps map = %q", got)
	}
	write("SecondApp")
	a.loadAppsMap()
	a.rebuildNetifyIndex()
	if a.L().idx != firstIndex {
		t.Fatal("Netify pair index rebuilt despite an unchanged apps.map commit marker")
	}
	if got := a.appMap[key].App; got != "FirstApp" {
		t.Fatalf("apps map reloaded without a version change: %q", got)
	}
	if err := os.WriteFile(path+".ver", []byte("generation-2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a.loadAppsMap()
	a.rebuildNetifyIndex()
	if a.L().idx == firstIndex {
		t.Fatal("Netify pair index was not rebuilt after a changed apps.map generation")
	}
	if got := a.appMap[key].App; got != "SecondApp" {
		t.Fatalf("apps map did not reload on version change: %q", got)
	}

	// Removing the marker switches to the legacy poll-and-reload path.
	if err := os.Remove(path + ".ver"); err != nil {
		t.Fatal(err)
	}
	write("LegacyApp")
	a.loadAppsMap()
	if got := a.appMap[key].App; got != "LegacyApp" {
		t.Fatalf("unversioned apps map was not reread: %q", got)
	}
}

func TestAppsMapMissingPublishedGenerationClearsCachedTuples(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.map")
	writeVersion := func(version string) {
		t.Helper()
		if err := os.WriteFile(path+".ver", []byte(version+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte("tcp|192.0.2.10|198.51.100.20|52345|443\tFirstApp\twww.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	writeVersion("generation-1")

	a := NewAggregator(Config{AppsMap: path})
	a.loadAppsMap()
	if len(a.appMap) != 1 || a.appMapGeneration == 0 {
		t.Fatalf("initial apps map was not loaded: map=%v generation=%d", a.appMap, a.appMapGeneration)
	}
	generation := a.appMapGeneration

	// A new commit token with no map file is a published empty snapshot, not
	// permission to keep serving tuple labels from the previous generation.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeVersion("generation-2")
	a.loadAppsMap()
	if len(a.appMap) != 0 {
		t.Fatalf("missing apps.map retained stale tuple labels: %v", a.appMap)
	}
	if a.appsMapVersion != "generation-2" {
		t.Fatalf("apps.map marker = %q, want generation-2", a.appsMapVersion)
	}
	if a.appMapGeneration != generation+1 {
		t.Fatalf("app map generation = %d, want %d", a.appMapGeneration, generation+1)
	}
	a.rebuildNetifyIndex()
	if a.L().idx.lines != 0 {
		t.Fatalf("Netify index still contains stale rows: %#v", a.L().idx)
	}
}

func TestLiveTooltipRowsOnlyEmitForTopThirtyAppsAndHosts(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, Tooltips: true})
	for i := 0; i < liveTooltipOwnerLimit+5; i++ {
		app := fmt.Sprintf("app-%02d", i)
		host := fmt.Sprintf("host-%02d.example", i)
		class := trafficClass{
			deviceKey: "aa:bb:cc:dd:ee:ff", deviceName: "device", deviceIP: "192.0.2.10", remote: host,
		}
		volume := uint64(i + 1)
		a.addTotals(app, class, volume, 0, 0, 0, true, host)
	}

	snapshot := a.BuildSnapshot(time.Unix(1800000000, 0), 0)
	if got := len(snapshot.Apps["app-34"].Top); got != 1 {
		t.Fatalf("largest application tooltip rows=%d, want 1", got)
	}
	if got := snapshot.Apps["app-00"].Top; got != nil {
		t.Fatalf("smallest application should not carry a tooltip, got %#v", got)
	}
	if got := len(snapshot.Hosts["host-34.example"].Top); got != 1 {
		t.Fatalf("largest destination tooltip rows=%d, want 1", got)
	}
	if got := snapshot.Hosts["host-00.example"].Top; len(got) != 0 {
		t.Fatalf("smallest destination should not carry a tooltip, got %#v", got)
	}
}

func TestTooltipRelationCapsMatchLegacyPairAndMatrixLimits(t *testing.T) {
	if got := historyRelationLimit(0); got != 1000 {
		t.Fatalf("application×destination limit=%d, want legacy MX_MAX=1000", got)
	}
	if got := historyRelationLimit(1); got != 500 {
		t.Fatalf("device×application limit=%d, want legacy PAIR_MAX=500", got)
	}
	if got := historyRelationLimit(2); got != 1000 {
		t.Fatalf("destination×device limit=%d, want legacy MX_MAX=1000", got)
	}

	now := time.Unix(1800000000, 0)
	h := newHistoryAccumulator(now)
	for i := 0; i < historyMatrixTableLimit+1; i++ {
		app := fmt.Sprintf("app-%04d", i)
		device := fmt.Sprintf("device-%04d", i)
		host := fmt.Sprintf("host-%04d.example", i)
		h.addHistoryRelations(app, device, device, host, 1, 0, now)
	}
	if got := h.relationSize[0]; got != historyMatrixTableLimit {
		t.Fatalf("application×destination relation count=%d, want bounded %d", got, historyMatrixTableLimit)
	}
	if got := h.relationSize[1]; got != historyDeviceAppTableLimit {
		t.Fatalf("device×application relation count=%d, want bounded %d", got, historyDeviceAppTableLimit)
	}
	if got := h.relationSize[2]; got != historyMatrixTableLimit {
		t.Fatalf("destination×device relation count=%d, want bounded %d", got, historyMatrixTableLimit)
	}
}

func TestHostFoldReleasesDuplicateTooltipRelationSlots(t *testing.T) {
	now := time.Unix(1800000000, 0)
	h := newHistoryAccumulator(now)
	h.addHistoryRelations("HTTPS", "device-a", "Device A", "victim.example", 100, 0, now)
	h.addHistoryRelations("HTTPS", "device-a", "Device A", otherHostKey, 200, 0, now)
	if h.relationSize[0] != 2 || h.relationSize[2] != 2 {
		t.Fatalf("test setup relation sizes: %#v", h.relationSize)
	}

	foldHostAccumulator(h, "victim.example")
	if h.relationSize[0] != 1 || h.relationSize[2] != 1 {
		t.Fatalf("fold did not release duplicate relation slots: %#v", h.relationSize)
	}
	if got := h.appDest["HTTPS"][otherHostKey]; got == nil || got.InBytes != 300 {
		t.Fatalf("application→destination relation did not merge: %#v", h.appDest["HTTPS"])
	}
	if got := h.hostDevices[otherHostKey]["device-a"]; got == nil || got.InBytes != 300 {
		t.Fatalf("destination→device relation did not merge: %#v", h.hostDevices[otherHostKey])
	}
}

func TestLongFlowCounterRollbackKeepsPositiveDirectionDelta(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, BirthMaxBytes: 1000, BirthMaxSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=100 bytes=10000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=100 bytes=10000")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_800_002_000, 0)
	a.Poll([]Flow{flow}, t0) // warm baseline
	key := flow.Key()
	a.L().flows[key] = &flowState{app: "kept-label", sv: "tcp|443"}

	// Original-direction bytes/packets move backwards, while reply-direction
	// values grow. For a flow above BIRTH_MAX, AWK clamps only the negative
	// components and still books the positive reply-direction delta.
	flow.Bytes = [2]uint64{9000, 13000}
	flow.Packets = [2]uint64{90, 120}
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	if got := a.ctTotalIn; got != 3000 {
		t.Fatalf("positive reply delta lost after long-flow rollback: ctTotalIn=%d want=3000", got)
	}
	if got := a.ctTotalOut; got != 0 {
		t.Fatalf("negative original delta was not clamped: ctTotalOut=%d want=0", got)
	}
	if a.lastCTIn != 3000 || a.lastCTOut != 0 || a.lastCTInPackets != 20 || a.lastCTOutPackets != 0 {
		t.Fatalf("long-flow poll deltas=%d/%d bytes %d/%d packets, want 3000/0 and 20/0", a.lastCTIn, a.lastCTOut, a.lastCTInPackets, a.lastCTOutPackets)
	}
	if got := a.L().flows[key]; got == nil || got.app != "kept-label" {
		t.Fatalf("long-flow rollback discarded its existing label: %#v", got)
	}
}

func TestClosingToActiveTCPStateForcesLargeFlowReset(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, BirthMaxBytes: 100, BirthMaxSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=100 bytes=10000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=100 bytes=10000")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_800_002_100, 0)
	a.Poll([]Flow{flow}, t0) // warm baseline
	flow.State = "TIME_WAIT"
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	flow.State = "ESTABLISHED"
	flow.Bytes = [2]uint64{12000, 13000}
	flow.Packets = [2]uint64{120, 130}
	a.Poll([]Flow{flow}, t0.Add(2*time.Second))
	if got, want := a.ctTotalIn+a.ctTotalOut, uint64(25000); got != want {
		t.Fatalf("closing→active state transition did not force full large-flow reset: total=%d want=%d", got, want)
	}
}

func TestClosingToActiveTCPStateWithLowerCountersCountsNewConnection(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, BirthMaxBytes: 100, BirthMaxSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=100 bytes=10000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=100 bytes=10000")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_800_002_200, 0)
	a.Poll([]Flow{flow}, t0) // warm baseline
	flow.State = "TIME_WAIT"
	a.Poll([]Flow{flow}, t0.Add(time.Second))

	// A tuple reused after TIME_WAIT typically starts with counters lower than
	// the old connection. AWK forcedReset counts all current counters; they must
	// not be clamped against the previous incarnation's larger values.
	flow.State = "ESTABLISHED"
	flow.Bytes = [2]uint64{2000, 3000}
	flow.Packets = [2]uint64{20, 30}
	a.Poll([]Flow{flow}, t0.Add(2*time.Second))

	if got, want := a.ctTotalIn, uint64(3000); got != want {
		t.Fatalf("new connection reply bytes=%d want=%d", got, want)
	}
	if got, want := a.ctTotalOut, uint64(2000); got != want {
		t.Fatalf("new connection original bytes=%d want=%d", got, want)
	}
	if got, want := a.lastCTInPackets, uint64(30); got != want {
		t.Fatalf("new connection reply packets=%d want=%d", got, want)
	}
	if got, want := a.lastCTOutPackets, uint64(20); got != want {
		t.Fatalf("new connection original packets=%d want=%d", got, want)
	}
}

func TestSmallTCPFlowCounterRollbackCountsNewConnectionWithoutStateChange(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, BirthMaxBytes: 1000, BirthMaxSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.23 dst=203.0.113.10 sport=50001 dport=443 packets=100 bytes=10000 src=203.0.113.10 dst=192.168.1.23 sport=443 dport=50001 packets=100 bytes=10000")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_800_002_300, 0)
	a.Poll([]Flow{flow}, t0) // warm baseline

	// Counter rollback below BIRTH_MAX is the other AWK reset path. It also
	// replaces all four deltas with the new connection's current counters.
	flow.Bytes = [2]uint64{200, 300}
	flow.Packets = [2]uint64{2, 3}
	a.Poll([]Flow{flow}, t0.Add(time.Second))

	if got, want := a.ctTotalIn, uint64(300); got != want {
		t.Fatalf("new connection reply bytes=%d want=%d", got, want)
	}
	if got, want := a.ctTotalOut, uint64(200); got != want {
		t.Fatalf("new connection original bytes=%d want=%d", got, want)
	}
	if got, want := a.lastCTInPackets, uint64(3); got != want {
		t.Fatalf("new connection reply packets=%d want=%d", got, want)
	}
	if got, want := a.lastCTOutPackets, uint64(2); got != want {
		t.Fatalf("new connection original packets=%d want=%d", got, want)
	}
}

func TestEmptyConntrackPollDoesNotCreateAWKGenerationBoundary(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_800_000_000, 0)
	a.Poll([]Flow{flow}, t0)
	key := flow.Key()
	before := a.previous[key]
	if before.LastSeen.IsZero() {
		t.Fatal("initial flow baseline missing")
	}
	a.ctTotalIn, a.ctTotalOut = 7000, 9000
	a.lastCTIn, a.lastCTOut = 50, 60
	a.lastCTInPackets, a.lastCTOutPackets = 5, 6
	a.conntrackGeneration = 4

	// The AWK parser treats a completed empty conntrack table as an ordinary
	// zero-flow pass. It does not establish a new generation or eagerly flush
	// tuple-scoped state; GONE_GRACE owns the eventual cleanup.
	a.PollWithWiFi(nil, nil, false, t0.Add(time.Second))
	if a.conntrackGeneration != 4 {
		t.Fatalf("empty table advanced conntrack generation to %d", a.conntrackGeneration)
	}
	if got, ok := a.previous[key]; !ok || got != before {
		t.Fatalf("empty table changed flow baseline: got=%#v present=%t want=%#v", got, ok, before)
	}
	if a.ctTotalIn != 7000 || a.ctTotalOut != 9000 {
		t.Fatalf("empty table changed cumulative totals: in=%d out=%d", a.ctTotalIn, a.ctTotalOut)
	}
	if a.lastCTIn != 0 || a.lastCTOut != 0 || a.lastCTInPackets != 0 || a.lastCTOutPackets != 0 {
		t.Fatalf("empty table per-poll deltas = %d/%d bytes %d/%d packets, want zero", a.lastCTIn, a.lastCTOut, a.lastCTInPackets, a.lastCTOutPackets)
	}
}

func TestEmptyConntrackPollFollowsAWKZeroFlowPass(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, L2Overhead: "14",
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	t0 := time.Unix(1_800_000_200, 0)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{flow}, t0)
	key := flow.Key()
	if _, ok := a.previous[key]; !ok {
		t.Fatal("warm poll did not establish the conntrack baseline")
	}

	// First TC sample is the baseline for both independent sources.
	a.UpdateTC(TCResult{
		SampledAt: t0, PollStartedAt: t0, AccountingAt: t0,
		RXBytes: uintPtr(10_000), TXBytes: uintPtr(20_000),
	})

	// A successful empty netlink dump is just a zero-flow parse_pass(). The
	// original keeps the old flow baseline until its normal poll/time GC runs,
	// and link accounting still sees the shaper bytes with no CT delta.
	a.Poll(nil, t0.Add(time.Second))
	if _, ok := a.previous[key]; !ok {
		t.Fatal("empty complete dump eagerly discarded the AWK GONE_GRACE baseline")
	}
	if a.lastCTIn != 0 || a.lastCTOut != 0 || a.lastCTInPackets != 0 || a.lastCTOutPackets != 0 {
		t.Fatalf("empty poll CT deltas = %d/%d bytes %d/%d packets, want zero", a.lastCTIn, a.lastCTOut, a.lastCTInPackets, a.lastCTOutPackets)
	}

	second := TCResult{
		SampledAt: t0.Add(time.Second), PollStartedAt: t0.Add(time.Second), AccountingAt: t0.Add(time.Second),
		RXBytes: uintPtr(10_700), TXBytes: uintPtr(20_600),
	}
	a.UpdateTC(second)
	if a.linkAccount.cumRX != 700 || a.linkAccount.cumTX != 600 {
		t.Fatalf("empty-flow poll untracked counters rx=%.0f tx=%.0f, want 700/600", a.linkAccount.cumRX, a.linkAccount.cumTX)
	}
	if a.tcTotalRX != 700 || a.tcTotalTX != 600 {
		t.Fatalf("valid TC link deltas were lost: rx=%v tx=%v", a.tcTotalRX, a.tcTotalTX)
	}
}

func TestUpdateTCTopologyChangeKeepsAWKCounterDecreaseSemantics(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, L2Overhead: "14"})
	t0 := time.Unix(1_800_100_200, 0)
	a.UpdateTC(TCResult{
		TopologyID: "wan-a/ifb-a", SampledAt: t0,
		RXBytes: uintPtr(1_000_000), TXBytes: uintPtr(2_000_000),
		RXPackets: uintPtr(10_000), TXPackets: uintPtr(20_000),
		RXDropped: uintPtr(100), TXDropped: uintPtr(200),
	})
	a.UpdateTC(TCResult{
		TopologyID: "wan-a/ifb-a", SampledAt: t0.Add(time.Second),
		RXBytes: uintPtr(1_001_000), TXBytes: uintPtr(2_002_000),
		RXPackets: uintPtr(10_010), TXPackets: uintPtr(20_020),
		RXDropped: uintPtr(110), TXDropped: uintPtr(220),
	})
	if a.tcTotalRX != 1_000 || a.tcTotalTX != 2_000 {
		t.Fatalf("pre-failover TC totals=%v/%v, want 1000/2000", a.tcTotalRX, a.tcTotalTX)
	}
	if a.tcHistory.RX[0] != 10 || a.tcHistory.TX[0] != 20 {
		t.Fatalf("pre-failover drop history=%v/%v", a.tcHistory.RX, a.tcHistory.TX)
	}
	if a.linkAccount.window.rx.tcBytes != 1_000 || a.linkAccount.window.tx.tcBytes != 2_000 {
		t.Fatalf("expected an in-progress calibration window before topology change: %#v", a.linkAccount.window)
	}

	// The shell aggregator knows no topology fingerprint. It simply sees a
	// decreased counter and books its current value as the new-generation
	// delta. Drop/ECN and packet counters follow that same independent rule.
	a.UpdateTC(TCResult{
		TopologyID: "wan-b/ifb-b", SampledAt: t0.Add(2 * time.Second),
		RXBytes: uintPtr(500), TXBytes: uintPtr(700),
		RXPackets: uintPtr(5), TXPackets: uintPtr(7),
		RXDropped: uintPtr(3), TXDropped: uintPtr(5),
	})
	if a.tcTotalRX != 1_500 || a.tcTotalTX != 2_700 {
		t.Fatalf("counter decrease across topology change totals=%v/%v, want 1500/2700", a.tcTotalRX, a.tcTotalTX)
	}
	if a.tcHistory.RX[0] != 13 || a.tcHistory.TX[0] != 25 {
		t.Fatalf("counter-decrease drop history=%v/%v, want 13/25", a.tcHistory.RX, a.tcHistory.TX)
	}
	if a.linkAccount.window.rx.tcBytes != 1_500 || a.linkAccount.window.tx.tcBytes != 2_700 {
		t.Fatalf("topology change reset the AWK calibration window: %#v", a.linkAccount.window)
	}

	a.UpdateTC(TCResult{
		TopologyID: "wan-b/ifb-b", SampledAt: t0.Add(3 * time.Second),
		RXBytes: uintPtr(900), TXBytes: uintPtr(1_100),
		RXPackets: uintPtr(9), TXPackets: uintPtr(11),
		RXDropped: uintPtr(8), TXDropped: uintPtr(12),
	})
	if a.tcTotalRX != 1_900 || a.tcTotalTX != 3_100 {
		t.Fatalf("post-failover TC deltas=%v/%v, want 1900/3100", a.tcTotalRX, a.tcTotalTX)
	}
	if a.tcHistory.RX[0] != 18 || a.tcHistory.TX[0] != 32 {
		t.Fatalf("post-failover drop history=%v/%v, want 18/32", a.tcHistory.RX, a.tcHistory.TX)
	}
	if a.tcTopologyID != "wan-b/ifb-b" || !a.tcTopologyKnown {
		t.Fatalf("topology state=%q known=%v", a.tcTopologyID, a.tcTopologyKnown)
	}
}

func TestResolvedIPv6DeviceIdentityMergesOpenStateAndTooltips(t *testing.T) {
	oldKey := "2001:db8::21"
	mac := "aa:bb:cc:dd:ee:21"
	ip := "192.168.1.21"
	now := time.Unix(1_800_000_000, 0)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Tooltips: true, HistoryDetail: true})

	a.devices[oldKey] = &DeviceRow{Name: oldKey, IP: "", Counts: Counts{InBytes: 100, OutBytes: 40, InPackets: 2, OutPackets: 1, InBPS: 10}, ViaIn: 30, ViaOut: 4, wanRates: rateCounters{in: 1_000, out: 400, inRemainder: 0.25, outRemainder: 0.5}}
	a.devices[mac] = &DeviceRow{Name: mac, IP: ip, Counts: Counts{InBytes: 7, OutBytes: 3, InPackets: 1, OutPackets: 1, OutBPS: 2}, ViaIn: 5, wanRates: rateCounters{in: 70, out: 30, inRemainder: 0.5, outRemainder: 0.25}}
	a.histDevices[oldKey] = &DeviceRow{Name: oldKey, Counts: Counts{InBytes: 80, OutBytes: 20}}
	a.histDevices[mac] = &DeviceRow{Name: "known device", IP: ip, Counts: Counts{InBytes: 4, OutBytes: 1}}
	for _, h := range []*historyAccumulator{a.histHour, a.histDay} {
		h.devices[oldKey] = &DeviceRow{Name: oldKey, Counts: Counts{InBytes: 60, OutBytes: 15}}
		h.devices[mac] = &DeviceRow{Name: "known device", IP: ip, Counts: Counts{InBytes: 3, OutBytes: 2}}
		h.addHistoryRelations("HTTPS", oldKey, oldKey, "video.example", 60, 10, now)
		h.addHistoryRelations("HTTPS", mac, "known device", "video.example", 5, 2, now.Add(time.Second))
	}
	for _, h := range []*historyAccumulator{a.liveRelations, a.histRelations} {
		h.addHistoryRelations("HTTPS", oldKey, oldKey, "video.example", 100, 10, now)
		h.addHistoryRelations("HTTPS", mac, "known device", "video.example", 7, 3, now.Add(time.Second))
	}
	a.rateSnapshots = []rateSnapshot{{devices: map[string]rateCounters{
		oldKey: {in: 1000, out: 400, inRemainder: 0.25, outRemainder: 0.5},
		mac:    {in: 70, out: 30, inRemainder: 0.5, outRemainder: 0.25},
	}}}
	a.flowKeys = []string{oldKey}
	a.flows = []FlowRow{{Dev: oldKey, IP: ""}}
	a.L().pending["pending-flow"] = &pendingFlow{class: trafficClass{deviceKey: oldKey, deviceName: oldKey}}
	a.proxyDevices[0][oldKey] = []*proxySample{{at: now, poll: 1, deviceKey: oldKey, deviceName: oldKey}}
	a.proxyDevices[0][mac] = []*proxySample{{at: now.Add(time.Second), poll: 2, deviceKey: mac, deviceName: "known device"}}

	addr := netip.MustParseAddr(oldKey)
	a.ipMAC[addrKey(addr)] = mac
	a.macName[mac] = "Bedroom tablet"
	a.macIPv4[mac] = ip
	if got := a.reconcileResolvedDevices(); got != 1 {
		t.Fatalf("reconciled devices=%d, want 1", got)
	}

	device := a.devices[mac]
	if device == nil || device.Name != "Bedroom tablet" || device.IP != ip {
		t.Fatalf("live device identity not updated: %#v", device)
	}
	if device.InBytes != 107 || device.OutBytes != 43 || device.InPackets != 3 || device.OutPackets != 2 || device.InBPS != 10 || device.OutBPS != 2 {
		t.Fatalf("live counters not merged: %#v", device)
	}
	if device.ViaIn != 35 || device.ViaOut != 4 {
		t.Fatalf("proxy-via counters not merged: %#v", device)
	}
	if gotIn, gotOut := exactCount(device.wanRates.in, device.wanRates.inRemainder), exactCount(device.wanRates.out, device.wanRates.outRemainder); gotIn != 1_070.75 || gotOut != 430.75 {
		t.Fatalf("WAN-only rate counters not merged exactly: in=%v out=%v", gotIn, gotOut)
	}
	mergedRate := a.rateSnapshots[0].devices[mac]
	if gotIn, gotOut := exactCount(mergedRate.in, mergedRate.inRemainder), exactCount(mergedRate.out, mergedRate.outRemainder); gotIn != 1_070.75 || gotOut != 430.75 {
		t.Fatalf("rate snapshot fractions were lost during identity merge: in=%v out=%v", gotIn, gotOut)
	}
	if _, exists := a.devices[oldKey]; exists {
		t.Fatal("temporary IPv6 device remained in the live table")
	}
	if got := a.histDevices[mac]; got == nil || got.InBytes != 84 || got.OutBytes != 21 {
		t.Fatalf("open five-minute history not merged: %#v", got)
	}
	for label, h := range map[string]*historyAccumulator{"hour": a.histHour, "day": a.histDay} {
		if got := h.devices[mac]; got == nil || got.InBytes != 63 || got.OutBytes != 17 {
			t.Fatalf("%s history not merged: %#v", label, got)
		}
		if _, exists := h.devices[oldKey]; exists {
			t.Fatalf("%s history retained old device key", label)
		}
	}
	if got := a.rateSnapshots[0].devices[mac]; exactCount(got.in, got.inRemainder) != 1_070.75 || exactCount(got.out, got.outRemainder) != 430.75 {
		t.Fatalf("rate baseline not re-keyed exactly: %#v", got)
	}
	if _, exists := a.rateSnapshots[0].devices[oldKey]; exists {
		t.Fatal("rate baseline retained old device key")
	}
	for label, h := range map[string]*historyAccumulator{
		"live": a.liveRelations, "short": a.histRelations, "hour": a.histHour, "day": a.histDay,
	} {
		wantIn, wantOut := uint64(107), uint64(13)
		if label == "hour" || label == "day" {
			wantIn, wantOut = 65, 12
		}
		if got := h.deviceApps[mac][historyKey("HTTPS")]; got == nil || got.InBytes != wantIn || got.OutBytes != wantOut {
			t.Fatalf("%s device→app relation not merged: %#v", label, h.deviceApps[mac])
		}
		if _, exists := h.deviceApps[oldKey]; exists {
			t.Fatalf("%s relation owner retained old device key", label)
		}
		related := h.hostDevices[historyKey("video.example")][historyKey(mac)]
		if related == nil || related.InBytes != wantIn || related.OutBytes != wantOut || related.Label != "Bedroom tablet" {
			t.Fatalf("%s destination→device relation not merged: %#v", label, h.hostDevices[historyKey("video.example")])
		}
		if _, exists := h.hostDevices[historyKey("video.example")][historyKey(oldKey)]; exists {
			t.Fatalf("%s destination relation retained old device key", label)
		}
		if h.relationSize[1] != 1 || h.relationSize[2] != 1 {
			t.Fatalf("%s relation slot counts not reduced after merge: %#v", label, h.relationSize)
		}
	}
	if a.flowKeys[0] != mac || a.flows[0].Dev != "Bedroom tablet" || a.flows[0].IP != ip {
		t.Fatalf("live flow device identity not updated: keys=%v flows=%#v", a.flowKeys, a.flows)
	}
	if pending := a.lbl.pending["pending-flow"]; pending.class.deviceKey != mac || pending.class.deviceName != "Bedroom tablet" {
		t.Fatalf("pending label retained temporary identity: %#v", pending.class)
	}
	samples := a.proxyDevices[0][mac]
	if len(samples) != 2 || samples[0].deviceKey != mac || samples[1].deviceKey != mac {
		t.Fatalf("proxy samples did not merge in time order: %#v", samples)
	}
	if _, exists := a.proxyDevices[0][oldKey]; exists {
		t.Fatal("proxy pairing retained temporary device bucket")
	}
}

func TestResolvedDeviceReconciliationWaitsForMACAndMergesRouterAddress(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), RouterIPs: map[netip.Addr]bool{}})
	oldIP := "2001:db8::1"
	a.devices[oldIP] = &DeviceRow{Name: oldIP, Counts: Counts{InBytes: 9}}
	if got := a.reconcileResolvedDevices(); got != 0 {
		t.Fatalf("unresolved address was merged: %d", got)
	}
	a.helperRouterIPs[netip.MustParseAddr(oldIP)] = true
	a.devices["router"] = &DeviceRow{Name: "Router", Counts: Counts{OutBytes: 5}}
	if got := a.reconcileResolvedDevices(); got != 1 {
		t.Fatalf("router address merge count=%d, want 1", got)
	}
	if row := a.devices["router"]; row == nil || row.InBytes != 9 || row.OutBytes != 5 {
		t.Fatalf("router counters not merged: %#v", row)
	}
	if _, exists := a.devices[oldIP]; exists {
		t.Fatal("router IP key remained after reconciliation")
	}
}

func TestHostGCUsesStartupPollThresholds(t *testing.T) {
	a := NewAggregator(Config{
		Interval: 4 * time.Second, HostMax: 20,
		TooltipOptionsSet: true, TooltipIdleLong: time.Hour,
		TooltipIdleShort: 10 * time.Minute,
	})
	if a.hostIdleLongPolls != 905 || a.hostIdleShortPolls != 155 || a.hostIdleMinPolls != 32 {
		t.Fatalf("host GC startup thresholds = %d/%d/%d, want 905/155/32", a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls)
	}

	// The current poll index, not the elapsed timestamp, is the host GC age.
	a.pollSequence = 17
	if got := a.ensureHostSlot("poll-stamped.example", time.Unix(1, 0)); got != "poll-stamped.example" {
		t.Fatalf("ensureHostSlot key = %q", got)
	}
	if got := a.hostLastSeenPoll["poll-stamped.example"]; got != 17 {
		t.Fatalf("host last-seen poll = %d, want 17", got)
	}
}

func TestHostGCStopsAfterAWKFoldCountWhenCreatingOtherBucket(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: 4 * time.Second, HostMax: 20,
		TooltipOptionsSet: true, TooltipIdleLong: 0, TooltipIdleShort: 0,
	})
	a.pollSequence = 100
	a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls = 1, 1, 1
	for i := 0; i < 20; i++ {
		key := fmt.Sprintf("host-%02d.example", i)
		a.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: 1}}
		a.hostLastSeenPoll[key] = 0
	}

	// trafficchart-agg increments `freed` once per host_fold() call and stops
	// at HOST_MAX/20+1 (=2), even though the first fold creates `(other)` and
	// therefore frees no net map slot. The returned hgc_budget is still the
	// net slot reduction, which is one in this scenario.
	if got := a.collectHostGarbage(); got != 1 {
		t.Fatalf("host GC reusable-slot budget=%d, want 1 after two AWK folds", got)
	}
	if len(a.hosts) != 19 {
		t.Fatalf("host table size=%d, want 19 after exactly two folds", len(a.hosts))
	}
	other := a.hosts[otherHostKey]
	if other == nil || other.InBytes != 2 {
		t.Fatalf("folded other row=%#v, want two hosts / 2 bytes", other)
	}
}

func TestHostGCMatchesShippedAWKFoldCount(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped aggregator reference: %v", err)
	}
	hostGC, err := extractAWKFunction(string(reference), "host_gc")
	if err != nil {
		t.Fatal(err)
	}
	prelude := `
function host_fold(k) {
  if (!("(other)" in hseen)) { hseen["(other)"]=1; hlast["(other)"]=n; nhost++ }
  delete hseen[k]; delete hlast[k]; nhost--; folds++
}
function tbl_full_log(s) {}
BEGIN {
  HOST_MAX=20; IDLE_LONG_P=1; IDLE_SHORT_P=1; IDLE_MIN_P=1; n=10; nhost=20
  for (i=1; i<=20; i++) { k=sprintf("host-%02d", i); hseen[k]=1; hlast[k]=0 }
  result=host_gc()
  printf("%d %d %d %d\n", result, nhost, hgc_budget, folds)
}
`
	awkFile := filepath.Join(t.TempDir(), "host_gc.awk")
	if err := os.WriteFile(awkFile, []byte(prelude+hostGC), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := referenceAWKCommand(t, "-f", awkFile).CombinedOutput()
	if err != nil {
		t.Fatalf("execute original host_gc(): %v\n%s", err, output)
	}
	if got, want := strings.TrimSpace(string(output)), "1 19 1 2"; got != want {
		t.Fatalf("reference host_gc result=%q, want %q", got, want)
	}

	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: 4 * time.Second, HostMax: 20,
		TooltipOptionsSet: true, TooltipIdleLong: 0, TooltipIdleShort: 0,
	})
	a.pollSequence = 10
	a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls = 1, 1, 1
	for i := 0; i < 20; i++ {
		key := fmt.Sprintf("host-%02d", i)
		a.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: 1}}
		a.hostLastSeenPoll[key] = 0
	}
	if got := a.collectHostGarbage(); got != 1 {
		t.Fatalf("Go host GC reusable-slot budget=%d, want AWK value 1", got)
	}
	if len(a.hosts) != 19 {
		t.Fatalf("Go host table size=%d, want AWK value 19", len(a.hosts))
	}
	if other := a.hosts[otherHostKey]; other == nil || other.InBytes != 2 {
		t.Fatalf("Go folded row=%#v, want AWK fold sum 2", other)
	}
}

func TestTooltipRelationGCUsesStartupPollCountsNotElapsedSeconds(t *testing.T) {
	now := time.Unix(1800000000, 0)
	cfg := Config{
		Interval: 4 * time.Second, Tooltips: true, HistoryDetail: true,
		TooltipOptionsSet: true, TooltipMatrixMax: 1, TooltipDeviceAppMax: 1,
		TooltipIdleLong: 60 * time.Second, TooltipIdleShort: 20 * time.Second,
	}
	h := newHistoryAccumulatorForConfig(now, cfg)
	if h.idleLongPolls != 20 || h.idleShortPolls != 10 {
		t.Fatalf("startup poll thresholds = long:%d short:%d, want 20/10", h.idleLongPolls, h.idleShortPolls)
	}

	h.currentPoll = 1
	h.addHistoryRelations("App-A", "device-a", "A", "a.example", 100, 0, now)
	old := h.appDest["App-A"][historyKey("a.example")]
	if old == nil || old.LastSeenPoll != 1 {
		t.Fatalf("relation did not record AWK poll index: %#v", old)
	}

	// Even a long wall-clock pause must not expire this relation before ten
	// polls. The shell uses n-mxlast, not seconds, so adaptive polling and
	// delayed work do not alter the configured age in poll units.
	h.currentPoll = 2
	h.addHistoryRelations("App-B", "device-b", "B", "b.example", 200, 0, now.Add(2*time.Hour))
	if h.appDest["App-A"][historyKey("a.example")] == nil || h.appDest["App-B"] != nil {
		t.Fatalf("relation expired by wall time before the poll threshold: %#v", h.appDest)
	}

	// At exactly IDLE_SHORT_P=10 polls the final stale entry is eligible.
	h.currentPoll = 11
	h.addHistoryRelations("App-B", "device-b", "B", "b.example", 200, 0, now.Add(2*time.Hour+time.Second))
	if h.appDest["App-A"] != nil || h.appDest["App-B"][historyKey("b.example")] == nil {
		t.Fatalf("relation was not reclaimed at the exact poll threshold: %#v", h.appDest)
	}
}

func TestTooltipRelationPollThresholdsSurviveHistoryBucketReset(t *testing.T) {
	now := time.Unix(1800000000, 0)
	h := newHistoryAccumulatorForConfig(now, Config{
		Interval: 4 * time.Second, TooltipOptionsSet: true,
		TooltipMatrixMax: 10, TooltipDeviceAppMax: 10,
		TooltipIdleLong: 61 * time.Second, TooltipIdleShort: 21 * time.Second,
	})
	wantLong, wantShort := h.idleLongPolls, h.idleShortPolls
	h.reset(now.Add(5 * time.Minute))
	if h.idleLongPolls != wantLong || h.idleShortPolls != wantShort {
		t.Fatalf("bucket reset changed startup poll thresholds: got %d/%d want %d/%d", h.idleLongPolls, h.idleShortPolls, wantLong, wantShort)
	}
}

func TestTooltipRelationConfiguredLimitsAndIdleGC(t *testing.T) {
	now := time.Unix(1800000000, 0)
	h := newHistoryAccumulatorWithLimits(now, 1, 1, time.Hour, 10*time.Minute)
	h.addHistoryRelations("HTTPS", "device-a", "A", "a.example", 10, 0, now)
	// A still-warm relation cannot be evicted just to admit an additional key.
	h.addHistoryRelations("HTTPS", "device-b", "B", "b.example", 20, 0, now.Add(5*time.Minute))
	if h.relationSize[0] != 1 || h.relationSize[1] != 1 || h.relationSize[2] != 1 {
		t.Fatalf("configured relation caps not respected: size=%v", h.relationSize)
	}
	// Once the first entry passes the configured long-idle threshold, the
	// next relation may reclaim the slot and become visible.
	h.addHistoryRelations("HTTPS", "device-b", "B", "b.example", 20, 0, now.Add(2*time.Hour))
	if h.relationSize[0] != 1 || h.relationSize[1] != 1 || h.relationSize[2] != 1 {
		t.Fatalf("idle relation slot was not reclaimed: size=%v", h.relationSize)
	}
	if h.appDest["HTTPS"][historyKey("b.example")] == nil || h.deviceApps["device-b"][historyKey("HTTPS")] == nil || h.hostDevices[historyKey("b.example")][historyKey("device-b")] == nil {
		t.Fatalf("new relation missing after idle GC: app=%#v device=%#v host=%#v", h.appDest, h.deviceApps, h.hostDevices)
	}
	// Reset must preserve the per-accumulator limits and idle policy.
	h.reset(now.Add(3 * time.Hour))
	if h.relationLimit(0) != 1 || h.relationLimit(1) != 1 || h.idleLong != time.Hour || h.idleShort != 10*time.Minute {
		t.Fatalf("reset lost tooltip settings: limits=%v long=%s short=%s", h.relationLimits, h.idleLong, h.idleShort)
	}
}

func TestTooltipRelationGCStopsAtFivePercentAndRunsOncePerPoll(t *testing.T) {
	now := time.Unix(1800000000, 0)
	table := map[string]map[string]*historyRelated{
		"long":  {"a": {LastSeen: now.Add(-2 * time.Hour)}},
		"short": {"b": {LastSeen: now.Add(-30 * time.Minute)}},
	}
	size := 21
	pruneHistoryRelations(table, &size, now, 21, time.Hour, 10*time.Minute)
	if size != 19 {
		t.Fatalf("GC should reclaim ceil(21/20)=2 entries across idle bands, size=%d", size)
	}

	h := newHistoryAccumulatorWithLimits(now, 1, 1, time.Hour, 10*time.Minute)
	h.currentPoll = 1
	firstSeen := now.Add(time.Hour)
	h.addHistoryRelations("HTTPS", "device-a", "A", "a.example", 10, 0, firstSeen)
	h.addHistoryRelations("HTTPS", "device-b", "B", "b.example", 20, 0, now)
	// Make the first key idle after the first failed GC attempt. The legacy
	// allocator does not retry this table again until the next poll.
	h.appDest["HTTPS"][historyKey("a.example")].LastSeen = now.Add(-2 * time.Hour)
	h.deviceApps["device-a"][historyKey("HTTPS")].LastSeen = now.Add(-2 * time.Hour)
	h.hostDevices[historyKey("a.example")][historyKey("device-a")].LastSeen = now.Add(-2 * time.Hour)
	h.addHistoryRelations("HTTPS", "device-c", "C", "c.example", 30, 0, now.Add(time.Second))
	if h.relationSize != [3]int{1, 1, 1} || h.appDest["HTTPS"][historyKey("c.example")] != nil {
		t.Fatalf("same-poll GC retried unexpectedly: sizes=%v appDest=%#v", h.relationSize, h.appDest)
	}
	h.currentPoll = 2
	h.addHistoryRelations("HTTPS", "device-c", "C", "c.example", 30, 0, now.Add(2*time.Second))
	if h.relationSize != [3]int{1, 1, 1} || h.appDest["HTTPS"][historyKey("c.example")] == nil {
		t.Fatalf("next-poll GC did not reclaim idle slots: sizes=%v appDest=%#v", h.relationSize, h.appDest)
	}
}

func TestDeviceDisplayRefreshUpdatesOpenRowsAndTooltipLabels(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:31"
	ip := "192.168.1.31"
	host := "video.example"
	a := NewAggregator(Config{OutputDir: t.TempDir(), Tooltips: true, HistoryDetail: true})

	a.devices[mac] = &DeviceRow{Name: "old-name", IP: ip, Counts: Counts{InBytes: 100, OutBytes: 40}, Top: []any{}}
	a.histDevices[mac] = &DeviceRow{Name: "old-name", IP: ip, Counts: Counts{InBytes: 80}, Top: []any{}}
	for _, h := range []*historyAccumulator{a.histHour, a.histDay} {
		h.devices[mac] = &DeviceRow{Name: "old-name", IP: ip, Counts: Counts{InBytes: 60}, Top: []any{}}
	}
	for _, h := range []*historyAccumulator{a.liveRelations, a.histRelations, a.histHour, a.histDay} {
		h.hostDevices[historyKey(host)] = map[string]*historyRelated{
			historyKey(mac): {Name: mac, Label: "old-name", InBytes: 25, LastSeen: time.Now()},
		}
	}
	a.hosts[host] = &HostRow{Name: host, Counts: Counts{InBytes: 25}, Top: []any{}}
	a.L().pending["pending"] = &pendingFlow{class: trafficClass{deviceKey: mac, deviceName: "old-name", deviceIP: ip}}
	a.proxyDevices[0][mac] = []*proxySample{{deviceKey: mac, deviceName: "old-name", deviceIP: ip}}

	a.updateDeviceDisplay(mac, "new-name", ip)

	for label, rows := range map[string]map[string]*DeviceRow{
		"live": a.devices, "5m": a.histDevices, "hour": a.histHour.devices, "day": a.histDay.devices,
	} {
		if row := rows[mac]; row == nil || row.Name != "new-name" || row.IP != ip {
			t.Fatalf("%s device display was not refreshed: %#v", label, row)
		}
	}
	for label, h := range map[string]*historyAccumulator{
		"live": a.liveRelations, "5m": a.histRelations, "hour": a.histHour, "day": a.histDay,
	} {
		if got := h.hostDevices[historyKey(host)][historyKey(mac)]; got == nil || got.Label != "new-name" {
			t.Fatalf("%s host→device tooltip retained stale label: %#v", label, got)
		}
	}
	if pending := a.lbl.pending["pending"]; pending.class.deviceName != "new-name" || pending.class.deviceIP != ip {
		t.Fatalf("pending attribution retained stale device display: %#v", pending.class)
	}
	if sample := a.proxyDevices[0][mac][0]; sample.deviceName != "new-name" || sample.deviceIP != ip {
		t.Fatalf("proxy sample retained stale device display: %#v", sample)
	}

	a.applyLiveTooltipRows()
	if len(a.hosts[host].Top) != 1 {
		t.Fatalf("host tooltip row count=%d, want 1: %#v", len(a.hosts[host].Top), a.hosts[host].Top)
	}
	entry, ok := a.hosts[host].Top[0].([]any)
	if !ok || len(entry) < 1 || entry[0] != "new-name" {
		t.Fatalf("live host tooltip did not render refreshed device label: %#v", a.hosts[host].Top)
	}
}

func TestDeviceDisplayFallsBackToIPv4AndRetainsLastKnownLabel(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:32"
	ip := "192.168.1.32"
	a := NewAggregator(Config{OutputDir: t.TempDir()})
	a.ipMAC[ip] = mac
	a.macIPv4[mac] = ip
	key, name, displayIP := a.deviceIdentity(netip.MustParseAddr(ip))
	if key != mac || name != ip || displayIP != ip {
		t.Fatalf("unlabelled MAC device should display its IPv4 fallback: key=%q name=%q ip=%q", key, name, displayIP)
	}
	a.updateDeviceDisplay(mac, "living-room", ip)
	a.updateDeviceDisplay(mac, ip, "") // a transient helper gap must not erase dname/dvip.
	if got := a.deviceDisplay[mac]; got.name != "living-room" || got.ip != ip {
		t.Fatalf("last-known device display was not retained: %#v", got)
	}
}

func TestDeviceIdentityUsesCurrentFlowIPv4NotMACInventoryFallback(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:35"
	inventoryIP := "192.168.1.35"
	flowIP := "192.168.1.36"
	v6 := "2001:db8::35"
	a := NewAggregator(Config{OutputDir: t.TempDir()})
	a.macIPv4[mac] = inventoryIP
	a.ipMAC[flowIP] = mac
	a.ipMAC[addrKey(netip.MustParseAddr(v6))] = mac

	key, name, displayIP := a.deviceIdentity(netip.MustParseAddr(flowIP))
	if key != mac || name != flowIP || displayIP != flowIP {
		t.Fatalf("IPv4 dev_key must retain the address from this flow, not inventory %q: key=%q name=%q ip=%q", inventoryIP, key, name, displayIP)
	}
	key, name, displayIP = a.deviceIdentity(netip.MustParseAddr(v6))
	if key != mac || name != mac || displayIP != "" {
		t.Fatalf("IPv6 dev_key must not borrow an unrelated inventory IPv4 %q: key=%q name=%q ip=%q", inventoryIP, key, name, displayIP)
	}
}

func TestCappedIPv6IdentityDoesNotInventOtherDeviceNameFromMAC(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:36"
	v6 := "2001:db8::36"
	a := NewAggregator(Config{OutputDir: t.TempDir()})
	for i := 0; i < deviceTableMax; i++ {
		a.capDeviceKey(fmt.Sprintf("seed-%03d", i))
	}
	a.macIPv4[mac] = "192.168.1.36"
	a.ipMAC[addrKey(netip.MustParseAddr(v6))] = mac
	key, name, displayIP := a.deviceIdentity(netip.MustParseAddr(v6))
	if key != "(other)" || name != "(other)" || displayIP != "" {
		t.Fatalf("capped IPv6 flow without hname/dvip should keep the (other) label: key=%q name=%q ip=%q", key, name, displayIP)
	}
	if _, ok := a.deviceDisplay["(other)"]; ok {
		t.Fatalf("capped IPv6 flow invented dname/dvip for (other): %#v", a.deviceDisplay["(other)"])
	}
}

func TestResolvedDeviceMergePreservesPreviouslyLearnedDisplayName(t *testing.T) {
	oldIP := "2001:db8::33"
	mac := "aa:bb:cc:dd:ee:33"
	a := NewAggregator(Config{OutputDir: t.TempDir(), Tooltips: true, HistoryDetail: true})
	a.devices[oldIP] = &DeviceRow{Name: "Kitchen display", Counts: Counts{InBytes: 12}, Top: []any{}}
	a.histDevices[oldIP] = &DeviceRow{Name: "Kitchen display", Counts: Counts{InBytes: 12}, Top: []any{}}
	a.ipMAC[addrKey(netip.MustParseAddr(oldIP))] = mac
	a.liveRelations.hostDevices[historyKey("tv.example")] = map[string]*historyRelated{
		historyKey(oldIP): {Name: oldIP, Label: "Kitchen display", InBytes: 12},
	}
	if got := a.reconcileResolvedDevices(); got != 1 {
		t.Fatalf("reconciled=%d, want 1", got)
	}
	row := a.devices[mac]
	if row == nil || row.Name != "Kitchen display" {
		t.Fatalf("device merge lost last-known dname fallback: %#v", row)
	}
	if got := a.liveRelations.hostDevices[historyKey("tv.example")][historyKey(mac)]; got == nil || got.Label != "Kitchen display" {
		t.Fatalf("device merge lost tooltip display label: %#v", got)
	}
}

func TestPollRefreshesExistingDeviceTooltipLabelsWithoutNewBytes(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:34"
	local := netip.MustParseAddr("192.168.1.34")
	remote := netip.MustParseAddr("203.0.113.34")
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Tooltips: true, HistoryDetail: true,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
	})
	a.ipMAC[addrKey(local)] = mac
	a.macName[mac] = "old-name"
	flow := Flow{
		Protocol: "tcp", Src: local, Dst: remote, SrcPort: 50000, DstPort: 443,
		ReplySrc: remote, ReplyDst: local, ReplySPort: 443, ReplyDPort: 50000,
		Bytes: [2]uint64{1000, 800}, Packets: [2]uint64{10, 8}, State: "ESTABLISHED",
	}
	t0 := time.Now()
	a.Poll([]Flow{flow}, t0)
	flow.Bytes = [2]uint64{1100, 900}
	a.Poll([]Flow{flow}, t0.Add(time.Second))

	hostKey := historyKey(remote.String())
	if got := a.liveRelations.hostDevices[hostKey][historyKey(mac)]; got == nil || got.Label != "old-name" {
		t.Fatalf("initial host→device tooltip missing: %#v", got)
	}
	// The next host inventory is newer, but the connection counters do not move.
	a.macName[mac] = "new-name"
	a.Poll([]Flow{flow}, t0.Add(2*time.Second))
	if got := a.devices[mac]; got == nil || got.Name != "new-name" {
		t.Fatalf("live device label was not updated on zero-delta poll: %#v", got)
	}
	if got := a.liveRelations.hostDevices[hostKey][historyKey(mac)]; got == nil || got.Label != "new-name" {
		t.Fatalf("existing host→device tooltip remained stale on zero-delta poll: %#v", got)
	}
}

func TestAggregatorKeepsIdenticalTuplesInSeparateConntrackZones(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	base, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=500 zone=5")
	if err != nil {
		t.Fatal(err)
	}
	second := base
	second.Zone = "6"
	second.Bytes = [2]uint64{2000, 1000}
	second.Packets = [2]uint64{20, 16}

	t0 := time.Unix(1_800_001_500, 0)
	a.Poll([]Flow{base, second}, t0)
	if len(a.previous) != 2 {
		t.Fatalf("separate conntrack zones collapsed to %d baselines: %#v", len(a.previous), a.previous)
	}
	if _, ok := a.previous[base.Key()]; !ok {
		t.Fatalf("zone 5 baseline missing: key=%q", base.Key())
	}
	if _, ok := a.previous[second.Key()]; !ok {
		t.Fatalf("zone 6 baseline missing: key=%q", second.Key())
	}

	base.Bytes = [2]uint64{1100, 700}
	base.Packets = [2]uint64{11, 10}
	second.Bytes = [2]uint64{2300, 1400}
	second.Packets = [2]uint64{23, 20}
	a.Poll([]Flow{base, second}, t0.Add(time.Second))
	if got, want := a.ctTotalIn+a.ctTotalOut, uint64(1000); got != want {
		t.Fatalf("aggregated delta across conntrack zones=%d, want %d", got, want)
	}
	if got := a.previous[base.Key()].Bytes; got != [2]uint64{1100, 700} {
		t.Fatalf("zone 5 baseline overwritten by zone 6: %v", got)
	}
	if got := a.previous[second.Key()].Bytes; got != [2]uint64{2300, 1400} {
		t.Fatalf("zone 6 baseline overwritten by zone 5: %v", got)
	}
}

func TestAggregatorCTAIDChangeDoesNotOverrideAWKTupleResetRules(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=500")
	if err != nil {
		t.Fatal(err)
	}
	flow.ConntrackID = 101
	flow.HasConntrackID = true
	t0 := time.Unix(1_800_001_000, 0)
	a.Poll([]Flow{flow}, t0) // warm baseline

	flow.Bytes = [2]uint64{1500, 700}
	flow.Packets = [2]uint64{15, 11}
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	if got, want := a.ctTotalIn+a.ctTotalOut, uint64(700); got != want {
		t.Fatalf("same-identity byte delta=%d, want %d", got, want)
	}

	// The original AWK key contains the tuple/zone/protocol, not CTA_ID.
	// A new kernel ID with monotonically increasing counters therefore stays
	// on the same baseline and contributes only the observed delta.
	flow.ConntrackID = 202
	flow.Bytes = [2]uint64{1800, 1000}
	flow.Packets = [2]uint64{18, 14}
	a.Poll([]Flow{flow}, t0.Add(2*time.Second))
	if got, want := a.ctTotalIn+a.ctTotalOut, uint64(1300); got != want {
		t.Fatalf("CTA_ID-only change caused a non-AWK reset: total=%d want=%d", got, want)
	}
	baseline := a.previous[flow.Key()]
	if baseline.ConntrackID != 202 || !baseline.HasConntrackID {
		t.Fatalf("new diagnostic CTA_ID not retained in baseline: %#v", baseline)
	}
	if baseline.Bytes != [2]uint64{1800, 1000} {
		t.Fatalf("tuple baseline not advanced: %v", baseline.Bytes)
	}
}

func TestUpdateTCResetsPacketCounterBaselineAfterMissingSample(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, L2Overhead: "14"})
	t0 := time.Unix(1_800_002_200, 0)
	a.UpdateTC(TCResult{
		SampledAt: t0,
		RXBytes:   uintPtr(10_000), TXBytes: uintPtr(20_000),
		RXPackets: uintPtr(100), TXPackets: uintPtr(200),
	})

	// TX packet count vanishes. The last numeric value remains stored, but
	// its baseline-valid flag must be cleared exactly like tcpk_tx_prev=0.
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(time.Second),
		RXBytes:   uintPtr(11_000), TXBytes: uintPtr(21_000),
		RXPackets: uintPtr(110),
	})
	if a.tcPrevTXPacketsValid {
		t.Fatal("TX packet baseline remained valid after the sample disappeared")
	}

	// First reappearing TX count establishes a baseline; it must not be
	// differenced against the pre-gap sample.
	a.UpdateTC(TCResult{
		SampledAt: t0.Add(2 * time.Second),
		RXBytes:   uintPtr(12_000), TXBytes: uintPtr(22_000),
		RXPackets: uintPtr(120), TXPackets: uintPtr(240),
	})
	if a.linkAccount.tcpk != 0 {
		t.Fatalf("tcpk=%d on packet-counter recovery poll, want 0", a.linkAccount.tcpk)
	}
	if !a.tcPrevTXPacketsValid || a.tcPrevTXPackets == nil || *a.tcPrevTXPackets != 240 {
		t.Fatalf("TX packet recovery baseline not established: ptr=%v valid=%v", a.tcPrevTXPackets, a.tcPrevTXPacketsValid)
	}

	a.UpdateTC(TCResult{
		SampledAt: t0.Add(3 * time.Second),
		RXBytes:   uintPtr(13_000), TXBytes: uintPtr(23_000),
		RXPackets: uintPtr(130), TXPackets: uintPtr(250),
	})
	if a.linkAccount.tcpk != 1 {
		t.Fatalf("tcpk=%d after the next complete packet sample, want 1", a.linkAccount.tcpk)
	}
}

func TestUpdateTCSeparatesAWKPollStartMidpointAndCounterReadTime(t *testing.T) {
	t0 := time.Unix(1_800_004_000, 0)
	accounting := t0.Add(2500 * time.Millisecond)
	observed := t0.Add(5 * time.Second)
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second, L2Overhead: "14"})
	first := TCResult{
		SampledAt: t0, PollStartedAt: t0, AccountingAt: t0,
		RXBytes: uintPtr(0), TXBytes: uintPtr(0),
	}
	a.UpdateTC(first)
	second := TCResult{
		// tc_update() runs after tn was computed; its time must drive TC
		// histories, but the midpoint drives un_update().
		SampledAt: observed, PollStartedAt: t0.Add(4 * time.Second), AccountingAt: accounting,
		RXBytes: uintPtr(4_000), TXBytes: uintPtr(2_000),
	}
	a.UpdateTC(second)
	if !a.linkAccount.lastPollStartAt.Equal(second.PollStartedAt) {
		t.Fatalf("link-account dtp base=%s, want poll start %s", a.linkAccount.lastPollStartAt, second.PollStartedAt)
	}
	if len(a.linkAccount.points) != 1 || !a.linkAccount.points[0].at.Equal(accounting) {
		t.Fatalf("unattributed rate point=%v, want midpoint %s", a.linkAccount.points, accounting)
	}
	if !a.tcPrevAt.Equal(observed) {
		t.Fatalf("TC counter timestamp=%s, want post-read time %s", a.tcPrevAt, observed)
	}
}

func TestHostGCNegativeIdleOverridesUseAWKTruncationAndGrace(t *testing.T) {
	a := NewAggregator(Config{
		Interval: 4 * time.Second, HostMax: 20,
		TooltipOptionsSet: true,
		TooltipIdleLong:   -9500 * time.Millisecond,
		TooltipIdleShort:  -21500 * time.Millisecond,
	})
	// AWK startup:
	// IDLE_LONG_P  = int(-9.5 / 4) + 5 = 3
	// IDLE_SHORT_P = int(-21.5 / 4) + 5 = 0
	// IDLE_MIN_P   = int(-21.5 / 5 / 4) + 2 = 1
	if a.hostIdleLongPolls != 3 || a.hostIdleShortPolls != 0 || a.hostIdleMinPolls != 1 {
		t.Fatalf("negative idle poll thresholds=%d/%d/%d, want 3/0/1", a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls)
	}
	if a.liveRelations.idleLongPolls != 3 || a.liveRelations.idleShortPolls != 0 {
		t.Fatalf("negative tooltip relation poll thresholds=%d/%d, want 3/0", a.liveRelations.idleLongPolls, a.liveRelations.idleShortPolls)
	}

	// A zero short-idle threshold means even age zero satisfies the AWK
	// `n - hlast[k] < lim` rejection test, so the first idle pass can fold it.
	a.pollSequence = 100
	a.hosts["just-seen.example"] = &HostRow{Name: "just-seen.example", Counts: Counts{InBytes: 7}}
	a.hostLastSeenPoll["just-seen.example"] = 100
	a.collectHostGarbage()
	if _, exists := a.hosts["just-seen.example"]; exists {
		t.Fatal("age-zero host survived zero idle threshold")
	}
	if other := a.hosts[otherHostKey]; other == nil || other.InBytes != 7 {
		t.Fatalf("negative idle override did not fold age-zero host into (other): %#v", other)
	}
}

func TestAppsMapUnreadablePublishedGenerationClearsPreviousSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.map")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, "tcp|192.0.2.10|198.51.100.20|52345|443\tFirstApp\tfirst.example\n")
	write(path+".ver", "generation-1\n")
	a := NewAggregator(Config{AppsMap: path})
	a.loadAppsMap()
	if len(a.appMap) != 1 {
		t.Fatalf("initial apps map = %#v", a.appMap)
	}
	generation := a.appMapGeneration

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	write(path+".ver", "generation-2\n")
	a.loadAppsMap()
	if a.appsMapVersion != "generation-2" || len(a.appMap) != 0 || a.appMapGeneration != generation+1 {
		t.Fatalf("unreadable replacement retained old tuple labels: version=%q generation=%d map=%#v", a.appsMapVersion, a.appMapGeneration, a.appMap)
	}
}

func TestNaNBirthMaxTreatsCounterRollbackAsSmallNewFlowLikeBusyBox(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, BirthMaxBytes: math.NaN(), BirthMaxSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.24 dst=203.0.113.11 sport=50002 dport=443 packets=100 bytes=10000 src=203.0.113.11 dst=192.168.1.24 sport=443 dport=50002 packets=100 bytes=10000")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_800_002_400, 0)
	a.Poll([]Flow{flow}, t0)
	flow.Bytes = [2]uint64{200, 300}
	flow.Packets = [2]uint64{2, 3}
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	if got, want := a.ctTotalOut, uint64(200); got != want {
		t.Fatalf("BIRTH_MAX=NaN original-direction delta=%d want=%d", got, want)
	}
	if got, want := a.ctTotalIn, uint64(300); got != want {
		t.Fatalf("BIRTH_MAX=NaN reply-direction delta=%d want=%d", got, want)
	}
	cmd := referenceAWKCommand(t, `BEGIN { total=500; birth="nan"+0; print (total <= birth), (total > birth) }`)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("BusyBox BIRTH_MAX reference: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "1 0" {
		t.Fatalf("BusyBox BIRTH_MAX=NaN comparisons=%q, want `<= true, > false`", got)
	}
}
