package traffic

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// End-to-end seed differential for the aggregator: the unmodified
// trafficchart-agg runs under BusyBox sh/awk on a deterministic sequence of
// /proc/net/nf_conntrack snapshots, and the Go Aggregator processes the same
// snapshots. The cumulative per-application, per-device and per-host totals
// and the flow count after every poll must be identical. Time-dependent rate
// fields are deliberately not compared (they depend on wall-clock jitter).

var seedHostsOut = "I\t192.168.1.10\taa:bb:cc:dd:ee:01\nI\t192.168.1.11\taa:bb:cc:dd:ee:02\nI\t192.168.1.12\taa:bb:cc:dd:ee:03\n" +
	"I\t192.168.1.13\taa:bb:cc:dd:ee:03\n" +
	"N\taa:bb:cc:dd:ee:01\tlaptop\nN\taa:bb:cc:dd:ee:02\tphone\nN\taa:bb:cc:dd:ee:03\ttv\n" +
	"R\t192.168.1.1\n"

type seedFlow struct {
	proto          string
	src, dst       string // original direction (LAN client / WAN peer)
	wan            string // translated address on the router
	sport, dport   int
	inbound        bool // WAN-initiated (port forward): orig src is the WAN peer
	lanHost        string
	startPoll      int
	endPoll        int // exclusive; 0 = lives until the end
	ob, rb, op, rp uint64
}

func (f *seedFlow) line() string {
	state := ""
	ttl := "20"
	pnum := "17"
	if f.proto == "tcp" {
		state = " ESTABLISHED"
		ttl = "300"
		pnum = "6"
	}
	var origSrc, origDst, origSP, origDP, repSrc, repDst, repSP, repDP string
	if f.inbound {
		origSrc, origDst = f.dst, f.wan
		origSP, origDP = fmt.Sprint(f.sport), "8080"
		repSrc, repDst = f.lanHost, f.dst
		repSP, repDP = fmt.Sprint(f.dport), fmt.Sprint(f.sport)
	} else {
		origSrc, origDst = f.src, f.dst
		origSP, origDP = fmt.Sprint(f.sport), fmt.Sprint(f.dport)
		repSrc, repDst = f.dst, f.wan
		repSP, repDP = fmt.Sprint(f.dport), fmt.Sprint(f.sport)
	}
	return fmt.Sprintf("ipv4     2 %s      %s %s%s src=%s dst=%s sport=%s dport=%s packets=%d bytes=%d src=%s dst=%s sport=%s dport=%s packets=%d bytes=%d [ASSURED] mark=0 use=2",
		f.proto, pnum, ttl, state, origSrc, origDst, origSP, origDP, f.op, f.ob, repSrc, repDst, repSP, repDP, f.rp, f.rb)
}

func genSeedSnapshots(seed int64, polls int) []string {
	rng := rand.New(rand.NewSource(seed))
	lan := []string{"192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.77"}
	pub := []string{"93.184.216.34", "198.51.100.7", "203.0.113.50", "151.101.1.69", "8.8.8.8", "1.1.1.1"}
	ports := []int{443, 80, 53, 22, 5000, 51413, 123, 3478, 8443, 25565}
	var flows []*seedFlow
	nflows := 8 + rng.Intn(8)
	for i := 0; i < nflows; i++ {
		f := &seedFlow{
			proto: []string{"tcp", "tcp", "udp"}[rng.Intn(3)],
			src:   lan[rng.Intn(len(lan))],
			dst:   pub[rng.Intn(len(pub))],
			wan:   "203.0.113.5",
			sport: 30000 + rng.Intn(30000),
			dport: ports[rng.Intn(len(ports))],
		}
		switch rng.Intn(10) {
		case 0: // router originated
			f.src = "192.168.1.1"
		case 1: // LAN <-> LAN (not WAN traffic)
			f.dst = lan[rng.Intn(len(lan))]
			f.wan = f.src
		case 2: // WAN initiated port forward
			f.inbound = true
			f.lanHost = lan[rng.Intn(len(lan))]
		}
		f.startPoll = rng.Intn(polls / 2)
		if rng.Intn(4) == 0 {
			f.endPoll = f.startPoll + 2 + rng.Intn(polls-f.startPoll-1)
		}
		flows = append(flows, f)
	}
	out := make([]string, polls)
	for p := 0; p < polls; p++ {
		var b strings.Builder
		for _, f := range flows {
			if p < f.startPoll || (f.endPoll != 0 && p >= f.endPoll) {
				continue
			}
			f.op += uint64(1 + rng.Intn(40))
			f.rp += uint64(1 + rng.Intn(60))
			f.ob += f.op * uint64(40+rng.Intn(1400)) / 8
			f.rb += f.rp * uint64(40+rng.Intn(1400)) / 8
			b.WriteString(f.line())
			b.WriteByte('\n')
		}
		out[p] = b.String()
	}
	return out
}

type seedClasses struct {
	Flows   int                        `json:"flows"`
	Apps    map[string]json.RawMessage `json:"apps"`
	Devices map[string]json.RawMessage `json:"devices"`
	Hosts   map[string]json.RawMessage `json:"hosts"`
}

func normalizeSeedJSON(t *testing.T, raw []byte) seedClasses {
	t.Helper()
	var c seedClasses
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("decode classes.json: %v\n%s", err, raw)
	}
	return c
}

// Wall-clock dependent fields are not part of the deterministic comparison.
func stripRates(v any) any {
	switch x := v.(type) {
	case map[string]any:
		delete(x, "in_bps")
		delete(x, "out_bps")
		for k, e := range x {
			x[k] = stripRates(e)
		}
	case []any:
		for i, e := range x {
			x[i] = stripRates(e)
		}
	}
	return v
}

func decodeAny(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return stripRates(v)
}

func runShippedAggSequence(t *testing.T, bb, origDir string, snapshots []string, hostsOut string, outDir string, extraEnv ...string) [][]byte {
	t.Helper()
	return runShippedAggSequenceWithPersistHelper(t, bb, origDir, snapshots, hostsOut, outDir, false, extraEnv...)
}

// runShippedAggSequenceWithPersistHelper keeps trafficchart-agg unchanged
// except for redirecting its fixed /usr/libexec persistence-helper path to a
// test-local wrapper. The wrapper executes the shipped helper under the same
// BusyBox binary used for the aggregator, so configured-target differential
// tests do not need to modify the host filesystem or install into /usr.
func runShippedAggSequenceWithPersistHelper(t *testing.T, bb, origDir string, snapshots []string, hostsOut string, outDir string, enablePersistHelper bool, extraEnv ...string) [][]byte {
	t.Helper()
	return runShippedAggSequenceFull(t, bb, origDir, snapshots, hostsOut, outDir, enablePersistHelper, shippedRunOptions{}, extraEnv...)
}

// shippedRunOptions controls the optional fixtures of a shipped-aggregator run.
type shippedRunOptions struct {
	// Clock redirects the original's /proc/uptime reads to a test file holding
	// Clock(poll) before every poll.
	Clock func(poll int) string
	// Prepare runs before every poll's conntrack swap (poll 0: before start) to
	// change other input files, e.g. apps.map and its version marker. With a
	// Clock the shipped aggregator is asleep at that point; without one the call
	// races with its own polling.
	Prepare func(poll int)
}

// runShippedAggSequenceFull additionally supports a controlled clock. When
// clock is non-nil the shipped aggregator is run from a copy whose fixed
// /proc/uptime reads are redirected to a test file; before every poll the file
// holds clock(pollIndex) ("<seconds> <idle>"), so wall-clock dependent logic
// (APP_HOLD, GONE_GRACE, ...) sees exactly the times the Go side is given.
func runShippedAggSequenceFull(t *testing.T, bb, origDir string, snapshots []string, hostsOut string, outDir string, enablePersistHelper bool, opts shippedRunOptions, extraEnv ...string) [][]byte {
	t.Helper()
	clock := opts.Clock
	// Seed comparisons model one logical second between polls on the Go side
	// (compareGoWithShippedHooks uses t0+i seconds). Give the shipped AWK the
	// same deterministic clock by default, except for the persistence-helper
	// case whose wall-clock restore semantics are tested separately.
	// This also lets the harness shorten only the real sleep between polls;
	// APP_HOLD, GONE_GRACE and all other uptime-based logic still see exactly
	// the same 1-second progression as the Go implementation.
	if clock == nil && !enablePersistHelper {
		clock = func(poll int) string { return fmt.Sprintf("%d.00 100.00", 5000+poll) }
	}
	// t.TempDir embeds the subtest name in its path. Some differential cases
	// contain shell metacharacters (notably parentheses), and the shipped
	// BusyBox shell script does not quote every path expansion. Use a
	// shell-safe temporary path for this external-process fixture.
	work, err := os.MkdirTemp("", "trafficchart-agg-work-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	out := outDir
	if out == "" {
		out = filepath.Join(work, "out")
	}
	bin := filepath.Join(work, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	list, err := exec.Command(bb, "--list").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, applet := range strings.Fields(string(list)) {
		_ = os.Symlink(bb, filepath.Join(bin, applet))
	}
	// Replace only the PATH-resolved sleep applet with a transparent wrapper.
	// The AWK poll sleep uses 0.01s in this fixture and writes a handshake marker;
	// trafficchart-common's independent memory watcher uses sleep 30 and must
	// never release the deterministic clock for the next poll.
	pollSleepMarker := filepath.Join(work, "poll-sleep.ready")
	pollSleepRelease := filepath.Join(work, "poll-sleep.release")
	sleepWrapper := "#!/bin/sh\n" +
		"if [ \"$1\" = \"0.01\" ]; then\n" +
		"  : > \"$TC_POLL_SLEEP_MARKER\"\n" +
		"  while [ ! -e \"$TC_POLL_SLEEP_RELEASE\" ]; do \"$TC_BUSYBOX\" sleep 0.01; done\n" +
		"  rm -f \"$TC_POLL_SLEEP_RELEASE\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"exec \"$TC_BUSYBOX\" sleep \"$@\"\n"
	if err := os.Remove(filepath.Join(bin, "sleep")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "sleep"), []byte(sleepWrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	script := func(name, body string) string {
		p := filepath.Join(work, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hosts := script("hosts.sh", "cat <<'EOF'\n"+hostsOut+"EOF\n")
	noop := script("noop.sh", "exit 0\n")
	ct := filepath.Join(work, "ct.txt")
	swap := func(content string) {
		tmp := ct + ".new"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, ct); err != nil {
			t.Fatal(err)
		}
	}
	if opts.Prepare != nil {
		opts.Prepare(0)
	}
	swap(snapshots[0])

	aggPath := filepath.Join(origDir, "trafficchart-agg")
	upPath := filepath.Join(work, "uptime")
	writeClock := func(poll int) {
		tmp := upPath + ".new"
		if err := os.WriteFile(tmp, []byte(clock(poll)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, upPath); err != nil {
			t.Fatal(err)
		}
	}
	if enablePersistHelper || clock != nil {
		original, err := os.ReadFile(aggPath)
		if err != nil {
			t.Fatalf("read shipped aggregator: %v", err)
		}
		patched := string(original)
		if enablePersistHelper {
			const fixedHelper = "/usr/libexec/trafficchart-persist-exec"
			if !strings.Contains(patched, fixedHelper) {
				t.Fatalf("shipped aggregator no longer contains fixed helper path %q", fixedHelper)
			}
			helper := filepath.Join(origDir, "trafficchart-persist-exec")
			wrapper := filepath.Join(work, "persist-helper")
			wrapperBody := "#!" + bb + " sh\nexec " + shellQuote(bb) + " sh " + shellQuote(helper) + " \"$@\"\n"
			if err := os.WriteFile(wrapper, []byte(wrapperBody), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(wrapper, 0o755); err != nil {
				t.Fatal(err)
			}
			patched = strings.ReplaceAll(patched, fixedHelper, wrapper)
		}
		if clock != nil {
			if !strings.Contains(patched, `"/proc/uptime"`) {
				t.Fatal("shipped aggregator no longer reads /proc/uptime")
			}
			writeClock(0)
			patched = strings.ReplaceAll(patched, "/proc/uptime", upPath)
			// AWK's poll timing is driven by the injected uptime file. Waiting
			// one real second after each deterministic poll adds no coverage.
			// Keep the sleep process as an explicit completion handshake, but
			// cap its wall-clock duration to 10 ms. The logical clock still
			// advances by exactly one second only after the previous poll ended.
			const originalSleep = `system("sleep " sleep_for)`
			if !strings.Contains(patched, originalSleep) {
				t.Fatal("shipped aggregator main-loop sleep expression changed")
			}
			patched = strings.Replace(patched, originalSleep, `system("sleep 0.01")`, 1)
		}
		aggPath = filepath.Join(work, "trafficchart-agg-test")
		if err := os.WriteFile(aggPath, []byte(patched), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(bb, "sh", aggPath)
	cmd.Env = []string{
		"PATH=" + bin,
		"CT_FILE=" + ct,
		"OUT_DIR=" + out,
		"AWK=" + bb + " awk",
		"HOSTS_HELPER=" + hosts,
		"V6HELPER=" + noop,
		"WIFI_HELPER=" + noop,
		"TC_HELPER=" + filepath.Join(work, "missing-tc"),
		"TC_COMMON=" + filepath.Join(origDir, "trafficchart-common"),
		"INTERVAL=1",
		"TC_BUSYBOX=" + bb,
		"TC_POLL_SLEEP_MARKER=" + pollSleepMarker,
		"TC_POLL_SLEEP_RELEASE=" + pollSleepRelease,
	}
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	logf, _ := os.Create(filepath.Join(work, "run.log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
	}()

	var results [][]byte
	lastUp := ""
	deadline := time.Now().Add(time.Duration(len(snapshots)*4+20) * time.Second)
	for len(results) < len(snapshots) {
		if time.Now().After(deadline) {
			logs, _ := os.ReadFile(filepath.Join(work, "run.log"))
			t.Fatalf("shipped aggregator produced %d/%d polls before the deadline\n%s", len(results), len(snapshots), logs)
		}
		raw, err := os.ReadFile(filepath.Join(out, "classes.json"))
		if err == nil {
			var probe struct {
				Up json.Number `json:"up"`
			}
			if json.Unmarshal(raw, &probe) == nil && probe.Up.String() != lastUp {
				lastUp = probe.Up.String()
				results = append(results, raw)
				if len(results) < len(snapshots) {
					if clock != nil {
						// classes.json is written inside emit(); the original still
						// runs hist_tick/persist_tick and then measures its work time
						// as uptime()-t0. Advancing the clock before that read would
						// make it see a full interval of work (and raise its adaptive
						// interval). Wait until it blocks in its sleep, then advance.
						waitForShippedPollSleep(t, pollSleepMarker)
						writeClock(len(results))
					}
					if opts.Prepare != nil {
						opts.Prepare(len(results))
					}
					swap(snapshots[len(results)])
					// Release the AWK loop only after the next logical uptime and
					// conntrack snapshot are both published. This is a true barrier,
					// not a timing assumption about how quickly the test goroutine
					// notices the poll marker.
					if err := os.WriteFile(pollSleepRelease, []byte("continue\n"), 0o600); err != nil {
						t.Fatalf("release shipped poll sleep: %v", err)
					}
				}
				continue
			}
		}
		pollWait := 50 * time.Millisecond
		if clock != nil {
			// The controlled-clock differential has a short, deterministic
			// marker handshake; poll it frequently instead of adding 50 ms to
			// every seed/poll combination. Persistence-helper runs keep the
			// ordinary interval because they use the real wall clock.
			pollWait = 5 * time.Millisecond
		}
		time.Sleep(pollWait)
	}
	return results
}

func TestAggregatorSeedTotalsMatchShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	const polls = 7
	for _, seed := range sweepSeeds([]int64{1, 2, 3}) {
		seed := seed
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			snapshots := genSeedSnapshots(seed, polls)
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, "")

			compareGoWithShipped(t, snapshots, want, "", "")
		})
	}
}

func TestAggregatorSeedPersistenceRestoreMatchesShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox persistence differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-persist-exec")); err != nil {
		t.Skipf("shipped persistence helper unavailable: %v", err)
	}

	// The production shell script hard-codes /usr/libexec for its fixed helper.
	// Use its exact helper implementation through the test-local wrapper rather
	// than installing anything into the host rootfs. Both implementations read
	// the same three seeded archives from a target in the allowed /tmp/mnt tree.
	if err := os.MkdirAll("/tmp/mnt", 0o755); err != nil {
		t.Skipf("cannot prepare /tmp/mnt fixture root: %v", err)
	}
	targetDir, err := os.MkdirTemp("/tmp/mnt", "trafficchart-seed-persist-")
	if err != nil {
		t.Skipf("cannot create persistence fixture: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(targetDir) })

	now := time.Now().Unix()
	stamps := []int64{now - 300, now - 3600, now - 86400}
	archiveNames := []string{"history-5m.jsonl", "history-1h.jsonl", "history-1d.jsonl"}
	for i, name := range archiveNames {
		row := fmt.Sprintf(`{"t":%d,"dt":%d,"in":%d,"out":%d,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`,
			stamps[i], []int{300, 3600, 86400}[i], i+11, i+21)
		if !validHistoryRowShape([]byte(row)) {
			t.Fatalf("test archive row is not valid: %s", row)
		}
		if err := os.WriteFile(filepath.Join(targetDir, name), []byte(row+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Give Go and the shell exactly the same config input. PERSIST_DIR is the
	// legacy all-resolution setting, so the resulting target must expose 5m,
	// 1h and 1d tiers in this order.
	confDir := t.TempDir()
	confPath := filepath.Join(confDir, "trafficchart")
	if err := os.WriteFile(confPath, []byte("config trafficchart 'global'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", confPath)
	t.Setenv("UCI_CONFIG_DIR", confDir)
	t.Setenv("PERSIST_DIR", targetDir)
	t.Setenv("PERSIST_DIR_5M", "")
	t.Setenv("PERSIST_DIR_1H", "")
	t.Setenv("PERSIST_DIR_1D", "")
	t.Setenv("PERSIST_SEC", "3600")
	t.Setenv("TC_PERSIST_ROOTS", "")

	outOriginal := filepath.Join(t.TempDir(), "original-out")
	snapshots := genSeedSnapshots(191, 2)
	want := runShippedAggSequenceWithPersistHelper(t, bb, origDir, snapshots, seedHostsOut, outOriginal, true,
		"PERSIST_DIR="+targetDir, "PERSIST_SEC=3600")

	goOut := ""
	compareGoWithShipped(t, snapshots, want, "", "", func(a *Aggregator, t0 time.Time) {
		goOut = a.cfg.OutputDir
		if err := a.EnsureHistoryFiles(); err != nil {
			t.Fatalf("prepare Go history files: %v", err)
		}
		if uptimeCS, ok := ReadUptimeCentiseconds(); ok {
			if err := a.InitHistoryWallClock(t0, uptimeCS); err != nil {
				t.Fatalf("initialize Go history wall clock: %v", err)
			}
		}
		a.InitPersistence()
	})

	for _, name := range []string{"history.json", "history_1h.json", "history_1d.json"} {
		readRows := func(path string) []any {
			t.Helper()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read restored history %s: %v", path, err)
			}
			var rows []json.RawMessage
			if err := json.Unmarshal(data, &rows); err != nil {
				t.Fatalf("decode restored history %s: %v\n%s", path, err, data)
			}
			out := make([]any, 0, len(rows))
			for _, row := range rows {
				out = append(out, decodeAny(t, row))
			}
			return out
		}
		got := readRows(filepath.Join(goOut, name))
		gotOriginal := readRows(filepath.Join(outOriginal, name))
		if !reflect.DeepEqual(got, gotOriginal) {
			t.Errorf("restored %s differs\n Go:      %#v\n Original: %#v", name, got, gotOriginal)
		}
		if len(got) != 1 {
			t.Errorf("restored %s has %d rows, want the single persisted seed row", name, len(got))
		}
	}
}

func TestAggregatorSeedProxyWarmupZeroDeltaMatchesShippedTrafficchartAgg(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}

	// Direct LAN -> router service (vflow). Poll 0 is a non-zero conntrack
	// baseline and therefore has zero delta; Poll 1 is still idle; Poll 2 adds
	// bytes; Poll 3 is idle again. With ATTR_TOTALS=0 this isolates device
	// registration/Via totals from the separate router WAN attribution pools.
	line := func(origPackets, origBytes, replyPackets, replyBytes uint64) string {
		return fmt.Sprintf("ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.10 dst=192.168.1.1 sport=51000 dport=3128 packets=%d bytes=%d src=192.168.1.1 dst=192.168.1.10 sport=3128 dport=51000 packets=%d bytes=%d [ASSURED] mark=0 use=2\n",
			origPackets, origBytes, replyPackets, replyBytes)
	}
	snapshots := []string{
		line(10, 1000, 10, 2000),
		line(10, 1000, 10, 2000),
		line(12, 1300, 11, 2700),
		line(12, 1300, 11, 2700),
	}
	t.Setenv("ATTR_TOTALS", "0")
	want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, "", "ATTR_TOTALS=0")
	compareGoWithShipped(t, snapshots, want, "", "")
}

func compareGoWithShipped(t *testing.T, snapshots []string, want [][]byte, appsMap, appMax string, setup ...func(a *Aggregator, t0 time.Time)) {
	t.Helper()
	compareGoWithShippedHooks(t, snapshots, want, appsMap, appMax, setup, nil)
}

// compareGoWithShippedHooks is compareGoWithShipped with an optional
// beforePoll(i) callback that changes input files (apps.map, ...) the same way
// shippedRunOptions.Prepare did for the original.
func compareGoWithShippedHooks(t *testing.T, snapshots []string, want [][]byte, appsMap, appMax string, setup []func(a *Aggregator, t0 time.Time), beforePoll func(poll int)) {
	t.Helper()
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_CIDRS", "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16")
	t.Setenv("ROUTER_IPS", "192.168.1.1")
	t.Setenv("INTERVAL", "1")
	if appMax != "" {
		t.Setenv("APP_MAX", appMax)
	}
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if appsMap != "" {
		cfg.AppsMap = appsMap
	}
	a := NewAggregator(cfg)
	a.ipMAC = map[string]string{
		"192.168.1.10": "aa:bb:cc:dd:ee:01", "192.168.1.11": "aa:bb:cc:dd:ee:02",
		"192.168.1.12": "aa:bb:cc:dd:ee:03", "192.168.1.13": "aa:bb:cc:dd:ee:03",
	}
	a.macName = map[string]string{"aa:bb:cc:dd:ee:01": "laptop", "aa:bb:cc:dd:ee:02": "phone", "aa:bb:cc:dd:ee:03": "tv"}
	a.macIPv4 = map[string]string{"aa:bb:cc:dd:ee:01": "192.168.1.10", "aa:bb:cc:dd:ee:02": "192.168.1.11", "aa:bb:cc:dd:ee:03": "192.168.1.12"}
	a.lastHosts = time.Now().Add(24 * time.Hour)
	a.lastGUA = a.lastHosts

	t0 := time.Now()
	for _, fn := range setup {
		fn(a, t0)
	}
	// The daemon publishes the completed previous cycle's load status after every
	// poll (trafficchartd: scheduler.Finish + SetLoadStatus). The seed polls take
	// no measurable time, so the adaptive interval stays at its base value.
	scheduler := NewPollScheduler(cfg.Interval, cfg.IntervalMax, cfg.AdaptBudget)
	for i, snap := range snapshots {
		if beforePoll != nil {
			beforePoll(i)
		}
		var flows []Flow
		for _, line := range strings.Split(strings.TrimSpace(snap), "\n") {
			if line == "" {
				continue
			}
			f, err := parseConntrackFixture(line)
			if err != nil {
				t.Fatalf("poll %d: %v\n%s", i, err, line)
			}
			flows = append(flows, f)
		}
		a.Poll(flows, t0.Add(time.Duration(i)*time.Second))
		// The daemon calls UpdateTC every poll, with an empty sample when the
		// TC helper is unavailable (as in the shipped run: TC_HELPER missing).
		a.UpdateTC(TCResult{SampledAt: t0.Add(time.Duration(i) * time.Second), AccountingAt: t0.Add(time.Duration(i) * time.Second)})
		snapshot := a.BuildSnapshot(t0.Add(time.Duration(i)*time.Second), 0)
		gotRaw, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		scheduler.Finish(0)
		a.SetLoadStatus(scheduler.Status())
		if os.Getenv("SEED_DUMP") != "" && (i < 2 || os.Getenv("SEED_DUMP") == "all") {
			t.Logf("poll %d snapshot:\n%s\n-- go --\n%s\n-- awk --\n%s", i, snap, gotRaw, want[i])
		}
		g, w := normalizeSeedJSON(t, gotRaw), normalizeSeedJSON(t, want[i])
		for _, section := range []struct {
			name string
			g, w map[string]json.RawMessage
		}{{"apps", g.Apps, w.Apps}, {"devices", g.Devices, w.Devices}, {"hosts", g.Hosts, w.Hosts}} {
			keys := map[string]bool{}
			for k := range section.g {
				keys[k] = true
			}
			for k := range section.w {
				keys[k] = true
			}
			for k := range keys {
				gv, gok := section.g[k]
				wv, wok := section.w[k]
				if gok != wok {
					t.Errorf("poll %d %s[%q]: present in Go=%v shipped=%v\n go: %s\n awk: %s", i, section.name, k, gok, wok, gv, wv)
					continue
				}
				if !reflect.DeepEqual(decodeAny(t, gv), decodeAny(t, wv)) {
					t.Errorf("poll %d %s[%q] differ\n go : %s\n awk: %s", i, section.name, k, gv, wv)
				}
			}
		}
		if g.Flows != w.Flows {
			t.Errorf("poll %d: flows go=%d shipped=%d", i, g.Flows, w.Flows)
		}
		compareSeedLiveFlowsAndRate(t, i, gotRaw, want[i])
	}
}

// saved is an epoch timestamp updated on successful writes. Separate Go
// and BusyBox processes cannot share the same wall-clock instant, so configured
// persistence comparisons retain state/target/pending/tier parity but omit only
// this inherently time-varying field.
func normalizeSeedPersist(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	v := decodeAny(t, raw)
	root, ok := v.(map[string]any)
	if !ok {
		return v
	}
	targets, ok := root["targets"].([]any)
	if !ok {
		return v
	}
	for _, value := range targets {
		if target, ok := value.(map[string]any); ok {
			delete(target, "saved")
		}
	}
	return root
}

// compareSeedLiveFlowsAndRate compares the deterministic parts of the "rate"
// object (skip/nocount accounting, header-size calibration state, confidence
// flags) and the set of "top_flows" rows. Wall-clock dependent rates and the
// rate-based row order are excluded; rows are compared as a set.
func compareSeedLiveFlowsAndRate(t *testing.T, poll int, gotRaw, wantRaw []byte) {
	t.Helper()
	type doc struct {
		Rate     map[string]json.RawMessage   `json:"rate"`
		Load     map[string]json.RawMessage   `json:"load"`
		Persist  json.RawMessage              `json:"persist"`
		TopFlows []map[string]json.RawMessage `json:"top_flows"`
	}
	var g, w doc
	if err := json.Unmarshal(gotRaw, &g); err != nil {
		t.Fatalf("decode go: %v", err)
	}
	if err := json.Unmarshal(wantRaw, &w); err != nil {
		t.Fatalf("decode shipped: %v", err)
	}
	for _, k := range []string{"skip_bytes", "skip_top", "nocount", "tcpk", "l2", "l2_mode", "l2_n", "l2_min", "l2_raw", "hm", "hm_n", "un_rx_conf", "un_tx_conf", "un_rx_bytes", "un_tx_bytes"} {
		gv, gok := g.Rate[k]
		wv, wok := w.Rate[k]
		if gok != wok || (gok && !reflect.DeepEqual(decodeAny(t, gv), decodeAny(t, wv))) {
			t.Errorf("poll %d rate.%s: go=%s (present=%v) shipped=%s (present=%v)", poll, k, gv, gok, wv, wok)
		}
	}
	// load: work_ms is a wall-clock measurement and stays out of the comparison.
	for _, k := range []string{"entries", "interval", "interval_max", "saturated"} {
		gv, gok := g.Load[k]
		wv, wok := w.Load[k]
		if gok != wok || (gok && !reflect.DeepEqual(decodeAny(t, gv), decodeAny(t, wv))) {
			t.Errorf("poll %d load.%s: go=%s (present=%v) shipped=%s (present=%v)", poll, k, gv, gok, wv, wok)
		}
	}
	if (len(g.Persist) == 0) != (len(w.Persist) == 0) ||
		(len(g.Persist) > 0 && !reflect.DeepEqual(normalizeSeedPersist(t, g.Persist), normalizeSeedPersist(t, w.Persist))) {
		t.Errorf("poll %d persist: go=%s shipped=%s", poll, g.Persist, w.Persist)
	}
	rows := func(in []map[string]json.RawMessage) map[string]int {
		out := map[string]int{}
		for _, r := range in {
			b := map[string]any{}
			for k, v := range r {
				if k == "in_bps" || k == "out_bps" {
					continue
				}
				b[k] = decodeAny(t, v)
			}
			enc, _ := json.Marshal(b) // map keys are sorted: canonical
			out[string(enc)]++
		}
		return out
	}
	gr, wr := rows(g.TopFlows), rows(w.TopFlows)
	if !reflect.DeepEqual(gr, wr) {
		t.Errorf("poll %d top_flows differ (rate columns and order ignored)\n go (%d rows):  %v\n awk (%d rows): %v", poll, len(g.TopFlows), gr, len(w.TopFlows), wr)
	}
}

var seedTupleRE = regexp.MustCompile(`^ipv4\s+2\s+(tcp|udp)\s.*?src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)`)

// seedAppsMap labels every flow of the sequence with a Netify application and
// host so that no flow waits in the wall-clock dependent APP_HOLD window.
func seedAppsMap(snapshots []string) string {
	apps := []string{"YouTube", "Netflix", "Zoom", "Spotify", "Steam", "WhatsApp", "Dropbox"}
	hosts := []string{"r1.googlevideo.com", "occ-0-1.nflxvideo.net", "us02web.zoom.us", "audio-ak.spotifycdn.com", "cdn.steamstatic.com", "mmg.whatsapp.net", ""}
	seen := map[string]bool{}
	var b strings.Builder
	for _, snap := range snapshots {
		for _, line := range strings.Split(snap, "\n") {
			m := seedTupleRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			key := strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, "|")
			if seen[key] {
				continue
			}
			seen[key] = true
			sp, _ := strconv.Atoi(m[4])
			dp, _ := strconv.Atoi(m[5])
			i := (sp + dp) % len(apps)
			fmt.Fprintf(&b, "%s\t%s\t%s\tflow\n", key, apps[i], hosts[i])
		}
	}
	return b.String()
}

func TestAggregatorSeedTotalsWithNetifyLabelsMatchShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	for _, tc := range []struct {
		seed   int64
		appMax string
	}{{11, ""}, {12, "3"}, {13, "2"}, {14, "4"}} {
		tc := tc
		t.Run(fmt.Sprintf("seed%d_appmax%s", tc.seed, tc.appMax), func(t *testing.T) {
			snapshots := genSeedSnapshots(tc.seed, 6)
			dir := t.TempDir()
			appsMap := filepath.Join(dir, "apps.map")
			if err := os.WriteFile(appsMap, []byte(seedAppsMap(snapshots)), 0o600); err != nil {
				t.Fatal(err)
			}
			var env []string
			if tc.appMax != "" {
				env = append(env, "APP_MAX="+tc.appMax)
			}
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, dir, env...)
			compareGoWithShipped(t, snapshots, want, appsMap, tc.appMax)
		})
	}
}

// sweepSeeds returns the fixed regression seeds plus, for exploratory runs,
// the inclusive range from SEED_SWEEP=a-b (each seed costs several seconds).
func sweepSeeds(fixed []int64) []int64 {
	seeds := append([]int64(nil), fixed...)
	var lo, hi int64
	if _, err := fmt.Sscanf(os.Getenv("SEED_SWEEP"), "%d-%d", &lo, &hi); err == nil {
		for s := lo; s <= hi; s++ {
			seeds = append(seeds, s)
		}
	}
	return seeds
}

// waitForShippedPollSleep waits for the dedicated marker written only by the
// fixture's 0.01-second AWK poll sleep. A marker is consumed after every poll,
// so unrelated sleeps (notably trafficchart-common's memory watcher) cannot
// advance the deterministic clock prematurely.
func waitForShippedPollSleep(t *testing.T, marker string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(marker); err == nil {
			if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
				t.Fatalf("consume shipped poll-sleep marker: %v", err)
			}
			return
		} else if !os.IsNotExist(err) {
			t.Fatalf("read shipped poll-sleep marker: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("shipped aggregator never reached its poll sleep")
}
