package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"traffic-chart-go/internal/traffic"
)

func main() {
	// Keep the original one-shot updater entrypoint available as a symlink to
	// this binary. The legacy rpc method launches this exact fixed path in the
	// background, while the procd service uses trafficchartd domains-update.
	if filepath.Base(os.Args[0]) == "trafficchart-domains-update" {
		os.Args = append([]string{os.Args[0], "domains-update"}, os.Args[1:]...)
	}
	// rpcd exec plugins are invoked through a symlink named luci.trafficchart.
	// Keep this protocol bridge in the same Go binary as the backend.
	if filepath.Base(os.Args[0]) == "luci.trafficchart" {
		if err := traffic.RunRPCD(os.Args[1:]); err != nil {
			// Some original rpcd shell methods print a JSON error response and
			// then explicitly `exit 1`. Preserve that status without adding a Go
			// log line to stderr; other errors keep the normal diagnostic path.
			var exitStatus interface{ ExitStatus() int }
			if errors.As(err, &exitStatus) {
				os.Exit(exitStatus.ExitStatus())
			}
			log.Printf("luci.trafficchart: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && isHelperCommand(os.Args[1]) {
		if helperNeedsMemoryGuard(os.Args[1], os.Args[2:]) {
			err := runGuardedHelper(os.Args[1], os.Args[2:])
			if err != nil {
				if helperExitStatus(err) == 75 {
					log.Printf("trafficchartd %s: memory guard reached; helper cleanup completed, exiting for procd restart", os.Args[1])
					os.Exit(75)
				}
				log.Printf("trafficchartd %s: %v", os.Args[1], err)
				os.Exit(1)
			}
			return
		}
		if err := traffic.RunHelper(os.Args[1], os.Args[2:]); err != nil {
			if helperExitStatus(err) == 75 {
				log.Printf("trafficchartd %s: memory guard cleanup completed, exiting with restart status", os.Args[1])
				os.Exit(75)
			}
			var exitStatus interface{ ExitStatus() int }
			if errors.As(err, &exitStatus) {
				os.Exit(exitStatus.ExitStatus())
			}
			log.Printf("trafficchartd %s: %v", os.Args[1], err)
			os.Exit(1)
		}
		return
	}
	once := flag.Bool("once", false, "read conntrack once, write classes.json, and exit")
	check := flag.Bool("check-config", false, "validate runtime configuration and exit")
	flag.Parse()

	cfg, err := traffic.LoadConfig()
	if err != nil {
		log.Fatalf("trafficchartd: configuration: %v", err)
	}
	if *check {
		log.Printf("configuration OK: conntrack=ctnetlink output=%s interval=%s LAN prefixes=%d",
			cfg.OutputDir, cfg.Interval, len(cfg.LANPrefixes))
		return
	}

	// CPU profiling is opt-in and starts only after SIGUSR2. It captures the
	// integrated capture and aggregation hot paths in this single process.
	startCPUProfileOnSignal()

	agg := traffic.NewAggregator(cfg)
	captureMetadata := traffic.NewCaptureMetadataStore()
	agg.SetCaptureMetadataStore(captureMetadata)
	scheduler := traffic.NewPollScheduler(cfg.Interval, cfg.IntervalMax, cfg.AdaptBudget)
	if cfg.IntervalMaxDisplaySet {
		scheduler.SetIntervalMaxDisplay(cfg.IntervalMaxDisplay)
	}
	conntrackReader := traffic.NewConntrackSnapshotReader(cfg.FastPath)
	// Reuse the conntrack Flow buffer between polls. PollWithWiFiAtEpochOwned
	// consumes it synchronously and never retains the caller's backing array.
	var conntrackFlowBuffer []traffic.Flow
	tcCollector := traffic.NewTCCollector()
	memGuard := traffic.NewMemoryGuard(cfg.MemoryGuard, cfg.MemoryLimitMB, time.Now())
	pidFile := filepath.Join(cfg.OutputDir, "agg.pid")
	// The legacy wrapper waits for a previous trafficchart-agg generation to
	// finish its final history/persistence flush before taking ownership of
	// agg.pid and clearing generation-scoped requests. Do the same for both
	// legacy shell aggregators and an older trafficchartd main process.
	waitForPreviousAggregator(pidFile, os.Getpid(), isAggregatorProcess, time.Sleep)
	clearAggregatorGenerationRequests(cfg.OutputDir)
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600); err != nil {
		log.Fatalf("trafficchartd: write pid file: %v", err)
	}
	defer removeAggregatorPIDFileIfOwned(pidFile, os.Getpid())

	if err := ensureHistoryFilesOrReleasePID(agg, pidFile, os.Getpid()); err != nil {
		log.Fatalf("trafficchartd: prepare history files: %v", err)
	}
	// Do not replace the prior generation's local socket until its PID owner has
	// exited. Otherwise the older process's deferred Close could unlink this
	// generation's socket path during an overlapping procd restart.
	if cfg.NetifyLocalSocket != "" {
		server, socketErr := traffic.StartNetifyLocalSocketServer(cfg.NetifyLocalSocket, agg)
		if socketErr != nil {
			log.Printf("trafficchartd: start Netify local socket: %v", socketErr)
		} else {
			agg.SetNetifyLocalSocketServer(server)
			defer server.Close()
		}
	}
	// The AWK startup order is: capture ht0, wall_refresh(), hist_load(),
	// then persist_attach(). Initialize the wall clock before archives are
	// attached so their timestamps update last_t after the initial wall_ok
	// decision, exactly as persist_merge() does in trafficchart-agg.
	initialStartupNow := time.Now()
	initialUptimeCS, startupUptimeOK := traffic.ReadUptimeCentiseconds()
	if !startupUptimeOK {
		// The BusyBox-AWK uptime() helper coerces a failed first-field read to 0.
		initialUptimeCS = 0
	}
	// wall_refresh() reads date after ht0, then takes a separate uptime sample
	// to establish wall_off. A failed AWK uptime() read likewise evaluates to 0.
	initialWallNow := time.Now()
	wallRefreshUptimeCS, wallRefreshUptimeOK := traffic.ReadUptimeCentiseconds()
	if !wallRefreshUptimeOK {
		wallRefreshUptimeCS = 0
	}
	if err := agg.InitHistoryWallClockWithStartupSamples(initialStartupNow, initialWallNow, initialUptimeCS, wallRefreshUptimeCS, traffic.ReadUptimeCentiseconds); err != nil {
		log.Printf("trafficchartd: initialize history wall clock: %v", err)
	}
	agg.InitPersistenceAt(initialStartupNow, initialUptimeCS)

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signals)

	// Capture and aggregation are components of one daemon, not separate
	// services. They share one Go runtime and one process-wide memory guard.
	// Capture publishes immutable typed metadata snapshots directly to this
	// aggregator. Versioned map files are still emitted for external legacy
	// consumers, but are no longer the in-process handoff.
	captureCtx, cancelCapture := context.WithCancel(context.Background())
	captureDone := make(chan error, 1)
	captureStarted := false
	captureFinished := false
	defer func() {
		cancelCapture()
		if !captureStarted || captureFinished {
			return
		}
		timer := time.NewTimer(25 * time.Second)
		defer timer.Stop()
		select {
		case captureErr := <-captureDone:
			if captureErr != nil {
				log.Printf("trafficchartd: capture shutdown: %v", captureErr)
			}
		case <-timer.C:
			log.Printf("trafficchartd: capture did not finish its final map flush within 25s")
		}
	}()

	var historyTickNow time.Time
	historyTickUptimeHalfCS := int64(-1)
	poll := func() {
		start := time.Now()
		pollStartUptimeCS, pollStartUptimeOK := traffic.ReadUptimeCentiseconds()
		pollStartWall := time.Now()
		pollStartedAt := start
		if pollStartUptimeOK {
			pollStartedAt = time.Unix(0, pollStartUptimeCS*10_000_000)
		}
		now := time.Now()
		epochNow := int64(0)
		if pollStartUptimeOK {
			epochNow = agg.CachedEpochNow(pollStartUptimeCS)
		}
		if err := agg.ReloadNetifyConfigurationIfChanged(); err != nil {
			log.Printf("trafficchartd: reload Netify configuration: %v", err)
		}
		hostsErr, guaErr := agg.RefreshHelpers(now)
		if hostsErr != nil {
			log.Printf("trafficchartd: refresh host inventory: %v", hostsErr)
		}
		if guaErr != nil {
			log.Printf("trafficchartd: refresh IPv6 LAN prefixes: %v", guaErr)
		}
		// trafficchart-agg refreshes maps and Wi-Fi before entering parse_pass().
		// Keep that order so a conntrack read failure does not suppress independent
		// observations from this cycle.
		wifi, wifiErr := agg.ReadWiFiSample()
		wifiOK := wifiErr == nil
		if wifiErr != nil {
			agg.WarnWiFiCountersUnavailable(time.Now())
		}
		flows, dumpErr := conntrackReader.ReadInto(conntrackFlowBuffer)
		if dumpErr != nil {
			log.Printf("trafficchartd: read complete conntrack snapshot: %v", dumpErr)
			agg.PollIncompleteAtEpoch(wifi, wifiOK, now, epochNow)
		} else {
			conntrackFlowBuffer = flows
			agg.PollWithWiFiAtEpochOwned(flows, wifi, wifiOK, now, epochNow)
		}
		// trafficchart-agg computes tn=(t0+uptime())/2 after parse_pass(),
		// then tc_update() samples its own later uptime after reading qdisc
		// counters. Keep those two time bases separate: un_update() uses tn,
		// while TC histories/rates use the actual counter-read completion time.
		pollEndUptimeCS, pollEndUptimeOK := traffic.ReadUptimeCentiseconds()
		pollEndWall := time.Now()
		accountingAt := start.Add(time.Since(start) / 2)
		historyTickNow = pollStartWall.Add(pollEndWall.Sub(pollStartWall) / 2)
		historyTickUptimeHalfCS = -1
		if pollStartUptimeOK && pollEndUptimeOK {
			// Each /proc/uptime centisecond is 10ms; the midpoint can be a
			// half-centisecond, hence the 5ms multiplier.
			historyTickUptimeHalfCS = pollStartUptimeCS + pollEndUptimeCS
			accountingAt = time.Unix(0, historyTickUptimeHalfCS*5_000_000)
		}
		tcSample := tcCollector.Sample(now)
		if tcUptimeCS, ok := traffic.ReadUptimeCentiseconds(); ok {
			// Match AWK uptime() resolution rather than retaining Go's
			// sub-centisecond timestamp precision.
			tcSample.SampledAt = time.Unix(0, tcUptimeCS*10_000_000)
		}
		tcSample.PollStartedAt = pollStartedAt
		tcSample.AccountingAt = accountingAt
		agg.UpdateTC(tcSample)
		snapshot := agg.BuildSnapshot(accountingAt, time.Since(start))
		if err := agg.WriteSnapshot(snapshot); err != nil {
			log.Printf("trafficchartd: write classes.json: %v", err)
		}
	}

	maintenance := func() bool {
		now := time.Now()
		refreshUptimeCS, refreshUptimeOK := traffic.ReadUptimeCentiseconds()
		closeUptimeCS, closeUptimeOK := traffic.ReadUptimeCentiseconds()
		uptimeCS := int64(-1)
		if closeUptimeOK {
			uptimeCS = closeUptimeCS
		} else if refreshUptimeOK {
			uptimeCS = refreshUptimeCS
		}
		if historyTickUptimeHalfCS >= 0 && refreshUptimeOK && closeUptimeOK {
			if err := agg.TickHistoryAtPollMidpoint(now, historyTickNow, refreshUptimeCS, historyTickUptimeHalfCS, closeUptimeCS); err != nil {
				log.Printf("trafficchartd: write history: %v", err)
			}
			agg.FlushPersistenceAtPollMidpoint(historyTickNow, historyTickUptimeHalfCS, false)
		} else {
			if err := agg.TickHistoryAt(now, uptimeCS); err != nil {
				log.Printf("trafficchartd: write history: %v", err)
			}
			agg.FlushPersistenceAt(now, uptimeCS, false)
		}
		if restart, rss, baseline := memGuard.ShouldRestart(os.Getpid(), now); restart {
			log.Printf("trafficchartd: RSS grew from %d kB to %d kB (limit %d kB above baseline); flushing and exiting for procd restart", baseline, rss, cfg.MemoryLimitMB*1024)
			cancelCapture()
			_ = agg.CloseAllHistoryAt(now, uptimeCS)
			return true
		}
		return false
	}

	cycleUptime, _ := traffic.ReadUptimeCentiseconds()
	cycleStart := time.Now()
	poll()
	if *once {
		return
	}
	if maintenance() {
		return
	}
	captureStarted = true
	go func() {
		captureDone <- traffic.RunCaptureSupervisorWithStore(captureCtx, captureMetadata)
	}()
	var captureDoneC <-chan error = captureDone
	wait := scheduler.Finish(pollWorkDuration(cycleStart, cycleUptime, readUptimeCentiseconds(), time.Now()))
	agg.SetLoadStatus(scheduler.Status())
	if scheduler.SaturationLogDue() {
		agg.LogAggregationSaturation(agg.LoadStatus())
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()

	stopRequested := false
	stopFile := filepath.Join(cfg.OutputDir, "stop.req")
	for {
		select {
		case captureErr := <-captureDoneC:
			captureDoneC = nil
			captureFinished = true
			if captureErr != nil {
				log.Printf("trafficchartd: integrated capture supervisor stopped: %v", captureErr)
			}
		case sig := <-signals:
			// The original trafficchart-agg wrapper converts TERM/INT/HUP into
			// stop.req. The AWK loop observes that request after its current
			// poll interval, then performs hist_final(). Defer the Go flush to
			// the same timer boundary instead of exiting immediately on signal.
			log.Printf("trafficchartd: received %s, final flush requested", sig)
			cancelCapture()
			stopRequested = true
			// Keep notification registered; later stop signals are ignored
			// rather than restoring the process default action mid-flush.
			signals = nil
		case <-timer.C:
			// If a signal and timer became ready together, select may choose the
			// timer branch first. Drain one already-pending signal before deciding
			// to begin another poll, just as the shell wrapper publishes stop.req
			// before the AWK loop checks it.
			if !stopRequested && signals != nil {
				select {
				case sig := <-signals:
					log.Printf("trafficchartd: received %s, final flush requested", sig)
					cancelCapture()
					stopRequested = true
					// Keep notification registered; later stop signals are ignored
					// rather than restoring the process default action mid-flush.
					signals = nil
				default:
				}
			}
			// A newer instance owns agg.pid. An older generation exits without
			// consuming this generation's stop/reset requests or removing its PID.
			if !aggregatorPIDIsOwned(pidFile, os.Getpid()) {
				log.Printf("trafficchartd: aggregator generation superseded; exiting")
				return
			}
			stopNow, resetToken := consumeAggregatorRequests(cfg.OutputDir, stopRequested)
			if stopNow {
				cancelCapture()
				_ = os.Remove(stopFile)
				shutdownNow := time.Now()
				uptimeCS := int64(-1)
				if value, ok := traffic.ReadUptimeCentiseconds(); ok {
					uptimeCS = value
				}
				if err := agg.CloseAllHistoryAt(shutdownNow, uptimeCS); err != nil {
					log.Printf("trafficchartd: final history flush: %v", err)
				}
				return
			}
			// In trafficchart-agg stop.req is checked before reset.req at the
			// end of each poll interval. Process a reset here, not immediately
			// after poll(), so a concurrent stop cannot consume/ack a reset that
			// the legacy daemon would have left for the next generation.
			if resetToken != "" {
				if err := resetAggregatorAndAcknowledge(agg, cfg.OutputDir, resetToken, time.Now()); err != nil {
					// rpcd only reports completion after the matching ACK appears. On
					// any failed clear/publish/ACK step, leave it absent so the RPC
					// returns its explicit timeout error instead of false success.
					log.Printf("trafficchartd: reset history: %v", err)
				}
			}
			cycleUptime, _ = traffic.ReadUptimeCentiseconds()
			cycleStart = time.Now()
			poll()
			if maintenance() {
				return
			}
			wait = scheduler.Finish(pollWorkDuration(cycleStart, cycleUptime, readUptimeCentiseconds(), time.Now()))
			agg.SetLoadStatus(scheduler.Status())
			if scheduler.SaturationLogDue() {
				agg.LogAggregationSaturation(agg.LoadStatus())
			}
			timer.Reset(wait)
		}
	}
}

// resetAggregatorAndAcknowledge makes the reset ACK a commit point: rpcd must
// not report completion until all three RAM history files, the live snapshot,
// and the matching ACK have been written successfully.
func resetAggregatorAndAcknowledge(agg *traffic.Aggregator, outputDir, token string, now time.Time) error {
	agg.Reset(now)
	if err := agg.ResetHistoryFiles(); err != nil {
		return fmt.Errorf("clear runtime history files: %w", err)
	}
	snapshot := agg.BuildSnapshot(now, 0)
	if err := agg.WriteSnapshot(snapshot); err != nil {
		return fmt.Errorf("publish reset snapshot: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outputDir, "reset.ack"), []byte(token+"\n"), 0600); err != nil {
		return fmt.Errorf("write reset acknowledgement: %w", err)
	}
	return nil
}

// ensureHistoryFilesOrReleasePID prevents an early startup failure from
// leaving a stale agg.pid behind. log.Fatalf exits without running deferred
// cleanup, so release only the PID file still owned by this process here.
func ensureHistoryFilesOrReleasePID(agg *traffic.Aggregator, pidFile string, pid int) error {
	if err := agg.EnsureHistoryFiles(); err != nil {
		removeAggregatorPIDFileIfOwned(pidFile, pid)
		return err
	}
	return nil
}

// pollWorkDuration uses the same clock source/precision as trafficchart-agg:
// uptime() reads the first, centisecond-resolution value from /proc/uptime.
// The wall-clock duration is only a fallback if that proc file cannot be read.
func readUptimeCentiseconds() int64 {
	value, ok := traffic.ReadUptimeCentiseconds()
	if !ok {
		return 0
	}
	return value
}

func pollWorkDuration(start time.Time, uptimeStart, uptimeEnd int64, now time.Time) time.Duration {
	if uptimeStart > 0 && uptimeEnd >= uptimeStart {
		return time.Duration(uptimeEnd-uptimeStart) * 10 * time.Millisecond
	}
	return now.Sub(start)
}

func helperExitStatus(err error) int {
	if errors.Is(err, errMemoryGuardExceeded) || errors.Is(err, traffic.ErrMemoryGuardRestart) {
		return 75
	}
	if err != nil {
		return 1
	}
	return 0
}

func helperNeedsMemoryGuard(name string, args []string) bool {
	switch name {
	case "rdns":
		return true
	case "domains-update":
		for _, a := range args {
			if a == "--watch" {
				return true
			}
		}
	}
	return false
}

var errMemoryGuardExceeded = errors.New("memory guard limit exceeded")

const helperShutdownTimeout = 15 * time.Second

func runGuardedHelper(name string, args []string) error {
	guard := traffic.NewMemoryGuardFromUCI(time.Now())
	if !guard.Enabled {
		return traffic.RunHelper(name, args)
	}
	// Register before starting the helper. SIGTERM is then fanned out both to
	// this process-level sink (which prevents the default immediate exit) and
	// to the helper's signalContext, allowing it to flush maps and release
	// sockets before procd restarts the process.
	signalSink := make(chan os.Signal, 1)
	signal.Notify(signalSink, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signalSink)

	done := make(chan error, 1)
	go func() { done <- traffic.RunHelper(name, args) }()
	ticker := time.NewTicker(guard.SampleEvery)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case now := <-ticker.C:
			if restart, rss, baseline := guard.ShouldRestart(os.Getpid(), now); restart {
				log.Printf("trafficchartd %s: RSS grew from %d kB to %d kB (limit %d kB above baseline); requesting graceful shutdown", name, baseline, rss, guard.LimitKB)
				if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
					return fmt.Errorf("%w: send SIGTERM for cleanup: %v", errMemoryGuardExceeded, err)
				}
				if err := waitForHelperShutdown(done, helperShutdownTimeout); err != nil {
					return err
				}
				return errMemoryGuardExceeded
			}
		}
	}
}

func waitForHelperShutdown(done <-chan error, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			log.Printf("trafficchartd: helper returned during graceful shutdown: %v", err)
		}
		return nil
	case <-timer.C:
		return fmt.Errorf("%w: helper did not finish cleanup within %s", errMemoryGuardExceeded, timeout)
	}
}

// waitForPreviousAggregator mirrors the old startup guard in
// trafficchart-agg: read the previous pid, verify that it still names an
// aggregator, and wait for at most 20 one-second intervals before taking over.
// Command substitution in the shell removed trailing LF bytes only; leading
// spaces, tabs, CR, and non-decimal characters made the pid invalid.
func waitForPreviousAggregator(pidFile string, currentPID int, processMatches func(int) bool, sleep func(time.Duration)) {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	raw := strings.TrimRight(string(b), "\n")
	if raw == "" {
		return
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return
		}
	}
	pid, err := strconv.Atoi(raw)
	if err != nil || pid <= 0 || pid == currentPID || processMatches == nil || sleep == nil {
		return
	}
	for attempt := 0; attempt < 20 && processMatches(pid); attempt++ {
		sleep(time.Second)
	}
}

// isAggregatorProcess accepts the legacy shell/AWK worker during an upgrade
// and the new Go daemon's top-level aggregator process. Helper subcommands
// (apps, capture, rdns, domains-update, ...) are deliberately excluded.
func isAggregatorProcess(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	return err == nil && isAggregatorCommandLine(b)
}

func isAggregatorCommandLine(cmdline []byte) bool {
	if len(cmdline) == 0 {
		return false
	}
	if strings.Contains(string(cmdline), "trafficchart-agg") {
		return true
	}
	argv := strings.Split(string(cmdline), "\x00")
	if len(argv) == 0 || filepath.Base(argv[0]) != "trafficchartd" {
		return false
	}
	for _, arg := range argv[1:] {
		if arg != "" && !strings.HasPrefix(arg, "-") {
			return false
		}
	}
	return true
}

func aggregatorPIDIsOwned(pidFile string, pid int) bool {
	b, err := os.ReadFile(pidFile)
	return err == nil && strings.TrimRight(string(b), "\n") == strconv.Itoa(pid)
}

func removeAggregatorPIDFileIfOwned(pidFile string, pid int) {
	if aggregatorPIDIsOwned(pidFile, pid) {
		_ = os.Remove(pidFile)
	}
}

// clearAggregatorGenerationRequests matches the old shell startup's rm -f:
// stop/reset requests belong to the previous process generation and must not
// be replayed by the new owner. Removal failures were non-fatal in the shell.
func clearAggregatorGenerationRequests(dir string) {
	for _, name := range []string{"stop.req", "reset.req"} {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// aggregatorStopRequestExists follows AWK's `getline < STOPFILE >= 0` test:
// any readable file, including a zero-byte request, asks for final flush.
func aggregatorStopRequestExists(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	info, statErr := f.Stat()
	_ = f.Close()
	return statErr == nil && info.Mode().IsRegular()
}

// consumeAggregatorRequests preserves the original AWK loop's request order:
// STOPFILE is tested first, and a stop leaves RESETFILE untouched for the next
// process generation. A reset is claimed only when no stop is pending.
func consumeAggregatorRequests(dir string, stopSignal bool) (stop bool, resetToken string) {
	if stopSignal || aggregatorStopRequestExists(filepath.Join(dir, "stop.req")) {
		return true, ""
	}
	token, ok := takeReset(dir)
	if !ok {
		return false, ""
	}
	return false, token
}

func takeReset(dir string) (string, bool) {
	path := filepath.Join(dir, "reset.req")
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		// AWK getline returns EOF for a zero-byte request. It deliberately
		// leaves that path alone because an older/interrupted writer may still
		// be publishing the record.
		return "", false
	}
	// AWK getline consumes exactly one record, strips only its terminating LF,
	// and ignores every later record. Do not TrimSpace: spaces and CR bytes are
	// invalid under the shell contract and must not turn a malformed request
	// into a valid reset command.
	line := b
	if i := strings.IndexByte(string(b), '\n'); i >= 0 {
		line = b[:i]
	}
	token := string(line)
	parts := strings.Split(token, ".")
	valid := len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
	if valid {
		for _, part := range parts {
			for i := 0; i < len(part); i++ {
				if part[i] < '0' || part[i] > '9' {
					valid = false
					break
				}
			}
			if !valid {
				break
			}
		}
	}
	if !valid {
		_ = os.Remove(path)
		return "", false
	}
	// Only accept a token for this process generation; stale valid requests
	// remain available to their intended owner, exactly as in the AWK loop.
	pid := os.Getpid()
	if parts[0] != strconv.Itoa(pid) {
		return "", false
	}
	// The main loop checked generation ownership before reading requests, but
	// a replacement daemon can publish a new agg.pid while this file is being
	// read. Recheck immediately before claiming the request, matching the
	// second PIDFILE guard in trafficchart-agg's AWK loop.
	if !aggregatorPIDIsOwned(filepath.Join(dir, "agg.pid"), pid) {
		return "", false
	}
	if err := os.Remove(path); err != nil {
		return "", false
	}
	return token, true
}

func isHelperCommand(s string) bool {
	switch s {
	case "rdns", "capture", "domains-update", "persist", "rpcd", "service-startup", "sqm-nss-rules", "sqm-nss-native-apply", "sqm-nss-wan-wait", "sqm-nss-calc-limit", "sqm-nss-post-apply", "sqm-nss-check-instances", "sqm-nss-link", "sqm-nss-qdisc", "sqm-nss-module", "sqm-nss-nft", "sqm-nss-start", "sqm-nss-stop":
		return true
	default:
		return false
	}
}
