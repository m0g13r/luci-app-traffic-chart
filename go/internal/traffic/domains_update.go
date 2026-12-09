package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	domainDBFormat      = 5
	maxDomainBytes      = 64 << 20
	domainDBDir         = "/tmp/trafficchart-db"
	domainLockPath      = "/var/run/trafficchart-domains.update.lock"
	domainMinRules      = 100
	domainAPISourceBase = "https://api.github.com/repos/v2fly/domain-list-community"
)

// domainAPIBase is fixed for normal production builds. Keeping the default in
// a string variable also lets the chroot parity test inject a local HTTP fixture
// with -ldflags, so the test never depends on the public GitHub endpoint.
var domainAPIBase = domainAPISourceBase

var (
	domainNameRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
	domainGroupRE = regexp.MustCompile(`^category-[a-z0-9][a-z0-9-]*$`)
)

type domainUpdateState struct {
	Status       string
	Message      string
	LastAttempt  int64
	LastSuccess  int64
	Previous     int
	Current      int
	PreviousText string
	CurrentText  string
	Changed      string
	Format       int
}

type domainUpdateFailure struct {
	cause      error
	exitStatus int
}

func (e domainUpdateFailure) Error() string { return e.cause.Error() }
func (e domainUpdateFailure) Unwrap() error { return e.cause }
func (e domainUpdateFailure) ExitStatus() int {
	if e.exitStatus != 0 {
		return e.exitStatus
	}
	return 1
}

const domainUpdateAbortedMessage = "update aborted (rc=143, e.g. service restart or error)"

// RunDomainsUpdate provides the Go replacement for the legacy shell/awk
// domain-list downloader and compiler. It keeps the on-disk row format stable.
func RunDomainsUpdate(args []string) error {
	// The original shell updater re-execs under `nice -n 19` so compiling the
	// domain database cannot compete with the traffic shaper. This helper is
	// deliberately best-effort, matching the shell fallback when nice is not
	// available or the kernel refuses the priority change.
	_ = lowerDomainUpdatePriority()
	if len(args) > 0 && args[0] == "--if-missing" {
		if len(args) != 1 {
			return fmt.Errorf("usage: trafficchartd domains-update --if-missing")
		}
		dbDir := domainDBDir
		if domainCacheComplete(dbDir) {
			return nil
		}
		return updateDomainDatabase(context.Background(), false, 7)
	}
	if len(args) > 0 && args[0] == "--watch" {
		// The shell entry point consumes only $2 and ignores any later
		// positional arguments. Preserve that CLI behavior during the port.
		return runDomainUpdateService(true, false, domainWatchDays(args))
	}
	if len(args) > 0 && args[0] == "--serve" {
		if len(args) > 2 || (len(args) == 2 && args[1] != "--if-missing") {
			return fmt.Errorf("usage: trafficchartd domains-update --serve [--if-missing]")
		}
		// Retain the former supervised manual-only mode for compatibility with
		// older local procd configurations. The shipped OpenWrt init adapter
		// no longer selects it: manual RPC refreshes launch the fixed one-shot
		// updater entrypoint, matching the original shell RPC.
		bootstrapIfMissing := len(args) == 2
		return runDomainUpdateService(false, bootstrapIfMissing, 7)
	}
	if len(args) > 0 && args[0] == "--if-due" {
		days := 7
		if len(args) > 1 {
			days = boundedDomainDays(args[1])
		}
		return updateDomainDatabase(context.Background(), true, days)
	}
	if len(args) > 0 {
		return fmt.Errorf("usage: trafficchartd domains-update [--if-missing|--if-due DAYS|--watch [DAYS]|--serve [--if-missing]]")
	}
	return updateDomainDatabase(context.Background(), false, 7)
}

func domainCacheComplete(dbDir string) bool {
	for _, name := range []string{"domains", "groups"} {
		info, err := os.Stat(filepath.Join(dbDir, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return false
		}
	}
	return true
}

func runDomainUpdateService(autoUpdate, bootstrapIfMissing bool, days int) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manualRequests := make(chan os.Signal, 4)
	stopSignals := make(chan os.Signal, 1)
	// SIGUSR1 is retained for deployments still running the older supervised
	// manual-only worker configuration. The current rpcd method starts the
	// fixed one-shot updater entrypoint directly. Shutdown signals cancel the
	// active HTTP request rather than waiting for its fetch timeout to elapse.
	signal.Notify(manualRequests, syscall.SIGUSR1)
	signal.Notify(stopSignals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(manualRequests)
	defer signal.Stop(stopSignals)
	go func() {
		select {
		case <-stopSignals:
			cancel()
		case <-ctx.Done():
		}
	}()

	var ticker *time.Ticker
	var ticks <-chan time.Time
	if autoUpdate {
		ticker = time.NewTicker(domainWatchInterval())
		defer ticker.Stop()
		ticks = ticker.C
	}
	if bootstrapIfMissing && !domainCacheComplete(domainDBDir) {
		if err := updateDomainDatabase(ctx, false, days); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "trafficchartd domains-update bootstrap: %v\n", err)
		}
	}
	return runDomainUpdateLoop(ctx, manualRequests, ticks, autoUpdate, days, updateDomainDatabase)
}

// runDomainUpdateLoop serializes scheduled and manual requests in the one
// supervised worker. The callback is injectable so signal behavior can be
// tested without network access or process signaling.
func runDomainUpdateLoop(ctx context.Context, signals <-chan os.Signal, ticks <-chan time.Time, autoUpdate bool, days int, update func(context.Context, bool, int) error) error {
	if update == nil {
		return errors.New("domain updater callback is required")
	}
	run := func(ifDue bool) {
		// The legacy shell applies a timeout to each downloader attempt, not
		// to the complete metadata + YAML + checksum transaction. Individual
		// downloader invocations enforce that same bound in runDomainFetchCommand.
		err := update(ctx, ifDue, days)
		if err != nil && ctx.Err() == nil {
			var exitStatus interface{ ExitStatus() int }
			if !errors.As(err, &exitStatus) {
				fmt.Fprintf(os.Stderr, "trafficchartd domains-update: %v\n", err)
			}
		}
	}
	if autoUpdate {
		run(true)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case sig, ok := <-signals:
			if !ok {
				return nil
			}
			if sig == syscall.SIGUSR1 {
				run(false)
			}
		case <-ticks:
			if autoUpdate {
				run(true)
			}
		}
	}
}

func domainWatchInterval() time.Duration {
	return parseDomainWatchInterval(os.Getenv("TC_DOMAINS_CHECK_INTERVAL"))
}

// parseDomainWatchInterval mirrors the legacy watcher: any positive decimal
// number of seconds is accepted, while an empty, zero, signed, malformed, or
// overflowing value falls back to six hours. In particular, values below one
// minute are valid; the old shell helper did not impose a 60-second minimum.
func parseDomainWatchInterval(raw string) time.Duration {
	// The shell case-pattern validates the raw environment value. Do not trim
	// it: leading/trailing spaces make the value invalid and select six hours.
	if !configDigitsRE.MatchString(raw) {
		return 6 * time.Hour
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds < 1 || seconds > int64((1<<63-1)/int64(time.Second)) {
		return 6 * time.Hour
	}
	return time.Duration(seconds) * time.Second
}

func domainFetchTimeout() time.Duration {
	// The original wraps each downloader in `timeout 100`; there is no
	// trafficchart-specific timeout environment override.
	return 100 * time.Second
}

func domainFetchAttempts() int64 {
	attempts, _ := domainFetchAttemptsValue()
	return attempts
}

// domainFetchAttemptsValue mirrors the shell's `FETCH_TRIES="${FETCH_TRIES:-3}"`
// followed by BusyBox ash `[ "$try" -lt "$FETCH_TRIES" ]`. Invalid operands
// make that test false and print ash's bad-number/out-of-range diagnostic.
// The subsequent fetch_note expansion of an unset rc reports a set -u
// diagnostic. Because the complete updater invokes fetch() in an `||` list,
// ash continues the function and publishes the ordinary FAILED detail.
func domainFetchAttemptsValue() (int64, string) {
	raw := os.Getenv("FETCH_TRIES")
	if raw == "" {
		return 3, ""
	}
	value := strings.Trim(raw, " \t\n\v\f\r")
	if value == "" {
		return 0, "bad number"
	}
	digits := value
	if digits[0] == '+' || digits[0] == '-' {
		digits = digits[1:]
	}
	if digits == "" {
		return 0, "bad number"
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, "bad number"
		}
	}
	attempts, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, "out of range"
		}
		return 0, "bad number"
	}
	if attempts < 0 {
		return 0, ""
	}
	return attempts, ""
}

func domainWatchDays(args []string) int {
	if len(args) < 2 {
		return 7
	}
	return boundedDomainDays(args[1])
}

func boundedDomainDays(raw string) int {
	// The shell bound_days() accepts decimal digits only. It strips leading
	// zeroes before applying the four-digit / 3650-day bound; whitespace and
	// signed values are not trimmed or accepted.
	if !configDigitsRE.MatchString(raw) {
		return 7
	}
	normalized := strings.TrimLeft(raw, "0")
	if normalized == "" || len(normalized) > 4 {
		return 7
	}
	n, err := strconv.Atoi(normalized)
	if err != nil || n < 1 || n > 3650 {
		return 7
	}
	return n
}

type domainUpdateOptions struct {
	dbDir    string
	lockPath string
	apiBase  string
	minRules int
}

func defaultDomainUpdateOptions() domainUpdateOptions {
	return domainUpdateOptions{dbDir: domainDBDir, lockPath: domainLockPath, apiBase: domainAPIBase, minRules: domainMinRules}
}

func updateDomainDatabase(ctx context.Context, ifDue bool, dueDays int) error {
	return updateDomainDatabaseWithOptions(ctx, ifDue, dueDays, defaultDomainUpdateOptions())
}

// updateDomainDatabaseWithOptions keeps tests deterministic without exposing
// path, API-host, or parser-threshold overrides in the shipped environment.
// Production always uses the hard-coded values from the original shell helper.
func updateDomainDatabaseWithOptions(ctx context.Context, ifDue bool, dueDays int, options domainUpdateOptions) error {
	dbDir := options.dbDir
	lockPath := options.lockPath
	apiBase := strings.TrimRight(options.apiBase, "/")
	minRules := options.minRules
	if err := os.MkdirAll(dbDir, 0777); err != nil {
		return fmt.Errorf("create domain cache directory: %w", err)
	}
	// The shell captures now_epoch/now_text once near process start. Later
	// success or ordinary failure state writes keep that attempt timestamp;
	// only last_success records the completion time.
	attemptAt := time.Now()
	outPath := filepath.Join(dbDir, "domains")
	groupsPath := filepath.Join(dbDir, "groups")
	statePath := filepath.Join(dbDir, "state")
	oldCountText, oldCount := readDomainOldCount(outPath)
	previousCount := oldCount
	state := readDomainState(statePath)
	state.CurrentText = oldCountText
	state.PreviousText = oldCountText
	updateRunning := false
	writeFailedState := func(message string, lastAttempt int64) {
		state.Status = "FAILED"
		state.Message = truncateMessage(message, 300)
		state.LastAttempt = lastAttempt
		state.Current = oldCount
		state.Previous = previousCount
		state.CurrentText = oldCountText
		state.PreviousText = oldCountText
		state.Changed = "no"
		_ = writeDomainState(statePath, state, apiBase)
	}
	abort := func(exitStatus int) error {
		cause := fmt.Errorf("update aborted (rc=%d, e.g. service restart or error)", exitStatus)
		// The shell EXIT trap writes FAILED only after STATE_RUNNING was set.
		// A fatal shell-redirection error follows this path without calling the
		// updater's ordinary fail() logger.
		if updateRunning {
			writeFailedState(cause.Error(), time.Now().Unix())
		}
		return domainUpdateFailure{cause: cause, exitStatus: exitStatus}
	}
	fail := func(cause error) error {
		if updateRunning && ctx.Err() != nil {
			// INT/TERM/HUP is handled by the shell's EXIT cleanup with status 143.
			return abort(143)
		}
		writeFailedState(cause.Error(), attemptAt.Unix())
		// Ordinary fail() calls are logged; shell EXIT cleanup for fatal
		// redirection errors and trapped signals does not emit this syslog item.
		_ = exec.Command("logger", "-t", "trafficchart", "v2fly domain list update failed: "+state.Message).Run()
		return domainUpdateFailure{cause: cause, exitStatus: 1}
	}

	// The shell updater creates only DB_DIR. /var/run is supplied by
	// OpenWrt; it never creates the lock's parent directory. Let OpenFile
	// report a missing/unwritable lock path instead of silently manufacturing
	// a different runtime layout. This is a FAILED update (not a lock-busy
	// condition), so persist the same failure state as the shell fail() path.
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, 0666)
	createdLock := err == nil
	if errors.Is(err, os.ErrExist) {
		lock, err = os.OpenFile(lockPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0666)
	}
	if err != nil {
		return fail(errors.New("cannot open domain update lock"))
	}
	defer lock.Close()
	if createdLock {
		_, _ = fmt.Fprintf(lock, "%d\n", os.Getpid())
		_ = lock.Sync()
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("domain list update already running")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) //nolint:errcheck
	// The shell keeps an append-only descriptor 9 for flock, reads the marker
	// through a separate `cat "$LOCK" || true`, then replaces it through a
	// separate `printf > "$LOCK"`. Keep those access modes independent: a
	// write-only lock descriptor must not accidentally become a read requirement.
	marker := readLegacyDomainLockMarker(lockPath) // shell deliberately ignores cat errors
	if err := verifyLegacyDomainLock(marker, lock, attemptAt); err != nil {
		return err
	}
	markerWrite := []byte(fmt.Sprintf("%d\n", os.Getpid()))
	if err := os.WriteFile(lockPath, markerWrite, 0666); err != nil {
		return errors.New("domain list update already running")
	}

	if ifDue && state.LastSuccess > 0 && state.Format == domainDBFormat {
		age := time.Now().Unix() - state.LastSuccess
		if age >= 0 && age < int64(dueDays)*86400 {
			return nil
		}
	}
	oldFormat := readDomainFormatText(statePath)
	if oldFormat == "" {
		oldFormat = "unknown"
	}
	// The shell allocates its mktemp workspace and installs the EXIT/INT/TERM/HUP
	// cleanup trap before it prints the start line or marks the state RUNNING.
	// Arm signal handling at the same boundary. A SIGKILL is intentionally not
	// caught: it leaves the partial publish and temporary backups just like ash.
	workDir, err := os.MkdirTemp("/tmp", "trafficchart-domains.")
	if err != nil {
		return fail(fmt.Errorf("create temporary workspace: %w", err))
	}
	defer os.RemoveAll(workDir)
	ctx, stopSignals := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stopSignals()
	if ctx.Err() != nil {
		// At this point the shell trap is installed but STATE_RUNNING has not
		// yet been set, so cleanup removes TMPDIR without replacing old state.
		return domainUpdateFailure{cause: errors.New(domainUpdateAbortedMessage), exitStatus: 143}
	}
	fmt.Fprintf(os.Stdout, "[%s] Starting v2fly service database update (previous format=%s, entries=%s).\n", attemptAt.Local().Format("2006-01-02 15:04:05"), oldFormat, oldCountText)
	if ctx.Err() != nil {
		return domainUpdateFailure{cause: errors.New(domainUpdateAbortedMessage), exitStatus: 143}
	}
	state.Status = "RUNNING"
	state.Message = "update in progress"
	state.LastAttempt = attemptAt.Unix()
	state.Current = oldCount
	state.Previous = previousCount
	state.CurrentText = oldCountText
	state.PreviousText = oldCountText
	state.Changed = "no"
	if err := writeDomainState(statePath, state, apiBase); err != nil {
		return fmt.Errorf("write RUNNING state: %w", err)
	}
	updateRunning = true

	stampDomainUpdate("downloading")
	releasePath := filepath.Join(workDir, "release.json")
	if detail, fetchErr := fetchDomainFile(ctx, apiBase+"/releases/latest", releasePath, workDir, false); fetchErr != nil {
		var shellAbort *domainShellAbortError
		if errors.As(fetchErr, &shellAbort) {
			return abort(shellAbort.exitStatus)
		}
		return fail(fmt.Errorf("download failed: GitHub release metadata%s", domainFetchDetailSuffix(detail)))
	}
	release, err := os.ReadFile(releasePath)
	if err != nil {
		return fail(fmt.Errorf("read GitHub release metadata: %w", err))
	}
	ymlID := domainReleaseAssetID(release, "dlc.dat_plain.yml")
	checksumID := domainReleaseAssetID(release, "dlc.dat_plain.yml.sha256sum")
	if !configDigitsRE.MatchString(ymlID) {
		return fail(errors.New("GitHub release does not contain a valid dlc.dat_plain.yml asset ID"))
	}
	if !configDigitsRE.MatchString(checksumID) {
		return fail(errors.New("GitHub release does not contain a valid checksum asset ID"))
	}
	ymlPath := filepath.Join(workDir, "dlc.dat_plain.yml")
	if detail, fetchErr := fetchDomainFile(ctx, apiBase+"/releases/assets/"+ymlID, ymlPath, workDir, true); fetchErr != nil {
		var shellAbort *domainShellAbortError
		if errors.As(fetchErr, &shellAbort) {
			return abort(shellAbort.exitStatus)
		}
		return fail(fmt.Errorf("download failed: dlc.dat_plain.yml%s", domainFetchDetailSuffix(detail)))
	}
	yml, err := os.ReadFile(ymlPath)
	if err != nil {
		return fail(fmt.Errorf("read dlc.dat_plain.yml: %w", err))
	}
	checksumPath := filepath.Join(workDir, "dlc.dat_plain.yml.sha256sum")
	if detail, fetchErr := fetchDomainFile(ctx, apiBase+"/releases/assets/"+checksumID, checksumPath, workDir, true); fetchErr != nil {
		var shellAbort *domainShellAbortError
		if errors.As(fetchErr, &shellAbort) {
			return abort(shellAbort.exitStatus)
		}
		return fail(fmt.Errorf("download failed: checksum%s", domainFetchDetailSuffix(detail)))
	}
	checksum, err := os.ReadFile(checksumPath)
	if err != nil {
		return fail(fmt.Errorf("read checksum: %w", err))
	}
	expectedText := firstDomainChecksumField(checksum)
	// SHA-256 and lowercase hexadecimal formatting are provided by the Go
	// standard library. The comparison remains textual, matching sha256sum's
	// lowercase output (so uppercase checksum files are still rejected).
	actualText := domainSHA256SumText(yml)
	if expectedText != actualText {
		return fail(errors.New("v2fly checksum verification failed"))
	}

	stampDomainUpdate("download and checksum done, parsing with " + domainUpdaterAWKBinary())
	domains, groups, stage1Rows, compileErr := compileDomainListWithStats(bytes.NewReader(yml))
	if stage1Rows == 0 {
		return fail(errors.New("parser stage 1 produced no output"))
	}
	stampDomainUpdate(fmt.Sprintf("stage 1 done (%d rules)", stage1Rows))
	stampDomainUpdate("stage 2 done")
	stampDomainUpdate("parsing done")
	if compileErr != nil {
		return fail(fmt.Errorf("compile v2fly domain list: %w", compileErr))
	}
	if len(domains) < minRules {
		return fail(fmt.Errorf("parser produced only %d rules; refusing replacement", len(domains)))
	}
	newDomainData := []byte(strings.Join(domains, "\n") + "\n")
	newGroupData := []byte(strings.Join(groups, "\n") + "\n")
	changed := "yes"
	if legacyDomainCountEquals(oldCountText, len(domains)) {
		if old, e1 := os.ReadFile(outPath); e1 == nil {
			oldGroups, e2 := os.ReadFile(groupsPath)
			if e2 == nil && bytes.Equal(old, newDomainData) && bytes.Equal(oldGroups, newGroupData) {
				changed = "no"
			}
		}
	}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if err := publishDomainPairWithContext(ctx, outPath, groupsPath, newDomainData, newGroupData, workDir); err != nil {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		var publishFailure domainPublishFailure
		if errors.As(err, &publishFailure) {
			return fail(publishFailure)
		}
		return fail(fmt.Errorf("publish domain database: %w", err))
	}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}

	state.Status = "OK"
	state.Message = "update successful"
	successAt := time.Now()
	state.LastSuccess = successAt.Unix()
	state.Previous = previousCount
	state.Current = len(domains)
	state.CurrentText = strconv.Itoa(len(domains))
	state.Changed = changed
	if err := writeDomainState(statePath, state, apiBase); err != nil {
		return fmt.Errorf("domain database published but state update failed: %w", err)
	}
	updateRunning = false // write_state OK clears the shell's STATE_RUNNING flag.
	if ctx.Err() != nil {
		// The shell EXIT trap still exits 143 after success, but does not replace
		// the already-written OK state once STATE_RUNNING has been cleared.
		return domainUpdateFailure{cause: errors.New(domainUpdateAbortedMessage), exitStatus: 143}
	}
	previousText := oldCountText
	if previousText == "" {
		previousText = "0"
	}
	fmt.Fprintf(os.Stdout, "[%s] Update successful: %d entries (comparable previous count: %s; changed=%s).\n", time.Now().Local().Format("2006-01-02 15:04:05"), len(domains), previousText, changed)
	if ctx.Err() != nil {
		return domainUpdateFailure{cause: errors.New(domainUpdateAbortedMessage), exitStatus: 143}
	}
	loggerMessage := fmt.Sprintf("v2fly domain list updated: %d rules (previous comparable %s, changed %s)", len(domains), previousText, changed)
	logger := exec.Command("/bin/sh", "-c", `logger -t trafficchart "$1"`, "trafficchart-domain-update-logger", loggerMessage)
	logger.Stdout = os.Stdout
	logger.Stderr = os.Stderr
	_ = logger.Run()
	if ctx.Err() != nil {
		return domainUpdateFailure{cause: errors.New(domainUpdateAbortedMessage), exitStatus: 143}
	}
	return nil
}

// readLegacyDomainLockMarker mirrors `lock_owner=$(cat "$LOCK" 2>/dev/null || true)`.
// POSIX command substitution removes trailing LF bytes only; spaces, CR and
// all other bytes remain significant to the following case patterns.
func readLegacyDomainLockMarker(path string) string {
	data, _ := os.ReadFile(path)
	return strings.TrimRight(string(data), "\n")
}

func verifyLegacyDomainLock(marker string, lock *os.File, now time.Time) error {
	busy := func() error { return errors.New("domain list update already running") }

	// The shipped shell has an explicit `case 0|1)` branch. Those marker
	// values are always considered busy, even if PID 1 is not the updater.
	if marker == "0" || marker == "1" {
		return busy()
	}

	// Only an all-ASCII-decimal marker enters lock_owner_state(). Signs and
	// every other malformed value use the age-based stale-marker path.
	if !configDigitsRE.MatchString(marker) {
		return legacyLockMarkerAgeCheck(lock, now)
	}

	// The shell special-cases only the exact text of its own PID. Do not
	// normalize zero-padded forms: `01` passes kill -0 as PID 1 but the
	// subsequent literal /proc/01/cmdline lookup fails closed in the shell.
	if marker == strconv.Itoa(os.Getpid()) {
		return nil
	}
	pid, err := strconv.Atoi(marker)
	if err != nil {
		// BusyBox kill -0 rejects an out-of-range numeric PID. Its
		// lock_owner_state() then classifies that marker as stale.
		return nil
	}
	if err := syscall.Kill(pid, 0); err != nil {
		// The shell returns state 1 immediately for every failed kill -0,
		// including EPERM; it does not inspect /proc in that case.
		return nil
	}
	cmdline, err := os.ReadFile("/proc/" + marker + "/cmdline")
	if err != nil || len(cmdline) == 0 {
		// /proc must be readable and non-empty to safely establish that the
		// process is unrelated. Preserve the original textual PID path.
		return busy()
	}
	if isDomainUpdaterCommandLine(cmdline) {
		return busy()
	}
	return nil
}

func legacyLockMarkerAgeCheck(lock *os.File, now time.Time) error {
	info, err := lock.Stat()
	if err != nil {
		return errors.New("domain list update already running")
	}
	mtime := info.ModTime().Unix()
	// The shell requires a positive stat(1) result, rejects future mtimes,
	// and uses integer-second arithmetic with a full 900-second grace period.
	if mtime <= 0 || now.Unix() < mtime || now.Unix()-mtime < 15*60 {
		return errors.New("domain list update already running")
	}
	return nil
}

// isDomainUpdaterCommandLine mirrors the shell lock check, which matches the
// updater executable as a complete command-line token (optionally preceded by
// a path). A substring match is unsafe here: an unrelated process such as
// "trafficchart-domains-update-backup" must not keep the update lock busy.
// The Go daemon form is accepted as well, but only when both its executable
// basename and the exact "domains-update" subcommand are present.
var legacyDomainUpdaterCommandRE = regexp.MustCompile(`(^|[[:space:]/])trafficchart-domains-update([[:space:]]|$)`)

// domainSHA256SumText returns the lowercase hexadecimal digest produced by
// sha256sum, without invoking the system utility or an awk pipeline.
func domainSHA256SumText(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// firstDomainChecksumField mirrors `sed -n "1{s/[[:space:]].*$//;p;}"`: read
// only the first line, then cut at the first POSIX whitespace byte. In the
// OpenWrt C locale that class is ASCII space, tab, CR, VT and FF; NBSP/NEL are
// ordinary bytes and must not be treated as separators.
func firstDomainChecksumField(checksum []byte) string {
	line := checksum
	if end := bytes.IndexByte(line, '\n'); end >= 0 {
		line = line[:end]
	}
	for i, value := range line {
		switch value {
		case ' ', '\t', '\r', '\v', '\f':
			line = line[:i]
			return string(line)
		}
	}
	return string(line)
}

func isDomainUpdaterCommandLine(cmdline []byte) bool {
	// The legacy lock check runs `tr '\000' ' ' | grep -Eq` with this exact
	// POSIX-space/path-boundary expression. Do not Unicode-split the command
	// line: NBSP/NEL are not grep [[:space:]] in the OpenWrt C locale.
	legacyCommandLine := strings.ReplaceAll(string(cmdline), "\x00", " ")
	if legacyDomainUpdaterCommandRE.MatchString(legacyCommandLine) {
		return true
	}

	// The native Go daemon is an additional supported lock owner. Here the
	// kernel's NUL-delimited argv is authoritative; each argument is kept
	// intact and no Unicode whitespace splitting is performed.
	daemon := false
	subcommand := false
	for _, rawArg := range bytes.Split(cmdline, []byte{0}) {
		arg := string(rawArg)
		switch filepath.Base(arg) {
		case "trafficchartd":
			daemon = true
		}
		if arg == "domains-update" {
			subcommand = true
		}
	}
	return daemon && subcommand
}

type domainDownloader struct {
	name string
	args func(dst, url string, asset bool) []string
}

func domainDownloaders(asset bool) []domainDownloader {
	uclient := domainDownloader{name: "uclient-fetch", args: func(dst, url string, asset bool) []string {
		if asset {
			return []string{"--header=Accept: application/octet-stream", "-T", "45", "-O", dst, url}
		}
		return []string{"-T", "20", "-O", dst, url}
	}}
	wget := domainDownloader{name: "wget", args: func(dst, url string, _ bool) []string {
		return []string{"-T", "20", "-O", dst, url}
	}}
	curl := domainDownloader{name: "curl", args: func(dst, url string, asset bool) []string {
		if asset {
			return []string{"-fsSL", "-H", "Accept: application/octet-stream", "--connect-timeout", "15", "--max-time", "90", "-o", dst, url}
		}
		return []string{"-fsSL", "--connect-timeout", "15", "--max-time", "90", "-o", dst, url}
	}}
	if asset {
		return []domainDownloader{uclient, curl}
	}
	return []domainDownloader{uclient, wget, curl}
}

const domainRunFetchShell = `ulimit -f 131072 2>/dev/null || true
if command -v timeout >/dev/null 2>&1; then
    timeout 100 "$@"
else
    "$@"
fi`

// fetchDomainFile follows the shipped shell's tool-selection order and invokes
// the same OpenWrt downloaders with their original argv. Using net/http here
// would silently change TLS, redirects, proxy handling, HTTP headers, exit
// codes, and the fallback path selected on a particular router.
// The shell diagnostic includes the fixed installed helper path and the
// original source line. These line values deliberately track the shipped
// trafficchart-domains-update block, not the Go source locations.
const domainUpdaterShellPath = "/usr/libexec/trafficchart-domains-update"

func domainFetchLoopLine(tool string, asset bool) int {
	if asset {
		if tool == "uclient-fetch" {
			return 379
		}
		return 389
	}
	switch tool {
	case "uclient-fetch":
		return 313
	case "wget":
		return 323
	default:
		return 333
	}
}

func domainFetchNoteLine(tool string, asset bool) int {
	return domainFetchLoopLine(tool, asset) + 6
}

// domainReleaseAssetID extracts one GitHub release asset ID. Multiple matching
// assets are kept newline-separated, matching jsonfilter's output so the
// caller's digit-only validation rejects ambiguous metadata. String IDs are
// preserved verbatim (including leading zeroes); numeric IDs retain their JSON
// representation. Invalid or absent metadata yields an empty value and is
// rejected by the caller's existing asset-ID validation.
func domainReleaseAssetID(release []byte, assetName string) string {
	var metadata struct {
		Assets []struct {
			Name string          `json:"name"`
			ID   json.RawMessage `json:"id"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(release, &metadata); err != nil {
		// The old command substitution ignored jsonfilter's non-zero status;
		// malformed JSON therefore proceeds as an empty ID and fails validation.
		return ""
	}

	ids := make([]string, 0, 1)
	for _, asset := range metadata.Assets {
		if asset.Name != assetName || len(asset.ID) == 0 {
			continue
		}
		value := strings.TrimSpace(string(asset.ID))
		if len(value) > 0 && value[0] == '"' {
			var decoded string
			if err := json.Unmarshal(asset.ID, &decoded); err != nil {
				continue
			}
			value = decoded
		}
		if value == "null" {
			value = ""
		}
		if value != "" {
			ids = append(ids, value)
		}
	}
	return strings.Join(ids, "\n")
}

func domainFetchDetailSuffix(detail string) string {
	if detail == "" {
		return ""
	}
	return " - " + detail
}

type domainShellAbortError struct {
	exitStatus int
	cause      error
}

func (e *domainShellAbortError) Error() string { return e.cause.Error() }
func (e *domainShellAbortError) Unwrap() error { return e.cause }

func fetchDomainFile(ctx context.Context, url, dst, workDir string, asset bool) (string, error) {
	detailPath := filepath.Join(workDir, "fetch.detail")
	onePath := filepath.Join(workDir, "fetch.one")
	detailFile, err := os.OpenFile(detailPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0666)
	if err != nil {
		// The shell starts with `: > fetch.detail`. A failed redirection on this
		// null command is fatal in ash even when fetch() appears in an OR-list:
		// the downloader is never started and the process EXIT trap records the
		// generic aborted state. Preserve the diagnostic and signal that path.
		fmt.Fprintf(os.Stderr, "ash: can't create %s: %s\n", detailPath, domainShellRedirectError(err))
		return "", &domainShellAbortError{exitStatus: 1, cause: err}
	}
	_ = detailFile.Close()

	attempts, attemptsDiagnostic := domainFetchAttemptsValue()
	all := make([]string, 0, len(domainDownloaders(asset)))
	available := 0
	for _, downloader := range domainDownloaders(asset) {
		if _, err := exec.LookPath(downloader.name); err != nil {
			continue
		}
		available++
		if attempts == 0 {
			// fetch() is called in a conditional context by the complete updater.
			// BusyBox ash reports the unset rc expansion, then continues with an
			// empty command-substitution result and the ordinary failure state.
			if attemptsDiagnostic != "" {
				fmt.Fprintf(os.Stderr, "ash: %s: %s\n", os.Getenv("FETCH_TRIES"), attemptsDiagnostic)
			}
			fmt.Fprintf(os.Stderr, "%s: line %d: rc: parameter not set\n", domainUpdaterShellPath, domainFetchNoteLine(downloader.name, asset))
			continue
		}
		lastRC := 0
		for attempt := int64(0); attempt < attempts; attempt++ {
			// The shell executes `rm -f "$dst"` before every individual try.
			// A failed partial response must never be accepted by the next tool.
			_ = os.Remove(dst)
			stderr, openErr := os.OpenFile(onePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0666)
			if openErr != nil {
				// The shipped ash evaluates `2>fetch.one` before calling
				// run_fetch. A redirection failure skips the downloader but is
				// captured by `|| rc=$?`, so the retry/fallback state machine
				// continues after printing ash's diagnostic to the updater's
				// inherited stderr. Do not silently turn this into an ordinary
				// downloader failure: that loses an observable diagnostic.
				fmt.Fprintf(os.Stderr, "ash: can't create %s: %s\n", onePath, domainShellRedirectError(openErr))
				lastRC = 1
			} else {
				args := downloader.args(dst, url, asset)
				lastRC = runDomainFetchCommand(ctx, downloader.name, args, stderr)
				_ = stderr.Close()
			}
			if lastRC == 0 && domainDownloadOK(dst) {
				return "", nil
			}
			if err := sleepDomainFetchRetry(ctx); err != nil {
				return "", err
			}
		}
		if attempts > 0 {
			all = append(all, domainFetchNote(downloader.name, lastRC, onePath, dst))
		}
	}

	var detail string
	if available == 0 {
		if asset {
			detail = "no supported downloader found for GitHub asset API (uclient-fetch or curl required)"
		} else {
			detail = "no downloader found - install uclient-fetch (or wget-ssl / curl)"
		}
	} else {
		allText := " " + strings.Join(all, " ")
		if attempts == 0 {
			// Each installed tool adds a leading space and an empty result from
			// the failed fetch_note command substitution.
			allText = strings.Repeat(" ", available)
		}
		detail = collapsePOSIXWhitespace(allText)
		if len(detail) > 400 {
			detail = detail[:400] // BusyBox cut -c in the OpenWrt C locale is byte-oriented.
		}
		if !asset {
			lower := asciiLowerDomainFetchText(allText)
			if strings.Contains(lower, "ssl") || strings.Contains(lower, "tls") || strings.Contains(lower, "certificate") || strings.Contains(lower, "ustream") || strings.Contains(lower, "handshake") {
				detail += " - HTTPS needs ca-bundle and a TLS library (libustream-mbedtls / wget-ssl / curl)"
			} else {
				detail += " - run the downloader by hand to see the full error"
			}
		}
	}
	returnedDetail := detail
	detailFile, openErr := os.OpenFile(detailPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0666)
	if openErr != nil {
		// Unlike the leading `: > fetch.detail`, this redirection belongs to an
		// `echo` command. ash reports the failed open but continues to the next
		// command, which prints the diagnostic to inherited stderr. The caller's
		// later `cat fetch.detail 2>/dev/null || true` then sees no detail.
		fmt.Fprintf(os.Stderr, "ash: can't create %s: %s\n", detailPath, domainShellRedirectError(openErr))
		returnedDetail = ""
	} else {
		_, writeErr := detailFile.Write([]byte(detail + "\n"))
		closeErr := detailFile.Close()
		if writeErr != nil || closeErr != nil {
			if writeErr == nil {
				writeErr = closeErr
			}
			fmt.Fprintf(os.Stderr, "ash: write error: %s\n", domainShellRedirectError(writeErr))
			returnedDetail = ""
		}
	}
	// The original fetch()/fetch_asset() echoes the compact diagnostic before
	// the caller records the FAILED state and logs the detail file (if present).
	fmt.Fprintln(os.Stderr, detail)
	return returnedDetail, errors.New(detail)
}

func domainShellRedirectError(err error) string {
	switch {
	case errors.Is(err, syscall.EISDIR):
		return "Is a directory"
	case errors.Is(err, syscall.ENOTDIR):
		return "Not a directory"
	case errors.Is(err, syscall.ENOENT):
		return "No such file or directory"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "Permission denied"
	case errors.Is(err, syscall.ENOSPC):
		return "No space left on device"
	case errors.Is(err, syscall.EROFS):
		return "Read-only file system"
	default:
		// os.OpenFile returns a *os.PathError, but ash reports only the
		// underlying strerror text for a failed shell redirection. Preserve
		// that shape for errno values not listed explicitly above as well.
		cause := err
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && pathErr.Err != nil {
			cause = pathErr.Err
		}
		message := cause.Error()
		if len(message) > 0 && message[0] >= 'a' && message[0] <= 'z' {
			message = string(message[0]-('a'-'A')) + message[1:]
		}
		return message
	}
}

func runDomainFetchCommand(ctx context.Context, executable string, args []string, stderr io.Writer) int {
	if ctx.Err() != nil {
		return 124
	}
	argv := append([]string{executable}, args...)
	cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", domainRunFetchShell, "trafficchart-run-fetch"}, argv...)...)
	cmd.Stdout = os.Stdout // shell downloader stdout is inherited by the updater.
	cmd.Stderr = stderr    // exactly the `2>fetch.one` redirection used by the shell.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		return 127
	}
	return 0
}

func sleepDomainFetchRetry(ctx context.Context) error {
	// The shell runs the external `sleep 2` command after every failed try,
	// including the last try for a tool. Keep it external so BusyBox and PATH
	// behavior match the original and deterministic tests can provide a shim.
	cmd := exec.CommandContext(ctx, "sleep", "2")
	if err := cmd.Run(); err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	// In the original function, callers use `fetch ... || { ... }`; errexit is
	// therefore disabled throughout the function and a failed sleep does not
	// prevent the next fallback downloader from being tried.
	return nil
}

func domainDownloadOK(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxDomainBytes
}

// domainFetchSizeText mirrors `$(wc -c < "$path" 2>/dev/null || echo 0)`.
// Running wc (rather than relying only on stat) preserves partial stdout when
// wc reads a directory or encounters a late read error before its fallback
// `echo 0`; command substitution removes only trailing LF bytes.
func asciiLowerDomainFetchText(value string) string {
	data := []byte(value)
	for i, b := range data {
		if b >= 'A' && b <= 'Z' {
			data[i] = b + ('a' - 'A')
		}
	}
	return string(data)
}

func domainFetchSizeText(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return "0"
	}
	defer file.Close()
	cmd := exec.Command("wc", "-c")
	cmd.Stdin = file
	output, runErr := cmd.Output()
	if runErr != nil {
		output = append(output, '0', '\n')
	}
	return strings.TrimRight(string(output), "\n")
}

func domainFetchNote(tool string, rc int, stderrPath, dst string) string {
	extra := ""
	if rc == 0 {
		extra = " size=" + domainFetchSizeText(dst)
	}
	data, _ := os.ReadFile(stderrPath)
	// `tr '\\r\\n' '\\n\\n'` turns each CR and LF into a line
	// separator, then grep removes whitespace-only lines and tail keeps two.
	// BusyBox v1.36.1 (OpenWrt 24.10) grep also ends a record at a NUL byte, so
	// NUL separates lines like LF here and never reaches tail, tr or cut.
	text := strings.NewReplacer("\r", "\n", "\x00", "\n").Replace(string(data))
	lines := strings.Split(text, "\n")
	filtered := lines[:0]
	for _, line := range lines {
		if strings.Trim(line, " \t\v\f\r") != "" {
			filtered = append(filtered, line)
		}
	}
	if len(filtered) > 2 {
		filtered = filtered[len(filtered)-2:]
	}
	message := ""
	if len(filtered) > 0 {
		message = strings.Join(filtered, " ") + " "
	}
	if len(message) > 160 {
		message = message[:160]
	}
	return fmt.Sprintf("[%s rc=%d%s: %s]", tool, rc, extra, message)
}

var posixSpaceRuns = regexp.MustCompile(`[ \t\r\n\v\f]+`)

func collapsePOSIXWhitespace(s string) string {
	return posixSpaceRuns.ReplaceAllString(s, " ")
}

var (
	domainRulePrefixRE     = regexp.MustCompile(`^[[:space:]]*-[[:space:]]+`)
	domainGroupNameLineRE  = regexp.MustCompile(`^[[:space:]]*-[[:space:]]+name:[[:space:]]*`)
	domainRegexpRuleLineRE = regexp.MustCompile(`^[[:space:]]*-[[:space:]]+["']?regexp:`)
)

// awkP1Name mirrors p1.awk's gsub(/^['"]|['"][ \t]*$/, "", n). The
// source is already ASCII-lowercased by the shell's `tr A-Z a-z` stage.
func awkP1Name(value string) string {
	if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
		value = value[1:]
	}
	// p1.awk's gsub removes trailing whitespace only as part of a closing
	// quote match: /["'][ \t]*$/. An unquoted name keeps its trailing
	// spaces and tabs as part of the application label.
	end := len(value)
	for end > 0 && (value[end-1] == ' ' || value[end-1] == '\t') {
		end--
	}
	if end > 0 && (value[end-1] == '"' || value[end-1] == '\'') {
		return value[:end-1]
	}
	return value
}

// awkGroupName mirrors the independent groups AWK invocation. Unlike re.awk,
// it strips surrounding quote characters but does not decode Go/YAML escapes.
func awkGroupName(rawLine string) string {
	value := domainGroupNameLineRE.ReplaceAllString(rawLine, "")
	value = strings.TrimLeft(value, " \t\r\n\v\f")
	if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
		value = value[1:]
	}
	value = strings.TrimRight(value, " \t\r\n\v\f")
	if len(value) > 0 && (value[len(value)-1] == '"' || value[len(value)-1] == '\'') {
		value = value[:len(value)-1]
	}
	return value
}

func awkREUnquote(value string) string {
	value = strings.Trim(value, " \t\r\n\v\f")
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		inner := value[1 : len(value)-1]
		if !strings.Contains(inner, "\\") {
			return inner
		}
		var out strings.Builder
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			if c == '\\' && i+1 < len(inner) {
				next := inner[i+1]
				switch next {
				case '\\', '"':
					out.WriteByte(next)
					i++
					continue
				case 'n':
					out.WriteByte('\n')
					i++
					continue
				case 'r':
					out.WriteByte('\r')
					i++
					continue
				case 't':
					out.WriteByte('\t')
					i++
					continue
				}
			}
			out.WriteByte(c)
		}
		return out.String()
	}
	if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
		return value[1 : len(value)-1]
	}
	return value
}

func stampDomainUpdate(message string) {
	fmt.Fprintf(os.Stdout, "[%s] %s\n", time.Now().Local().Format("15:04:05"), message)
}

// The original updater's progress line names the selected AWK implementation.
// This is retained only for output compatibility; parsing itself is Go-native.
func domainUpdaterAWKBinary() string {
	if path, err := exec.LookPath("gawk"); err == nil {
		return path
	}
	return "awk"
}

func compileDomainList(r io.Reader) ([]string, []string, error) {
	domains, groups, _, err := compileDomainListWithStats(r)
	return domains, groups, err
}

// compileDomainListWithStats also reports the number of physical rows emitted
// by the first original AWK pipeline before its grep/sort filtering. The shell
// prints that `wc -l` value as part of its progress log.
func compileDomainListWithStats(r io.Reader) ([]string, []string, int, error) {
	// The shipped shell script runs three independent parsers over different
	// views of the same file: p1.awk consumes ASCII-lowercased physical lines,
	// re.awk consumes only grep-selected original name/regexp lines, and a
	// separate AWK invocation extracts category groups. Keep their state
	// independent; YAML nesting/indentation is deliberately not normalized.
	type p1Record struct {
		name      string
		length    int
		isCat     bool
		isCollect bool
	}
	type reRecord struct {
		name  string
		isCat bool
	}
	p1Current := p1Record{}
	reCurrent := reRecord{}
	apps := make(map[string]string)
	appLen := make(map[string]string)
	appName := make(map[string]string)
	categoryGroups := make(map[string][]string)
	categorySeen := make(map[string]map[string]bool)
	allGroups := make(map[string]bool)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxDomainBytes+1)
	scanner.Split(scanDomainAWKLines)
	lineNo := 0
	stage1Rows := 0
	for scanner.Scan() {
		lineNo++
		rawLine := scanner.Text() // The AWK record separator removes LF but preserves CR.

		// Pipeline 1: `tr A-Z a-z | p1.awk`. Its top-level list-item test is
		// exactly four leading bytes; other name shapes leave p1's state intact.
		p1Line := asciiLower(rawLine)
		if strings.HasPrefix(p1Line, "  - ") {
			if len(p1Line) >= 10 && p1Line[4:10] == "name: " {
				name := awkP1Name(p1Line[10:])
				p1Current = p1Record{
					name:      name,
					length:    999999,
					isCat:     strings.HasPrefix(name, "category-"),
					isCollect: strings.HasPrefix(name, "tld-") || strings.HasPrefix(name, "geolocation-") || name == "cn" || name == "!cn",
				}
			}
		} else if strings.HasPrefix(p1Line, "    length: ") {
			p1Current.length = awkDomainLength(p1Line[len("    length: "):])
			if p1Current.length > 999999 {
				p1Current.length = 999999
			}
		} else if strings.HasPrefix(p1Line, `      - "`) {
			// p1.awk parses a raw line, not a YAML scalar. The exact
			// six-space/dash/double-quote prefix is part of its behavior.
			p1Rule := strings.TrimPrefix(p1Line, `      - "`)
			if quote := strings.IndexByte(p1Rule, '"'); quote >= 0 {
				p1Rule = p1Rule[:quote]
			}
			if space := strings.IndexByte(p1Rule, ' '); space >= 0 {
				p1Rule = p1Rule[:space]
			}
			colon := strings.IndexByte(p1Rule, ':')
			if colon > 0 {
				typ, value := p1Rule[:colon], p1Rule[colon+1:]
				emitP1 := true
				if typ == "full" {
					value = "=" + value
				} else if typ == "keyword" {
					value = "~" + value
				} else if typ != "domain" {
					emitP1 = false
				}
				if emitP1 && (p1Current.isCat || !p1Current.isCollect) {
					// p1.awk prints the row before grep validates the key. Its
					// progress count therefore includes malformed/empty values that
					// are removed by stage 2.
					stage1Rows++
					if value != "" {
						keyValue := value
						if strings.HasPrefix(keyValue, "=") || strings.HasPrefix(keyValue, "~") {
							keyValue = keyValue[1:]
						}
						// The following grep filters the key field after p1.awk
						// emits it. Apply the same ASCII host-key expression here.
						if domainNameRE.MatchString(keyValue) {
							if p1Current.isCat {
								addDomainCategory(categoryGroups, categorySeen, value, p1Current.name)
							} else if !p1Current.isCollect {
								lengthSortKey := fmt.Sprintf("%06d", p1Current.length)
								if oldLen, ok := appLen[value]; !ok || lengthSortKey < oldLen ||
									(lengthSortKey == oldLen && p1Current.name < appName[value]) {
									appLen[value] = lengthSortKey
									appName[value] = p1Current.name
									apps[value] = prettyDomainName(p1Current.name)
								}
							}
						}
					}
				}
			}
		}

		// Pipeline 2: grep-selected original-case lines -> re.awk. A name line
		// at any indentation resets this parser's category state, regardless
		// of whether p1.awk recognizes it as a new top-level list item.
		if domainGroupNameLineRE.MatchString(rawLine) {
			name := awkREUnquote(domainGroupNameLineRE.ReplaceAllString(rawLine, ""))
			reCurrent = reRecord{name: name, isCat: strings.HasPrefix(name, "category-")}

			// Pipeline 3: groups AWK sees every matching name line but only
			// strips surrounding quote characters and whitespace; it does not
			// decode Go/YAML escapes.
			groupName := awkGroupName(rawLine)
			if domainGroupRE.MatchString(groupName) {
				allGroups[groupName] = true
			}
		}
		if domainRegexpRuleLineRE.MatchString(rawLine) {
			regexpText := awkREUnquote(domainRulePrefixRE.ReplaceAllString(rawLine, ""))
			colon := strings.IndexByte(regexpText, ':')
			if colon > 0 && regexpText[:colon] == "regexp" {
				value := regexpText[colon+1:]
				if idx := strings.IndexAny(value, " \t\r\n\v\f"); idx >= 0 {
					value = value[:idx]
				}
				if value != "" && reCurrent.isCat {
					key := "r:" + normalizeDomainRegexp(value)
					if key != "r:" {
						addDomainCategory(categoryGroups, categorySeen, key, reCurrent.name)
					}
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, stage1Rows, err
	}
	if lineNo == 0 {
		return nil, nil, stage1Rows, errors.New("empty domain list")
	}

	keys := make(map[string]bool, len(apps)+len(categoryGroups))
	for key := range apps {
		keys[key] = true
	}
	for key := range categoryGroups {
		keys[key] = true
	}
	orderedKeys := make([]string, 0, len(keys))
	for key := range keys {
		orderedKeys = append(orderedKeys, key)
	}
	sort.Strings(orderedKeys)
	rows := make([]string, 0, len(orderedKeys))
	for _, key := range orderedKeys {
		cats := categoryGroups[key]
		if !strings.HasPrefix(key, "r:") {
			cats = append([]string(nil), cats...)
			sort.Strings(cats)
		}
		rows = append(rows, key+"\t"+apps[key]+"\t"+strings.Join(cats, ","))
	}
	groups := make([]string, 0, len(allGroups))
	for group := range allGroups {
		groups = append(groups, group)
	}
	sort.Strings(groups)
	if len(groups) == 0 {
		return nil, nil, stage1Rows, errors.New("no category groups found in v2fly list")
	}
	return rows, groups, stage1Rows, nil
}

// scanDomainAWKLines removes only LF, matching awk's record separator. The
// standard bufio.ScanLines also strips a preceding CR, which the shell's AWK
// pipeline retains as part of the physical record.
func scanDomainAWKLines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

var awkDomainNumberPrefixRE = regexp.MustCompile(`(?i)^[+-]?(?:0x(?:[0-9a-f]+(?:\.[0-9a-f]*)?|\.[0-9a-f]+)(?:p[+-]?[0-9]+)?|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[+-]?[0-9]+)?|inf(?:inity)?|nan(?:\([^)]*\))?)`)

// awkDomainLength mirrors BusyBox awk's numeric-prefix conversion followed by
// `printf "%06d"` in p1.awk. The conversion follows strtod-style syntax:
// decimal and hexadecimal numbers, exponents, Inf and NaN are accepted, and
// trailing nonnumeric text is ignored. The final %d conversion is a signed
// 32-bit conversion in BusyBox awk even when the Go tests run on a 64-bit host.
func awkDomainLength(raw string) int {
	raw = strings.TrimLeft(raw, " \t\r\n\v\f")
	prefix := awkDomainNumberPrefixRE.FindString(raw)
	if prefix == "" {
		return 0
	}
	if strings.Contains(strings.ToLower(prefix), "nan") {
		return -1 << 31
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimLeft(prefix, "+-")), "0x") &&
		!strings.ContainsAny(strings.ToLower(prefix), "p") {
		prefix += "p0"
	}
	value, _ := strconv.ParseFloat(prefix, 64)
	if value > 999999 {
		return 999999
	}
	if value <= -2147483648 {
		return -1 << 31
	}
	return int(value)
}

func parseYAMLScalar(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		if decoded, err := strconv.Unquote(raw); err == nil {
			return decoded
		}
		return raw[1 : len(raw)-1]
	}
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return strings.ReplaceAll(raw[1:len(raw)-1], "''", "'")
	}
	return raw
}

func normalizeDomainRegexp(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\\' && i+1 < len(value) {
			// Match the original re.awk normalize_re() byte-for-byte. It only
			// consumes the following character for the six recognized shorthand
			// classes. For every other escape it writes the current backslash and
			// processes the next byte again on the next iteration. This preserves
			// ordinary escapes such as \. and also the historical even-backslash
			// behavior before d/D/w/W/s/S (for example \\d -> \[0-9]).
			switch value[i+1] {
			case 'd':
				b.WriteString("[0-9]")
				i++
			case 'D':
				b.WriteString("[^0-9]")
				i++
			case 'w':
				b.WriteString("[A-Za-z0-9_]")
				i++
			case 'W':
				b.WriteString("[^A-Za-z0-9_]")
				i++
			case 's':
				b.WriteString("[[:space:]]")
				i++
			case 'S':
				b.WriteString("[^[:space:]]")
				i++
			default:
				b.WriteByte('\\')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func addDomainCategory(dst map[string][]string, seen map[string]map[string]bool, key, group string) {
	if seen[key] == nil {
		seen[key] = make(map[string]bool)
	}
	if !seen[key][group] {
		seen[key][group] = true
		dst[key] = append(dst[key], group)
	}
}

func prettyDomainName(name string) string {
	parts := strings.Split(name, "-")
	for i, part := range parts {
		if part == "" {
			continue
		}
		parts[i] = strings.ToUpper(part[:1]) + part[1:]
	}
	return strings.Join(parts, " ")
}

// readDomainOldCount reproduces the original shell assignment, including the
// wc/|| echo fallback and command-substitution removal of trailing LF bytes.
// This matters for non-regular paths: BusyBox wc can print a partial count and
// then fail (for example on a directory), leaving a multi-line shell variable.
func readDomainOldCount(path string) (string, int) {
	const script = `old_count=0; [ -r "$1" ] && old_count=$(wc -l < "$1" 2>/dev/null || echo 0); printf '%s' "$old_count"`
	cmd := exec.Command("/bin/sh", "-c", script, "trafficchart-old-count", path)
	output, err := cmd.Output()
	if err != nil {
		return "0", 0
	}
	raw := strings.TrimRight(string(output), "\n")
	first := raw
	if index := strings.IndexByte(first, '\n'); index >= 0 {
		first = first[:index]
	}
	count, parseErr := strconv.Atoi(strings.TrimSpace(first))
	if parseErr != nil {
		count = 0
	}
	return raw, count
}

// legacyDomainCountEquals delegates the final [ "$old_count" -eq "$count" ]
// expression to the platform shell so malformed multi-line wc output keeps
// BusyBox-ash's original diagnostic and false result.
func legacyDomainCountEquals(oldCountText string, count int) bool {
	cmd := exec.Command("/bin/sh", "-c", `[ "$1" -eq "$2" ]`, "trafficchart-count-test", oldCountText, strconv.Itoa(count))
	cmd.Stderr = os.Stderr
	return cmd.Run() == nil
}

func countLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	// The original uses `wc -l`, which counts LF bytes rather than logical
	// records: an unterminated final line is not counted, and long lines are
	// not subject to bufio.Scanner's token-size limit.
	buf := make([]byte, 32*1024)
	count := 0
	for {
		n, readErr := f.Read(buf)
		count += bytes.Count(buf[:n], []byte{'\n'})
		if readErr == io.EOF {
			return count
		}
		if readErr != nil {
			return 0
		}
	}
}

func readDomainFormatText(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte("format=")) {
			return string(line[len("format="):])
		}
	}
	return ""
}

func readDomainState(path string) domainUpdateState {
	state := domainUpdateState{}
	f, err := os.Open(path)
	if err != nil {
		return state
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	lastSuccessSeen := false
	formatFiveSeen := false
	for s.Scan() {
		parts := strings.SplitN(s.Text(), "=", 2)
		if len(parts) != 2 {
			continue
		}
		switch parts[0] {
		case "status":
			state.Status = parts[1]
		case "message":
			state.Message = parts[1]
		case "last_attempt":
			state.LastAttempt, _ = strconv.ParseInt(parts[1], 10, 64)
		case "last_success":
			if !lastSuccessSeen {
				lastSuccessSeen = true
				if configDigitsRE.MatchString(parts[1]) {
					state.LastSuccess, _ = strconv.ParseInt(parts[1], 10, 64)
				}
			}
		case "previous_rules":
			state.Previous, _ = strconv.Atoi(parts[1])
		case "rules":
			state.Current, _ = strconv.Atoi(parts[1])
		case "changed":
			state.Changed = parts[1]
		case "format":
			if parts[1] == strconv.Itoa(domainDBFormat) {
				formatFiveSeen = true
			} else if !formatFiveSeen {
				state.Format, _ = strconv.Atoi(parts[1])
			}
		}
	}
	if formatFiveSeen {
		state.Format = domainDBFormat
	}
	return state
}

func writeDomainState(path string, state domainUpdateState, _ string) error {
	now := time.Unix(state.LastAttempt, 0).Local()
	lastSuccessText := ""
	if state.LastSuccess > 0 {
		lastSuccessText = time.Unix(state.LastSuccess, 0).Local().Format("2006-01-02 15:04:05")
	}
	previousText := state.PreviousText
	if previousText == "" {
		previousText = strconv.Itoa(state.Previous)
	}
	currentText := state.CurrentText
	if currentText == "" {
		currentText = strconv.Itoa(state.Current)
	}
	data := fmt.Sprintf("status=%s\nmessage=%s\nlast_attempt=%d\nlast_attempt_text=%s\nlast_success=%d\nlast_success_text=%s\nprevious_rules=%s\nrules=%s\nchanged=%s\nformat=%d\nsource=%s/releases/latest (asset: dlc.dat_plain.yml)\n",
		state.Status, sanitizeStateValue(state.Message), state.LastAttempt, now.Format("2006-01-02 15:04:05"), state.LastSuccess, lastSuccessText, previousText, currentText, state.Changed, domainDBFormat, domainAPISourceBase)
	return atomicWriteFile(path, []byte(data), 0644)
}

func sanitizeStateValue(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}

func truncateMessage(s string, n int) string {
	s = sanitizeStateValue(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".trafficchart-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

type domainPublishFailure struct {
	message string
	cause   error
}

func (e domainPublishFailure) Error() string { return e.message }
func (e domainPublishFailure) Unwrap() error { return e.cause }

type domainPublishOps struct {
	copyPreserve func(string, string) error
	chmod0644    func(string) error
	moveReplace  func(string, string) error
	removeForce  func(string) error
	cancelled    func() bool
}

func defaultDomainPublishOps() domainPublishOps {
	return domainPublishOps{
		copyPreserve: copyFile,
		chmod0644: func(path string) error {
			return runDomainPublishShellCommand(`chmod 0644 "$1"`, path)
		},
		moveReplace: func(src, dst string) error {
			return runDomainPublishShellCommand(`mv -f "$1" "$2"`, src, dst)
		},
		removeForce: func(path string) error {
			return runDomainPublishShellCommand(`rm -f "$1"`, path)
		},
	}
}

func publishDomainPair(outPath, groupsPath string, domains, groups []byte, workDir string) error {
	return publishDomainPairWithOps(outPath, groupsPath, domains, groups, workDir, defaultDomainPublishOps())
}

func publishDomainPairWithContext(ctx context.Context, outPath, groupsPath string, domains, groups []byte, workDir string) error {
	ops := defaultDomainPublishOps()
	ops.cancelled = func() bool { return ctx.Err() != nil }
	return publishDomainPairWithOps(outPath, groupsPath, domains, groups, workDir, ops)
}

// publishDomainPairWithRename keeps rename failures injectable for deterministic
// rollback tests. Production supplies os.Rename through defaultDomainPublishOps.
func publishDomainPairWithRename(outPath, groupsPath string, domains, groups []byte, workDir string, renamePath func(string, string) error) error {
	ops := defaultDomainPublishOps()
	ops.moveReplace = renamePath
	return publishDomainPairWithOps(outPath, groupsPath, domains, groups, workDir, ops)
}

func publishDomainPairWithOps(outPath, groupsPath string, domains, groups []byte, workDir string, ops domainPublishOps) error {
	if ops.copyPreserve == nil || ops.chmod0644 == nil || ops.moveReplace == nil || ops.removeForce == nil {
		return errors.New("domain publish operations are incomplete")
	}
	outBackup := filepath.Join(workDir, "previous-domains")
	groupsBackup := filepath.Join(workDir, "previous-groups")
	newOut := filepath.Join(workDir, "domains.new")
	newGroups := filepath.Join(workDir, "groups.new")
	cancelled := func() bool { return ops.cancelled != nil && ops.cancelled() }
	interrupted := func() error {
		if cancelled() {
			return context.Canceled
		}
		return nil
	}
	if err := interrupted(); err != nil {
		return err
	}

	// The shell has already generated both staging files before entering the
	// transaction. It chmods domains.new before taking backups, but deliberately
	// leaves groups.new at its umask-derived mode until after the first mv.
	if err := os.WriteFile(newOut, domains, 0644); err != nil {
		return err
	}
	if err := ops.chmod0644(newOut); err != nil {
		if interruptedErr := interrupted(); interruptedErr != nil {
			return interruptedErr
		}
		return err
	}
	if err := interrupted(); err != nil {
		return err
	}
	if err := os.WriteFile(newGroups, groups, 0644); err != nil {
		return err
	}
	if err := interrupted(); err != nil {
		return err
	}

	_, outErr := os.Stat(outPath)
	hadOut := outErr == nil
	_, groupsErr := os.Stat(groupsPath)
	hadGroups := groupsErr == nil
	if hadOut {
		if err := ops.copyPreserve(outPath, outBackup); err != nil {
			if interruptedErr := interrupted(); interruptedErr != nil {
				return interruptedErr
			}
			return domainPublishFailure{message: "cannot back up existing domain rules before publish", cause: err}
		}
		if err := interrupted(); err != nil {
			return err
		}
	}
	if hadGroups {
		if err := ops.copyPreserve(groupsPath, groupsBackup); err != nil {
			if interruptedErr := interrupted(); interruptedErr != nil {
				return interruptedErr
			}
			return domainPublishFailure{message: "cannot back up existing category groups before publish", cause: err}
		}
		if err := interrupted(); err != nil {
			return err
		}
	}

	rollback := func() error {
		var errs []string
		if hadOut {
			if err := ops.copyPreserve(outBackup, outPath); err != nil {
				errs = append(errs, err.Error())
			}
		} else if err := ops.removeForce(outPath); err != nil {
			errs = append(errs, err.Error())
		}
		if hadGroups {
			if err := ops.copyPreserve(groupsBackup, groupsPath); err != nil {
				errs = append(errs, err.Error())
			}
		} else if err := ops.removeForce(groupsPath); err != nil {
			errs = append(errs, err.Error())
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}
	rollbackFailure := func(baseMessage, incompleteMessage string, cause error) error {
		if rollbackErr := rollback(); rollbackErr != nil {
			return domainPublishFailure{message: incompleteMessage, cause: errors.Join(cause, rollbackErr)}
		}
		return domainPublishFailure{message: baseMessage, cause: cause}
	}

	// A failed first mv is followed by restore_previous_database in the shell,
	// even though mv normally leaves the original destination untouched.
	if err := ops.moveReplace(newOut, outPath); err != nil {
		if interruptedErr := interrupted(); interruptedErr != nil {
			return interruptedErr
		}
		return rollbackFailure(
			"domain rule publish failed; previous database retained",
			"domain rule publish failed and rollback was incomplete; verify domain database files",
			err,
		)
	}
	if err := interrupted(); err != nil {
		// A trapped signal exits the shell script; cleanup removes TMPDIR but
		// does not call restore_previous_database(). Preserve that half-published
		// state rather than treating cancellation as an ordinary publish error.
		return err
	}
	// The original chmods groups.new only after domains.new has been moved. A
	// chmod failure therefore must roll back the already-published domain file.
	if err := ops.chmod0644(newGroups); err != nil {
		if interruptedErr := interrupted(); interruptedErr != nil {
			return interruptedErr
		}
		return rollbackFailure(
			"category-group publish failed; previous database restored",
			"category-group publish failed and rollback was incomplete; verify domain database files",
			err,
		)
	}
	if err := interrupted(); err != nil {
		return err
	}
	if err := ops.moveReplace(newGroups, groupsPath); err != nil {
		if interruptedErr := interrupted(); interruptedErr != nil {
			return interruptedErr
		}
		return rollbackFailure(
			"category-group publish failed; previous database restored",
			"category-group publish failed and rollback was incomplete; verify domain database files",
			err,
		)
	}
	if err := interrupted(); err != nil {
		return err
	}
	return nil
}

func runDomainPublishShellCommand(script string, args ...string) error {
	argv := append([]string{"-c", script, "trafficchart-publish"}, args...)
	cmd := exec.Command("/bin/sh", argv...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func copyFile(src, dst string) error {
	// The shipped shell updater delegates backup and rollback to BusyBox
	// `cp -p`. Use the same shell/app command so metadata, symlink, diagnostics,
	// and command-availability semantics remain those of the target image.
	return runDomainPublishShellCommand(`cp -p "$1" "$2"`, src, dst)
}
