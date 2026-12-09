package traffic

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type historyTargetState struct {
	config    HistoryTarget
	mount     string
	state     string
	attached  bool
	saved     int64
	nextTry   time.Time
	rows      [3]int // Physical JSONL records on the target; savedTime is the timestamp set.
	savedTime [3]map[int64]bool
	pending   [3]int
	conflict  [3]bool
	bad       [3]bool
	future    [3]bool
	futureMax [3]int64
}

// persistenceWriteError marks only failures returned by the external append/replace
// helper. The original AWK emits "cannot write history" only when sh_t() for
// an actual archive/calibration write fails; local JSON reads and temp-file
// preparation failures must not consume the glog_msg() budget.
type persistenceWriteError struct{ err error }

func (e persistenceWriteError) Error() string { return e.err.Error() }
func (e persistenceWriteError) Unwrap() error { return e.err }

func isPersistenceWriteError(err error) bool {
	var writeErr persistenceWriteError
	return errors.As(err, &writeErr)
}

type historyStore struct {
	cfg               Config
	targets           []*historyTargetState
	lastRun           time.Time
	persistExecutable string // test seam; empty selects the current trafficchartd binary
}

func newHistoryStore(cfg Config) *historyStore {
	s := &historyStore{cfg: cfg}
	for _, target := range cfg.PersistTargets {
		state := &historyTargetState{config: target, mount: requiredMountForTarget(target.Dir), state: "wait"}
		for i := range state.savedTime {
			state.savedTime[i] = make(map[int64]bool)
		}
		s.targets = append(s.targets, state)
	}
	return s
}

func (s *historyStore) persist(args ...string) error {
	return s.persistWithTimeout(s.cfg.PersistTimeout, args...)
}

func (s *historyStore) persistWithTimeout(timeout time.Duration, args ...string) error {
	if len(args) != 2 && len(args) != 3 {
		return fmt.Errorf("invalid persistence operation")
	}
	// Explicit Config values without PersistTimeout are used by in-process unit
	// tests and library callers. Production LoadConfig always applies the
	// tc_cfg/UCI/environment precedence and shell-compatible 10-second fallback.
	// Its storage operations therefore run through the fixed helper subcommand.
	if timeout <= 0 || (s.cfg.PersistTimeout <= 0 && s.persistExecutable == "") {
		if err := RunPersist(args); err != nil {
			return wrapPersistenceOperationError(args[0], err)
		}
		return nil
	}
	if s.cfg.PersistTimeoutAppletMissing {
		// The shell sets TOUT and TOUT4 to empty when `command -v timeout`
		// fails. It still invokes trafficchart-persist-exec via system(), but
		// without a deadline; preserve that behavior rather than manufacturing
		// a timeout that the original firmware does not have.
		timeout = 0
	}
	if err := runPersistHelperProcess(timeout, s.persistExecutable, args); err != nil {
		return wrapPersistenceOperationError(args[0], err)
	}
	return nil
}

func wrapPersistenceOperationError(op string, err error) error {
	wrapped := fmt.Errorf("persist %s: %w", op, err)
	if op == "append" || op == "replace" {
		return persistenceWriteError{err: wrapped}
	}
	return wrapped
}

// ensureInternalFlashTarget creates daily-only target directories below the
// dedicated internal-flash root. Every path component is opened relative to a
// directory descriptor with O_NOFOLLOW; external/removable targets are never
// created automatically.
type internalFlashTargetSetupError struct {
	target string
	err    error
}

func (e internalFlashTargetSetupError) Error() string {
	return e.err.Error()
}

func (e internalFlashTargetSetupError) Unwrap() error { return e.err }

func ensureInternalFlashTarget(target string) error {
	if err := ensureDirectoryTreeNoFollow("/etc/trafficchart-data", target); err != nil {
		return internalFlashTargetSetupError{target: target, err: err}
	}
	return nil
}

func (a *Aggregator) ensureFlashTarget(target string) error {
	if a != nil && a.ensureFlashTargetFn != nil {
		if err := a.ensureFlashTargetFn(target); err != nil {
			return internalFlashTargetSetupError{target: target, err: err}
		}
		return nil
	}
	return ensureInternalFlashTarget(target)
}

func ensureDirectoryTreeNoFollow(root, target string) error {
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
		return fmt.Errorf("target %s is outside internal storage root", target)
	}
	if info, err := os.Lstat(root); os.IsNotExist(err) {
		if err := os.Mkdir(root, 0777); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create internal storage root: %w", err)
		}
	} else if err != nil {
		return err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("internal storage root is not a real directory")
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open internal storage root: %w", err)
	}
	current := os.NewFile(uintptr(fd), root)
	defer func() { _ = current.Close() }()
	rel := strings.TrimPrefix(strings.TrimPrefix(target, root), string(filepath.Separator))
	if rel == "" {
		return nil
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." || part == ".." || !validStorageName(part) {
			return fmt.Errorf("invalid internal storage path component %q", part)
		}
		nextFD, openErr := syscall.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if openErr == syscall.ENOENT {
			if mkErr := syscall.Mkdirat(int(current.Fd()), part, 0777); mkErr != nil && mkErr != syscall.EEXIST {
				return fmt.Errorf("create internal storage directory %s: %w", part, mkErr)
			}
			nextFD, openErr = syscall.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		}
		if openErr != nil {
			return fmt.Errorf("open internal storage directory %s without following links: %w", part, openErr)
		}
		next := os.NewFile(uintptr(nextFD), part)
		info, statErr := next.Stat()
		if statErr != nil || !info.IsDir() {
			_ = next.Close()
			if statErr != nil {
				return statErr
			}
			return fmt.Errorf("internal storage component %s is not a directory", part)
		}
		_ = current.Close()
		current = next
	}
	return current.Sync()
}

func historyArchiveName(tier int) string {
	switch tier {
	case 0:
		return "history-5m.jsonl"
	case 1:
		return "history-1h.jsonl"
	default:
		return "history-1d.jsonl"
	}
}

func (a *Aggregator) InitPersistence() {
	a.initPersistenceAt(time.Now())
}

// InitPersistenceAt preserves the startup uptime sample used by wall_refresh()
// so initial attachment and its immediate flush publish the same wall_ep(t)
// value as the shell implementation.
func (a *Aggregator) InitPersistenceAt(now time.Time, uptimeCS int64) {
	if uptimeCS < 0 {
		a.initPersistenceAtWithHalfCS(now, -1)
		return
	}
	a.initPersistenceAtWithHalfCS(now, uptimeCS*2)
}

func (a *Aggregator) initPersistenceAt(now time.Time) {
	a.initPersistenceAtWithHalfCS(now, -1)
}

// initPersistenceAt keeps startup attachment on the same retry path as later
// persist_tick() retries. attachHistoryTarget classifies mount failures (30s)
// and filesystem/archive failures (300s); startup must not overwrite those
// deadlines with the write-failure delay (60s).
func (a *Aggregator) initPersistenceAtWithHalfCS(now time.Time, uptimeHalfCS int64) {
	if len(a.cfg.PersistTargets) == 0 {
		return
	}
	a.historyStore = newHistoryStore(a.cfg)
	// persist_attach1(i, t) classifies archived rows against wall_ep(t),
	// and only while wall_ok is true. Reuse the exact startup uptime sample
	// that established the cached wall-clock offset; do not infer this state
	// from time.Now(), which can be plausible while the high-water guard is
	// still blocking wall_ok.
	wallEpoch := a.persistenceSavedTimestampHalfCS(now, uptimeHalfCS)
	wallOK := a.historyWall.wallOK
	for _, target := range a.historyStore.targets {
		// The attach path records both state and retry deadline before returning
		// an error. Preserve that classification exactly, just like AWK's
		// persist_attach1() -> persist_fail() sequence.
		if err := a.attachHistoryTargetWithWall(target, now, a.cfg.PersistTimeout, wallOK, wallEpoch); err != nil {
			// trafficchart-agg calls _safe_mkdir_flash() while building
			// PERSIST_TARGETS and emits this diagnostic exactly once at startup.
			// Keep the later persist_tick() retries quiet, as the shell does.
			var setupErr internalFlashTargetSetupError
			if errors.As(err, &setupErr) {
				a.logPersistConfigMessage(fmt.Sprintf("config: cannot create '%s' safely (symlink in the path?) - target not created", setupErr.target))
			}
		}
	}
	a.flushPersistenceAt(now, uptimeHalfCS, true)
}

func (a *Aggregator) attachHistoryTarget(target *historyTargetState, now time.Time) error {
	return a.attachHistoryTargetWithTimeout(target, now, a.cfg.PersistTimeout)
}

func (a *Aggregator) attachHistoryTargetWithTimeout(target *historyTargetState, now time.Time, timeout time.Duration) error {
	return a.attachHistoryTargetWithWall(target, now, timeout, a.historyWall.wallOK, a.persistenceSavedTimestampHalfCS(now, -1))
}

// attachHistoryTargetWithWall mirrors persist_attach1(i, t): future rows are
// only excluded when the cached wall clock is valid, and the comparison uses
// the same wall_ep(t) derived from the caller's poll/startup uptime sample.
func (a *Aggregator) attachHistoryTargetWithWall(target *historyTargetState, now time.Time, timeout time.Duration, wallOK bool, wallEpoch int64) (retErr error) {
	defer func() {
		if retErr != nil {
			if target.state != "wait" {
				// persist_attach1() uses persist_fail(..., "fs", 300) for
				// directory checks and archive reads. The 60-second retry belongs
				// to a failed persist_flush_one(), not to attachment.
				target.state = "err"
				target.nextTry = now.Add(300 * time.Second)
			}
			// persist_count() is lazy in AWK but recomputes every target/tier
			// from runtime history and its saved timestamp set after an attach
			// failure. Do the same here, including tiers not reached by the read.
			a.refreshAllPersistencePending(now)
		}
	}()
	if target.mount != "" && !isExactMount(target.mount) {
		target.state = "wait"
		target.nextTry = now.Add(30 * time.Second)
		return fmt.Errorf("required storage mount %s is not mounted", target.mount)
	}
	// From this point an attachment failure is a filesystem error (the AWK
	// persist_fail(..., "fs", 300) path), even on the first attempt when the
	// state was previously "wait".
	target.state = "err"
	if isInternalFlashTarget(target.config.Dir) {
		if err := a.ensureFlashTarget(target.config.Dir); err != nil {
			return err
		}
	}
	if err := a.historyStore.persistWithTimeout(timeout, "check", target.config.Dir); err != nil {
		return err
	}
	// A removed and later replaced USB/NAS target may contain a different
	// archive. Timestamp markers belong to the previous attachment only.
	for tier := 0; tier < 3; tier++ {
		target.savedTime[tier] = make(map[int64]bool)
		target.rows[tier], target.pending[tier] = 0, 0
		// conflict is a sticky repair request: persist_attach1() deliberately
		// leaves pconflict set across detach/reattach after a failed compact
		// rewrite. Re-reading the archive may no longer reveal the original
		// timestamp conflict (the runtime row may since have been trimmed), but
		// the stale on-disk row still needs to be removed by the pending replace.
		target.bad[tier], target.future[tier] = false, false
		target.futureMax[tier] = 0
	}
	// The shipped persist_attach1() first reads every enabled archive into
	// temporary arrays and only then calls persist_merge() for any tier. Keep
	// that two-phase boundary: if a later archive cannot be read, none of the
	// earlier tiers may leak a partial restore into the live history mirror.
	type stagedTier struct {
		archive historyJSONLRead
		current []json.RawMessage
	}
	var staged [3]stagedTier
	for tier, enabled := range target.config.Tiers {
		if !enabled {
			continue
		}
		archive := filepath.Join(target.config.Dir, historyArchiveName(tier))
		tmp, err := os.CreateTemp(a.cfg.OutputDir, ".persist-read-*.tmp")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		if err := a.historyStore.persistWithTimeout(timeout, "read", archive, tmpPath); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		readResult, err := readHistoryJSONLStatusAtWall(tmpPath, wallOK, wallEpoch)
		_ = os.Remove(tmpPath)
		if err != nil {
			return err
		}
		staged[tier].archive = readResult
	}
	// Read all runtime mirrors only after every external archive has been read,
	// and before modifying any mirror. This also prevents a malformed later
	// runtime file from leaving earlier tiers partially restored.
	for tier, enabled := range target.config.Tiers {
		if !enabled {
			continue
		}
		currentPath := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
		current, err := readHistoryArrayAtWall(currentPath, wallOK, wallEpoch)
		if err != nil {
			return err
		}
		staged[tier].current = current
	}
	// Commit the staged tiers in the same order as the shell implementation.
	for tier, enabled := range target.config.Tiers {
		if !enabled {
			continue
		}
		readResult := staged[tier].archive
		rows := readResult.rows
		target.bad[tier] = readResult.bad
		target.future[tier] = readResult.future
		target.futureMax[tier] = readResult.futureMax
		target.rows[tier] = len(rows)
		currentPath := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
		current := staged[tier].current
		target.conflict[tier] = target.conflict[tier] || historyRowsConflict(current, rows)
		var merged []json.RawMessage
		var mergeErr error
		if tier == 2 {
			var dropped []int64
			var safetyTrimmed bool
			merged, dropped, safetyTrimmed, mergeErr = mergeHistoryDayRowsFromCurrent(currentPath, current, rows, a.cfg.historyKeep(tier), now, wallOK, historyDayMaxBuckets, historyDayMaxBytes)
			if mergeErr != nil {
				return mergeErr
			}
			if len(dropped) > 0 {
				// The archive still physically contains rows excluded by calendar
				// retention or the safety ceiling. Force the next persistence flush
				// to replace it with the exact bounded runtime mirror.
				target.conflict[tier] = true
			}
			if safetyTrimmed {
				log.Printf("trafficchart history: restored daily archive reached safety ceiling; oldest partial-day buckets were dropped (max %d closed records / %d bytes)", historyDayMaxBuckets, historyDayMaxBytes)
			}
		} else {
			merged, mergeErr = mergeHistoryRowsFromCurrent(currentPath, current, rows, a.cfg.historyKeep(tier))
			if mergeErr != nil {
				return mergeErr
			}
		}
		// persist_merge() marks every valid archive timestamp, then hist_trim()
		// deletes markers for rows dropped from the bounded RAM mirror. Keep
		// only target timestamps that survived that exact merge/trim boundary.
		kept := make(map[int64]bool, len(merged))
		for _, row := range merged {
			kept[historyTimestamp(row)] = true
		}
		for _, row := range rows {
			stamp := historyTimestamp(row)
			if kept[stamp] {
				target.savedTime[tier][stamp] = true
			}
			if a.historyWall.initialized {
				a.noteHistoryTimestamp(stamp)
			}
		}
	}
	a.restoreCalibrationFromTargetWithTimeout(target, timeout)
	target.attached = true
	target.state = "ok"
	target.nextTry = time.Time{}
	a.glogMessage("persistent history: target " + target.config.Dir + " is available")
	return nil
}

const calibrationArchiveName = "l2.cal"

func (a *Aggregator) restoreCalibrationFromTargetWithTimeout(target *historyTargetState, timeout time.Duration) {
	if a.linkAccount == nil || !a.linkAccount.auto || a.linkAccount.hasCalibration() {
		return
	}
	tmp, err := os.CreateTemp(a.cfg.OutputDir, ".persist-l2-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(tmpPath)
	defer os.Remove(tmpPath)
	if err := a.historyStore.persistWithTimeout(timeout, "read", filepath.Join(target.config.Dir, calibrationArchiveName), tmpPath); err != nil {
		return
	}
	if !a.linkAccount.loadCalibration(tmpPath) {
		return
	}
	// Persist the adopted values locally right away.
	a.linkAccount.dirty = true
	_ = a.linkAccount.saveCalibration(filepath.Join(a.cfg.OutputDir, calibrationArchiveName))
}

func (a *Aggregator) mirrorCalibrationWithTimeout(target *historyTargetState, wrote int, timeout time.Duration) error {
	if !a.linkAccount.hasCalibration() {
		return nil
	}
	if !(target.config.Tiers[0] || target.config.Tiers[1] || wrote > 0 || a.finalFlush) {
		return nil
	}
	local := filepath.Join(a.cfg.OutputDir, calibrationArchiveName)
	// The shipped persist_flush_one() treats the calibration mirror as part
	// of the target write. If in-memory samples exist but the local archive is
	// missing/unreadable, sh_t("replace", ...) fails and the whole target is
	// detached for the normal 60-second write retry. Do not silently report an
	// attached target as healthy in that case.
	return a.historyStore.persistWithTimeout(timeout, "replace", local, filepath.Join(target.config.Dir, calibrationArchiveName))
}

type historyJSONLRead struct {
	rows      []json.RawMessage
	bad       bool
	future    bool
	futureMax int64
}

func readHistoryJSONLStatus(path string, now time.Time) (historyJSONLRead, error) {
	// Preserve the legacy time-only helper contract for validators/tests. It
	// tracks future rows even with an implausible clock, but retains them until
	// the clock becomes plausible. Production attachment must use the stricter
	// shell semantics in readHistoryJSONLStatusAtWall().
	return readHistoryJSONLStatusWithPolicy(path, true, now.Unix(), now.Unix() >= historyWallPlausibleEpoch)
}

func readHistoryJSONLStatusAtWall(path string, wallOK bool, wallEpoch int64) (historyJSONLRead, error) {
	return readHistoryJSONLStatusWithPolicy(path, wallOK, wallEpoch, wallOK)
}

func readHistoryJSONLStatusWithPolicy(path string, classifyFuture bool, wallEpoch int64, dropFuture bool) (historyJSONLRead, error) {
	var result historyJSONLRead
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		line, readErr := r.ReadBytes('\n')
		// AWK getline removes LF, but preserves a preceding CR. Scanner's
		// ScanLines drops both bytes for CRLF, so use ReadBytes and strip only
		// LF to keep the original byte-level hist_valid() contract. Unlike
		// Scanner this also has no artificial maximum JSONL record size.
		hasLine := len(line) > 0 || readErr == nil
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		if hasLine {
			// getline() in the shipped trafficchart-agg does not trim records:
			// leading/trailing JSON whitespace and blank lines fail hist_valid()
			// and mark the target archive as damaged, requesting a compact rewrite.
			if !validHistoryRowShape(line) {
				result.bad = true
			} else {
				stamp := historyTimestamp(line)
				if classifyFuture && stamp > wallEpoch+5 {
					result.future = true
					if stamp > result.futureMax {
						result.futureMax = stamp
					}
					if dropFuture {
						continue
					}
				}
				result.rows = append(result.rows, append(json.RawMessage(nil), line...))
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return result, readErr
		}
	}
	return result, nil
}

func historyRowsConflict(current, external []json.RawMessage) bool {
	byTime := make(map[int64]json.RawMessage, len(external))
	for _, row := range external {
		byTime[historyTimestamp(row)] = row
	}
	for _, row := range current {
		if previous, ok := byTime[historyTimestamp(row)]; ok && !bytes.Equal(previous, row) {
			return true
		}
	}
	return false
}

func readHistoryArray(path string, now time.Time) ([]json.RawMessage, error) {
	wallOK := now.Unix() >= historyWallPlausibleEpoch
	return readHistoryArrayAtWall(path, wallOK, now.Unix())
}

func readHistoryArrayAtWall(path string, wallOK bool, wallEpoch int64) ([]json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		// hist_load() in the reference daemon reads the runtime mirror one
		// physical line at a time and skips malformed buckets independently.
		// A damaged row must not make a whole persistence target unavailable
		// when valid neighboring rows can still be restored. Keep strict JSON
		// array decoding for the normal path (including compact one-line arrays)
		// and recover from the established line-oriented runtime format here.
		for _, row := range runtimeHistoryRows(data) {
			if !wallOK || historyTimestamp(row) <= wallEpoch+5 {
				raw = append(raw, append(json.RawMessage(nil), row...))
			}
		}
		return raw, nil
	}
	valid := raw[:0]
	for _, row := range raw {
		if !validHistoryRowShape(row) {
			continue
		}
		if wallOK && historyTimestamp(row) > wallEpoch+5 {
			continue
		}
		valid = append(valid, row)
	}
	return valid, nil
}

func historyTimestamp(raw []byte) int64 {
	return historyTimestampFast(raw)
}

func mergeHistoryRows(path string, external []json.RawMessage, keep int, now time.Time) error {
	current, err := readHistoryArray(path, now)
	if err != nil {
		return err
	}
	_, err = mergeHistoryRowsFromCurrent(path, current, external, keep)
	return err
}

// mergeHistoryDayRowsFromCurrent unions an external daily archive with the
// already staged runtime mirror, then applies the same local-calendar retention
// and independent count/byte safety ceilings as a normal daily append. Partial
// buckets remain separate so the Year chart keeps their actual timestamps.
// Dropped timestamps are returned so the caller can force a compact archive
// replacement instead of leaving expired rows on persistent storage.
func historyPersistenceCompactLimit(tier, configuredKeep int) int {
	keep := configuredKeep
	if tier == 2 {
		keep = historyDayMaxBuckets
	}
	if keep < 1 {
		keep = 1
	}
	return 2*keep + 16
}

func mergeHistoryDayRowsFromCurrent(path string, current, external []json.RawMessage, keepDays int, now time.Time, wallOK bool, maxBuckets, maxBytes int) (merged []json.RawMessage, dropped []int64, safetyTrimmed bool, err error) {
	byTime := make(map[int64]json.RawMessage, len(current)+len(external))
	for _, row := range external {
		byTime[historyTimestamp(row)] = row
	}
	// The runtime mirror wins timestamp conflicts, matching the generic merge.
	for _, row := range current {
		byTime[historyTimestamp(row)] = row
	}
	times := make([]int64, 0, len(byTime))
	for stamp := range byTime {
		times = append(times, stamp)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	if keepDays < 1 {
		keepDays = 1
	}
	if maxBuckets < 1 {
		maxBuckets = 1
	}
	if maxBytes < 1 {
		return nil, nil, false, fmt.Errorf("daily history byte ceiling must be positive")
	}
	var cutoff time.Time
	if wallOK {
		cutoff = historyCalendarDayStart(now).AddDate(0, 0, -(keepDays - 1))
	}
	for _, stamp := range times {
		row := byTime[stamp]
		// Match the history loader's future-row policy: while wall_ok is false,
		// the current date cannot safely classify persisted rows as expired.
		if wallOK && historyCalendarDayStart(time.Unix(stamp, 0)).Before(cutoff) {
			dropped = append(dropped, stamp)
			continue
		}
		merged = append(merged, row)
	}
	for len(merged) > maxBuckets || historyRowsEncodedSize(merged) > maxBytes {
		if len(merged) <= 1 {
			return nil, dropped, safetyTrimmed, fmt.Errorf("daily history bucket is larger than the %d-byte safety ceiling", maxBytes)
		}
		dropped = append(dropped, historyTimestamp(merged[0]))
		merged = merged[1:]
		safetyTrimmed = true
	}
	if err := writeHistoryRowsAtomic(path, merged); err != nil {
		return nil, dropped, safetyTrimmed, err
	}
	return merged, dropped, safetyTrimmed, nil
}

// mergeHistoryRowsFromCurrent writes a merge using a runtime snapshot that was
// already read during the attach staging phase. This keeps all external and
// runtime reads ahead of the first mutation of any history tier. It returns
// the rows that survived timestamp union and hist_trim(), allowing persistence
// bookkeeping to mirror the shell's psv deletions for trimmed timestamps.
func mergeHistoryRowsFromCurrent(path string, current, external []json.RawMessage, keep int) ([]json.RawMessage, error) {
	byTime := make(map[int64]json.RawMessage, len(current)+len(external))
	for _, row := range external {
		byTime[historyTimestamp(row)] = row
	}
	// The runtime mirror wins a timestamp conflict; it is the most recent
	// authoritative copy and prevents a stale removable-media duplicate.
	for _, row := range current {
		byTime[historyTimestamp(row)] = row
	}
	times := make([]int64, 0, len(byTime))
	for stamp := range byTime {
		times = append(times, stamp)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	if keep < 1 {
		keep = 1
	}
	if len(times) > keep {
		times = times[len(times)-keep:]
	}
	merged := make([]json.RawMessage, 0, len(times))
	var out strings.Builder
	out.WriteString("[\n")
	for i, stamp := range times {
		row := byTime[stamp]
		merged = append(merged, append(json.RawMessage(nil), row...))
		if i > 0 {
			out.WriteString(",\n")
		}
		out.Write(row)
	}
	out.WriteString("\n]\n")
	if err := atomicWrite(path, []byte(out.String()), 0600); err != nil {
		return nil, err
	}
	return merged, nil
}

func (a *Aggregator) FlushPersistence(now time.Time, force bool) {
	a.flushPersistenceAt(now, -1, force)
}

// FlushPersistenceAt preserves the centisecond API for tests and library
// callers whose persistence tick is a single /proc/uptime sample.
func (a *Aggregator) FlushPersistenceAt(now time.Time, uptimeCS int64, force bool) {
	if uptimeCS < 0 {
		a.flushPersistenceAt(now, -1, force)
		return
	}
	a.flushPersistenceAt(now, uptimeCS*2, force)
}

// FlushPersistenceAtPollMidpoint uses the same midpoint of the poll's two
// uptime samples that trafficchart-agg passes to persist_tick(t).
func (a *Aggregator) FlushPersistenceAtPollMidpoint(now time.Time, uptimeHalfCS int64, force bool) {
	a.flushPersistenceAt(now, uptimeHalfCS, force)
}

func (a *Aggregator) flushPersistenceAt(now time.Time, uptimeHalfCS int64, force bool) {
	s := a.historyStore
	if s == nil || len(s.targets) == 0 {
		return
	}
	persistTimeout := persistenceOperationTimeout(a.cfg.PersistTimeout, a.finalFlush)

	// persist_tick() runs on every aggregator poll.  Its retry deadlines are
	// independent from PERSIST_SEC: mounts are retried after 30 seconds,
	// attachment/filesystem failures after 300 seconds, and write failures
	// after 60 seconds.  PERSIST_SEC controls only the periodic flush of
	// already-attached targets.
	flushDue := force || s.lastRun.IsZero() || now.Sub(s.lastRun) >= a.cfg.PersistSec
	if flushDue {
		s.lastRun = now
	}

	savedAt := a.persistenceSavedTimestampHalfCS(now, uptimeHalfCS)
	for _, target := range s.targets {
		// Do not compact away future-dated rows while the cached wall clock is
		// catching up after boot/NTP. persist_tick() gates this with wall_ok and
		// compares against wall_ep(t), not the possibly stepped realtime clock.
		if target.attached && savedAt > 0 {
			for tier := 0; tier < 3; tier++ {
				if target.future[tier] && target.futureMax[tier] > 0 && savedAt+5 >= target.futureMax[tier] {
					target.attached = false
					target.nextTry = now
					break
				}
			}
		}

		attachedNow := false
		if !target.attached {
			if a.finalFlush {
				// hist_final() makes one last attach attempt for targets that have
				// never attached or are waiting for a mount, regardless of the
				// normal retry deadline. A target with p_why == "fs" is deliberately
				// not reattached during shutdown; preserve that distinction with
				// state=err (both attach and write failures are filesystem errors).
				if target.state == "err" {
					continue
				}
			} else if now.Before(target.nextTry) {
				continue
			}
			if err := a.attachHistoryTargetWithWall(target, now, persistTimeout, a.historyWall.wallOK, savedAt); err != nil {
				// attachHistoryTarget applies the original 30-second mount or
				// 300-second filesystem retry deadline itself.
				continue
			}
			attachedNow = true
		}

		// The shell calls persist_flush_one() immediately after a successful
		// persist_attach1().  Otherwise an attached target is written only at
		// the independent PERSIST_SEC boundary (or on an explicit forced flush).
		if !flushDue && !attachedNow {
			continue
		}
		if target.mount != "" && !isExactMount(target.mount) {
			target.attached = false
			target.state = "wait"
			target.nextTry = now.Add(30 * time.Second)
			a.refreshAllPersistencePending(now)
			continue
		}
		if err := a.flushHistoryTargetWithSavedTimestamp(target, now, persistTimeout, savedAt); err != nil {
			if isPersistenceWriteError(err) {
				a.glogMessage("cannot write history to " + target.config.Dir + " - retrying, the other targets are not affected")
			}
			target.attached = false
			target.state = "err"
			target.nextTry = now.Add(60 * time.Second)
			// A tier failure stops persist_flush_one() immediately, but the
			// shell's persist_count() still walks every enabled tier. Recount all
			// targets so unvisited tiers remain visible as pending.
			a.refreshAllPersistencePending(now)
		}
	}
}

func (a *Aggregator) flushHistoryTarget(target *historyTargetState, now time.Time) error {
	return a.flushHistoryTargetWithTimeout(target, now, a.cfg.PersistTimeout)
}

func (a *Aggregator) flushHistoryTargetWithTimeout(target *historyTargetState, now time.Time, timeout time.Duration) error {
	return a.flushHistoryTargetWithSavedTimestamp(target, now, timeout, a.persistenceSavedTimestampHalfCS(now, -1))
}

func (a *Aggregator) flushHistoryTargetWithSavedTimestamp(target *historyTargetState, now time.Time, timeout time.Duration, savedAt int64) error {
	wrote := 0
	for tier, enabled := range target.config.Tiers {
		if !enabled {
			continue
		}
		path := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
		rows, err := readHistoryArray(path, now)
		if err != nil {
			return err
		}
		var pending []json.RawMessage
		for _, row := range rows {
			stamp := historyTimestamp(row)
			if !target.savedTime[tier][stamp] {
				pending = append(pending, row)
			}
		}
		target.pending[tier] = len(pending)
		// hist_day_keep is a calendar-day count now; for tier 2 it must not be
		// used as a physical JSONL row threshold. Daily files may contain many
		// partial intervals per day, up to the independent runtime safety ceiling.
		compactLimit := historyPersistenceCompactLimit(tier, a.cfg.historyKeep(tier))
		compact := !target.future[tier] && (target.conflict[tier] || target.bad[tier] || target.rows[tier]+len(pending) > compactLimit)
		if len(pending) == 0 && !compact {
			continue
		}
		tmp, err := os.CreateTemp(a.cfg.OutputDir, ".persist-write-*.tmp")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		var content strings.Builder
		toWrite := pending
		if compact {
			toWrite = rows
		}
		for _, row := range toWrite {
			content.Write(row)
			content.WriteByte('\n')
		}
		if _, err := tmp.WriteString(content.String()); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		op := "append"
		if compact {
			op = "replace"
		}
		archive := filepath.Join(target.config.Dir, historyArchiveName(tier))
		err = a.historyStore.persistWithTimeout(timeout, op, tmpPath, archive)
		_ = os.Remove(tmpPath)
		if err != nil {
			return err
		}
		wrote++
		if compact {
			target.savedTime[tier] = make(map[int64]bool)
			target.rows[tier] = 0
			target.conflict[tier], target.bad[tier] = false, false
			target.future[tier], target.futureMax[tier] = false, 0
		}
		for _, row := range toWrite {
			target.savedTime[tier][historyTimestamp(row)] = true
		}
		// rows tracks physical JSONL records on the target, not unique
		// timestamps. Existing archives may legitimately contain duplicate
		// timestamps (for example after a crash/retry); append must therefore
		// add the number of records written instead of replacing this count with
		// the size of the savedTime set. A compact replace resets the physical
		// count to the number of records in its replacement body.
		if compact {
			target.rows[tier] = len(toWrite)
		} else {
			target.rows[tier] += len(toWrite)
		}
		target.pending[tier] = 0
	}
	// A failed calibration write counts as a failed target write (retried
	// with the normal back-off), so "ok" is never reported for a half-saved set.
	if err := a.mirrorCalibrationWithTimeout(target, wrote, timeout); err != nil {
		return err
	}
	target.state = "ok"
	target.saved = savedAt
	return nil
}

// persistenceSavedTimestampHalfCS mirrors `wall_ok ? wall_ep(t) : 0`.
// Production supplies the poll midpoint in half-centisecond units, preserving
// AWK's exact (t0+uptime())/2 value even when it falls on a 5ms boundary.
func (a *Aggregator) persistenceSavedTimestampHalfCS(now time.Time, uptimeHalfCS int64) int64 {
	if !a.historyWall.wallOK {
		return 0
	}
	if uptimeHalfCS >= 0 && a.historyWall.initialized {
		epochNS := uptimeHalfCS*int64(5*time.Millisecond) + a.historyWall.offsetNS
		return historyAWKTimestampNS(epochNS)
	}
	return historyAWKTimestamp(now)
}

// refreshAllPersistencePending mirrors persist_count(): after a persistence
// transition, recount every tier for every target from the bounded runtime
// history and saved timestamp markers. This matters when a multi-tier flush
// stops at its first error because later tiers were not visited by the writer.
func (a *Aggregator) refreshAllPersistencePending(now time.Time) {
	for tier := 0; tier < 3; tier++ {
		a.refreshPersistencePending(tier, now)
	}
}

// ResetPersistenceTracking starts a new in-RAM history generation without
// deleting archives on persistent storage. Old timestamps must not trigger a
// compaction that would replace those archives with the empty runtime mirror.
// forgetTrimmedPersistenceTimestamps mirrors hist_trim(): every timestamp
// removed from a runtime tier is removed from every target's saved marker set,
// even if a duplicate timestamp remains elsewhere in the retained rows.
func (a *Aggregator) forgetTrimmedPersistenceTimestamps(tier int, dropped []int64) {
	if a.historyStore == nil || tier < 0 || tier >= 3 || len(dropped) == 0 {
		return
	}
	for _, target := range a.historyStore.targets {
		for _, stamp := range dropped {
			delete(target.savedTime[tier], stamp)
		}
	}
}

func (a *Aggregator) ResetPersistenceTracking() {
	if a.historyStore == nil {
		return
	}
	for _, target := range a.historyStore.targets {
		for tier := 0; tier < 3; tier++ {
			target.savedTime[tier] = make(map[int64]bool)
			target.rows[tier], target.pending[tier] = 0, 0
			target.conflict[tier], target.bad[tier], target.future[tier] = false, false, false
			target.futureMax[tier] = 0
		}
		target.saved = 0
	}
}

func (a *Aggregator) persistenceStatus() Persist {
	if a.historyStore == nil || len(a.historyStore.targets) == 0 {
		return Persist{State: "off", Sec: int(a.cfg.PersistSec.Seconds()), Targets: []PersistTarget{}}
	}
	out := Persist{State: "wait", Sec: int(a.cfg.PersistSec.Seconds()), Targets: make([]PersistTarget, 0, len(a.historyStore.targets))}
	ok, errors := 0, 0
	for _, t := range a.historyStore.targets {
		pending := 0
		for i, enabled := range t.config.Tiers {
			if enabled {
				pending += t.pending[i]
			}
		}
		tiers := make([]string, 0, 3)
		if t.config.Tiers[0] {
			tiers = append(tiers, "5m")
		}
		if t.config.Tiers[1] {
			tiers = append(tiers, "1h")
		}
		if t.config.Tiers[2] {
			tiers = append(tiers, "1d")
		}
		out.Targets = append(out.Targets, PersistTarget{Dir: t.config.Dir, State: t.state, Saved: uint64(max64(t.saved, 0)), Pending: pending, Tiers: strings.Join(tiers, ",")})
		if t.attached && t.state == "ok" {
			ok++
		} else if t.state == "err" {
			errors++
		}
	}
	switch {
	case ok == len(a.historyStore.targets):
		out.State = "ok"
	case ok > 0:
		out.State = "partial"
	case errors > 0:
		out.State = "err"
	default:
		out.State = "wait"
	}
	return out
}

func requiredMountForTarget(target string) string {
	procMounts, _ := os.ReadFile("/proc/mounts")
	fstabFile := filepath.Join(env("UCI_CONFIG_DIR", "/etc/config"), "fstab")
	fstabTargets := readFstabMountTargets(fstabFile)
	return requiredMountForTargetFrom(target, string(procMounts), readEtcFstabTargets("/etc/fstab"), fstabTargets)
}

// requiredMountForTargetFrom mirrors the legacy mount candidate collection:
// /proc/mounts field 2, UCI fstab option `target`, then /etc/fstab field 2.
// The longest containing mount wins so a nested bind/removable mount protects
// the precise storage target rather than an enclosing filesystem.
func requiredMountForTargetFrom(target, procMounts string, etcFstabTargets, uciFstabTargets []string) string {
	candidates := make(map[string]struct{})
	add := func(candidate string) {
		if validMountCandidate(candidate) {
			candidates[candidate] = struct{}{}
		}
	}
	// Original: awk '{ print $2 }' /proc/mounts (default FS: ASCII blanks only,
	// so a mount point holding NBSP/NEL stays one field and is later rejected
	// by the `^/[A-Za-z0-9._/-]+$` filter instead of being cut into pieces).
	for _, line := range strings.Split(procMounts, "\n") {
		fields := awkFields(line)
		if len(fields) >= 2 {
			add(fields[1])
		}
	}
	for _, candidate := range uciFstabTargets {
		add(candidate)
	}
	for _, candidate := range etcFstabTargets {
		add(candidate)
	}
	best := ""
	for mount := range candidates {
		if (target == mount || strings.HasPrefix(target, strings.TrimRight(mount, "/")+"/")) && len(mount) > len(best) {
			best = mount
		}
	}
	return best
}

// validMountCandidate matches the legacy grep allow-list used after collecting
// mount points: absolute paths containing only ASCII letters, digits, dot,
// underscore, dash and slash. In particular, escaped whitespace from
// /proc/mounts (for example \\040) is not treated as a valid mount candidate.
func validMountCandidate(path string) bool {
	if path == "" || path[0] != '/' {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '/') {
			return false
		}
	}
	return true
}

func readEtcFstabTargets(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var targets []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := awkFields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if validMountCandidate(fields[1]) {
			targets = append(targets, fields[1])
		}
	}
	return targets
}

// readFstabMountTargets reads UCI's source config directly. This replaces the
// previous `uci -q show fstab` subprocess: mount discovery is backend logic and
// belongs in the Go daemon. Every `option target` is considered, matching the
// legacy `uci show` filter (which did not restrict the UCI section type).
func readFstabMountTargets(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var targets []string
	inSection := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		tokens, ok := parseUCIStatement(line)
		if !ok || len(tokens) == 0 {
			continue
		}
		if tokens[0] == "config" {
			inSection = len(tokens) >= 2
			continue
		}
		if !inSection || len(tokens) != 3 || tokens[0] != "option" || tokens[1] != "target" {
			continue
		}
		if validMountCandidate(tokens[2]) {
			targets = append(targets, tokens[2])
		}
	}
	return targets
}

func isExactMount(want string) bool {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	return isExactMountIn(string(b), want)
}

// isExactMountIn compares the mountpoint field literally, like the original
// AWK reader. Do not filepath.Clean here: a configured path must match the
// actual field in /proc/mounts, not a lexically equivalent spelling.
func isExactMountIn(procMounts, want string) bool {
	// Original mount_is_exact(): split(line, fields, /[[:space:]]+/) and
	// fields[2] == path. A leading separator yields an empty first field.
	for _, line := range strings.Split(procMounts, "\n") {
		fields := awkSplitSpaceRegex(line)
		if len(fields) >= 2 && fields[1] == want {
			return true
		}
	}
	return false
}

func max64(v int64, min int64) int64 {
	if v < min {
		return min
	}
	return v
}
