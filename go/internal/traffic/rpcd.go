package traffic

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	rpcHistoryMaxBytes   = 400000
	rpcHistoryMaxRows    = 800
	rpcAggMaxAge         = 10
	rpcResetWaitChecks   = 24
	rpcDomainGroupsPath  = "/tmp/trafficchart-db/groups"
	rpcDomainStatePath   = "/tmp/trafficchart-db/state"
	rpcDomainLockPath    = "/var/run/trafficchart-domains.update.lock"
	rpcUpdaterRuntimeDir = "/var/run/trafficchart"
	rpcUpdaterLogPath    = "/var/run/trafficchart/domains-update.log"
	rpcUpdaterPath       = "/usr/libexec/trafficchart-domains-update"
	rpcInitScriptPath    = "/etc/init.d/trafficchart"
)

// rpcResetWaitIntervalText is kept as a string so the isolated end-to-end
// test binary can shorten wall-clock waits via -ldflags without changing the
// production default or the 24-poll contract.
var rpcResetWaitIntervalText = "1s"

func rpcResetWaitInterval() time.Duration {
	d, err := time.ParseDuration(rpcResetWaitIntervalText)
	if err != nil || d <= 0 {
		return time.Second
	}
	return d
}

var rpcMethods = json.RawMessage(`{"get_stats":{"history":1,"tier":"5m","n":1,"dim":"a","skip":1,"slim":1},"get_domain_status":{},"get_domain_groups":{},"update_domains":{},"restart":{},"reset_history":{}}`)

type rpcHistoryRequest struct {
	History int             `json:"history"`
	Tier    string          `json:"tier"`
	N       json.RawMessage `json:"n"`
	Skip    json.RawMessage `json:"skip"`
	Dim     string          `json:"dim"`
	Slim    int             `json:"slim"`
}

// rpcOutputDir mirrors luci.trafficchart's OUT_DIR="${TC_OUT_DIR:-...}".
// This adapter intentionally does not inherit the daemon's OUT_DIR variable.
func rpcOutputDir() string {
	return shellDefaultEnv(os.Getenv("TC_OUT_DIR"), "/var/run/trafficchart")
}

// RunRPCD implements the rpcd exec-plugin protocol used by LuCI. The LuCI
// JavaScript and ACL contract remain unchanged; only the old shell adapter is
// replaced by this Go entry point.
func RunRPCD(args []string) error {
	if len(args) == 0 {
		return errors.New("rpcd action is required")
	}
	outDir := rpcOutputDir()
	switch args[0] {
	case "list":
		_, err := os.Stdout.Write(append(append([]byte(nil), rpcMethods...), '\n'))
		return err
	case "call":
		if len(args) < 2 {
			return errors.New("rpcd method is required")
		}
		return runRPCDMethod(args[1], outDir, os.Stdin, os.Stdout)
	default:
		return fmt.Errorf("unknown rpcd action %q", args[0])
	}
}

func runRPCDMethod(method, outDir string, input io.Reader, output io.Writer) error {
	switch method {
	case "get_domain_groups":
		return rpcDomainGroups(output, rpcDomainGroupsPath)
	case "get_domain_status":
		// These paths are intentionally fixed in the shipped luci.trafficchart
		// block. Unlike OUT_DIR, neither state nor lock path has an environment
		// override in the original protocol.
		return rpcDomainStatus(output, rpcDomainStatePath, rpcDomainLockPath)
	case "restart":
		return rpcRestart(output)
	case "update_domains":
		return rpcStartDomainUpdate(output)
	case "reset_history":
		return rpcResetHistory(output, outDir)
	case "get_stats":
		raw, err := io.ReadAll(io.LimitReader(input, 1<<20))
		if err != nil {
			return err
		}
		// PARAMS=$(cat) strips trailing newlines. The script enters the history
		// branch whenever the request text merely contains "history" (even as a
		// value, or with history:0) and ignores the request otherwise, valid
		// JSON or not.
		params := strings.TrimRight(string(raw), "\n")
		if strings.Contains(params, `"history"`) {
			return rpcHistory(output, outDir, rpcHistoryRequestFromParams(params))
		}
		return rpcLiveStats(output, outDir)
	default:
		return fmt.Errorf("unknown rpcd method %q", method)
	}
}

func writeRPCJSON(output io.Writer, value any) error {
	enc := json.NewEncoder(output)
	enc.SetEscapeHTML(false)
	return enc.Encode(value)
}

func rpcDomainGroups(output io.Writer, path string) error {
	file, err := os.Open(path)
	if err != nil {
		// The shipped shell tests only `-r` and maps every failed readability
		// check to the same unavailable response. Do not expose Go's particular
		// errno (ENOTDIR, ELOOP, EACCES, ENOENT, ...).
		return writeRPCLiteral(output, `{"groups":[],"available":false}`)
	}
	defer file.Close()
	seen := make(map[string]bool)
	groups := make([]string, 0)
	reader := bufio.NewReader(file)
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			if line[len(line)-1] == '\n' {
				line = line[:len(line)-1]
			}
			// The shipped rpcd shell runs `awk 'NF && /^category-[a-z0-9-]+$/ ...'`.
			// The regex sees the original $0; leading/trailing whitespace (including
			// CR and Unicode whitespace) must not be trimmed into a valid group.
			if rpcDomainGroupRE.MatchString(line) && !seen[line] {
				seen[line] = true
				groups = append(groups, line)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			// BusyBox awk treats a directory as an input-open/read failure, but
			// the original pipeline's final awk still runs and emits an empty
			// groups array. Its diagnostic is stable for the shipped BusyBox
			// version; preserve it on stderr while keeping the pipeline's status.
			if errors.Is(readErr, syscall.EISDIR) {
				_, _ = fmt.Fprintln(os.Stderr, "awk: cmd. line:1: Is a directory")
				break
			}
			_, _ = fmt.Fprintf(os.Stderr, "awk: read error: %v\n", readErr)
			break
		}
	}
	sort.Strings(groups)
	// The original printf emits groups before available. Names are guaranteed
	// by the updater/awk predicate to contain only lowercase ASCII, digits and
	// hyphens, so quoting them does not require JSON escaping.
	var joined strings.Builder
	for i, group := range groups {
		if i > 0 {
			joined.WriteByte(',')
		}
		joined.WriteByte('"')
		joined.WriteString(group)
		joined.WriteByte('"')
	}
	_, err = fmt.Fprintf(output, `{"groups":[%s],"available":true}`+"\n", joined.String())
	return err
}

var rpcDomainGroupRE = regexp.MustCompile(`^category-[a-z0-9-]+$`)

func rpcDomainStatus(output io.Writer, statePath, lockPath string) error {
	state, err := readKeyValueState(statePath)
	if err != nil {
		// The shell uses `[ ! -r "$STATE" ]` and returns this literal for every
		// path that is not readable. Preserve its field order and exact bytes.
		return writeRPCLiteral(output, `{"status":"NOT UPDATED","message":"No update has completed yet.","rules":0,"previous_rules":0,"changed":"no","last_attempt":0,"last_success":0}`)
	}
	// The comparison happens before json_escape() in the shell block. In
	// particular, status=RUNNING\r does not enter the stale-lock branch; the CR
	// is removed only later when the value is rendered into the reply.
	status := state["status"]
	message := state["message"]
	if status == "RUNNING" {
		if lockIsFree(lockPath) {
			status = "FAILED"
			message = "Update was interrupted (service restart or error). Run it again."
		}
	}
	// The shell uses a fixed printf template, not a JSON encoder. That matters
	// for key order, leading zeroes, and values containing control characters:
	// json_escape only doubles backslashes, escapes quotes, and removes CR.
	_, err = fmt.Fprintf(output,
		`{"status":"%s","message":"%s","rules":%s,"previous_rules":%s,"changed":"%s","last_attempt":%s,"last_attempt_text":"%s","last_success":%s,"last_success_text":"%s"}`+"\n",
		shellRPCJSONEscape(status),
		shellRPCJSONEscape(message),
		shellRPCDecimal(state["rules"]),
		shellRPCDecimal(state["previous_rules"]),
		shellRPCJSONEscape(shellSedRemoveCR(state["changed"])),
		shellRPCDecimal(state["last_attempt"]),
		shellRPCJSONEscape(shellSedRemoveCR(state["last_attempt_text"])),
		shellRPCDecimal(state["last_success"]),
		shellRPCJSONEscape(shellSedRemoveCR(state["last_success_text"])),
	)
	return err
}

func readKeyValueState(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	valuesByKey := make(map[string][]string)
	reader := bufio.NewReader(file)
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimSuffix(line, "\n")
			if key, value, ok := strings.Cut(line, "="); ok {
				// `sed -n "s/^KEY=//p"` emits every matching line. Shell command
				// substitution then removes all trailing LF bytes but preserves
				// embedded newlines and CR bytes.
				valuesByKey[key] = append(valuesByKey[key], value)
			}
		}
		if readErr != nil {
			// sed's command substitution still exposes any lines it printed
			// before an I/O error; the shell block does not enable `set -e`.
			break
		}
	}
	values := make(map[string]string, len(valuesByKey))
	for key, parts := range valuesByKey {
		values[key] = strings.TrimRight(strings.Join(parts, "\n"), "\n")
	}
	return values, nil
}

func lockIsFree(path string) bool {
	// `9>>LOCK` opens write-only in append mode and creates with the process
	// umask applied. Match that access mode rather than requiring read access.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return false
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return false
	}
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	return true
}

func shellRPCDecimal(raw string) string {
	if raw == "" {
		return "0"
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return "0"
		}
	}
	return raw
}

func shellRPCJSONEscape(value string) string {
	// Exact operation set/order of luci.trafficchart's sed json_escape(). It
	// deliberately does not escape LF, tabs, or other control bytes.
	return strings.NewReplacer("\\", "\\\\", `"`, `\"`, "\r", "").Replace(value)
}

func shellSedRemoveCR(value string) string {
	return strings.ReplaceAll(value, "\r", "")
}

func rpcLiveStats(output io.Writer, outDir string) error {
	path := filepath.Join(outDir, "classes.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return writeRPCLiteral(output, `{"error": "aggregator not running - /etc/init.d/trafficchart start"}`)
	}
	if len(data) == 0 {
		return writeRPCLiteral(output, `{"error": "aggregator file empty"}`)
	}
	uptime, err := readSystemUptime()
	if err != nil {
		return writeRPCLiteral(output, `{"error": "aggregator data unreadable - /etc/init.d/trafficchart restart"}`)
	}
	// luci.trafficchart reads only the first 4096 bytes and extracts the two
	// freshness fields textually. It does not unmarshal/validate the entire
	// classes.json before returning the original file contents.
	prefix := data
	if len(prefix) > 4096 {
		prefix = prefix[:4096]
	}
	switch rpcLiveSnapshotStatus(prefix, uptime) {
	case "unreadable":
		return writeRPCLiteral(output, `{"error": "aggregator data unreadable - /etc/init.d/trafficchart restart"}`)
	case "stale":
		return writeRPCLiteral(output, `{"error": "aggregator data stale - /etc/init.d/trafficchart restart"}`)
	}
	// `cat "$AGG_FILE"`: the file is passed through byte for byte. The daemon
	// already ends classes.json with a newline.
	_, err = output.Write(data)
	return err
}

// rpcLiveSnapshotStatus reproduces the parameter-expansion and case logic in
// luci.trafficchart for fp_t/fp_iv. In particular it searches exact compact
// markers (`"up":` and `"interval":`), strips through the first comma, and
// truncates at the last dot rather than parsing JSON numbers.
func rpcLiveSnapshotStatus(prefix []byte, uptime int64) string {
	aggJSON := string(prefix)
	fpT := shellStripThroughFirst(aggJSON, `"up":`)
	fpT = shellBeforeFirstComma(fpT)
	fpT = shellBeforeLastDot(fpT)

	fpIV := shellStripThroughFirst(aggJSON, `"load":{`)
	fpIV = shellStripThroughFirst(fpIV, `"interval":`)
	fpIV = shellBeforeFirstComma(fpIV)
	interval := int64(0)
	if n, ok := parseASCIIDecimalInt(fpIV); ok {
		interval = n
	}
	limit := int64(2)*interval + 5
	if limit < rpcAggMaxAge {
		limit = rpcAggMaxAge
	}
	fpUp := strconv.FormatInt(uptime, 10)
	if _, ok := parseASCIIDecimalInt(fpT); !ok {
		return "unreadable"
	}
	if _, ok := parseASCIIDecimalInt(fpUp); !ok {
		return "unreadable"
	}
	timestamp, _ := strconv.ParseInt(fpT, 10, 64)
	if uptime >= timestamp && uptime-timestamp <= limit {
		return "fresh"
	}
	return "stale"
}

func shellStripThroughFirst(value, marker string) string {
	if index := strings.Index(value, marker); index >= 0 {
		return value[index+len(marker):]
	}
	return value
}

func shellBeforeFirstComma(value string) string {
	if index := strings.IndexByte(value, ','); index >= 0 {
		return value[:index]
	}
	return value
}

func shellBeforeLastDot(value string) string {
	if index := strings.LastIndexByte(value, '.'); index >= 0 {
		return value[:index]
	}
	return value
}

func shellCommandSubstitution(data []byte) string {
	// POSIX command substitution removes trailing LF bytes, but retains spaces,
	// tabs and CR. strings.TrimSpace is too broad for pid/ack/request tokens.
	return strings.TrimRight(string(data), "\n")
}

func parseASCIIDecimalInt(value string) (int64, bool) {
	if value == "" {
		return 0, false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return n, err == nil
}

func readSystemUptime() (int64, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	return parseSystemUptime(data)
}

func parseSystemUptime(data []byte) (int64, error) {
	fields := shellFields(string(data))
	if len(fields) == 0 {
		return 0, errors.New("empty /proc/uptime")
	}
	// luci.trafficchart does `read fp_up _` followed by `${fp_up%.*}` and
	// an ASCII-digit case check. Do not ParseFloat here: exponent notation,
	// an empty integral part and non-ASCII whitespace have different shell
	// outcomes, and a CR following the fractional part is removed with it.
	seconds := fields[0]
	if dot := strings.LastIndexByte(seconds, '.'); dot >= 0 {
		seconds = seconds[:dot]
	}
	if seconds == "" {
		return 0, errors.New("invalid /proc/uptime")
	}
	for i := 0; i < len(seconds); i++ {
		if seconds[i] < '0' || seconds[i] > '9' {
			return 0, errors.New("invalid /proc/uptime")
		}
	}
	value, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil || value < 0 {
		return 0, errors.New("invalid /proc/uptime")
	}
	return value, nil
}

func rpcHistory(output io.Writer, outDir string, request rpcHistoryRequest) error {
	tier := request.Tier
	fileName := "history.json"
	switch tier {
	case "1h":
		fileName = "history_1h.json"
	case "1d":
		fileName = "history_1d.json"
	default:
		tier = "5m"
	}
	path := filepath.Join(outDir, fileName)
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		// A missing archive is a legitimate empty-history state. Any other read
		// failure (permissions, I/O error, wrong file type, etc.) is not: turning
		// it into an empty success makes LuCI erase the distinction between
		// "no history" and "history could not be read".
		return fmt.Errorf("read history archive %s: %w", path, err)
	}
	if tier == "1d" {
		// The open daily bucket is refreshed atomically by the aggregator every
		// few minutes. Include it after the last closed bucket so the Year view
		// can display today's corrected identities without waiting for midnight.
		currentPath := historyCurrentSnapshotPath(outDir, 2)
		current, readErr := os.ReadFile(currentPath)
		if readErr != nil && !os.IsNotExist(readErr) {
			// The open daily bucket is part of the Year view's data contract. Do
			// not silently serve only the closed archive when the snapshot exists
			// but cannot be read; the caller can then mark the tier stale and retry.
			return fmt.Errorf("read current daily history snapshot %s: %w", currentPath, readErr)
		}
		if readErr == nil {
			current = bytes.TrimSpace(current)
			if len(current) > 0 && current[0] == '{' && json.Valid(current) &&
				historyTimestamp(current) > latestHistoryTimestamp(data) {
				if len(data) > 0 && data[len(data)-1] != '\n' {
					data = append(data, '\n')
				}
				data = append(data, current...)
				data = append(data, '\n')
			}
		}
	}
	if len(data) == 0 {
		return writeRPCJSON(output, map[string]any{"buckets": []any{}})
	}

	n := sanitizeHistoryCount(rawJSONScalar(request.N))
	skip := sanitizeHistorySkip(rawJSONScalar(request.Skip))
	// The shell runs `tail -n (skip+n+2) | awk '/^\\{/'`. The two extra
	// lines account for the JSON array envelope and the one bucket before the
	// selected page. The AWK program then counts only lines whose first byte is
	// `{`; leading whitespace and non-object lines are not buckets.
	lineLimit := skip + n + 2
	lines := splitHistoryFileLines(data)
	if lineLimit > 0 && len(lines) > lineLimit {
		lines = lines[len(lines)-lineLimit:]
	}
	rows := make([]json.RawMessage, 0, len(lines))
	for _, line := range lines {
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		if line[len(line)-1] == ',' {
			line = line[:len(line)-1]
		}
		rows = append(rows, json.RawMessage(append([]byte(nil), line...)))
	}

	count := len(rows)
	start := count - skip - n + 1
	if start < 1 {
		start = 1
	}
	end := count - skip
	if end > count {
		end = count
	}
	if end < 1 {
		end = 0
	}

	maxPayload := rpcHistoryMaxBytes - len(fmt.Sprintf(`{"tier":"%s","nextSkip":999999999,"buckets":[]}`, tier))
	if maxPayload < 0 {
		maxPayload = 0
	}
	total := 0
	for i := end; i >= start; i-- {
		total += len(rows[i-1]) + 1
		if total > maxPayload {
			start = i + 1
			break
		}
	}

	nextSkip := skip
	if end >= 1 {
		if start <= end {
			nextSkip = count - start + 1
		} else {
			nextSkip = count - end + 1
		}
	}
	var result bytes.Buffer
	fmt.Fprintf(&result, `{"tier":"%s","nextSkip":%d,"buckets":[`, tier, nextSkip)
	first := true
	for i := start; i <= end; i++ {
		row, err := transformHistoryRow(rows[i-1], request.Dim, request.Slim == 1)
		if err != nil {
			continue
		}
		if !first {
			result.WriteByte(',')
		}
		first = false
		result.Write(row)
	}
	result.WriteString("]}\n")
	_, err = output.Write(result.Bytes())
	return err
}

func latestHistoryTimestamp(data []byte) int64 {
	lines := splitHistoryFileLines(data)
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		if line[len(line)-1] == ',' {
			line = line[:len(line)-1]
		}
		return historyTimestamp(line)
	}
	return 0
}

func splitHistoryFileLines(data []byte) [][]byte {
	if len(data) == 0 {
		return nil
	}
	lines := bytes.Split(data, []byte{'\n'})
	// `tail` does not count a phantom empty line after the final LF.
	if data[len(data)-1] == '\n' {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func rawJSONScalar(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return value
	}
	return strings.TrimSpace(string(raw))
}

func sanitizeHistoryCount(raw string) int {
	if !isASCIIDigits(raw) {
		return rpcHistoryMaxRows
	}
	raw = stripASCIIZeroPrefix(raw)
	if raw == "" || raw == "0" || len(raw) > 3 {
		return rpcHistoryMaxRows
	}
	n, _ := strconv.Atoi(raw)
	if n > rpcHistoryMaxRows {
		return rpcHistoryMaxRows
	}
	return n
}

func sanitizeHistorySkip(raw string) int {
	if raw == "" {
		return 0
	}
	if !isASCIIDigits(raw) {
		return 0
	}
	raw = stripASCIIZeroPrefix(raw)
	if raw == "" {
		return 0
	}
	if len(raw) > 9 {
		return 999999999
	}
	n, _ := strconv.Atoi(raw)
	if n > 999999999 {
		return 999999999
	}
	return n
}

func isASCIIDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func stripASCIIZeroPrefix(value string) string {
	for len(value) > 0 && value[0] == '0' {
		value = value[1:]
	}
	return value
}

var rpcHistoryRelatedRE = regexp.MustCompile(`,\[\["[^"]*",(0|[1-9][0-9]*),(0|[1-9][0-9]*)(,"[^"]*")?\](,\["[^"]*",(0|[1-9][0-9]*),(0|[1-9][0-9]*)(,"[^"]*")?\])*\]`)

func transformHistoryRow(row json.RawMessage, dim string, slim bool) (json.RawMessage, error) {
	// The shipped luci.trafficchart AWK does not decode/re-encode buckets. It
	// locates the three dimension objects textually, splices the selected
	// substring with substr(), then removes related arrays with one gsub().
	// Keeping this byte-oriented is important: map-based JSON marshaling changes
	// object-key order and can rewrite numeric/string spellings.
	out := append([]byte(nil), row...)
	if dim == "a" || dim == "d" || dim == "h" {
		pa := bytes.Index(out, []byte(`,"a":{`))
		pd := bytes.Index(out, []byte(`,"d":{`))
		ph := bytes.Index(out, []byte(`,"h":{`))
		ps := bytes.Index(out, []byte(`,"sh":`))
		if pa >= 0 && pd > pa && ph > pd && ps > ph {
			start, end := pa, pd
			switch dim {
			case "d":
				start, end = pd, ph
			case "h":
				start, end = ph, ps
			}
			spliced := make([]byte, 0, len(out)-(end-start))
			spliced = append(spliced, out[:pa]...)
			spliced = append(spliced, out[start:end]...)
			spliced = append(spliced, out[ps:]...)
			out = spliced
		}
	}
	if slim {
		out = rpcHistoryRelatedRE.ReplaceAll(out, nil)
	}
	return json.RawMessage(out), nil
}

func ensureRPCPrivateDir(path string) error {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
	} else if err != nil {
		return err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return nil
}

func chmodRPCPrivateDir(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return syscall.Fchmod(fd, 0700)
}

// rpcRestart preserves the shell RPC's detached init-script invocation. The
// original does not wait for the service transition and always replies with
// the same success object; failures from the background init script are
// intentionally hidden from the already-returned ubus call.
func rpcRestart(output io.Writer) error {
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err == nil {
		_ = startRPCDetachedProcess(rpcInitScriptPath, []string{"restart"}, devNull, devNull)
		_ = devNull.Close()
	} else {
		// The shell's `>/dev/null 2>&1 &` reports a redirection failure
		// before launching the asynchronous command, but still returns the
		// successful RPC response from the parent shell.
		fmt.Fprintf(os.Stderr, "/usr/libexec/rpcd/luci.trafficchart: line 97: can't create %s: %s\n", os.DevNull, shellRPCOpenError(err))
	}
	return writeRPCLiteral(output, `{"result": "restarting"}`)
}

// rpcStartDomainUpdate mirrors the original update_domains shell block:
// umask 077, safe single-component mkdir (never follow a final symlink),
// chmod 700, then start the updater detached with both output streams
// redirected to the fixed, truncating log path. As in the shell, errors from
// child launch or redirection do not change the immediate RPC success response.
func rpcStartDomainUpdate(output io.Writer) error {
	oldMask := syscall.Umask(0o077)
	prepareErr := ensureRPCPrivateDir(rpcUpdaterRuntimeDir)
	if prepareErr == nil {
		prepareErr = chmodRPCPrivateDir(rpcUpdaterRuntimeDir)
	}
	if prepareErr != nil {
		_ = syscall.Umask(oldMask)
		return writeRPCCommandError(output, "cannot prepare updater runtime directory")
	}

	logFile, logErr := os.OpenFile(rpcUpdaterLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o666)
	if logErr == nil {
		// trafficchart-domains-update is installed as a symlink to trafficchartd;
		// the binary dispatches this argv[0] alias to the Go one-shot updater.
		// A shell reports an asynchronous exec failure into the redirected log,
		// while keeping the immediate RPC response successful.
		if startErr := startRPCDetachedProcess(rpcUpdaterPath, nil, logFile, logFile); startErr != nil {
			fmt.Fprintf(logFile, "/usr/libexec/rpcd/luci.trafficchart: line 110: %s: %s\n", rpcUpdaterPath, shellRPCExecError(startErr))
		}
		_ = logFile.Close()
	} else {
		// The shell reports a failed asynchronous redirection on the RPC
		// child's stderr, but still returns the success JSON from the parent.
		fmt.Fprintf(os.Stderr, "/usr/libexec/rpcd/luci.trafficchart: line 110: can't create %s: %s\n", rpcUpdaterLogPath, shellRPCOpenError(logErr))
	}
	_ = syscall.Umask(oldMask)
	return writeRPCLiteral(output, `{"result": "domain update started"}`)
}

func shellRPCOpenError(err error) string {
	switch {
	case errors.Is(err, syscall.EISDIR):
		return "Is a directory"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "Permission denied"
	case errors.Is(err, syscall.EROFS):
		return "Read-only file system"
	case errors.Is(err, syscall.ENOSPC):
		return "No space left on device"
	case errors.Is(err, syscall.ENOENT):
		return "No such file or directory"
	case errors.Is(err, syscall.ENOTDIR):
		return "Not a directory"
	case errors.Is(err, syscall.ELOOP):
		return "Too many levels of symbolic links"
	default:
		return err.Error()
	}
}

func shellRPCExecError(err error) string {
	switch {
	case errors.Is(err, syscall.ENOENT):
		return "not found"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "Permission denied"
	case errors.Is(err, syscall.ENOEXEC):
		return "Exec format error"
	case errors.Is(err, syscall.ELOOP):
		return "Too many levels of symbolic links"
	case errors.Is(err, syscall.ENOTDIR):
		return "Not a directory"
	case errors.Is(err, syscall.ETXTBSY):
		return "Text file busy"
	case errors.Is(err, syscall.E2BIG):
		return "Argument list too long"
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE):
		return "Too many open files"
	case errors.Is(err, syscall.ENOMEM):
		return "Cannot allocate memory"
	default:
		return err.Error()
	}
}

func startRPCDetachedProcess(path string, args []string, stdout, stderr *os.File) error {
	// This is the shell's asynchronous `&` form, not a new session: preserve
	// the caller's process group and session while returning without waiting.
	cmd := exec.Command(path, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	// Release errors do not undo a successful exec and have no corresponding
	// failure result in the shell's asynchronous command form.
	_ = cmd.Process.Release()
	return nil
}

func writeRPCCommandError(output io.Writer, message string) error {
	if err := writeRPCJSON(output, map[string]any{"error": message}); err != nil {
		return err
	}
	return rpcExitStatusError{status: 1}
}

func rpcResetHistory(output io.Writer, outDir string) error {
	pidData, err := os.ReadFile(filepath.Join(outDir, "agg.pid"))
	if err != nil {
		return writeRPCResetError(output, "aggregator is not running")
	}
	pidText := shellCommandSubstitution(pidData)
	pid64, ok := parseASCIIDecimalInt(pidText)
	if !ok || pid64 <= 0 || uint64(pid64) > uint64(^uint(0)>>1) {
		return writeRPCResetError(output, "aggregator is not running")
	}
	pid := int(pid64)
	// The shell uses the original text again in /proc/$AGG_PID after kill -0.
	// Linux procfs does not treat /proc/000123 as an alias for /proc/123, so a
	// non-canonical decimal PID must not be normalized before that lookup.
	if strconv.Itoa(pid) != pidText || !isAggregatorProcess(pid) {
		return writeRPCResetError(output, "aggregator is not running")
	}
	if err := ensureRPCPrivateDir(outDir); err != nil {
		return writeRPCResetError(output, "cannot create runtime directory")
	}
	if err := chmodRPCPrivateDir(outDir); err != nil {
		return writeRPCResetError(output, "cannot set runtime directory permissions")
	}
	// The original preserves the exact decimal text read from agg.pid in the
	// request token (including leading zeroes); it uses the parsed PID only for
	// kill -0 and /proc validation.
	requestID := fmt.Sprintf("%s.%d.%d", pidText, os.Getpid(), time.Now().Unix())
	tmp, err := os.CreateTemp(outDir, "reset.req.*")
	if err != nil {
		return writeRPCResetError(output, "cannot prepare reset request")
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return writeRPCResetError(output, "cannot prepare reset request")
	}
	if _, err := fmt.Fprintln(tmp, requestID); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return writeRPCResetError(output, "cannot write reset request")
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return writeRPCResetError(output, "cannot write reset request")
	}
	requestPath := filepath.Join(outDir, "reset.req")
	if _, err := os.Lstat(requestPath); err == nil || !os.IsNotExist(err) {
		_ = os.Remove(tmpName)
		return writeRPCResetError(output, "another reset request is already pending")
	}
	if err := os.Link(tmpName, requestPath); err != nil {
		_ = os.Remove(tmpName)
		return writeRPCResetError(output, "another reset request is already pending")
	}
	_ = os.Remove(tmpName)

	ackPath := filepath.Join(outDir, "reset.ack")
	for waited := 0; waited < rpcResetWaitChecks; waited++ {
		if ack, err := os.ReadFile(ackPath); err == nil && shellCommandSubstitution(ack) == requestID {
			return writeRPCJSON(output, map[string]any{"result": "reset complete"})
		}
		// Shell checks immediately, sleeps, increments, and repeats exactly 24
		// times. There is no 25th ACK read after the final sleep.
		time.Sleep(rpcResetWaitInterval())
	}
	if queued, err := os.ReadFile(requestPath); err == nil && shellCommandSubstitution(queued) == requestID {
		_ = os.Remove(requestPath)
	}
	return writeRPCResetError(output, "reset request was written, but the aggregator did not confirm it within 24 seconds")
}

type rpcExitStatusError struct{ status int }

func (e rpcExitStatusError) Error() string {
	return fmt.Sprintf("rpcd command exit status %d", e.status)
}
func (e rpcExitStatusError) ExitStatus() int { return e.status }

// writeRPCResetError mirrors the shell handler's JSON stdout plus `exit 1`.
// main recognizes rpcExitStatusError and exits silently, without adding a log
// line to stderr or changing the JSON payload.
func writeRPCResetError(output io.Writer, message string) error {
	if err := writeRPCJSON(output, map[string]any{"error": message}); err != nil {
		return err
	}
	return rpcExitStatusError{status: 1}
}

func isAggregatorProcess(pid int) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	cmdline, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	return isRPCDAggregatorCommandLine(cmdline)
}

func isRPCDAggregatorCommandLine(cmdline []byte) bool {
	if len(cmdline) == 0 {
		return false
	}
	// Preserve the legacy script's grep identity during upgrades. The native
	// Go daemon is also accepted, but helper modes (apps/capture/rdns/...) are
	// not aggregators even though they share the trafficchartd executable.
	if bytes.Contains(cmdline, []byte("trafficchart-agg")) {
		return true
	}
	argv := strings.Split(string(cmdline), "\x00")
	if filepath.Base(argv[0]) != "trafficchartd" {
		return false
	}
	for _, arg := range argv[1:] {
		if arg != "" && !strings.HasPrefix(arg, "-") {
			return false
		}
	}
	return true
}

// writeRPCLiteral writes a reply exactly as the shell script's echo does.
func writeRPCLiteral(output io.Writer, text string) error {
	_, err := io.WriteString(output, text+"\n")
	return err
}

// rpcHistoryRequestFromParams reads the request like luci.trafficchart does on
// a device: jshn's json_load/json_get_var for the top-level keys tier, n, skip,
// dim and slim.
func rpcHistoryRequestFromParams(params string) rpcHistoryRequest {
	values := jshnTopLevel(params)
	request := rpcHistoryRequest{History: 1, Tier: values["tier"], Dim: values["dim"]}
	scalar := func(key string) json.RawMessage {
		value, ok := values[key]
		if !ok {
			return nil
		}
		encoded, _ := json.Marshal(value)
		return encoded
	}
	request.N = scalar("n")
	request.Skip = scalar("skip")
	if values["slim"] == "1" {
		request.Slim = 1
	}
	return request
}

// jshnTopLevel mirrors what jshn (json-c, non-strict) hands to json_get_var for
// the top-level keys of a request: the first JSON value is parsed and anything
// after it is ignored; a syntax error or a non-object yields no variables;
// leading zeros are accepted; integers saturate at int64; other numbers are
// printed as %f; true/false become 1/0, null becomes empty, and arrays and
// objects become placeholder text that is never a valid number or keyword.
// Duplicate keys: the last one wins. Not covered: json-c's comment, single
// quote and unquoted-key extensions (LuCI sends JSON.stringify output).
func jshnTopLevel(text string) map[string]string {
	p := &jshnParser{s: text}
	p.skipSpace()
	if p.i >= len(p.s) || p.s[p.i] != '{' {
		return map[string]string{}
	}
	out := map[string]string{}
	if !p.object(out) {
		return map[string]string{}
	}
	return out
}

type jshnParser struct {
	s string
	i int
}

func (p *jshnParser) skipSpace() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == '\n' || p.s[p.i] == '\r') {
		p.i++
	}
}

// object parses {...}; when out is non-nil the converted values are stored.
func (p *jshnParser) object(out map[string]string) bool {
	p.i++ // {
	for {
		p.skipSpace()
		if p.i >= len(p.s) {
			return false
		}
		if p.s[p.i] == '}' {
			p.i++
			return true
		}
		if p.s[p.i] != '"' {
			return false
		}
		key, ok := p.str()
		if !ok {
			return false
		}
		p.skipSpace()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return false
		}
		p.i++
		value, ok := p.value()
		if !ok {
			return false
		}
		if out != nil {
			out[key] = value
		}
		p.skipSpace()
		if p.i >= len(p.s) {
			return false
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] != '}' {
			return false
		}
	}
}

func (p *jshnParser) array() bool {
	p.i++ // [
	for {
		p.skipSpace()
		if p.i >= len(p.s) {
			return false
		}
		if p.s[p.i] == ']' {
			p.i++
			return true
		}
		if _, ok := p.value(); !ok {
			return false
		}
		p.skipSpace()
		if p.i >= len(p.s) {
			return false
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] != ']' {
			return false
		}
	}
}

func (p *jshnParser) value() (string, bool) {
	p.skipSpace()
	if p.i >= len(p.s) {
		return "", false
	}
	switch c := p.s[p.i]; {
	case c == '{':
		return "J_T1", p.object(nil)
	case c == '[':
		return "J_A1", p.array()
	case c == '"':
		return p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case strings.HasPrefix(p.s[p.i:], "true"):
		p.i += 4
		return "1", true
	case strings.HasPrefix(p.s[p.i:], "false"):
		p.i += 5
		return "0", true
	case strings.HasPrefix(p.s[p.i:], "null"):
		p.i += 4
		return "", true
	}
	return "", false
}

func (p *jshnParser) number() (string, bool) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	digits := p.i
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	if p.i == digits {
		return "", false
	}
	intEnd := p.i
	double := false
	if p.i < len(p.s) && p.s[p.i] == '.' {
		double = true
		p.i++
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		double = true
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		expDigits := p.i
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
		if p.i == expDigits {
			return "", false
		}
	}
	if double {
		f, err := strconv.ParseFloat(p.s[start:p.i], 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return "", false
		}
		return fmt.Sprintf("%f", f), true
	}
	negative := p.s[start] == '-'
	var magnitude uint64
	trimmed := strings.TrimLeft(p.s[digits:intEnd], "0")
	if trimmed == "" {
		magnitude = 0
	} else if m, perr := strconv.ParseUint(trimmed, 10, 64); perr == nil {
		magnitude = m
	} else {
		magnitude = math.MaxUint64
	}
	switch {
	case negative && magnitude > uint64(math.MaxInt64)+1:
		return strconv.FormatInt(math.MinInt64, 10), true
	case negative:
		return strconv.FormatInt(-int64(magnitude), 10), true
	case magnitude > math.MaxInt64:
		return strconv.FormatInt(math.MaxInt64, 10), true
	}
	return strconv.FormatInt(int64(magnitude), 10), true
}

func (p *jshnParser) str() (string, bool) {
	p.i++ // opening quote
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), true
		case c == '\\':
			p.i++
			if p.i >= len(p.s) {
				return "", false
			}
			esc := p.s[p.i]
			p.i++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return "", false
				}
				if r >= 0xD800 && r < 0xDC00 && strings.HasPrefix(p.s[p.i:], "\\u") {
					save := p.i
					p.i += 2
					if low, ok := p.hex4(); ok && low >= 0xDC00 && low < 0xE000 {
						r = 0x10000 + (r-0xD800)<<10 + (low - 0xDC00)
					} else {
						p.i = save
					}
				}
				b.WriteRune(rune(r))
			default:
				return "", false
			}
		default:
			b.WriteByte(c)
			p.i++
		}
	}
	return "", false
}

func (p *jshnParser) hex4() (int, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	n, err := strconv.ParseUint(p.s[p.i:p.i+4], 16, 32)
	if err != nil {
		return 0, false
	}
	p.i += 4
	return int(n), true
}
