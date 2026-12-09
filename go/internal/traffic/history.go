package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const historyWallPlausibleEpoch int64 = 1700000000

type historyWallClock struct {
	initialized     bool
	refreshAtHalfCS int64
	offsetNS        int64
	tzOffset        int
	wallOK          bool
}

const historyDaySnapshotInterval = 5 * time.Minute

func historyCurrentSnapshotPath(outDir string, tier int) string {
	if tier != 2 || outDir == "" {
		return ""
	}
	return filepath.Join(outDir, "history_1d.current.json")
}

func historyFileName(tier int) string {
	switch tier {
	case 1:
		return "history_1h.json"
	case 2:
		return "history_1d.json"
	default:
		return "history.json"
	}
}

const (
	historyDayMaxBuckets = 9999
	historyDayMaxBytes   = 32 << 20 // bound the RAM-backed runtime mirror independently of calendar retention
)

func (c Config) historyKeep(tier int) int {
	switch tier {
	case 1:
		if c.HistoryHourKeep > 0 {
			return c.HistoryHourKeep
		}
		return 744
	case 2:
		if c.HistoryDayKeep > 0 {
			return c.HistoryDayKeep // calendar days; partial buckets on one day do not consume separate days
		}
		return 400
	default:
		if c.HistoryKeep > 0 {
			return c.HistoryKeep
		}
		return 288
	}
}

type historyRowHeader struct {
	T   int64           `json:"t"`
	DT  int             `json:"dt"`
	In  uint64          `json:"in"`
	Out uint64          `json:"out"`
	A   json.RawMessage `json:"a"`
	D   json.RawMessage `json:"d"`
	H   json.RawMessage `json:"h"`
	SH  json.RawMessage `json:"sh"`
}

func validHistoryRow(raw []byte, now time.Time) bool {
	if !validHistoryRowShape(raw) {
		return false
	}
	// Before NTP has established a plausible wall clock, archived rows cannot
	// be classified as future. Keep them; the persistence reader tracks the
	// high timestamp and re-reads the target once wall time catches up.
	if now.Unix() < 1700000000 {
		return true
	}
	return historyTimestampFast(raw) <= now.Unix()+5
}

func validHistoryRowShape(raw []byte) bool {
	if !historyRowCompactBytesValid(raw) {
		return false
	}
	if valid, fallback := validHistoryRowShapeFast(raw); !fallback {
		return valid
	}
	// Duplicate JSON object keys and pathological maps preserve the standard
	// library decoder's last-key-wins/size semantics through the compatibility
	// path. Rows emitted by TrafficChart take the allocation-light path above.
	return validHistoryRowShapeLegacy(raw)
}

func validHistoryRowShapeLegacy(raw []byte) bool {
	// The shipped AWK hist_valid() is intentionally stricter than a general
	// JSON decoder: it accepts the exact compact field order emitted by the
	// aggregator and rejects whitespace outside string values. Preserve that
	// archive contract instead of silently accepting hand-edited JSON variants.
	if bytesContainForbiddenHistoryChars(raw) || !historyJSONIsCompact(raw) {
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 8 {
		return false
	}
	if !historyJSONObjectKeysMatch(raw, []string{"t", "dt", "in", "out", "a", "d", "h", "sh"}) {
		return false
	}
	// encoding/json accepts null into numeric Go fields without an error. The
	// persisted format requires actual unsigned integer tokens, not nulls,
	// strings, floats or booleans.
	if !validJSONUint(fields["t"]) || !validJSONUint(fields["dt"]) ||
		!validJSONUint(fields["in"]) || !validJSONUint(fields["out"]) {
		return false
	}
	var row historyRowHeader
	if err := json.Unmarshal(raw, &row); err != nil || row.T < 1700000000 || row.DT < 1 {
		return false
	}
	if !validHistoryCountMap(row.A, false) || !validHistoryCountMap(row.D, true) || !validHistoryCountMap(row.H, false) {
		return false
	}
	var shFields map[string]json.RawMessage
	if err := json.Unmarshal(row.SH, &shFields); err != nil || len(shFields) != 2 ||
		!historyJSONObjectKeysMatch(row.SH, []string{"rx", "tx"}) {
		return false
	}
	for _, key := range []string{"rx", "tx"} {
		var values []json.RawMessage
		if err := json.Unmarshal(shFields[key], &values); err != nil || len(values) != 3 {
			return false
		}
		for _, value := range values {
			if !validJSONUint(value) {
				return false
			}
		}
	}
	return true
}

// historyJSONIsCompact mirrors hist_valid()/hist_map_valid(): JSON whitespace
// is never emitted outside quoted strings. A literal space inside a device or
// host label remains legal, while pretty-printed or padded records are rejected.
func historyJSONIsCompact(raw []byte) bool {
	inString := false
	for _, b := range raw {
		if b == '"' {
			inString = !inString
			continue
		}
		if !inString && (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
			return false
		}
	}
	return !inString
}

// historyJSONObjectKeysMatch checks object member order without normalizing
// the input. encoding/json maps discard order, but the AWK history validator
// checks the serialized field sequence literally.
func historyJSONObjectKeysMatch(raw []byte, want []string) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	for _, expected := range want {
		if !dec.More() {
			return false
		}
		keyToken, err := dec.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok || key != expected {
			return false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return false
		}
	}
	if dec.More() {
		return false
	}
	if token, err = dec.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	var trailing json.RawMessage
	return dec.Decode(&trailing) == io.EOF
}

func validJSONUint(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return false
	}
	var value uint64
	return json.Unmarshal(raw, &value) == nil
}

func validJSONString(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '"' {
		return false
	}
	var value string
	return json.Unmarshal(raw, &value) == nil
}

func bytesContainForbiddenHistoryChars(raw []byte) bool {
	for _, b := range raw {
		if b == '\\' || b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// validHistoryCountMap validates the compact history map format while
// preserving optional tooltip relations from old archives. Application/host
// rows are [in,out,(related)], device rows are [in,out,(label),(related)].
func validHistoryCountMap(raw json.RawMessage, deviceLabels bool) bool {
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil && string(raw) != "{}" {
		return false
	}
	for key, value := range entries {
		// hist_map_valid() uses /"[^\"]+":/, so an empty map key is not
		// part of the persisted wire format even though it is legal JSON.
		if key == "" {
			return false
		}
		var tuple []json.RawMessage
		if err := json.Unmarshal(value, &tuple); err != nil || len(tuple) < 2 || len(tuple) > 4 {
			return false
		}
		if !validJSONUint(tuple[0]) || !validJSONUint(tuple[1]) {
			return false
		}
		idx := 2
		if deviceLabels {
			if len(tuple) == 4 {
				if !validJSONString(tuple[2]) {
					return false
				}
				idx = 3
			} else if len(tuple) == 3 && validJSONString(tuple[2]) {
				idx = 3
			}
		} else if len(tuple) > 3 {
			// Application and host rows have only [in,out,(relations)];
			// unlike device rows they never carry a display-name element.
			return false
		}
		if idx < len(tuple) && !validHistoryRelated(tuple[idx]) {
			return false
		}
	}
	return true
}

func validHistoryRelated(raw json.RawMessage) bool {
	var related [][]json.RawMessage
	if err := json.Unmarshal(raw, &related); err != nil || len(related) == 0 {
		// rel_strip() only strips one-or-more related rows. An empty [] remains
		// in the compact map and is rejected by hist_map_valid().
		return false
	}
	for _, entry := range related {
		if len(entry) < 3 || len(entry) > 4 {
			return false
		}
		if !validJSONString(entry[0]) || !validJSONUint(entry[1]) || !validJSONUint(entry[2]) {
			return false
		}
		if len(entry) == 4 && !validJSONString(entry[3]) {
			return false
		}
	}
	return true
}

// appendHistoryArrayWithTrim appends a bucket to the bounded runtime mirror
// and reports the timestamps of rows removed from the head. The shell's
// hist_trim() also removes each dropped timestamp from every target's psv set;
// callers must apply the same bookkeeping change after the atomic write.
// historyCalendarDayStart returns midnight at the beginning of t's local calendar day.
// Local time is intentional: history bucket boundaries and the Year UI both use
// the router's configured timezone, including DST transitions.
func historyCalendarDayStart(t time.Time) time.Time {
	return historyCalendarDayStartAt(t, time.Local)
}

func historyCalendarDayStartAt(t time.Time, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.Local
	}
	local := t.In(loc)
	year, month, day := local.Date()
	return time.Date(year, month, day, 0, 0, 0, 0, loc)
}

func historyRowsForAppend(path string, now time.Time) ([]json.RawMessage, error) {
	var rows []json.RawMessage
	data, err := os.ReadFile(path)
	if err == nil {
		var old []json.RawMessage
		if json.Unmarshal(data, &old) == nil {
			for _, row := range old {
				if validHistoryRow(row, now) {
					rows = append(rows, row)
				}
			}
		} else {
			// Match hist_load(): recover valid physical rows around a damaged line.
			for _, row := range runtimeHistoryRows(data) {
				if validHistoryRow(row, now) {
					rows = append(rows, row)
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read history %s: %w", path, err)
	}
	return rows, nil
}

func historyRowsEncodedSize(rows []json.RawMessage) int {
	// Exact size of the compact line-oriented array emitted below: "[\n" +
	// rows separated by ",\n" + "\n]\n".
	size := 5
	for i, row := range rows {
		size += len(row)
		if i > 0 {
			size += 2
		}
	}
	return size
}

func writeHistoryRowsAtomic(path string, rows []json.RawMessage) error {
	var out bytes.Buffer
	out.WriteString("[\n")
	for i, row := range rows {
		if i > 0 {
			out.WriteString(",\n")
		}
		out.Write(row)
	}
	out.WriteString("\n]\n")
	if err := atomicWrite(path, out.Bytes(), 0600); err != nil {
		return fmt.Errorf("write history %s: %w", filepath.Base(path), err)
	}
	return nil
}

// appendHistoryDayArrayWithRetention keeps every partial-day interval needed
// to draw Year history at its real timestamp. Retention is based on local
// calendar dates, not record count. A separate count and byte ceiling bounds
// the runtime mirror on small routers; reaching either ceiling can shorten
// the retained calendar span and is reported to the caller.
func appendHistoryDayArrayWithRetention(path string, bucket HistoryBucket, keepDays int) (dropped []int64, safetyTrimmed bool, err error) {
	return appendHistoryDayArrayWithRetentionLimits(path, bucket, keepDays, historyDayMaxBuckets, historyDayMaxBytes)
}

func appendHistoryDayArrayWithRetentionLimits(path string, bucket HistoryBucket, keepDays, maxBuckets, maxBytes int) (dropped []int64, safetyTrimmed bool, err error) {
	if keepDays < 1 {
		keepDays = 1
	}
	if maxBuckets < 1 {
		maxBuckets = 1
	}
	if maxBytes < 1 {
		return nil, false, fmt.Errorf("daily history byte ceiling must be positive")
	}
	now := time.Unix(bucket.T, 0)
	rows, err := historyRowsForAppend(path, now)
	if err != nil {
		return nil, false, err
	}
	cutoff := historyCalendarDayStart(now).AddDate(0, 0, -(keepDays - 1))
	kept := rows[:0]
	for _, row := range rows {
		rowTime := time.Unix(historyTimestamp(row), 0)
		if historyCalendarDayStart(rowTime).Before(cutoff) {
			dropped = append(dropped, historyTimestamp(row))
			continue
		}
		kept = append(kept, row)
	}
	rows = kept
	encoded, err := json.Marshal(bucket)
	if err != nil {
		return nil, false, err
	}
	rows = append(rows, encoded)
	sort.SliceStable(rows, func(i, j int) bool {
		return historyTimestamp(rows[i]) < historyTimestamp(rows[j])
	})
	for len(rows) > maxBuckets || historyRowsEncodedSize(rows) > maxBytes {
		if len(rows) <= 1 {
			return dropped, safetyTrimmed, fmt.Errorf("daily history bucket is larger than the %d-byte safety ceiling", maxBytes)
		}
		dropped = append(dropped, historyTimestamp(rows[0]))
		rows = rows[1:]
		safetyTrimmed = true
	}
	if err := writeHistoryRowsAtomic(path, rows); err != nil {
		return dropped, safetyTrimmed, err
	}
	return dropped, safetyTrimmed, nil
}

func appendHistoryArrayWithTrim(path string, bucket HistoryBucket, keep int) ([]int64, error) {
	if keep < 1 {
		keep = 1
	}
	now := time.Unix(bucket.T, 0)
	var rows []json.RawMessage
	if data, err := os.ReadFile(path); err == nil {
		var old []json.RawMessage
		if json.Unmarshal(data, &old) == nil {
			for _, row := range old {
				if validHistoryRow(row, now) {
					rows = append(rows, append(json.RawMessage(nil), row...))
				}
			}
		} else {
			// hist_load() in the shipped AWK reference validates each physical
			// row independently. A single damaged line must not make otherwise
			// recoverable history disappear when the next bucket is closed.
			// Keep the normal JSON-array path above (including compact one-line
			// arrays), and use the same line-oriented recovery path as startup
			// only when the enclosing array is damaged.
			for _, row := range runtimeHistoryRows(data) {
				if validHistoryRow(row, now) {
					rows = append(rows, append(json.RawMessage(nil), row...))
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read history %s: %w", path, err)
	}
	encoded, err := json.Marshal(bucket)
	if err != nil {
		return nil, err
	}
	rows = append(rows, encoded)
	var dropped []int64
	if len(rows) > keep {
		cut := len(rows) - keep
		dropped = make([]int64, 0, cut)
		for _, row := range rows[:cut] {
			dropped = append(dropped, historyTimestamp(row))
		}
		rows = rows[cut:]
	}
	var out bytes.Buffer
	out.WriteString("[\n")
	for i, row := range rows {
		if i > 0 {
			out.WriteString(",\n")
		}
		out.Write(row)
	}
	out.WriteString("\n]\n")
	if err := atomicWrite(path, out.Bytes(), 0600); err != nil {
		return nil, fmt.Errorf("write history %s: %w", filepath.Base(path), err)
	}
	return dropped, nil
}

func (a *Aggregator) ensureHistoryFiles() error {
	for tier := 0; tier < 3; tier++ {
		path := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
		if _, err := os.Lstat(path); err == nil {
			info, statErr := os.Lstat(path)
			if statErr != nil {
				return statErr
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("history path %s is not a regular file", path)
			}
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := atomicWrite(path, []byte("[]\n"), 0600); err != nil {
			return err
		}
	}
	return nil
}

func (a *Aggregator) resetHistoryFiles() error {
	var first error
	for tier := 0; tier < 3; tier++ {
		path := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
		if err := atomicWrite(path, []byte("[]\n"), 0600); err != nil && first == nil {
			first = err
		}
	}
	if path := historyCurrentSnapshotPath(a.cfg.OutputDir, 2); path != "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && first == nil {
			first = err
		}
	}
	a.historyDaySnapshotAt = time.Time{}
	return first
}

func (h *historyAccumulator) addDevice(mac, name, ip string, inB, outB, inP, outP uint64) {
	if h == nil || inB+outB+inP+outP == 0 {
		return
	}
	row := h.devices[mac]
	if row == nil {
		rowName, rowIP := name, ip
		if mac == "(other)" {
			rowName, rowIP = "(other)", ""
		}
		row = &DeviceRow{Name: rowName, IP: rowIP, Top: []any{}}
		h.devices[mac] = row
	}
	row.Warn = row.Warn || hasWarningMarker(name)
	row.InBytes += inB
	row.OutBytes += outB
	row.InPackets += inP
	row.OutPackets += outP
}

func (h *historyAccumulator) addTotals(app, deviceKey, deviceName, deviceIP, remote string, inB, outB, inP, outP uint64, includeDevice bool) {
	if h == nil || inB+outB+inP+outP == 0 {
		return
	}
	counts := ensureCounts(h.apps, app)
	counts.Warn = counts.Warn || hasWarningMarker(app)
	counts.InBytes += inB
	counts.OutBytes += outB
	counts.InPackets += inP
	counts.OutPackets += outP
	if includeDevice {
		h.addDevice(deviceKey, deviceName, deviceIP, inB, outB, inP, outP)
		if hasWarningMarker(app) {
			h.devices[deviceKey].Warn = true
		}
	}
	host := h.hosts[remote]
	if host == nil {
		host = &HostRow{Name: remote, IP: remote, Top: []any{}}
		h.hosts[remote] = host
	}
	host.Warn = host.Warn || hasWarningMarker(remote) || hasWarningMarker(app)
	host.InBytes += inB
	host.OutBytes += outB
	host.InPackets += inP
	host.OutPackets += outP
	h.in += inB
	h.out += outB
}

func (h *historyAccumulator) bucket(now time.Time, detail bool, hostOrder ...[]string) HistoryBucket {
	var hosts []string
	if len(hostOrder) > 0 {
		hosts = hostOrder[0]
	}
	return h.bucketOrdered(now, detail, awkKeyOrders{hosts: hosts})
}

// bucketOrdered closes a bucket using the BusyBox-awk for-in snapshots of
// aseen/dseen/hseen for equal-score tie-breaks in hist_topk().
const historyDailyMaxKeys = 1024

// boundedDailyHistoryKey preserves each actual Year-history identity while
// preventing a single pathological day from creating an unbounded JSON bucket.
// This daily budget is deliberately separate from APP_MAX/device/HOST_MAX,
// which continue to bound live and shorter-range accounting.
func boundedDailyHistoryKey[T any](items map[string]T, key string) string {
	if key == "" {
		key = "unknown"
	}
	if _, exists := items[key]; exists {
		return key
	}
	if key == "(other)" || len(items) >= historyDailyMaxKeys {
		return "(other)"
	}
	return key
}

const (
	// The public compactHistory* helpers keep their legacy defaults for
	// parity callers. Short-range persisted buckets use tier-specific buffers.
	// A daily bucket is different: it is the source material for a year-wide
	// ranking, so it must serialize every identity retained by the bounded
	// daily accumulator. Reapplying a 64/32 Top-K here irreversibly moves
	// long-tail traffic into (other) before the year-wide ranking can see it.
	historyAppTopK       = 12
	historyDeviceTopK    = 8
	historyHostTopK      = 12
	history5mAppTopK     = 24
	history5mDeviceTopK  = 16
	history5mHostTopK    = 24
	history1hAppTopK     = 32
	history1hDeviceTopK  = 24
	history1hHostTopK    = 32
	historyDayAppTopK    = historyDailyMaxKeys
	historyDayDeviceTopK = historyDailyMaxKeys
	historyDayHostTopK   = historyDailyMaxKeys
)

func (h *historyAccumulator) bucketOrdered(now time.Time, detail bool, orders awkKeyOrders) HistoryBucket {
	return h.bucketOrderedForTier(now, detail, orders, 0)
}

// bucketOrderedForTier writes tier-specific candidates. The UI later ranks
// all candidates across the selected range and displays 10/12/16/24 series
// for 24h/7d/30d/365d respectively. Daily buckets are not Top-K truncated:
// they serialize every key held by the separately bounded daily accumulator
// (up to historyDailyMaxKeys named identities per dimension). This preserves
// the identities needed for the year-wide ranking. Daily keys remain
// independent of live APP_MAX/device/HOST_MAX accounting.
func (h *historyAccumulator) bucketOrderedForTier(now time.Time, detail bool, orders awkKeyOrders, tier int) HistoryBucket {
	dt := int(roundAWKCount(now.Sub(h.started).Seconds()))
	if dt < 1 {
		dt = 1
	}
	appKeep, deviceKeep, hostKeep := history5mAppTopK, history5mDeviceTopK, history5mHostTopK
	switch tier {
	case 1: // history_1h.json, used by Week and Month views
		appKeep, deviceKeep, hostKeep = history1hAppTopK, history1hDeviceTopK, history1hHostTopK
	case 2: // history_1d.json, used by the Year view
		appKeep, deviceKeep, hostKeep = historyDayAppTopK, historyDayDeviceTopK, historyDayHostTopK
	}
	return HistoryBucket{T: historyAWKTimestamp(now), DT: dt, In: h.in, Out: h.out,
		A: compactHistoryAppsWithKeep(h, detail, appKeep, orders.apps),
		D: compactHistoryDevicesWithKeep(h, detail, deviceKeep, orders.devices),
		H: compactHistoryHostsWithKeep(h, detail, hostKeep, orders.hosts), SH: h.shaper}
}

const historyRelatedLimit = 5
const historyMatrixTableLimit = 1000
const historyDeviceAppTableLimit = 500

func historyRelationLimit(tableIndex int) int {
	if tableIndex == 1 { // legacy PAIR_MAX: device × application
		return historyDeviceAppTableLimit
	}
	return historyMatrixTableLimit // legacy MX_MAX: application × destination / destination × device
}

func historySafeText(s string) string {
	// Fast path: nothing to replace and no invalid UTF-8 (which the rune loop
	// below would rewrite to U+FFFD), so the input is already the result.
	clean := true
	for _, r := range s {
		if r == '\\' || r == '"' || r < 0x20 || r == 0x7f || r == utf8.RuneError {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r == '\\' || r == '"' || r < 0x20 || r == 0x7f {
			b.WriteByte('_')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (h *historyAccumulator) addHistoryRelations(app, deviceKey, deviceName, host string, inB, outB uint64, now time.Time) {
	if h == nil || inB+outB == 0 {
		return
	}
	add := func(table map[string]map[string]*historyRelated, tableIndex int, owner, key, name, label string) {
		limit := h.relationLimit(tableIndex)
		items := table[owner]
		var item *historyRelated
		if items != nil {
			item = items[key]
		}
		if item == nil && float64(h.relationSize[tableIndex]) >= limit {
			h.pruneRelations(table, tableIndex, now)
			items = table[owner]
			if items != nil {
				item = items[key]
			}
			if item == nil && float64(h.relationSize[tableIndex]) >= limit {
				return
			}
		}
		if items == nil {
			items = make(map[string]*historyRelated)
			table[owner] = items
		}
		if item == nil {
			item = &historyRelated{Slot: h.allocateRelationSlot(tableIndex)}
			items[key] = item
			h.relationSize[tableIndex]++
		}
		item.InBytes += inB
		item.OutBytes += outB
		item.Name = historySafeText(name)
		item.Warn = hasWarningMarker(name)
		if label != "" {
			item.Label = historySafeText(label)
		}
		item.LastSeen = now
		item.LastSeenPoll = h.currentPoll
	}
	add(h.appDest, 0, app, historyKey(host), host, "")
	add(h.deviceApps, 1, deviceKey, historyKey(app), app, "")
	add(h.hostDevices, 2, historyKey(host), historyKey(deviceKey), deviceKey, deviceName)
}

func pruneHistoryRelations(table map[string]map[string]*historyRelated, size *int, now time.Time, limit float64, idleLong, idleShort time.Duration) {
	pruneHistoryRelationsAtPoll(table, size, now, limit, 0, 0, 0, idleLong, idleShort)
}

func pruneHistoryRelationsAtPoll(table map[string]map[string]*historyRelated, size *int, now time.Time, limit float64, currentPoll, idleLongPolls, idleShortPolls uint64, idleLong, idleShort time.Duration) {
	pruneHistoryRelationsAtPollWithFree(table, size, now, limit, currentPoll, idleLongPolls, idleShortPolls, idleLong, idleShort, nil)
}

func pruneHistoryRelationsAtPollWithFree(table map[string]map[string]*historyRelated, size *int, now time.Time, limit float64, currentPoll, idleLongPolls, idleShortPolls uint64, idleLong, idleShort time.Duration, onFree func(*historyRelated)) int {
	// AWK tests the integer freed count against a floating five-percent limit.
	// For positive integer limits this is the ceiling of limit/20.
	targetFree := int(math.Ceil(limit / 20))
	if targetFree <= 0 {
		return 0
	}
	type candidate struct {
		owner, key string
		item       *historyRelated
	}
	ordered := make([]candidate, 0, *size)
	for owner, items := range table {
		for key, item := range items {
			if item != nil {
				ordered = append(ordered, candidate{owner: owner, key: key, item: item})
			}
		}
	}
	// mx_gc()/pair_gc() scan numeric slots from 1 through the highest slot.
	// The lexical fallback is only for test/legacy objects constructed without
	// an allocated slot; production relations always have a positive Slot.
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.item.Slot != b.item.Slot {
			if a.item.Slot == 0 {
				return false
			}
			if b.item.Slot == 0 {
				return true
			}
			return a.item.Slot < b.item.Slot
		}
		if a.owner != b.owner {
			return a.owner < b.owner
		}
		return a.key < b.key
	})
	freed := 0
	for _, band := range []struct {
		polls uint64
		age   time.Duration
	}{{idleLongPolls, idleLong}, {idleShortPolls, idleShort}} {
		for _, entry := range ordered {
			item := entry.item
			if item == nil || table[entry.owner] == nil || table[entry.owner][entry.key] != item {
				continue
			}
			isIdle := false
			if currentPoll > 0 && item.LastSeenPoll > 0 && band.polls > 0 {
				isIdle = currentPoll >= item.LastSeenPoll && currentPoll-item.LastSeenPoll >= band.polls
			} else {
				isIdle = !item.LastSeen.IsZero() && now.Sub(item.LastSeen) >= band.age
			}
			if !isIdle {
				continue
			}
			delete(table[entry.owner], entry.key)
			if len(table[entry.owner]) == 0 {
				delete(table, entry.owner)
			}
			*size--
			freed++
			if onFree != nil {
				onFree(item)
			}
		}
		if freed >= targetFree {
			return freed
		}
	}
	return freed
}

type historyCountEntry struct {
	key   string
	name  string
	in    float64
	out   float64
	total float64
	warn  bool
}

// sortedHistoryEntries mirrors hist_topk(): up to eight warned rows are kept
// first, followed by the K largest remaining rows. Selection and the (other)
// fold use the unrounded AWK values; only the final JSON fields are rounded.
func sortedHistoryEntries(m map[string]*Counts, keep int, keyOrder ...[]string) ([]historyCountEntry, float64, float64) {
	orderRank := make(map[string]int)
	if len(keyOrder) > 0 {
		for i, key := range keyOrder[0] {
			orderRank[key] = i
		}
	}
	entries := make([]historyCountEntry, 0, len(m))
	var restIn, restOut float64
	for key, value := range m {
		if value == nil {
			continue
		}
		in := exactCount(value.InBytes, value.proxyRemainders.inBytes)
		out := exactCount(value.OutBytes, value.proxyRemainders.outBytes)
		// hist_topk() explicitly excludes an existing "(other)" candidate
		// from selection, then includes it in the final remainder fold. Keep
		// it in the accumulator so a newly constructed row cannot overwrite it.
		if key == "(other)" {
			restIn += in
			restOut += out
			continue
		}
		if in+out <= 0 {
			continue
		}
		entries = append(entries, historyCountEntry{
			key: historyKey(key), name: key, in: in, out: out,
			total: in + out, warn: value.Warn || hasWarningMarker(key),
		})
	}
	byVolume := func(items []historyCountEntry) {
		sort.Slice(items, func(i, j int) bool {
			if items[i].total == items[j].total {
				if len(orderRank) > 0 {
					ri, iok := orderRank[items[i].name]
					rj, jok := orderRank[items[j].name]
					if iok != jok {
						return iok
					}
					if iok && ri != rj {
						return ri < rj
					}
				}
				return items[i].key < items[j].key
			}
			return items[i].total > items[j].total
		})
	}
	if keep < 1 {
		keep = 1
	}
	warned := make([]historyCountEntry, 0, len(entries))
	regular := make([]historyCountEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.warn {
			warned = append(warned, entry)
		} else {
			regular = append(regular, entry)
		}
	}
	byVolume(warned)
	byVolume(regular)
	selected := make([]historyCountEntry, 0, keep+8)
	selectedWarn := len(warned)
	if selectedWarn > 8 {
		selectedWarn = 8
	}
	selected = append(selected, warned[:selectedWarn]...)
	// hist_topk() performs a second K-pick over every still-unused entry,
	// including warned entries beyond the first eight. They compete by raw
	// volume with ordinary entries rather than being unconditionally folded.
	remaining := make([]historyCountEntry, 0, len(entries)-selectedWarn)
	remaining = append(remaining, warned[selectedWarn:]...)
	remaining = append(remaining, regular...)
	byVolume(remaining)
	selectedTop := len(remaining)
	if selectedTop > keep {
		selectedTop = keep
	}
	selected = append(selected, remaining[:selectedTop]...)
	for _, entry := range remaining[selectedTop:] {
		restIn += entry.in
		restOut += entry.out
	}
	return selected, restIn, restOut
}

func historyRelatedRows(items map[string]*historyRelated, withLabel bool) []any {
	if len(items) == 0 {
		return nil
	}
	type relation struct {
		name  string
		in    float64
		out   float64
		label string
		score float64
		slot  int
		key   string
	}
	rows := make([]relation, 0, len(items))
	for key, item := range items {
		if item == nil || exactCount(item.InBytes, item.InRemainder)+exactCount(item.OutBytes, item.OutRemainder) <= 0 {
			continue
		}
		name := item.Name
		if name == "" {
			name = key
		}
		total := exactCount(item.InBytes, item.InRemainder) + exactCount(item.OutBytes, item.OutRemainder)
		score := total
		// rel_add() boosts warning-marked candidates by exactly 1e15; it is
		// not an unconditional warned-first ordering.
		if hasWarningMarker(name) {
			score += 1e15
		}
		rows = append(rows, relation{
			name:  historySafeText(name),
			in:    exactCount(item.InBytes, item.InRemainder),
			out:   exactCount(item.OutBytes, item.OutRemainder),
			label: historySafeText(item.Label), score: score, slot: item.Slot, key: key,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].score == rows[j].score {
			if rows[i].slot > 0 && rows[j].slot > 0 && rows[i].slot != rows[j].slot {
				return rows[i].slot < rows[j].slot
			}
			return rows[i].key < rows[j].key
		}
		return rows[i].score > rows[j].score
	})
	if len(rows) > historyRelatedLimit {
		rows = rows[:historyRelatedLimit]
	}
	out := make([]any, 0, len(rows))
	for _, row := range rows {
		// The AWK rel_json() formatter keeps relation values as doubles until
		// printf("%.0f") writes the JSON. Do not leak the rounded backing
		// counter here: the signed remainder is part of the observable value.
		entry := []any{row.name, roundAWKCount(row.in), roundAWKCount(row.out)}
		if withLabel && row.label != "" {
			entry = append(entry, row.label)
		}
		out = append(out, entry)
	}
	return out
}

func liveTooltipRows(items map[string]*historyRelated, withLabel bool) []any {
	if len(items) == 0 {
		return []any{}
	}
	type entry struct {
		key, name string
		in, out   float64
		total     float64
		slot      int
	}
	rows := make([]entry, 0, len(items))
	for key, item := range items {
		if item == nil || exactCount(item.InBytes, item.InRemainder)+exactCount(item.OutBytes, item.OutRemainder) <= 0 {
			continue
		}
		name := item.Name
		if withLabel && item.Label != "" {
			name = item.Label
		}
		if name == "" {
			name = key
		}
		rows = append(rows, entry{
			key: key, name: historySafeText(name),
			in:    exactCount(item.InBytes, item.InRemainder),
			out:   exactCount(item.OutBytes, item.OutRemainder),
			total: exactCount(item.InBytes, item.InRemainder) + exactCount(item.OutBytes, item.OutRemainder),
			slot:  item.Slot,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].total == rows[j].total {
			if rows[i].slot > 0 && rows[j].slot > 0 && rows[i].slot != rows[j].slot {
				return rows[i].slot < rows[j].slot
			}
			return rows[i].key < rows[j].key
		}
		return rows[i].total > rows[j].total
	})
	if len(rows) > 10 {
		rows = rows[:10]
	}
	out := make([]any, 0, len(rows))
	for _, row := range rows {
		// top_json() also uses AWK printf("%.0f") at the JSON boundary.
		// Only the lab=1 form (host -> devices) carries the trailing
		// `0, key` pair; application and device tooltips are [name,in,out].
		if withLabel {
			out = append(out, []any{row.name, roundAWKCount(row.in), roundAWKCount(row.out), 0, row.key})
		} else {
			out = append(out, []any{row.name, roundAWKCount(row.in), roundAWKCount(row.out)})
		}
	}
	return out
}

const liveTooltipOwnerLimit = 30

// topTooltipOwners mirrors the legacy emit() selection: application and
// destination tooltip lists are only emitted for their 30 largest owners. This
// keeps classes.json bounded on routers with many short-lived hosts while the
// underlying counters and relation tables remain complete.
func topTooltipOwners[T any](owners map[string]T, volume func(T) float64, limit int, keyOrder ...[]string) map[string]bool {
	type candidate struct {
		key   string
		bytes float64
	}
	items := make([]candidate, 0, len(owners))
	for key, owner := range owners {
		items = append(items, candidate{key: key, bytes: volume(owner)})
	}
	orderRank := make(map[string]int)
	if len(keyOrder) > 0 {
		for i, key := range keyOrder[0] {
			orderRank[key] = i
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].bytes == items[j].bytes {
			if len(orderRank) > 0 {
				ri, iok := orderRank[items[i].key]
				rj, jok := orderRank[items[j].key]
				if iok != jok {
					return iok
				}
				if iok && ri != rj {
					return ri < rj
				}
			}
			return items[i].key < items[j].key
		}
		return items[i].bytes > items[j].bytes
	})
	if len(items) > limit {
		items = items[:limit]
	}
	selected := make(map[string]bool, len(items))
	for _, item := range items {
		selected[item.key] = true
	}
	return selected
}

func (a *Aggregator) liveTooltipRefreshPeriod() uint64 {
	if a.cfg.TooltipEvery > 0 {
		return uint64(math.Ceil(a.cfg.TooltipEvery))
	}
	if a.liveRelations == nil {
		return 1
	}
	matrixEntries := a.liveRelations.mxNextSlot
	pairEntries := a.liveRelations.pairNextSlot
	// Match the legacy emit() adaptive cadence for TOOLTIP_EVERY<=0.
	if matrixEntries > 6000 || pairEntries > 3000 {
		return 10
	}
	if matrixEntries > 2000 || pairEntries > 1000 {
		return 5
	}
	return 1
}

func (a *Aggregator) refreshLiveTooltipRowsIfDue() {
	if !a.cfg.Tooltips {
		a.applyLiveTooltipRows()
		a.tooltipInitialized = true
		a.tooltipLastPoll = a.pollSequence
		return
	}
	period := a.liveTooltipRefreshPeriod()
	if period == 0 {
		period = 1
	}
	if a.tooltipInitialized && a.pollSequence-a.tooltipLastPoll < period {
		return
	}
	a.applyLiveTooltipRows()
	a.tooltipLastPoll = a.pollSequence
	a.tooltipInitialized = true
}

func (a *Aggregator) applyLiveTooltipRows() {
	if a.liveRelations == nil || !a.cfg.Tooltips {
		for _, row := range a.apps {
			row.Top = nil
		}
		for _, row := range a.devices {
			row.Top = []any{}
		}
		for _, row := range a.hosts {
			row.Top = nil
		}
		return
	}
	keepApps := topTooltipOwners(a.apps, func(row *Counts) float64 {
		if row == nil {
			return 0
		}
		return exactCount(row.InBytes, row.proxyRemainders.inBytes) + exactCount(row.OutBytes, row.proxyRemainders.outBytes)
	}, liveTooltipOwnerLimit, a.awkOrders().apps)
	hostOrder := a.hostAWKOrder.Keys()
	keepHosts := topTooltipOwners(a.hosts, func(row *HostRow) float64 {
		if row == nil {
			return 0
		}
		return exactCount(row.InBytes, row.proxyRemainders.inBytes) + exactCount(row.OutBytes, row.proxyRemainders.outBytes)
	}, liveTooltipOwnerLimit, hostOrder)
	for key, row := range a.apps {
		if keepApps[key] {
			row.Top = liveTooltipRows(a.liveRelations.appDest[key], false)
		} else {
			row.Top = nil
		}
	}
	for key, row := range a.devices {
		row.Top = liveTooltipRows(a.liveRelations.deviceApps[key], false)
	}
	for key, row := range a.hosts {
		if keepHosts[key] {
			row.Top = liveTooltipRows(a.liveRelations.hostDevices[historyKey(row.Name)], true)
		} else {
			row.Top = nil
		}
	}
}

func compactHistoryApps(h *historyAccumulator, detail bool, appOrder ...[]string) map[string][]any {
	return compactHistoryAppsWithKeep(h, detail, historyAppTopK, appOrder...)
}

func compactHistoryAppsWithKeep(h *historyAccumulator, detail bool, keep int, appOrder ...[]string) map[string][]any {
	out := make(map[string][]any)
	entries, restIn, restOut := sortedHistoryEntries(h.apps, keep, appOrder...)
	for _, entry := range entries {
		row := []any{roundAWKCount(entry.in), roundAWKCount(entry.out)}
		if detail {
			if related := historyRelatedRows(h.appDest[entry.name], false); len(related) > 0 {
				row = append(row, related)
			}
		}
		out[entry.key] = row
	}
	if restIn+restOut > 0 {
		out["(other)"] = []any{roundAWKCount(restIn), roundAWKCount(restOut)}
	}
	return out
}

func compactHistoryDevices(h *historyAccumulator, detail bool, deviceOrder ...[]string) map[string][]any {
	return compactHistoryDevicesWithKeep(h, detail, historyDeviceTopK, deviceOrder...)
}

func compactHistoryDevicesWithKeep(h *historyAccumulator, detail bool, keep int, deviceOrder ...[]string) map[string][]any {
	type deviceEntry struct {
		key, owner, name string
		row              *DeviceRow
		in, out, total   float64
		warn             bool
	}
	entries := make([]deviceEntry, 0, len(h.devices))
	var restIn, restOut float64
	for key, row := range h.devices {
		if row == nil {
			continue
		}
		in := exactCount(row.InBytes, row.proxyRemainders.inBytes)
		out := exactCount(row.OutBytes, row.proxyRemainders.outBytes)
		// As in hist_topk(), an existing aggregate row is never a top-K
		// candidate. Its exact values are folded together with all omitted
		// devices below.
		if key == "(other)" {
			restIn += in
			restOut += out
			continue
		}
		if in+out <= 0 {
			continue
		}
		entries = append(entries, deviceEntry{
			key: historyKey(key), owner: key, name: historySafeText(row.Name), row: row,
			in: in, out: out, total: in + out, warn: row.Warn,
		})
	}
	deviceRank := make(map[string]int)
	if len(deviceOrder) > 0 {
		for i, key := range deviceOrder[0] {
			deviceRank[key] = i
		}
	}
	byVolume := func(items []deviceEntry) {
		sort.Slice(items, func(i, j int) bool {
			if items[i].total == items[j].total {
				if len(deviceRank) > 0 {
					ri, iok := deviceRank[items[i].owner]
					rj, jok := deviceRank[items[j].owner]
					if iok != jok {
						return iok
					}
					if iok && ri != rj {
						return ri < rj
					}
				}
				return items[i].key < items[j].key
			}
			return items[i].total > items[j].total
		})
	}
	warned := make([]deviceEntry, 0, len(entries))
	regular := make([]deviceEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.warn {
			warned = append(warned, entry)
		} else {
			regular = append(regular, entry)
		}
	}
	byVolume(warned)
	byVolume(regular)
	warnKeep := len(warned)
	if warnKeep > 8 {
		warnKeep = 8
	}
	remaining := make([]deviceEntry, 0, len(entries)-warnKeep)
	remaining = append(remaining, warned[warnKeep:]...)
	remaining = append(remaining, regular...)
	byVolume(remaining)
	topKeep := len(remaining)
	if topKeep > keep {
		topKeep = keep
	}
	selected := make([]deviceEntry, 0, warnKeep+topKeep)
	selected = append(selected, warned[:warnKeep]...)
	selected = append(selected, remaining[:topKeep]...)
	out := make(map[string][]any)
	for _, entry := range remaining[topKeep:] {
		restIn += entry.in
		restOut += entry.out
	}
	for _, entry := range selected {
		name := entry.name
		if entry.warn {
			name = withWarningMarker(name)
		}
		row := []any{roundAWKCount(entry.in), roundAWKCount(entry.out), name}
		if detail {
			if related := historyRelatedRows(h.deviceApps[entry.owner], false); len(related) > 0 {
				row = append(row, related)
			}
		}
		out[entry.key] = row
	}
	if restIn+restOut > 0 {
		out["(other)"] = []any{roundAWKCount(restIn), roundAWKCount(restOut), "(other)"}
	}
	return out
}

func compactHistoryHosts(h *historyAccumulator, detail bool, hostOrder ...[]string) map[string][]any {
	return compactHistoryHostsWithKeep(h, detail, historyHostTopK, hostOrder...)
}

func compactHistoryHostsWithKeep(h *historyAccumulator, detail bool, keep int, hostOrder ...[]string) map[string][]any {
	out := make(map[string][]any)
	entries, restIn, restOut := sortedHistoryEntries(hostCounts(h.hosts), keep, hostOrder...)
	for _, entry := range entries {
		row := []any{roundAWKCount(entry.in), roundAWKCount(entry.out)}
		if detail {
			if related := historyRelatedRows(h.hostDevices[entry.key], true); len(related) > 0 {
				row = append(row, related)
			}
		}
		out[entry.key] = row
	}
	if restIn+restOut > 0 {
		out["(other)"] = []any{roundAWKCount(restIn), roundAWKCount(restOut)}
	}
	return out
}

func hostCounts(hosts map[string]*HostRow) map[string]*Counts {
	out := make(map[string]*Counts, len(hosts))
	for key, row := range hosts {
		if row != nil {
			out[key] = &row.Counts
		}
	}
	return out
}

func (h *historyAccumulator) reset(now time.Time) {
	limits, idleLong, idleShort := h.relationLimits, h.idleLong, h.idleShort
	idleLongPolls, idleShortPolls := h.idleLongPolls, h.idleShortPolls
	*h = *newHistoryAccumulatorWithLimits(now, limits[0], limits[1], idleLong, idleShort)
	h.idleLongPolls, h.idleShortPolls = idleLongPolls, idleShortPolls
}

func (a *Aggregator) writeHistoryAccumulator(tier int, h *historyAccumulator, now time.Time) error {
	return a.writeHistoryAccumulatorAt(tier, h, now, historyAWKTimestamp(now))
}

// writeHistoryDaySnapshot publishes the open daily bucket separately from the
// closed history array. The history RPC can then show today's uncapped daily
// candidates immediately instead of waiting until local midnight to close it.
// This sidecar is replaced atomically and is never counted as a second day.
func (a *Aggregator) writeHistoryDaySnapshot(now time.Time, stamp int64) error {
	if a == nil || a.histDay == nil || now.Sub(a.histDay.started) < 30*time.Second {
		return nil
	}
	path := historyCurrentSnapshotPath(a.cfg.OutputDir, 2)
	if path == "" {
		return nil
	}
	a.syncHostAWKOrder()
	bucket := a.histDay.bucketOrderedForTier(now, a.cfg.Tooltips && a.cfg.HistoryDetail, a.awkOrders(), 2)
	bucket.T = stamp
	data, err := json.Marshal(bucket)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := atomicWrite(path, data, 0600); err != nil {
		return fmt.Errorf("write current daily history snapshot: %w", err)
	}
	a.historyDaySnapshotAt = now
	return nil
}

func (a *Aggregator) appendHistoryBucket(tier int, bucket HistoryBucket) ([]int64, error) {
	path := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
	if tier != 2 {
		return appendHistoryArrayWithTrim(path, bucket, a.cfg.historyKeep(tier))
	}
	dropped, safetyTrimmed, err := appendHistoryDayArrayWithRetention(path, bucket, a.cfg.historyKeep(tier))
	if safetyTrimmed {
		log.Printf("trafficchart history: daily history safety ceiling reached; oldest partial-day buckets were dropped (max %d closed records / %d bytes; one live snapshot may be returned separately)", historyDayMaxBuckets, historyDayMaxBytes)
	}
	return dropped, err
}

func (a *Aggregator) writeHistoryAccumulatorAt(tier int, h *historyAccumulator, now time.Time, stamp int64) error {
	if h == nil || now.Sub(h.started) < time.Second {
		// hist_close() returns without writing when elapsed < 1, while
		// hist_tick() still advances the boundary key and start marker.
		return nil
	}
	a.syncHostAWKOrder()
	bucket := h.bucketOrderedForTier(now, a.cfg.Tooltips && a.cfg.HistoryDetail, a.awkOrders(), tier)
	bucket.T = stamp // wall_ep() uses the cached uptime-to-wall-clock offset.
	dropped, err := a.appendHistoryBucket(tier, bucket)
	if err != nil {
		return err
	}
	if tier == 2 {
		if current := historyCurrentSnapshotPath(a.cfg.OutputDir, tier); current != "" {
			_ = os.Remove(current) // The just-closed permanent bucket supersedes it.
		}
		a.historyDaySnapshotAt = time.Time{}
	}
	a.forgetTrimmedPersistenceTimestamps(tier, dropped)
	a.noteHistoryTimestamp(bucket.T)
	h.reset(now)
	h.shaperBase = a.tcShaperTotals
	a.syncTCShaperHistory()
	a.refreshPersistencePending(tier, now)
	return nil
}

// refreshPersistencePending keeps the LuCI pending counter in step with the
// bounded runtime mirror. It runs only when a history bucket closes, not on
// every live poll.
func (a *Aggregator) refreshPersistencePending(tier int, now time.Time) {
	store := a.historyStore
	if store == nil || tier < 0 || tier >= 3 {
		return
	}
	rows, err := readHistoryArray(filepath.Join(a.cfg.OutputDir, historyFileName(tier)), now)
	if err != nil {
		return
	}
	for _, target := range store.targets {
		if !target.config.Tiers[tier] {
			target.pending[tier] = 0
			continue
		}
		pending := 0
		for _, row := range rows {
			if !target.savedTime[tier][historyTimestamp(row)] {
				pending++
			}
		}
		target.pending[tier] = pending
	}
}

// historyAWKTimestamp mirrors wall_ep(): int(epoch + 0.5). Unlike printf("%.0f"),
// this is half-up rounding, not round-to-even.
func historyAWKTimestamp(now time.Time) int64 {
	sec := now.Unix()
	if now.Nanosecond() >= int(time.Second/2) {
		sec++
	}
	return sec
}

func historyLocalEpochSeconds(now time.Time) float64 {
	local := now.In(time.Local)
	_, offset := local.Zone()
	// hist_tick() works from /proc/uptime with centisecond precision instead
	// of truncating to whole seconds. Keep sub-second boundary transitions in
	// the Go implementation as well.
	return float64(now.UnixNano())/float64(time.Second) + float64(offset)
}

func historyBucketKeysFromLocalEpoch(localEpoch float64, cfg Config) (int64, int64) {
	hourSeconds := cfg.HistoryHourSeconds
	if awkLess(hourSeconds, 1) {
		hourSeconds = 3600
	}
	daySeconds := cfg.HistoryDaySeconds
	if awkLess(daySeconds, 1) {
		daySeconds = 86400
	}
	return int64(localEpoch / hourSeconds), int64(localEpoch / daySeconds)
}

// historyBucketKeys mirrors hist_tick(): AWK computes int(local_epoch /
// HOUR_SEC) and int(local_epoch / DAY_SEC), where local_epoch includes the
// numeric timezone offset observed by the most recent wall_refresh().
func historyBucketKeys(now time.Time, cfg Config) (int64, int64) {
	return historyBucketKeysFromLocalEpoch(historyLocalEpochSeconds(now), cfg)
}

func historyAWKTimestampNS(epochNS int64) int64 {
	sec := epochNS / int64(time.Second)
	frac := epochNS % int64(time.Second)
	if frac < 0 {
		frac += int64(time.Second)
		sec--
	}
	if frac >= int64(time.Second/2) {
		sec++
	}
	return sec
}

func (a *Aggregator) noteHistoryTimestamp(stamp int64) {
	if stamp > a.historyLastT {
		a.historyLastT = stamp
	}
}

// runtimeHistoryRows mirrors hist_load()'s line-oriented reader. The shell
// strips one final comma from each line and validates rows independently, so
// one damaged record must not hide otherwise valid history in the same tier.
func runtimeHistoryRows(data []byte) [][]byte {
	lines := bytes.Split(data, []byte{'\n'})
	rows := make([][]byte, 0, len(lines))
	for _, line := range lines {
		if len(line) > 0 && line[len(line)-1] == ',' {
			line = line[:len(line)-1]
		}
		if validHistoryRowShape(line) {
			rows = append(rows, line)
		}
	}
	return rows
}

// historyHighWaterFromFiles mirrors hist_load(). The shell samples uptime()
// separately for each tier and computes wall_ep(uptime()) from the cached
// wall offset. If wall_ok is false, it does not classify any valid row as
// future. A failed uptime read has the same numeric value as AWK's failed
// getline path: zero.
func (a *Aggregator) historyHighWaterFromFiles(wallOK bool, wallOffsetNS int64, uptimeSample func() (int64, bool)) (int64, error) {
	var last int64
	for tier := 0; tier < 3; tier++ {
		// hist_load() evaluates wall_ok ? wall_ep(uptime()) : 0 before
		// attempting getline, even when the tier file does not exist.
		var tierWallEpoch int64
		if wallOK {
			var uptimeCS int64
			if uptimeSample != nil {
				if sample, ok := uptimeSample(); ok && sample >= 0 {
					uptimeCS = sample
				}
			}
			tierWallEpoch = historyAWKTimestampNS(uptimeCS*int64(10*time.Millisecond) + wallOffsetNS)
		}
		path := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return last, err
		}
		for _, row := range runtimeHistoryRows(data) {
			stamp := historyTimestamp(row)
			if wallOK && stamp > tierWallEpoch+5 {
				continue
			}
			if stamp > last {
				last = stamp
			}
		}
	}
	return last, nil
}

// pruneFutureHistoryFiles mirrors hist_prune_future(). It removes valid rows
// more than five seconds ahead of the refreshed date epoch, rewrites only
// files in which such a row was found, and recomputes last_t from the valid
// line-oriented rows that hist_load() retained in its RAM mirror.
func (a *Aggregator) pruneFutureHistoryFiles(nowEpoch int64) (int64, error) {
	var last int64
	for tier := 0; tier < 3; tier++ {
		path := filepath.Join(a.cfg.OutputDir, historyFileName(tier))
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return last, err
		}
		rows := runtimeHistoryRows(data)
		kept := make([]json.RawMessage, 0, len(rows))
		changed := false
		for _, row := range rows {
			stamp := historyTimestamp(row)
			if stamp > nowEpoch+5 {
				changed = true
				continue
			}
			kept = append(kept, append(json.RawMessage(nil), row...))
			if stamp > last {
				last = stamp
			}
		}
		if changed {
			var out bytes.Buffer
			out.WriteString("[\n")
			for i, row := range kept {
				if i > 0 {
					out.WriteString(",\n")
				}
				out.Write(row)
			}
			out.WriteString("\n]\n")
			if err := atomicWrite(path, out.Bytes(), 0600); err != nil {
				return last, err
			}
		}
	}
	return last, nil
}

// refreshHistoryWallClock is the Go equivalent of wall_refresh(t). The offset
// is sampled from whole-second realtime and centisecond uptime; the timezone
// offset is cached with it. A plausible clock refreshes every 60 seconds, an
// implausible or high-water-blocked clock every 15 seconds.
func (a *Aggregator) refreshHistoryWallClock(now time.Time, uptimeCS int64, force bool) (epochNS int64, localEpoch float64, wallOK bool, err error) {
	if uptimeCS < 0 {
		return 0, 0, a.historyWall.wallOK, nil
	}
	return a.refreshHistoryWallClockAt(now, uptimeCS, uptimeCS*2, force)
}

// refreshHistoryWallClockAt mirrors wall_refresh(t) followed by wall_ep(t).
// refreshUptimeCS is sampled when date/uptime establish the cached offset;
// tickUptimeHalfCS is the poll midpoint `t` passed to hist_tick()/persist_tick,
// represented in half-centisecond units so an odd centisecond sum retains its
// exact 5ms midpoint.
func (a *Aggregator) refreshHistoryWallClockAt(now time.Time, refreshUptimeCS, tickUptimeHalfCS int64, force bool) (epochNS int64, localEpoch float64, wallOK bool, err error) {
	return a.refreshHistoryWallClockAtWithUptimeReader(now, refreshUptimeCS, tickUptimeHalfCS, force, nil)
}

func (a *Aggregator) refreshHistoryWallClockAtWithUptimeReader(now time.Time, refreshUptimeCS, tickUptimeHalfCS int64, force bool, uptimeReader func() (int64, bool)) (epochNS int64, localEpoch float64, wallOK bool, err error) {
	if refreshUptimeCS < 0 || tickUptimeHalfCS < 0 {
		return 0, 0, a.historyWall.wallOK, nil
	}
	w := &a.historyWall
	refresh := force || !w.initialized
	if !refresh {
		periodHalfCS := int64(12000) // 60 seconds at 200 half-centiseconds/second.
		if !w.wallOK {
			periodHalfCS = 3000 // 15-second retry while the wall clock is blocked.
		}
		if tickUptimeHalfCS-w.refreshAtHalfCS >= periodHalfCS {
			refresh = true
		}
	}
	if refresh {
		sampleEpoch := now.Unix() // date +%s is integer seconds.
		_, tzOffset := now.Zone()
		refreshUptimeNS := refreshUptimeCS * int64(10*time.Millisecond)
		w.offsetNS = sampleEpoch*int64(time.Second) - refreshUptimeNS
		w.tzOffset = tzOffset
		w.refreshAtHalfCS = tickUptimeHalfCS
		if !w.initialized {
			// Startup order in trafficchart-agg is wall_refresh(), then
			// hist_load()/persist_attach(). Therefore the first wall_ok value
			// is compared with the pre-load last_t (zero), and loaded rows only
			// affect the next scheduled refresh.
			w.wallOK = sampleEpoch >= historyWallPlausibleEpoch && sampleEpoch >= a.historyLastT
			reader := uptimeReader
			if reader == nil {
				reader = func() (int64, bool) { return refreshUptimeCS, true }
			}
			last, loadErr := a.historyHighWaterFromFiles(w.wallOK, w.offsetNS, reader)
			if loadErr != nil {
				err = loadErr
			} else {
				a.historyLastT = last
			}
		} else if sampleEpoch >= historyWallPlausibleEpoch {
			last, pruneErr := a.pruneFutureHistoryFiles(sampleEpoch)
			if pruneErr != nil {
				err = pruneErr
			} else {
				a.historyLastT = last
			}
			w.wallOK = sampleEpoch >= a.historyLastT
		} else {
			// wall_refresh() does not reload or recompute last_t when date is
			// implausible. It only clears wall_ok; retain the high-water value
			// established by hist_load()/hist_prune_future().
			w.wallOK = false
		}
		w.initialized = true
	}
	tickUptimeNS := tickUptimeHalfCS * int64(5*time.Millisecond)
	epochNS = tickUptimeNS + w.offsetNS
	localEpoch = float64(epochNS)/float64(time.Second) + float64(w.tzOffset)
	return epochNS, localEpoch, w.wallOK, err
}

// InitHistoryWallClock performs the initial wall_refresh() before restored
// history is used, matching trafficchart-agg's startup order.
// CachedEpochNow mirrors the outer-loop `epoch_now = wall_ok ? wall_ep(t0) : 0`.
// It deliberately does not refresh the wall clock: trafficchart-agg refreshes
// only in hist_tick() near the end of the previous poll, so map readers at the
// next poll start must use the last cached offset and wall_ok state.
func (a *Aggregator) CachedEpochNow(uptimeCS int64) int64 {
	if uptimeCS < 0 || !a.historyWall.initialized || !a.historyWall.wallOK {
		return 0
	}
	epochNS := uptimeCS*int64(10*time.Millisecond) + a.historyWall.offsetNS
	return historyAWKTimestampNS(epochNS)
}

func (a *Aggregator) InitHistoryWallClock(now time.Time, uptimeCS int64) error {
	return a.InitHistoryWallClockWithUptimeReader(now, uptimeCS, nil)
}

// InitHistoryWallClockWithUptimeReader performs startup hist_load() with a
// fresh uptime sample for each history tier. Production passes
// ReadUptimeCentiseconds; nil keeps library/tests deterministic by reusing the
// supplied startup sample for each tier.
func (a *Aggregator) InitHistoryWallClockWithUptimeReader(now time.Time, uptimeCS int64, uptimeReader func() (int64, bool)) error {
	return a.InitHistoryWallClockWithStartupSamples(now, now, uptimeCS, uptimeCS, uptimeReader)
}

// InitHistoryWallClockWithStartupSamples preserves the shell startup sequence:
// ht0 is sampled first, date is read by wall_refresh(), a second uptime sample
// establishes wall_off, and hist_load() then reads uptime once per tier. The
// startup uptime remains the t argument used for wall_at and persist_attach.
func (a *Aggregator) InitHistoryWallClockWithStartupSamples(startupNow, wallNow time.Time, startupUptimeCS, wallRefreshUptimeCS int64, uptimeReader func() (int64, bool)) error {
	if startupUptimeCS < 0 || wallRefreshUptimeCS < 0 {
		return nil
	}
	if !a.historyWall.initialized {
		// trafficchart-agg captures ht0[] before wall_refresh(). Preserve that
		// earlier elapsed-time origin for all three history tiers.
		a.histStarted = startupNow
		if a.histHour != nil {
			a.histHour.started = startupNow
		}
		if a.histDay != nil {
			a.histDay.started = startupNow
		}
	}
	_, _, _, err := a.refreshHistoryWallClockAtWithUptimeReader(wallNow, wallRefreshUptimeCS, startupUptimeCS*2, true, uptimeReader)
	return err
}

func (a *Aggregator) markHistoryClockReady(localEpoch float64) {
	// The 5m accumulator's elapsed-time origin remains the daemon-start uptime.
	// The shell implementation does not reset ht0[] when NTP becomes valid; it
	// only seeds the wall-hour/day keys on the first wall_ok hist_tick().
	a.hourBucketKey, a.dayBucketKey = historyBucketKeysFromLocalEpoch(localEpoch, a.cfg)
	a.historyBucketKeysSet = true
	a.historyClockReady = true
}

// tickHistoryAt closes the three independent resolutions after wall_refresh()
// has established a plausible clock that is not behind the history high-water
// mark. `now` retains Go's monotonic component for elapsed durations; `stamp`
// and `localEpoch` come from the cached uptime/wall-clock offset.
func (a *Aggregator) tickHistoryAt(now time.Time, stamp int64, localEpoch float64) error {
	if stamp < historyWallPlausibleEpoch {
		return nil
	}
	if !a.historyClockReady {
		a.markHistoryClockReady(localEpoch)
	}
	var first error
	if now.Sub(a.histStarted) >= a.cfg.HistoryEvery {
		if err := a.writeHistoryTierAt(0, now, stamp); err != nil && first == nil {
			first = err
		}
	}
	hourKey, dayKey := historyBucketKeysFromLocalEpoch(localEpoch, a.cfg)
	if !a.historyBucketKeysSet {
		// hist_tick() seeds the hour/day keys on the first wall_ok poll. It
		// does not close either tier for the time spent before that poll.
		a.hourBucketKey, a.dayBucketKey = hourKey, dayKey
		a.historyBucketKeysSet = true
	} else {
		if hourKey != a.hourBucketKey {
			if err := a.writeHistoryAccumulatorAt(1, a.histHour, now, stamp); err != nil {
				if first == nil {
					first = err
				}
			} else {
				a.hourBucketKey = hourKey
			}
		}
		if dayKey != a.dayBucketKey {
			if err := a.writeHistoryAccumulatorAt(2, a.histDay, now, stamp); err != nil {
				if first == nil {
					first = err
				}
			} else {
				a.dayBucketKey = dayKey
			}
		}
	}
	if now.Sub(a.histDay.started) >= 30*time.Second &&
		(a.historyDaySnapshotAt.IsZero() || now.Sub(a.historyDaySnapshotAt) >= historyDaySnapshotInterval) {
		if err := a.writeHistoryDaySnapshot(now, stamp); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// TickHistory closes the three independent resolutions using the supplied
// wall clock. Production uses TickHistoryAt so the 60s/15s refresh cadence and
// the uptime-derived epoch are identical to wall_refresh()/wall_ep().
func (a *Aggregator) TickHistory(now time.Time) error {
	if now.Unix() < historyWallPlausibleEpoch || now.Unix() < a.historyLastT {
		return nil
	}
	return a.tickHistoryAt(now, historyAWKTimestamp(now), historyLocalEpochSeconds(now))
}

// TickHistoryAt is the runtime entry point. uptimeCS is the first field of
// /proc/uptime in centiseconds, matching the shell uptime() helper exactly.
func (a *Aggregator) TickHistoryAt(now time.Time, uptimeCS int64) error {
	if uptimeCS < 0 {
		return a.TickHistory(now)
	}
	return a.TickHistoryAtPollMidpoint(now, now, uptimeCS, uptimeCS*2, uptimeCS)
}

// TickHistoryAtPollMidpoint mirrors the shell timing sequence:
// wall_refresh() samples current wall time/uptime, hist_tick() uses the poll
// midpoint for cadence and bucket duration, and hist_close() samples uptime
// again for the row timestamp. tickNow is the wall-clock instant representing
// the poll midpoint; closeUptimeCS is the later hist_close() uptime sample.
func (a *Aggregator) TickHistoryAtPollMidpoint(wallNow, tickNow time.Time, refreshUptimeCS, tickUptimeHalfCS, closeUptimeCS int64) error {
	if refreshUptimeCS < 0 || tickUptimeHalfCS < 0 || closeUptimeCS < 0 {
		return a.TickHistory(tickNow)
	}
	_, localEpoch, wallOK, err := a.refreshHistoryWallClockAt(wallNow, refreshUptimeCS, tickUptimeHalfCS, false)
	if err != nil {
		return err
	}
	if !wallOK {
		return nil
	}
	closeEpochNS := closeUptimeCS*int64(10*time.Millisecond) + a.historyWall.offsetNS
	stamp := historyAWKTimestampNS(closeEpochNS)
	return a.tickHistoryAt(tickNow, stamp, localEpoch)
}

// CloseAllHistory persists partial current buckets on a clean shutdown.
func (a *Aggregator) CloseAllHistory(now time.Time) error {
	var first error
	a.finalFlush = true
	defer func() { a.finalFlush = false }()
	if now.Unix() < historyWallPlausibleEpoch || now.Unix() < a.historyLastT {
		a.FlushPersistence(now, true)
		return nil
	}
	if !a.historyClockReady {
		a.markHistoryClockReady(historyLocalEpochSeconds(now))
	}
	if now.Sub(a.histStarted) >= 30*time.Second {
		if err := a.WriteHistory(now); err != nil {
			first = err
		}
	}
	if now.Sub(a.histHour.started) >= 30*time.Second {
		if err := a.writeHistoryAccumulator(1, a.histHour, now); err != nil && first == nil {
			first = err
		}
	}
	if now.Sub(a.histDay.started) >= 30*time.Second {
		if err := a.writeHistoryAccumulator(2, a.histDay, now); err != nil && first == nil {
			first = err
		}
	}
	a.FlushPersistence(now, true)
	return first
}

// CloseAllHistoryAt forces wall_refresh(), as hist_final() does on shutdown,
// then writes partial buckets only while the refreshed wall clock is valid.
func (a *Aggregator) CloseAllHistoryAt(now time.Time, uptimeCS int64) error {
	if uptimeCS < 0 {
		return a.CloseAllHistory(now)
	}
	var first error
	a.finalFlush = true
	defer func() { a.finalFlush = false }()
	epochNS, _, wallOK, refreshErr := a.refreshHistoryWallClockAt(now, uptimeCS, uptimeCS*2, true)
	if refreshErr != nil {
		first = refreshErr
	}
	if !wallOK {
		a.FlushPersistenceAt(now, uptimeCS, true)
		return first
	}
	stamp := historyAWKTimestampNS(epochNS)
	if now.Sub(a.histStarted) >= 30*time.Second {
		if err := a.writeHistoryTierAt(0, now, stamp); err != nil && first == nil {
			first = err
		}
	}
	if now.Sub(a.histHour.started) >= 30*time.Second {
		if err := a.writeHistoryAccumulatorAt(1, a.histHour, now, stamp); err != nil && first == nil {
			first = err
		}
	}
	if now.Sub(a.histDay.started) >= 30*time.Second {
		if err := a.writeHistoryAccumulatorAt(2, a.histDay, now, stamp); err != nil && first == nil {
			first = err
		}
	}
	a.FlushPersistenceAt(now, uptimeCS, true)
	return first
}

func (a *Aggregator) EnsureHistoryFiles() error { return a.ensureHistoryFiles() }
func (a *Aggregator) ResetHistoryFiles() error  { return a.resetHistoryFiles() }

func (a *Aggregator) writeHistoryTier(tier int, now time.Time) error {
	return a.writeHistoryTierAt(tier, now, historyAWKTimestamp(now))
}

func (a *Aggregator) writeHistoryTierAt(tier int, now time.Time, stamp int64) error {
	if now.Sub(a.histStarted) < time.Second {
		return nil
	}
	a.syncHostAWKOrder()
	short := a.histRelations
	short.started = a.histStarted
	short.apps, short.devices, short.hosts = a.histApps, a.histDevices, a.histHosts
	short.in, short.out, short.shaper = a.histIn, a.histOut, a.tcHistory
	bucket := short.bucketOrdered(now, a.cfg.Tooltips && a.cfg.HistoryDetail, a.awkOrders())
	bucket.T = stamp
	dropped, err := a.appendHistoryBucket(tier, bucket)
	if err != nil {
		return err
	}
	a.forgetTrimmedPersistenceTimestamps(tier, dropped)
	a.noteHistoryTimestamp(bucket.T)
	a.refreshPersistencePending(tier, now)
	a.histApps = make(map[string]*Counts)
	a.histDevices = make(map[string]*DeviceRow)
	a.histHosts = make(map[string]*HostRow)
	a.histIn, a.histOut = 0, 0
	a.tcHistory = HistoryShaper{}
	a.tcHistoryShaperBase = a.tcShaperTotals
	a.histStarted = now
	a.histRelations = newHistoryAccumulatorForConfig(now, a.cfg)
	return nil
}
