package traffic

// One polling cycle of the reverse-DNS worker, ported statement by statement
// from traffic-chart_original/trafficchart-rdns so it can be differential-
// tested against the shipped shell script:
//
//   todo=$(awk ... "$CACHE" "$REQ")                 -> rdnsSelectTodo
//   cat "$CACHE" "$NEW" | awk ... | sort -n |
//       tail -n "$MAXENT" | cut -f2- > "$CACHE.tmp" -> rdnsMerge
//
// Nothing here consults the clock or the network; runRDNS injects both.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

// errRDNSStopped is returned when shutdown interrupts a cycle. The shell worker
// is killed from its TERM trap in that situation and leaves rdns.map untouched.
var errRDNSStopped = errors.New("rdns worker stopped")

// rdnsRequestLine mirrors the awk pattern /^[0-9A-Fa-f:.]+$/ applied to one
// whole rdns.req record. No trimming happens: "1.2.3.4 " and "1.2.3.4\r" do not
// match, and neither does an empty line.
func rdnsRequestLine(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.') {
			return false
		}
	}
	return true
}

// rdnsSelectTodo mirrors the "todo" awk program:
//
//	FILENAME == ARGV[1] { split($0, f, "\t"); if (f[3] + 0 > now) have[f[1]] = 1; next }
//	/^[0-9A-Fa-f:.]+$/ && !($0 in have) && !($0 in seen) { seen[$0] = 1; print; if (++n >= max) exit }
//
// Keys are the raw strings: the cache's first field and the request line are
// compared byte for byte, and a request that is not a parsable address is still
// selected (it later gets a negative row, exactly like the shell worker).
func rdnsSelectTodo(cache, req []byte, now int64, max int) []string {
	have := map[string]bool{}
	for _, line := range strings.Split(string(cache), "\n") {
		f := strings.Split(line, "\t")
		exp := 0.0
		if len(f) >= 3 {
			exp = awkNumeric(f[2])
		}
		if exp > float64(now) {
			have[f[0]] = true
		}
	}
	seen := map[string]bool{}
	var todo []string
	for _, line := range strings.Split(string(req), "\n") {
		if !rdnsRequestLine(line) || have[line] || seen[line] {
			continue
		}
		seen[line] = true
		todo = append(todo, line)
		if len(todo) >= max {
			break
		}
	}
	return todo
}

// awkNumberString renders a number the way BusyBox awk converts it for string
// concatenation: integral values within the long long range print as integers,
// everything else uses CONVFMT (%.6g).
func awkNumberString(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 9.2e18 {
		return strconv.FormatInt(int64(v), 10)
	}
	return fmt.Sprintf("%.6g", v)
}

type rdnsMergeRow struct {
	sortKey float64 // BusyBox sort -n compares the numeric prefix, including exponents.
	text    string  // "<printed expiry>\t<row>", the full sort line
	row     string
}

func busyBoxSortNumericKey(value string) float64 {
	// The shell pipeline runs `sort -n` over the AWK-formatted expiry. BusyBox
	// accepts decimal and scientific notation and stops at the first byte that
	// is not part of the numeric prefix. awkNumeric mirrors that prefix parsing;
	// the old uint32 accumulator incorrectly treated `1e+10` as 1 and wrapped
	// large fused rows, changing both expiration order and MAXENT retention.
	return awkNumeric(value)
}

// rdnsMerge mirrors the merge pipeline of the shell worker:
//
//	cat "$CACHE" "$NEW" | awk -F'\t' -v now=... -v max=... '
//	    NF >= 3 && $3 + 0 > now { line[$1] = $0; ex[$1] = $3 + 0 }
//	    END { for (k in line) print ex[k] "\t" line[k] }' | sort -n | tail -n "$MAXENT" | cut -f2-
//
// A later row for the same key replaces an earlier one regardless of expiry and
// rows are kept byte for byte. BusyBox sort -n parses the printed numeric prefix,
// including decimal and scientific notation; malformed suffixes are ignored
// after the valid prefix, matching strtod-style numeric-key comparison.
func rdnsMerge(cache, fresh []byte, now int64, max int) []byte {
	// `cat` simply concatenates; a cache without a trailing newline therefore
	// fuses its last row with the first fresh row, as in the shell pipeline.
	data := make([]byte, 0, len(cache)+len(fresh))
	data = append(data, cache...)
	data = append(data, fresh...)
	byKey := map[string]rdnsMergeRow{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 3 {
			continue
		}
		ex := awkNumeric(f[2])
		if !(ex > float64(now)) {
			continue
		}
		printed := awkNumberString(ex)
		byKey[f[0]] = rdnsMergeRow{sortKey: busyBoxSortNumericKey(printed), text: printed + "\t" + line, row: line}
	}
	rows := make([]rdnsMergeRow, 0, len(byKey))
	for _, r := range byKey {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].sortKey != rows[j].sortKey {
			return rows[i].sortKey < rows[j].sortKey
		}
		return rows[i].text < rows[j].text
	})
	if max >= 0 && len(rows) > max {
		rows = rows[len(rows)-max:]
	}
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(r.row)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// rdnsWorker holds the state of one trafficchart-rdns process.
type rdnsWorker struct {
	reqPath, cachePath, verPath string
	started                     int64
	version                     int
	now                         func() int64
	lookup                      func(ctx context.Context, ip string) string
}

// cycle performs the body of the shell worker's main loop once.
func (w *rdnsWorker) cycle(ctx context.Context) error {
	req, err := os.ReadFile(w.reqPath)
	if err != nil || len(req) == 0 { // [ -s "$REQ" ]
		return nil
	}
	cache, _ := os.ReadFile(w.cachePath) // awk silently skips an unreadable file
	todo := rdnsSelectTodo(cache, req, w.now(), rdnsBatch)
	if len(todo) == 0 {
		return nil
	}
	var fresh strings.Builder
	for _, ip := range todo {
		name := w.lookup(ctx, ip)
		if ctx.Err() != nil {
			return errRDNSStopped
		}
		now := w.now()
		if name != "" {
			fmt.Fprintf(&fresh, "%s\t%s\t%d\n", ip, name, now+int64(rdnsPositiveTTL.Seconds()))
		} else {
			fmt.Fprintf(&fresh, "%s\t-\t%d\n", ip, now+int64(rdnsNegativeTTL.Seconds()))
		}
	}
	merged := rdnsMerge(cache, []byte(fresh.String()), w.now(), rdnsMaxEntries)
	// `if mv -f ...; then bump version` - a failed publish is not fatal and
	// does not advance the version marker.
	if err := atomicWrite(w.cachePath, merged, 0600); err != nil {
		log.Printf("trafficchart: rdns: cannot publish %s: %v", w.cachePath, err)
		return nil
	}
	w.version++
	if err := atomicWrite(w.verPath, []byte(fmt.Sprintf("%d.%d\n", w.started, w.version)), 0600); err != nil {
		log.Printf("trafficchart: rdns: cannot publish %s: %v", w.verPath, err)
	}
	return nil
}
