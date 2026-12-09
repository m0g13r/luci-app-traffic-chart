package traffic

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// End-to-end differential: the unmodified luci.trafficchart script runs under
// BusyBox (jshn.sh unavailable, so the documented sed fallback parses the
// request) against runRPCDMethod. Unlike the per-function tests, nothing of the
// shipped AWK/shell is re-typed here, and the request text itself is the input:
// parameter spelling, order, whitespace, odd values and file shapes all
// influence the answer.

func seedHistoryBucket(rng *rand.Rand, t int) string {
	rel := func(n int) string {
		var parts []string
		for i := 0; i < n; i++ {
			name := []string{"video.example", "dns", "(other)", "tcp/443", "a b"}[rng.Intn(5)]
			parts = append(parts, fmt.Sprintf(`["%s",%d,%d]`, name, rng.Intn(5000), rng.Intn(5000)))
		}
		if len(parts) == 0 {
			return ""
		}
		return "," + "[" + strings.Join(parts, ",") + "]"
	}
	entry := func(key string) string {
		return fmt.Sprintf(`"%s":[%d,%d%s]`, key, rng.Intn(1<<20), rng.Intn(1<<20), rel(rng.Intn(4)))
	}
	return fmt.Sprintf(`{"t":%d,"dt":300,"in":%d,"out":%d,"a":{%s,%s},"d":{%s},"h":{%s,%s},"sh":{"rx":[0,0,0]}}`,
		t, rng.Intn(1<<24), rng.Intn(1<<24), entry("YouTube"), entry("DNS"), entry("laptop"), entry("example.com"), entry("1.1.1.1"))
}

func seedHistoryFile(rng *rand.Rand, rows int, shape int) string {
	var lines []string
	for i := 0; i < rows; i++ {
		lines = append(lines, seedHistoryBucket(rng, 1700000000+i*300))
	}
	switch shape {
	case 1: // no trailing newline
		return "[\n" + strings.Join(lines, ",\n") + "\n]"
	case 2: // blank and garbage lines between rows
		return "[\n" + strings.Join(lines, ",\n\n") + "\n]\n"
	case 3: // CRLF
		return "[\r\n" + strings.Join(lines, ",\r\n") + "\r\n]\r\n"
	}
	return "[\n" + strings.Join(lines, ",\n") + "\n]\n"
}

func TestRPCGetStatsHistoryEndToEndMatchesShippedLuciTrafficchartUnderBusyBox(t *testing.T) {
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	script := filepath.Join(origDir, "luci.trafficchart")
	if _, err := os.Stat(script); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	bin := t.TempDir()
	list, err := exec.Command(bb, "--list").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, applet := range strings.Fields(string(list)) {
		_ = os.Symlink(bb, filepath.Join(bin, applet))
	}

	// The device parses the request with jshn (libubox). Point
	// TC_TEST_JSHN_DIR at a libubox build containing "jshn" and "sh/jshn.sh"
	// (cmake --build ... -t jshn); without it the script's sed fallback is
	// compared instead, which reads some requests differently.
	shippedRPCEnv := func(bin, dir string) []string {
		env := []string{"PATH=" + bin, "TC_OUT_DIR=" + dir, "TC_JSHN=" + filepath.Join(dir, "no-jshn.sh")}
		if j := os.Getenv("TC_TEST_JSHN_DIR"); j != "" {
			env = []string{"PATH=" + bin + ":" + j, "LD_LIBRARY_PATH=" + j, "TC_OUT_DIR=" + dir, "TC_JSHN=" + filepath.Join(j, "jshn.sh")}
		}
		return env
	}
	// Requests that the sed fallback reads differently from jshn (string and
	// fractional numbers, keys nested in other objects, truncated JSON). The
	// device parses with jshn, so these are compared only when it is available.
	sedFallbackReadsDifferently := map[string]bool{
		`{"history":1,"n":"7"}`:                           true,
		`{"history":1,"n":5.9,"skip":1.5}`:                true,
		`{"history":1,"n":2,"extra":{"n":9,"tier":"1d"}}`: true,
		`{"history":1,"n":3,`:                             true,
	}
	params := []string{
		`{"history":1}`,
		`{"history":1,"tier":"5m","n":5}`,
		`{"history":1,"tier":"1h","n":3,"skip":2}`,
		`{"history":1,"tier":"1d","n":10,"skip":0,"dim":"a"}`,
		`{"history":1,"tier":"5m","n":4,"dim":"d","slim":1}`,
		`{"history":1,"tier":"1h","n":4,"dim":"h","slim":1}`,
		`{"history":1,"tier":"5m","n":4,"dim":"x","slim":2}`,
		`{"history":1,"tier":"weekly","n":4}`,
		`{"history":1,"n":0}`,
		`{"history":1,"n":00012}`,
		`{"history":1,"n":801}`,
		`{"history":1,"n":99999999999999999999999}`,
		`{"history":1,"n":5,"skip":99999999999}`,
		`{"history":1,"n":5,"skip":000003}`,
		`{"history":1,"n":-3}`,
		`{"history":1,"n":"7"}`,
		`{"history":1,"n":5.9,"skip":1.5}`,
		`{"history":1,"n":2,"n":4}`,
		`{ "history" : 1 , "tier" : "1h" , "n" : 6 , "skip" : 1 }`,
		`{"skip":1,"n":3,"history":1,"tier":"1d"}`,
		`{"history":1,"tier":"1h","n":3,"dim":"a","slim":1,"skip":0}`,
		`{"history":1,"n":2,"extra":{"n":9,"tier":"1d"}}`,
		// Gate and parser edge cases: the script enters the history branch
		// whenever the text contains "history" and parses leniently.
		`{"history":0,"n":3}`,
		`{"history":"1","n":3}`,
		`{"history":true,"n":3}`,
		`{"history":1,"tier":5,"n":3}`,
		`{"history":1,"tier":["1h"],"n":3}`,
		`{"history":1,"n":null,"skip":null}`,
		`{"foo":"history","n":3}`,
		`["history"]`,
		`garbage "history" n:4`,
		`{"history":1,"n":3,`,
		`{"history":1,"n":3}}`,
		`{"n":5,"tier":"1h"}`,
		`{}`,
		``,
		`not json at all`,
	}
	rng := rand.New(rand.NewSource(194))
	type fileSet struct {
		name string
		rows [3]int
		shp  int
	}
	for _, fs := range []fileSet{
		{"typical", [3]int{40, 30, 20}, 0},
		{"tiny", [3]int{1, 0, 2}, 0},
		{"no trailing newline", [3]int{12, 12, 12}, 1},
		{"blank lines", [3]int{12, 12, 12}, 2},
		{"crlf", [3]int{12, 12, 12}, 3},
		{"missing files", [3]int{-1, -1, -1}, 0},
	} {
		fs := fs
		t.Run(fs.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, name := range []string{"history.json", "history_1h.json", "history_1d.json"} {
				if fs.rows[i] < 0 {
					continue
				}
				content := seedHistoryFile(rng, fs.rows[i], fs.shp)
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range params {
				if os.Getenv("TC_TEST_JSHN_DIR") == "" && sedFallbackReadsDifferently[p] {
					continue
				}
				var got bytes.Buffer
				if err := runRPCDMethod("get_stats", dir, strings.NewReader(p), &got); err != nil {
					t.Errorf("params %s: Go error: %v", p, err)
					continue
				}
				cmd := exec.Command(bb, "sh", script, "call", "get_stats")
				cmd.Env = shippedRPCEnv(bin, dir)
				cmd.Stdin = strings.NewReader(p)
				want, err := cmd.Output()
				if err != nil {
					t.Errorf("params %s: shipped script: %v", p, err)
					continue
				}
				if got.String() != string(want) {
					t.Errorf("params %s differ\n go : %.300q\n awk: %.300q", p, got.String(), string(want))
				}
			}
		})
	}
}

func TestRPCGetStatsLiveEndToEndMatchesShippedLuciTrafficchartUnderBusyBox(t *testing.T) {
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	script := filepath.Join(origDir, "luci.trafficchart")
	if _, err := os.Stat(script); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	uptime, err := readSystemUptime()
	if err != nil {
		t.Skipf("/proc/uptime unavailable: %v", err)
	}
	bin := t.TempDir()
	list, err := exec.Command(bb, "--list").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, applet := range strings.Fields(string(list)) {
		_ = os.Symlink(bb, filepath.Join(bin, applet))
	}
	doc := func(up string, interval string) string {
		return `{"since":1700000000,"up":` + up + `,"flows":3,"rate":{"l2":18},"load":{"entries":3,"work_ms":1,"interval":` + interval + `,"interval_max":20,"saturated":0},"apps":{},"top_flows":[]}`
	}
	u := func(delta int64) string { return fmt.Sprintf("%d.25", uptime+delta) }
	cases := []struct {
		name string
		file *string
	}{
		{"missing", nil},
		{"fresh with newline", rpcStrPtr(doc(u(0), "1") + "\n")},
		{"fresh without newline", rpcStrPtr(doc(u(0), "1"))},
		// 8 s old: inside the 10 s limit with margin for a /proc/uptime tick between the two runs.
		{"fresh near limit", rpcStrPtr(doc(u(-8), "1") + "\n")},
		{"stale", rpcStrPtr(doc(u(-30), "1") + "\n")},
		{"stale but long interval", rpcStrPtr(doc(u(-30), "20") + "\n")},
		{"up in the future", rpcStrPtr(doc(u(50), "1") + "\n")},
		{"empty", rpcStrPtr("")},
		{"no up marker", rpcStrPtr(`{"flows":1}` + "\n")},
		{"non numeric up", rpcStrPtr(doc("abc", "1") + "\n")},
		{"non numeric interval", rpcStrPtr(doc(u(-12), "x") + "\n")},
		{"up marker beyond 4096 bytes", rpcStrPtr(strings.Repeat(" ", 4100) + doc(u(0), "1") + "\n")},
		{"crlf", rpcStrPtr(doc(u(0), "1") + "\r\n")},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.file != nil {
				if err := os.WriteFile(filepath.Join(dir, "classes.json"), []byte(*tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range []string{``, `{}`, `{"n":5}`, `not json`} {
				var got bytes.Buffer
				if err := runRPCDMethod("get_stats", dir, strings.NewReader(p), &got); err != nil {
					t.Fatalf("params %q: Go error: %v", p, err)
				}
				cmd := exec.Command(bb, "sh", script, "call", "get_stats")
				cmd.Env = []string{"PATH=" + bin, "TC_OUT_DIR=" + dir}
				cmd.Stdin = strings.NewReader(p)
				want, err := cmd.Output()
				if err != nil {
					t.Fatalf("params %q: shipped script: %v", p, err)
				}
				if got.String() != string(want) {
					t.Errorf("params %q differ\n go : %.200q\n awk: %.200q", p, got.String(), string(want))
				}
			}
		})
	}
}

func rpcStrPtr(s string) *string { return &s }
