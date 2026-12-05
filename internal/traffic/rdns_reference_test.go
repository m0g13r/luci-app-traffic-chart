package traffic

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// rdnsFixture is one polling cycle of trafficchart-rdns.
type rdnsFixture struct {
	cache   string              // initial rdns.map ("" = empty file)
	req     string              // rdns.req
	answers map[string][]string // resolver output lines per requested address
	now     int64
}

const rdnsFixtureNow = 1800000000

func rdnsAnswerTable(answers map[string][]string, order []string) string {
	var b strings.Builder
	for _, ip := range order {
		for _, line := range answers[ip] {
			b.WriteString(ip + "\t" + line + "\n")
		}
	}
	return b.String()
}

func sortedAnswerKeys(answers map[string][]string) []string {
	keys := make([]string, 0, len(answers))
	for k := range answers {
		keys = append(keys, k)
	}
	return keys
}

// rdnsReferenceCycle runs the shipped trafficchart-rdns for exactly one loop
// iteration (the stub sleep(1) marks the end of the iteration, then the script
// is terminated through its own TERM trap) and returns the resulting
// rdns.map and rdns.map.ver.
func rdnsReferenceCycle(t *testing.T, fx rdnsFixture) (mapOut string, ver string, verExists bool) {
	t.Helper()
	bb := requireBusyBox(t)
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh unavailable")
	}
	root := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original"))
	dir := t.TempDir()
	stubs := filepath.Join(dir, "bin")
	out := filepath.Join(dir, "out")
	for _, d := range []string{stubs, out} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// BusyBox provides the text tools exactly as on OpenWrt. date/sleep/dig/
	// timeout/logger/uci are deterministic stubs. (BusyBox's own ash would run
	// date and sleep as built-in applets and bypass the stubs, so the script runs
	// under /bin/sh.)
	for _, applet := range []string{"awk", "sort", "tail", "cut", "mv", "rm", "mkdir", "chmod", "cat", "sed", "head", "tr"} {
		if err := os.Symlink(bb, filepath.Join(stubs, applet)); err != nil {
			t.Fatal(err)
		}
	}
	writeFixtureFile(t, dir, "answers", rdnsAnswerTable(fx.answers, sortedAnswerKeys(fx.answers)))
	exe := func(name, body string) {
		p := writeFixtureFile(t, stubs, name, "#!/bin/sh\n"+body)
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exe("dig", "for last; do :; done\nawk -F'\\t' -v ip=\"$last\" '$1 == ip { print substr($0, length($1) + 2) }' \"$HF/answers\"\n")
	exe("timeout", "shift\nexec \"$@\"\n")
	exe("logger", "exit 0\n")
	exe("uci", "exit 1\n")
	exe("date", "echo \"$FAKE_NOW\"\n")
	exe("sleep", ": > \"$HF/cycle.done\"\nexec "+bb+" sleep 600\n")
	writeFixtureFile(t, out, "rdns.map", fx.cache)
	writeFixtureFile(t, out, "rdns.req", fx.req)

	cmd := exec.Command("/bin/sh", filepath.Join(root, "trafficchart-rdns"))
	cmd.Env = []string{
		"PATH=" + stubs + ":/usr/bin:/bin",
		"HF=" + dir,
		"OUT_DIR=" + out,
		"RDNS_NAMES=1",
		"TC_COMMON=" + filepath.Join(root, "trafficchart-common"),
		fmt.Sprintf("FAKE_NOW=%d", fx.now),
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.After(20 * time.Second)
	marker := filepath.Join(dir, "cycle.done")
loop:
	for {
		select {
		case err := <-done:
			t.Fatalf("reference trafficchart-rdns exited before finishing a cycle: %v", err)
		case <-deadline:
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatal("reference trafficchart-rdns did not finish a cycle")
		case <-time.After(5 * time.Millisecond):
			if _, err := os.Stat(marker); err == nil {
				break loop
			}
		}
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // stray sleep
	m, err := os.ReadFile(filepath.Join(out, "rdns.map"))
	if err != nil {
		t.Fatalf("reference rdns.map: %v", err)
	}
	v, verErr := os.ReadFile(filepath.Join(out, "rdns.map.ver"))
	return string(m), string(v), verErr == nil
}

// rdnsGoCycle runs the Go worker for one cycle over the same fixture.
func rdnsGoCycle(t *testing.T, fx rdnsFixture) (mapOut string, ver string, verExists bool) {
	t.Helper()
	dir := t.TempDir()
	writeFixtureFile(t, dir, "rdns.map", fx.cache)
	writeFixtureFile(t, dir, "rdns.req", fx.req)
	w := &rdnsWorker{
		reqPath:   filepath.Join(dir, "rdns.req"),
		cachePath: filepath.Join(dir, "rdns.map"),
		verPath:   filepath.Join(dir, "rdns.map.ver"),
		started:   fx.now,
		now:       func() int64 { return fx.now },
		lookup: func(_ context.Context, ip string) string {
			// The resolver itself is replaced by the answer table; the
			// validation pipeline after it is the production code.
			return firstLegacyPTRName(fx.answers[ip])
		},
	}
	if err := w.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, err := os.ReadFile(w.cachePath)
	if err != nil {
		t.Fatal(err)
	}
	v, verErr := os.ReadFile(w.verPath)
	return string(m), string(v), verErr == nil
}

var rdnsVerPattern = regexp.MustCompile(`^\d+\.1\n$`)

func compareRDNSCycle(t *testing.T, fx rdnsFixture) {
	t.Helper()
	if fx.now == 0 {
		fx.now = rdnsFixtureNow
	}
	wantMap, wantVer, wantVerExists := rdnsReferenceCycle(t, fx)
	gotMap, gotVer, gotVerExists := rdnsGoCycle(t, fx)
	if gotMap != wantMap {
		t.Fatalf("rdns.map differs from the shipped trafficchart-rdns\ninput cache:\n%q\ninput req:\n%q\nreference:\n%q\ngo:\n%q",
			fx.cache, fx.req, abbreviate(wantMap), abbreviate(gotMap))
	}
	if gotVerExists != wantVerExists {
		t.Fatalf("rdns.map.ver published: go=%v reference=%v", gotVerExists, wantVerExists)
	}
	if wantVerExists && (!rdnsVerPattern.MatchString(wantVer) || !rdnsVerPattern.MatchString(gotVer)) {
		t.Fatalf("unexpected version marker: reference=%q go=%q", wantVer, gotVer)
	}
}

func abbreviate(s string) string {
	if len(s) > 1500 {
		return s[:700] + "\n...\n" + s[len(s)-700:]
	}
	return s
}

func TestRDNSCycleMatchesShippedWorker(t *testing.T) {
	const now = rdnsFixtureNow
	pos := now + 86400
	neg := now + 21600
	cases := []struct {
		name string
		fx   rdnsFixture
	}{
		{"basic mix of answers, no answer and non-address lines", rdnsFixture{
			req: "203.0.113.5\n198.51.100.7\n192.0.2.9\nabc\n",
			answers: map[string][]string{
				"203.0.113.5":  {"Host.Example.COM."},
				"198.51.100.7": {"bad_name.example."},
				"192.0.2.9":    nil,
				"abc":          nil,
			}}},
		{"batch size three and already cached addresses are skipped", rdnsFixture{
			cache: fmt.Sprintf("10.0.0.2\tcached.example\t%d\n10.0.0.4\t-\t%d\n", pos, neg),
			req:   "10.0.0.1\n10.0.0.2\n10.0.0.3\n10.0.0.4\n10.0.0.5\n10.0.0.6\n",
			answers: map[string][]string{
				"10.0.0.1": {"one.example."}, "10.0.0.3": {"three.example."},
				"10.0.0.5": {"five.example."}, "10.0.0.6": {"six.example."}}}},
		{"expired and boundary rows are neither known nor kept", rdnsFixture{
			cache: fmt.Sprintf("10.1.0.1\told.example\t%d\n10.1.0.2\tedge.example\t%d\n10.1.0.3\tlive.example\t%d\n", now-1, now, now+1),
			req:   "10.1.0.1\n10.1.0.2\n10.1.0.3\n",
			answers: map[string][]string{
				"10.1.0.1": {"new1.example."}, "10.1.0.2": {"new2.example."}, "10.1.0.3": {"never.example."}}}},
		{"duplicate cache keys: the later row wins even with a smaller expiry", rdnsFixture{
			cache:   fmt.Sprintf("10.2.0.1\ta.example\t%d\n10.2.0.1\tb.example\t%d\n10.2.0.2\tc.example\t%d\n", now+900, now+100, now+500),
			req:     "10.2.0.9\n",
			answers: map[string][]string{"10.2.0.9": {"nine.example."}}}},
		{"rows are kept byte for byte, including invalid names and extra columns", rdnsFixture{
			cache:   fmt.Sprintf("10.3.0.1\tUPPER.Example\t%d\n10.3.0.2\tx y\t%d\textra\tcols\nFE80::1\t-\t%d\n10.3.0.4\tcr.example\t%d\r\n", now+50, now+40, now+30, now+20),
			req:     "10.3.0.9\n",
			answers: map[string][]string{"10.3.0.9": {"nine.example."}}}},
		{"AWK number coercion of the expiry column", rdnsFixture{
			cache: strings.Join([]string{
				"k1\tn\t1e10", "k2\tn\t0x7fffffff", "k3\tn\t1800000100abc", "k4\tn\t.5", "k5\tn\t1800000200.5",
				"k6\tn\t 1800000300", "k7\tn\t+1800000400", "k8\tn\t010", "k9\tn\t1800000500.123456789",
				"k10\tn\t", "k11\tn", "k12\tn\t-5", "k13\tn\t1e3", "k14\tn\t1800000600e0",
			}, "\n") + "\n",
			req:     "10.4.0.1\n",
			answers: map[string][]string{"10.4.0.1": {"one.example."}}}},
		{"equal expiries sort by whole line", rdnsFixture{
			cache:   fmt.Sprintf("10.5.0.30\tc.example\t%[1]d\n10.5.0.10\ta.example\t%[1]d\n10.5.0.20\tb.example\t%[1]d\nzz\t-\t%[1]d\n10.5.0.2\tb.example\t%[1]d\n10.5.0.19\tb.example\t%[1]d\n", now+777),
			req:     "10.5.0.1\n",
			answers: map[string][]string{"10.5.0.1": {"one.example."}}}},
		{"cache without trailing newline fuses with the first new row", rdnsFixture{
			cache:   fmt.Sprintf("10.6.0.1\tkept.example\t%d", now+600),
			req:     "10.6.0.9\n10.6.0.8\n",
			answers: map[string][]string{"10.6.0.9": {"nine.example."}, "10.6.0.8": {"eight.example."}}}},
		{"request line shapes", rdnsFixture{
			req: "1.2.3.4\r\n 5.6.7.8\n9.9.9.9 \n2001:db8::1\n2001:0db8:0000:0000:0000:0000:0000:0002\nDEAD:BEEF::1\n::ffff:192.0.2.123\n\n..\n:\n1.2.3.4.5\n1.2.3.4\n",
			answers: map[string][]string{
				"2001:db8::1": {"v6a.example."}, "2001:0db8:0000:0000:0000:0000:0000:0002": {"v6b.example."},
				"DEAD:BEEF::1": {"v6c.example."}, "::ffff:192.0.2.123": {"mapped.ptr.example."}, "..": nil, ":": nil}}},
		{"request without trailing newline", rdnsFixture{
			req:     "10.7.0.1\n10.7.0.2",
			answers: map[string][]string{"10.7.0.1": {"a.example."}, "10.7.0.2": {"b.example."}}}},
		{"nothing to do leaves the cache and the version alone", rdnsFixture{
			cache:   fmt.Sprintf("10.8.0.1\tkeep.example\t%d\n", pos),
			req:     "10.8.0.1\n",
			answers: map[string][]string{"10.8.0.1": {"other.example."}}}},
		{"empty request file", rdnsFixture{cache: fmt.Sprintf("10.9.0.1\tkeep.example\t%d\n", pos)}},
		{"all cache rows expired and nothing new", rdnsFixture{
			cache: fmt.Sprintf("10.9.1.1\told.example\t%d\n", now-5), req: "\n", answers: nil}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) { compareRDNSCycle(t, tc.fx) })
	}
}

func TestRDNSPTRValidationMatchesShippedPipeline(t *testing.T) {
	long253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	long254 := long253 + "x"
	if len(long253) != 253 {
		t.Fatalf("fixture length %d", len(long253))
	}
	answers := map[string][]string{
		"10.0.1.1":  {"Mixed.Case.Example."},
		"10.0.1.2":  {"no-trailing-dot.example"},
		"10.0.1.3":  {"two.dots.example.."},
		"10.0.1.4":  {"-leading-dash.example."},
		"10.0.1.5":  {".leading-dot.example."},
		"10.0.1.6":  {"double..dot.example."},
		"10.0.1.7":  {"192.168.1.1"},
		"10.0.1.8":  {"1.2.3.4."},
		"10.0.1.9":  {"4.3.2.1.in-addr.arpa."},
		"10.0.1.10": {"x.ip6.arpa."},
		"10.0.1.11": {"nodot"},
		"10.0.1.12": {"under_score.example."},
		"10.0.1.13": {"first.example. second field"},
		"10.0.1.14": {"  leading-blank.example."},
		"10.0.1.15": {"\tleading-tab.example."},
		"10.0.1.16": {"cr.example.\r"},
		"10.0.1.17": {"\vvtab.example."},
		"10.0.1.18": {""},
		"10.0.1.19": {"", "second.example."},
		"10.0.1.20": {"bad_first.example.", "good.example."},
		"10.0.1.21": {long253 + "."},
		"10.0.1.22": {long254 + "."},
		"10.0.1.23": {"K\u212a.example."}, // KELVIN SIGN must not fold to "k"
		"10.0.1.24": {"\u0130stanbul.example."},
		"10.0.1.25": {"caf\u00e9.example."},
		"10.0.1.26": {"."},
		"10.0.1.27": {".."},
		"10.0.1.28": {"a.b"},
		"10.0.1.29": {"0.example"},
		"10.0.1.30": {"trailing-dash-.example."},
		"10.0.1.31": {"a.b-"},
		"10.0.1.32": {"A.B.C.D.E.F.G.H."},
		"10.0.1.33": {"xn--bcher-kva.example."},
		"10.0.1.34": {"1e3.example."},
	}
	// The CR/VT answers depend on the BusyBox version: the target (OpenWrt 24.10,
	// BusyBox v1.36.1) treats every isspace() byte as a $1 separator, which is
	// what awkFirstField encodes; a v1.37.0 awk keeps CR/VT/FF inside $1. Compare
	// them only when the local reference awk behaves like the target.
	if !busyBoxAWKDefaultFSSplitsCRVT(t, requireBusyBox(t)) {
		t.Logf("local BusyBox awk keeps CR/VT/FF inside $1 (v1.37.0); skipping fixtures 10.0.1.16/17, which encode the v1.36.1 behaviour")
		delete(answers, "10.0.1.16")
		delete(answers, "10.0.1.17")
	}
	keys := make([]string, 0, len(answers))
	for k := range answers {
		keys = append(keys, k)
	}
	// Three addresses per cycle: batch the fixtures.
	sortStrings(keys)
	for i := 0; i < len(keys); i += rdnsBatch {
		end := i + rdnsBatch
		if end > len(keys) {
			end = len(keys)
		}
		batch := keys[i:end]
		sub := map[string][]string{}
		for _, k := range batch {
			sub[k] = answers[k]
		}
		t.Run(strings.Join(batch, ","), func(t *testing.T) {
			compareRDNSCycle(t, rdnsFixture{req: strings.Join(batch, "\n") + "\n", answers: sub})
		})
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func TestRDNSMergeCapKeepsLongestLivedRowsLikeShippedWorker(t *testing.T) {
	const now = rdnsFixtureNow
	var cache strings.Builder
	// 4100 live rows with many ties and some duplicate keys, in scrambled order.
	r := rand.New(rand.NewSource(94))
	for i := 0; i < 4100; i++ {
		key := fmt.Sprintf("10.%d.%d.%d", 20+r.Intn(4), r.Intn(256), r.Intn(256))
		ex := now + 1 + int64(r.Intn(300))
		name := "-"
		if r.Intn(2) == 0 {
			name = fmt.Sprintf("h%d.example", i)
		}
		fmt.Fprintf(&cache, "%s\t%s\t%d\n", key, name, ex)
	}
	compareRDNSCycle(t, rdnsFixture{
		cache:   cache.String(),
		req:     "172.16.0.1\n",
		answers: map[string][]string{"172.16.0.1": {"new.example."}},
	})
}

// A seeded random walk over every input class, compared row for row with the
// shipped worker.
func TestRDNSCycleRandomizedAgainstShippedWorker(t *testing.T) {
	r := rand.New(rand.NewSource(1994))
	exprs := []string{"%d", "%d", "%d", "%d.5", "%de0", "%dabc", " %d", "+%d", "0x%x", "%d.000000001"}
	names := []string{"ok.example", "UP.example", "-", "bad name", "x_y.example", "a.b", "nodot", "1.2.3.4", "", "dup.example"}
	reqs := []string{"10.50.0.%d", "2001:db8::%x", "FE80::%X", "abc", "10.50.0.%d ", "10.50.0.%d\r", "1.2", "::"}
	for iter := 0; iter < 60; iter++ {
		var cache, req strings.Builder
		for i, n := 0, r.Intn(14); i < n; i++ {
			ex := int64(rdnsFixtureNow) + int64(r.Intn(41)) - 10
			e := exprs[r.Intn(len(exprs))]
			f := fmt.Sprintf(e, ex)
			key := rdnsRandomKey(r, reqs)
			extra := ""
			if r.Intn(5) == 0 {
				extra = "\textra"
			}
			fmt.Fprintf(&cache, "%s\t%s\t%s%s\n", key, names[r.Intn(len(names))], f, extra)
		}
		answers := map[string][]string{}
		for i, n := 0, r.Intn(9); i < n; i++ {
			key := rdnsRandomKey(r, reqs)
			req.WriteString(key + "\n")
			if r.Intn(3) != 0 {
				answers[key] = []string{names[r.Intn(len(names))] + "."}
			}
		}
		t.Run(fmt.Sprintf("iteration %d", iter), func(t *testing.T) {
			compareRDNSCycle(t, rdnsFixture{cache: cache.String(), req: req.String(), answers: answers})
		})
	}
}

func rdnsRandomKey(r *rand.Rand, formats []string) string {
	f := formats[r.Intn(len(formats))]
	if strings.Contains(f, "%") {
		return fmt.Sprintf(f, r.Intn(8))
	}
	return f
}

// busyBoxAWKDefaultFSSplitsCRVT reports whether the given BusyBox awk treats a
// carriage return / vertical tab inside a record as a default-FS separator.
func busyBoxAWKDefaultFSSplitsCRVT(t *testing.T, bb string) bool {
	t.Helper()
	// Probe all three non-space C-locale isspace bytes used by the target
	// semantics; do not infer CR/FF behaviour from VT alone.
	for _, separator := range []string{"\r", "\v", "\f"} {
		cmd := exec.Command(bb, "awk", `NR == 1 { print ($1 == "x") ? "split" : "kept" }`)
		cmd.Stdin = strings.NewReader(separator + "x\n")
		res, err := cmd.Output()
		if err != nil {
			t.Fatalf("probe busybox awk separator %q: %v", separator, err)
		}
		if strings.TrimSpace(string(res)) != "split" {
			return false
		}
	}
	return true
}
