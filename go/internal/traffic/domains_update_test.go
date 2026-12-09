package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCompileDomainListKeepsAppsGroupsAndRegex(t *testing.T) {
	input := `  - name: browser
    length: 2
      - "domain:example.com"
      - "full:login.example.com"
      - "keyword:cdn"
  - name: category-porn
    length: 1
      - "domain:example.com"
      - "regexp:^adult\\.example\\.[a-z]+$"
  - name: tld-cn
    length: 1
      - "domain:cn"
  - name: category-ads-all
    length: 1
      - "keyword:tracker"
`
	rows, groups, err := compileDomainList(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(rows, "\n")
	for _, want := range []string{
		"cdn\tBrowser\t",
		"=login.example.com\tBrowser\t",
		"example.com\tBrowser\tcategory-porn",
		"r:^adult\\.example\\.[a-z]+$\t\tcategory-porn",
		"~tracker\t\tcategory-ads-all",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("compiled rows missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "cn\t") {
		t.Fatalf("collection list leaked as application rule: %s", joined)
	}
	if got := strings.Join(groups, ","); got != "category-ads-all,category-porn" {
		t.Fatalf("groups=%q", got)
	}
}

func TestAWKDomainLengthMatchesShippedBusyBoxAwk(t *testing.T) {
	cases := []string{
		"10 # inline comment",
		"2trailing-text",
		"2.9",
		"1e2 trailing",
		"nonnumeric",
		"1000000",
		"  7\t# comment",
		"-3",
		"0x10",
		"0X1.8p2suffix",
		"0x1e2",
		"Inf",
		"-Infinity",
		"NaN",
		"nan(payload)",
		"-1e9999",
		"1e-9999",
		"-2147483649",
	}
	for _, raw := range cases {
		t.Run(strconv.Quote(raw), func(t *testing.T) {
			script := `printf '    length: %s\n' "$VALUE" | busybox awk '{ n=substr($0,13)+0; if(n>999999)n=999999; printf "%06d\n", n }'`
			want := strings.TrimSpace(runBusyBoxScript(t, script, []string{"VALUE=" + raw}))
			got := fmt.Sprintf("%06d", awkDomainLength(raw))
			if got != want {
				t.Fatalf("awkDomainLength(%q)=%q, BusyBox awk=%q", raw, got, want)
			}
		})
	}
}

func TestCompileDomainListAcceptsLinesWithinDownloaderSizeLimit(t *testing.T) {
	// The shell's AWK pipeline accepts long individual records; the Go parser
	// must not introduce bufio.Scanner's default 64 KiB / previous 4 MiB limit.
	input := "lists:\n  - name: browser\n    length: 1\n    rules:\n      - \"domain:example.com\"\n" +
		"#" + strings.Repeat("x", 5*1024*1024) + "\n" +
		"  - name: category-ads-all\n    length: 1\n    rules:\n      - \"domain:ads.example\"\n"
	rows, groups, err := compileDomainList(strings.NewReader(input))
	if err != nil {
		t.Fatalf("compile valid input with a 5 MiB comment line: %v", err)
	}
	if !strings.Contains(strings.Join(rows, "\n"), "example.com\tBrowser\t") {
		t.Fatalf("long comment line changed compiled rules: %q", rows)
	}
	if strings.Join(groups, ",") != "category-ads-all" {
		t.Fatalf("unexpected category groups: %q", groups)
	}
}

func TestDomainFetchAttemptsMatchesBusyBoxShell(t *testing.T) {
	cases := map[string]struct {
		raw  string
		want int64
	}{
		"unset-default":                {raw: "", want: 3},
		"one-attempt":                  {raw: "1", want: 1},
		"five-attempts":                {raw: "5", want: 5},
		"zero-attempts":                {raw: "0", want: 0},
		"leading-plus":                 {raw: "+2", want: 2},
		"leading-minus":                {raw: "-2", want: 0},
		"surrounding-spaces":           {raw: " 2 ", want: 2},
		"surrounding-ascii-whitespace": {raw: " \t\v\f\r\n+02\t\n", want: 2},
		"leading-zeroes":               {raw: "002", want: 2},
		"invalid-text":                 {raw: "abc", want: 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("FETCH_TRIES", tc.raw)
			script := `tries="${FETCH_TRIES:-3}"; try=0; while [ "$try" -lt "$tries" ]; do try=$((try+1)); done; printf '%s\n' "$try"`
			wantText := strings.TrimSpace(runBusyBoxScript(t, script, []string{"FETCH_TRIES=" + tc.raw}))
			want, err := strconv.ParseInt(wantText, 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox retry count %q: %v", wantText, err)
			}
			if want != tc.want {
				t.Fatalf("test case error: BusyBox returned %d, want %d", want, tc.want)
			}
			if got := domainFetchAttempts(); got != want {
				t.Fatalf("domainFetchAttempts()=%d; BusyBox shell=%d", got, want)
			}
		})
	}
	if got := domainFetchTimeout(); got != 100*time.Second {
		t.Fatalf("domainFetchTimeout()=%s, want fixed shell timeout 100s", got)
	}
}

func TestDomainCountLinesMatchesBusyBoxWc(t *testing.T) {
	cases := map[string][]byte{
		"empty":              nil,
		"two terminated":     []byte("one\ntwo\n"),
		"unterminated final": []byte("one\ntwo"),
		"long physical line": []byte(strings.Repeat("x", 5*1024*1024) + "\n"),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "domains")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			wantText := strings.TrimSpace(runBusyBoxScript(t, `wc -l < "$FILE"`, []string{"FILE=" + path}))
			want, err := strconv.ParseInt(wantText, 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox wc output %q: %v", wantText, err)
			}
			if got := countLines(path); int64(got) != want {
				t.Fatalf("countLines()=%d; BusyBox wc -l=%d", got, want)
			}
		})
	}
}

func TestDomainUpdaterDirectoryAndLockModesMatchShellUmask(t *testing.T) {
	t.Setenv("FETCH_TRIES", "1")
	root := t.TempDir()
	oldUmask := syscall.Umask(0027)
	defer syscall.Umask(oldUmask)

	// The shell creates DB_DIR with mkdir -p but never creates the lock parent.
	dbDir := filepath.Join(root, "cache-missing-lock-parent", "trafficchart-db")
	lockPath := filepath.Join(root, "not-created", "run", "domains.lock")
	options := defaultDomainUpdateOptions()
	options.dbDir, options.lockPath = dbDir, lockPath
	if err := updateDomainDatabaseWithOptions(context.Background(), false, 7, options); err == nil {
		t.Fatal("update succeeded without an existing lock parent directory")
	}
	info, err := os.Stat(dbDir)
	if err != nil {
		t.Fatalf("DB_DIR was not created: %v", err)
	}
	if got := info.Mode().Perm(); got != 0750 {
		t.Fatalf("DB_DIR mode=%04o, want mkdir -p mode 0750 under umask 0027", got)
	}
	if _, err := os.Stat(filepath.Dir(lockPath)); !os.IsNotExist(err) {
		t.Fatalf("lock parent was unexpectedly created: %v", err)
	}

	// A newly created lock uses the shell's ordinary 0666 creation mode and
	// therefore inherits the caller's umask; it is not forcibly chmod 0600.
	dbDir = filepath.Join(root, "cache-lock-mode", "trafficchart-db")
	lockPath = filepath.Join(root, "existing-run", "domains.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0755); err != nil {
		t.Fatal(err)
	}
	options = defaultDomainUpdateOptions()
	options.dbDir, options.lockPath, options.apiBase = dbDir, lockPath, "://invalid-url"
	if err := updateDomainDatabaseWithOptions(context.Background(), false, 7, options); err == nil {
		t.Fatal("invalid API URL unexpectedly succeeded")
	}
	lockInfo, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("lock file missing: %v", err)
	}
	if got := lockInfo.Mode().Perm(); got != 0640 {
		t.Fatalf("lock mode=%04o, want 0640 under umask 0027", got)
	}
}

func TestDomainLastSuccessParsingMatchesBusyBoxShell(t *testing.T) {
	cases := map[string]string{
		"decimal":               "last_success=12345\n",
		"negative rejected":     "last_success=-12345\n",
		"plus sign rejected":    "last_success=+12345\n",
		"leading whitespace":    "last_success= 12345\n",
		"trailing whitespace":   "last_success=12345 \n",
		"first duplicate wins":  "last_success=bad\nlast_success=12345\n",
		"first valid duplicate": "last_success=12345\nlast_success=bad\n",
		"empty first duplicate": "last_success=\nlast_success=12345\n",
		"non digit text":        "last_success=12345seconds\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			wantText := strings.TrimSpace(runBusyBoxScript(t, `value=$(sed -n 's/^last_success=//p' "$FILE" | head -n1); case "$value" in ''|*[!0-9]*) value=0 ;; esac; printf '%s\n' "$value"`, []string{"FILE=" + path}))
			want, err := strconv.ParseInt(wantText, 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox last_success %q: %v", wantText, err)
			}
			got := readDomainState(path).LastSuccess
			if got != want {
				t.Fatalf("LastSuccess=%d, BusyBox shell selected %d", got, want)
			}
		})
	}
}

func TestParseYAMLScalarAndNormalizeDomainRegexp(t *testing.T) {
	if got := parseYAMLScalar(`"regexp:^foo\\.example\\d+$"`); got != `regexp:^foo\.example\d+$` {
		t.Fatalf("parseYAMLScalar=%q", got)
	}
	if got := normalizeDomainRegexp(`^foo\.example\d+\s+\w+$`); got != `^foo\.example[0-9]+[[:space:]]+[A-Za-z0-9_]+$` {
		t.Fatalf("normalizeDomainRegexp=%q", got)
	}
}

func TestDomainDatabasePublishPair(t *testing.T) {
	dir := t.TempDir()
	domains := filepath.Join(dir, "domains")
	groups := filepath.Join(dir, "groups")
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(domains, []byte("old\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groups, []byte("old-group\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := publishDomainPair(domains, groups, []byte("new\n"), []byte("new-group\n"), work); err != nil {
		t.Fatal(err)
	}
	gotDomains, _ := os.ReadFile(domains)
	gotGroups, _ := os.ReadFile(groups)
	if string(gotDomains) != "new\n" || string(gotGroups) != "new-group\n" {
		t.Fatalf("unexpected published pair: %q / %q", gotDomains, gotGroups)
	}
}

func TestDomainUpdateDownloadsVerifiesAndSkipsRecentSuccess(t *testing.T) {
	yml := []byte(`lists:
  - name: browser
    length: 2
    rules:
      - "domain:example.com"
  - name: category-porn
    length: 1
    rules:
      - "domain:adult.example"
`)
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Path {
		case "/releases/latest":
			_, _ = io.WriteString(w, `{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
		case "/releases/assets/10":
			_, _ = w.Write(yml)
		case "/releases/assets/11":
			_, _ = w.Write(checksum)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	dbDir := filepath.Join(t.TempDir(), "db")
	options := defaultDomainUpdateOptions()
	options.dbDir = dbDir
	options.lockPath = filepath.Join(t.TempDir(), "update.lock")
	options.apiBase = server.URL
	options.minRules = 1

	if err := updateDomainDatabaseWithOptions(context.Background(), false, 7, options); err != nil {
		t.Fatal(err)
	}
	gotDomains, err := os.ReadFile(filepath.Join(dbDir, "domains"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotDomains), "example.com\tBrowser") {
		t.Fatalf("unexpected compiled domain list: %s", gotDomains)
	}
	state := readDomainState(filepath.Join(dbDir, "state"))
	if state.Status != "OK" || state.Format != domainDBFormat || state.LastSuccess == 0 {
		t.Fatalf("unexpected updater state: %#v", state)
	}
	if err := updateDomainDatabaseWithOptions(context.Background(), true, 7, options); err != nil {
		t.Fatal(err)
	}
	if requests != 3 {
		t.Fatalf("not-due run made more HTTP requests: %d", requests)
	}
}

func TestDomainUpdateKeepsStartTimestampAndStoresCompletionSeparately(t *testing.T) {
	yml := []byte(`lists:
  - name: browser
    length: 1
    rules:
      - "domain:example.com"
  - name: category-ads-all
    length: 1
    rules:
      - "domain:ads.example"
`)
	digest := sha256.Sum256(yml)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  dlc.dat_plain.yml\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			_, _ = io.WriteString(w, `{"assets":[{"id":10,"name":"dlc.dat_plain.yml"},{"id":11,"name":"dlc.dat_plain.yml.sha256sum"}]}`)
		case "/releases/assets/10":
			time.Sleep(1200 * time.Millisecond)
			_, _ = w.Write(yml)
		case "/releases/assets/11":
			_, _ = w.Write(checksum)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	dbDir := filepath.Join(t.TempDir(), "db")
	options := defaultDomainUpdateOptions()
	options.dbDir = dbDir
	options.lockPath = filepath.Join(t.TempDir(), "update.lock")
	options.apiBase = server.URL
	options.minRules = 1
	if err := updateDomainDatabaseWithOptions(context.Background(), false, 7, options); err != nil {
		t.Fatal(err)
	}
	state := readDomainState(filepath.Join(dbDir, "state"))
	if state.LastSuccess <= state.LastAttempt {
		t.Fatalf("last_attempt=%d should retain start time and precede delayed last_success=%d", state.LastAttempt, state.LastSuccess)
	}
}

func TestDomainWatchIntervalReadsConfiguredEnvironment(t *testing.T) {
	t.Setenv("TC_DOMAINS_CHECK_INTERVAL", "1")
	if got := domainWatchInterval(); got != time.Second {
		t.Fatalf("domainWatchInterval() = %s, want one second", got)
	}
}

func TestDomainWatchIntervalMatchesLegacyValidation(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{name: "empty defaults", raw: "", want: 6 * time.Hour},
		{name: "malformed defaults", raw: "one", want: 6 * time.Hour},
		{name: "zero defaults", raw: "0", want: 6 * time.Hour},
		{name: "negative defaults", raw: "-1", want: 6 * time.Hour},
		{name: "signed value defaults", raw: "+1", want: 6 * time.Hour},
		{name: "leading space defaults", raw: " 30", want: 6 * time.Hour},
		{name: "trailing space defaults", raw: "30 ", want: 6 * time.Hour},
		{name: "embedded tab defaults", raw: "3\t0", want: 6 * time.Hour},
		{name: "embedded newline defaults", raw: "3\n0", want: 6 * time.Hour},
		{name: "one second is accepted", raw: "1", want: time.Second},
		{name: "sub-minute value is accepted", raw: "59", want: 59 * time.Second},
		{name: "leading zeroes are decimal", raw: "001", want: time.Second},
		{name: "default interval", raw: "21600", want: 6 * time.Hour},
		{name: "duration overflow defaults", raw: "9223372036854775807", want: 6 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseDomainWatchInterval(tc.raw); got != tc.want {
				t.Fatalf("parseDomainWatchInterval(%q) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}
}

// TestDomainWatchIntervalMatchesShippedBusyBoxShell compares Go with the
// exact WATCH_INTERVAL assignment and case-pattern validation used by the
// shipped trafficchart-domains-update --watch branch. In particular, shell
// does not trim whitespace before matching the decimal-only pattern.
func TestDomainWatchIntervalMatchesShippedBusyBoxShell(t *testing.T) {
	cases := []string{"", "1", "001", " 30", "30 ", "3\t0", "3\n0", "+30", "0", "21600"}
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-domains-update"))
	if err != nil {
		t.Fatalf("read shipped updater: %v", err)
	}
	lines := strings.Split(string(source), "\n")
	snippet := ""
	for i := 0; i+1 < len(lines); i++ {
		if lines[i] == `    WATCH_INTERVAL="${TC_DOMAINS_CHECK_INTERVAL:-21600}"` &&
			lines[i+1] == `    case "$WATCH_INTERVAL" in ''|*[!0-9]*|0) WATCH_INTERVAL=21600 ;; esac` {
			snippet = lines[i] + "\n" + lines[i+1] + `
    printf '%s\n' "$WATCH_INTERVAL"`
			break
		}
	}
	if snippet == "" {
		t.Fatal("could not extract WATCH_INTERVAL validation from shipped updater")
	}
	for _, raw := range cases {
		t.Run(strconv.Quote(raw), func(t *testing.T) {
			wantText := strings.TrimSpace(runBusyBoxScript(t, snippet, []string{"TC_DOMAINS_CHECK_INTERVAL=" + raw}))
			wantSeconds, err := strconv.ParseInt(wantText, 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox reference %q: %v", wantText, err)
			}
			got := parseDomainWatchInterval(raw)
			want := time.Duration(wantSeconds) * time.Second
			if got != want {
				t.Fatalf("parseDomainWatchInterval(%q)=%s; shipped BusyBox shell selects %s seconds", raw, got, wantText)
			}
		})
	}
}

func TestDomainUpdateLoopHandlesManualSignalAndScheduledRuns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 4)
	ticks := make(chan time.Time, 2)
	updates := make(chan bool, 4)
	done := make(chan error, 1)
	go func() {
		done <- runDomainUpdateLoop(ctx, signals, ticks, true, 14, func(_ context.Context, ifDue bool, days int) error {
			if days != 14 {
				t.Errorf("update due days = %d, want 14", days)
			}
			updates <- ifDue
			return nil
		})
	}()
	select {
	case got := <-updates:
		if !got {
			t.Fatal("startup update should be due-aware")
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not perform initial scheduled update")
	}
	ticks <- time.Now()
	select {
	case got := <-updates:
		if !got {
			t.Fatal("timer update should be due-aware")
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not perform scheduled update")
	}
	signals <- syscall.SIGUSR1
	select {
	case got := <-updates:
		if got {
			t.Fatal("manual update must force a refresh, not apply due interval")
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not process manual refresh signal")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not stop on SIGTERM")
	}
}

func TestDomainUpdateManualOnlyModeWaitsForSignal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 2)
	updates := make(chan bool, 2)
	done := make(chan error, 1)
	go func() {
		done <- runDomainUpdateLoop(ctx, signals, nil, false, 7, func(_ context.Context, ifDue bool, _ int) error {
			updates <- ifDue
			return nil
		})
	}()
	select {
	case <-updates:
		t.Fatal("manual-only worker must not update at startup")
	case <-time.After(30 * time.Millisecond):
	}
	signals <- syscall.SIGUSR1
	select {
	case got := <-updates:
		if got {
			t.Fatal("manual-only update must be forced")
		}
	case <-time.After(time.Second):
		t.Fatal("manual-only worker did not process SIGUSR1")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("manual-only worker did not stop")
	}
}

func TestDomainUpdateLoopCancelsInflightUpdate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- runDomainUpdateLoop(ctx, nil, nil, true, 7, func(ctx context.Context, _ bool, _ int) error {
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("scheduled update did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight update did not stop after context cancellation")
	}
}

func TestReadLegacyDomainLockMarkerMatchesBusyBoxCommandSubstitution(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{name: "single trailing LF", data: "123\n"},
		{name: "multiple trailing LF bytes", data: "123\n\n\n"},
		{name: "leading spaces stay significant", data: " 123\n"},
		{name: "trailing spaces stay significant", data: "123 \n"},
		{name: "carriage return stays significant", data: "123\r\n"},
		{name: "embedded LF stays significant", data: "12\n3\n"},
		{name: "empty file", data: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "domain.lock")
			if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			shell := runBusyBoxScript(t, `value=$(cat "$LOCK_PATH" 2>/dev/null || true); printf '%s' "$value"`, []string{"LOCK_PATH=" + path})
			if got := readLegacyDomainLockMarker(path); got != shell {
				t.Fatalf("Go marker=%q, BusyBox command substitution=%q", got, shell)
			}
		})
	}
}

func TestVerifyLegacyDomainLockMatchesBusyBoxShell(t *testing.T) {
	shellDecision := func(marker, path string) string {
		t.Helper()
		script := `
lock_busy() { printf 'busy\n'; }
lock_owner_state() {
    lock_check_pid=$1
    kill -0 "$lock_check_pid" 2>/dev/null || return 1
    [ -r "/proc/$lock_check_pid/cmdline" ] || return 2
    lock_check_cmd=$(tr '\000' ' ' < "/proc/$lock_check_pid/cmdline" 2>/dev/null) || return 2
    [ -n "$lock_check_cmd" ] || return 2
    printf '%s\n' "$lock_check_cmd" | grep -Eq '(^|[[:space:]/])trafficchart-domains-update([[:space:]]|$)'
    lock_check_match=$?
    case "$lock_check_match" in
        0) return 0 ;;
        1) return 1 ;;
        *) return 2 ;;
    esac
}
lock_owner="$MARKER"
case "$lock_owner" in
    "$$") printf 'proceed\n' ;;
    ''|*[!0-9]*)
        lock_mtime=$(stat -c %Y "$LOCK_PATH" 2>/dev/null || echo 0)
        case "$lock_mtime" in ''|*[!0-9]*) lock_mtime=0 ;; esac
        [ "$lock_mtime" -gt 0 ] && [ "$NOW" -ge "$lock_mtime" ] &&
            [ $((NOW - lock_mtime)) -ge 900 ] && printf 'proceed\n' || printf 'busy\n'
        ;;
    0|1) printf 'busy\n' ;;
    *)
        if lock_owner_state "$lock_owner"; then
            printf 'busy\n'
        else
            lock_state=$?
            [ "$lock_state" -eq 2 ] && printf 'busy\n' || printf 'proceed\n'
        fi
        ;;
esac
`
		out := runBusyBoxScript(t, script, []string{
			"MARKER=" + marker,
			"LOCK_PATH=" + path,
			"NOW=" + strconv.FormatInt(time.Now().Unix(), 10),
		})
		return strings.TrimSpace(out)
	}

	cases := []struct {
		name   string
		marker string
		mtime  time.Time
		want   string
	}{
		{name: "reserved zero pid", marker: "0", mtime: time.Now().Add(-time.Hour), want: "busy"},
		{name: "reserved init pid", marker: "1", mtime: time.Now().Add(-time.Hour), want: "busy"},
		{name: "zero-padded init pid keeps literal proc path", marker: "0001", mtime: time.Now().Add(-time.Hour), want: func() string {
			if os.Geteuid() == 0 {
				return "busy"
			}
			return "proceed"
		}()},
		{name: "two-digit padded init pid keeps literal proc path", marker: "01", mtime: time.Now().Add(-time.Hour), want: func() string {
			if os.Geteuid() == 0 {
				return "busy"
			}
			return "proceed"
		}()},
		{name: "plus sign is malformed marker", marker: "+1", mtime: time.Now(), want: "busy"},
		{name: "negative is malformed marker", marker: "-1", mtime: time.Now(), want: "busy"},
		{name: "empty marker recent", marker: "", mtime: time.Now(), want: "busy"},
		{name: "malformed marker recent", marker: "not-a-pid", mtime: time.Now(), want: "busy"},
		{name: "malformed marker old", marker: "not-a-pid", mtime: time.Now().Add(-901 * time.Second), want: "proceed"},
		{name: "epoch zero is not stale", marker: "not-a-pid", mtime: time.Unix(0, 0), want: "busy"},
		{name: "future marker mtime is not stale", marker: "not-a-pid", mtime: time.Now().Add(time.Hour), want: "busy"},
		{name: "nonexistent decimal pid is stale immediately", marker: "999999999", mtime: time.Now(), want: "proceed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "domain.lock")
			if err := os.WriteFile(path, nil, 0666); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, tc.mtime, tc.mtime); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			gotErr := verifyLegacyDomainLock(tc.marker, f, time.Now())
			got := "proceed"
			if gotErr != nil {
				got = "busy"
			}
			want := shellDecision(tc.marker, path)
			if want != tc.want {
				t.Fatalf("test case fixture disagrees with expected shell result: shell=%q, expected=%q", want, tc.want)
			}
			if got != want {
				t.Fatalf("Go lock decision=%q, BusyBox shell=%q (error=%v)", got, want, gotErr)
			}
		})
	}
}

func TestIsDomainUpdaterCommandLineUsesExactTokens(t *testing.T) {
	tests := []struct {
		name string
		cmd  string
		want bool
	}{
		{
			name: "legacy executable path",
			cmd:  "/usr/libexec/trafficchart-domains-update\x00--if-due\x007",
			want: true,
		},
		{
			name: "legacy shell interpreter and script path",
			cmd:  "/bin/sh\x00/usr/lib/trafficchart/trafficchart-domains-update\x00--if-due",
			want: true,
		},
		{
			name: "Go daemon with exact subcommand",
			cmd:  "/usr/sbin/trafficchartd\x00domains-update\x00--serve",
			want: true,
		},
		{
			name: "legacy name embedded in longer executable",
			cmd:  "/usr/bin/not-trafficchart-domains-update-backup\x00--if-due",
			want: false,
		},
		{
			name: "legacy name with suffix",
			cmd:  "/usr/bin/trafficchart-domains-update.bak\x00--if-due",
			want: false,
		},
		{
			name: "daemon name embedded in longer executable",
			cmd:  "/usr/sbin/supertrafficchartd\x00domains-update",
			want: false,
		},
		{
			name: "daemon subcommand has suffix",
			cmd:  "/usr/sbin/trafficchartd\x00domains-updater",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isDomainUpdaterCommandLine([]byte(tt.cmd)); got != tt.want {
				t.Fatalf("isDomainUpdaterCommandLine(%q) = %v, want %v", tt.cmd, got, tt.want)
			}
		})
	}
}

func TestFirstDomainChecksumFieldMatchesShippedBusyBoxSed(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{name: "ordinary sha256sum line", data: strings.Repeat("a", 64) + "  dlc.dat_plain.yml\n"},
		{name: "leading whitespace stays empty", data: "  " + strings.Repeat("b", 64) + "  file\n"},
		{name: "tab delimiter", data: strings.Repeat("c", 64) + "\tfilename\n"},
		{name: "CR is POSIX whitespace", data: strings.Repeat("d", 64) + "\rfilename\n"},
		{name: "NBSP is not POSIX whitespace", data: strings.Repeat("e", 64) + "\u00a0filename\n"},
		{name: "only first line is read", data: "\n" + strings.Repeat("f", 64) + "  filename\n"},
		{name: "line without delimiter", data: strings.Repeat("9", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sed := exec.Command("busybox", "sed", `-n`, `1{s/[[:space:]].*$//;p;}`)
			sed.Stdin = strings.NewReader(tc.data)
			output, err := sed.Output()
			if err != nil {
				t.Skipf("BusyBox sed unavailable: %v", err)
			}
			want := strings.TrimSuffix(string(output), "\n")
			if got := firstDomainChecksumField([]byte(tc.data)); got != want {
				t.Fatalf("checksum field=%q want BusyBox sed %q", got, want)
			}
		})
	}
}

func TestIsDomainUpdaterCommandLineMatchesShippedBusyBoxGrep(t *testing.T) {
	pattern := `(^|[[:space:]/])trafficchart-domains-update([[:space:]]|$)`
	cases := []struct {
		name string
		cmd  string
	}{
		{name: "executable path", cmd: "/usr/libexec/trafficchart-domains-update\x00--if-due\x007"},
		{name: "script after shell", cmd: "/bin/sh\x00/usr/lib/trafficchart/trafficchart-domains-update\x00--if-due"},
		{name: "prefix separated by NBSP is not boundary", cmd: "/usr/bin\u00a0trafficchart-domains-update\x00--if-due"},
		{name: "suffix separated by NBSP is not boundary", cmd: "/usr/bin/trafficchart-domains-update\u00a0--if-due"},
		{name: "NEL is not POSIX space", cmd: "\u0085trafficchart-domains-update\u0085"},
		{name: "ASCII tab is POSIX space", cmd: "\ttrafficchart-domains-update\t--if-due"},
		{name: "longer executable name", cmd: "/usr/bin/not-trafficchart-domains-update-backup\x00--if-due"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.ReplaceAll(tc.cmd, "\x00", " ")
			grep := exec.Command("busybox", "grep", "-Eq", pattern)
			grep.Stdin = strings.NewReader(input + "\n")
			err := grep.Run()
			var want bool
			switch {
			case err == nil:
				want = true
			case func() bool {
				if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
					return true
				}
				return false
			}():
				want = false
			default:
				t.Skipf("BusyBox grep unavailable: %v", err)
			}
			if got := isDomainUpdaterCommandLine([]byte(tc.cmd)); got != want {
				t.Fatalf("Go lock match=%v BusyBox grep=%v for %q", got, want, tc.cmd)
			}
		})
	}
}

func TestBoundedDomainDaysMatchesShellDigitSemantics(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want int
	}{
		{name: "empty defaults", raw: "", want: 7},
		{name: "ordinary value", raw: "14", want: 14},
		{name: "leading zeroes", raw: "00014", want: 14},
		{name: "many leading zeroes are stripped before bounds", raw: "0000000000000000000007", want: 7},
		{name: "maximum accepted", raw: "3650", want: 3650},
		{name: "above maximum defaults", raw: "3651", want: 7},
		{name: "zero defaults", raw: "0", want: 7},
		{name: "all zeroes default after stripping", raw: "00000", want: 7},
		{name: "plus sign is not decimal digits", raw: "+14", want: 7},
		{name: "leading whitespace is rejected", raw: " 14", want: 7},
		{name: "trailing whitespace is rejected", raw: "14 ", want: 7},
		{name: "embedded newline is rejected", raw: "14\n", want: 7},
		{name: "non-digit is rejected", raw: "14days", want: 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := boundedDomainDays(tt.raw); got != tt.want {
				t.Fatalf("boundedDomainDays(%q) = %d, want %d", tt.raw, got, tt.want)
			}
		})
	}
}

func TestDomainWatchDaysConsumesOnlySecondShellArgument(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{name: "no days argument defaults", args: []string{"--watch"}, want: 7},
		{name: "valid days argument", args: []string{"--watch", "14"}, want: 14},
		{name: "later arguments are ignored like shell positional handling", args: []string{"--watch", "14", "ignored", "extra"}, want: 14},
		{name: "invalid second argument defaults", args: []string{"--watch", "+14", "14"}, want: 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := domainWatchDays(tt.args); got != tt.want {
				t.Fatalf("domainWatchDays(%q) = %d, want %d", tt.args, got, tt.want)
			}
		})
	}
}

func TestCopyFilePreservesBusyBoxCPPMetadata(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	if err := os.Symlink(busybox, filepath.Join(bin, "cp")); err != nil {
		t.Fatalf("link BusyBox cp applet: %v", err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := t.TempDir()
	bbSource := filepath.Join(dir, "busybox-source")
	goSource := filepath.Join(dir, "go-source")
	bbCopy := filepath.Join(dir, "busybox-copy")
	goCopy := filepath.Join(dir, "go-copy")
	content := []byte("previous domain database\n")
	for _, path := range []string{bbSource, goSource} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		atime := time.Unix(1_600_000_000, 123_000_000)
		mtime := time.Unix(1_600_000_123, 456_000_000)
		if err := os.Chtimes(path, atime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	if output, err := exec.Command(busybox, "cp", "-p", bbSource, bbCopy).CombinedOutput(); err != nil {
		t.Fatalf("BusyBox cp -p: %v: %s", err, output)
	}
	if err := copyFile(goSource, goCopy); err != nil {
		t.Fatalf("Go copyFile: %v", err)
	}
	bbInfo, err := os.Stat(bbCopy)
	if err != nil {
		t.Fatal(err)
	}
	goInfo, err := os.Stat(goCopy)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := goInfo.Mode().Perm(), bbInfo.Mode().Perm(); got != want {
		t.Fatalf("copy mode=%04o, BusyBox cp -p mode=%04o", got, want)
	}
	if !goInfo.ModTime().Equal(bbInfo.ModTime()) {
		t.Fatalf("copy mtime=%s, BusyBox cp -p mtime=%s", goInfo.ModTime(), bbInfo.ModTime())
	}
	bbStat, bbOK := bbInfo.Sys().(*syscall.Stat_t)
	goStat, goOK := goInfo.Sys().(*syscall.Stat_t)
	if bbOK && goOK {
		if goStat.Uid != bbStat.Uid || goStat.Gid != bbStat.Gid {
			t.Fatalf("copy owner=%d:%d, BusyBox cp -p owner=%d:%d", goStat.Uid, goStat.Gid, bbStat.Uid, bbStat.Gid)
		}
		bbAtime := time.Unix(int64(bbStat.Atim.Sec), int64(bbStat.Atim.Nsec))
		goAtime := time.Unix(int64(goStat.Atim.Sec), int64(goStat.Atim.Nsec))
		if !goAtime.Equal(bbAtime) {
			t.Fatalf("copy atime=%s, BusyBox cp -p atime=%s", goAtime, bbAtime)
		}
	}
}

func TestDomainDatabasePublishRollbackRestoresOriginalMetadata(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	domains := filepath.Join(dir, "domains")
	groups := filepath.Join(dir, "groups")
	for path, fixture := range map[string]struct {
		data []byte
		mode os.FileMode
		sec  int64
	}{
		domains: {data: []byte("old domains\n"), mode: 0o600, sec: 1_600_000_123},
		groups:  {data: []byte("old groups\n"), mode: 0o640, sec: 1_600_000_456},
	} {
		if err := os.WriteFile(path, fixture.data, fixture.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, fixture.mode); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(fixture.sec, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	calls := 0
	err := publishDomainPairWithRename(domains, groups, []byte("new domains\n"), []byte("new groups\n"), work, func(oldPath, newPath string) error {
		calls++
		if calls == 2 {
			return errors.New("injected second rename failure")
		}
		return os.Rename(oldPath, newPath)
	})
	if err == nil || !strings.Contains(err.Error(), "previous database restored") {
		t.Fatalf("publish error=%v, want successful rollback after second rename failure", err)
	}
	if calls != 2 {
		t.Fatalf("rename calls=%d, want 2", calls)
	}
	for path, want := range map[string]struct {
		data []byte
		mode os.FileMode
		sec  int64
	}{
		domains: {data: []byte("old domains\n"), mode: 0o600, sec: 1_600_000_123},
		groups:  {data: []byte("old groups\n"), mode: 0o640, sec: 1_600_000_456},
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, want.data) || info.Mode().Perm() != want.mode || info.ModTime().Unix() != want.sec {
			t.Fatalf("rollback did not restore %s: data=%q mode=%04o mtime=%d", path, data, info.Mode().Perm(), info.ModTime().Unix())
		}
	}
}

func TestDomainDatabasePublishFirstRenameFailureRollsBackExistingPair(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	domains := filepath.Join(dir, "domains")
	groups := filepath.Join(dir, "groups")
	for path, fixture := range map[string]struct {
		data []byte
		mode os.FileMode
		sec  int64
	}{
		domains: {data: []byte("old domains\n"), mode: 0o600, sec: 1_600_000_123},
		groups:  {data: []byte("old groups\n"), mode: 0o640, sec: 1_600_000_456},
	} {
		if err := os.WriteFile(path, fixture.data, fixture.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, fixture.mode); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(fixture.sec, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	calls := 0
	err := publishDomainPairWithRename(domains, groups, []byte("new domains\n"), []byte("new groups\n"), work, func(oldPath, newPath string) error {
		calls++
		if calls == 1 {
			return errors.New("injected first rename failure")
		}
		return os.Rename(oldPath, newPath)
	})
	if err == nil || err.Error() != "domain rule publish failed; previous database retained" {
		t.Fatalf("publish error=%v, want original first-rename failure message", err)
	}
	if calls != 1 {
		t.Fatalf("rename calls=%d, want exactly one", calls)
	}
	for path, want := range map[string]struct {
		data []byte
		mode os.FileMode
		sec  int64
	}{
		domains: {data: []byte("old domains\n"), mode: 0o600, sec: 1_600_000_123},
		groups:  {data: []byte("old groups\n"), mode: 0o640, sec: 1_600_000_456},
	} {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if !bytes.Equal(data, want.data) || info.Mode().Perm() != want.mode || info.ModTime().Unix() != want.sec {
			t.Fatalf("first-rename rollback did not restore %s: data=%q mode=%04o mtime=%d", path, data, info.Mode().Perm(), info.ModTime().Unix())
		}
	}
}

func TestDomainDatabasePublishGroupsChmodFailureRollsBackFirstRename(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	domains := filepath.Join(dir, "domains")
	groups := filepath.Join(dir, "groups")
	if err := os.WriteFile(domains, []byte("old domains\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(domains, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groups, []byte("old groups\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(groups, 0o640); err != nil {
		t.Fatal(err)
	}

	ops := defaultDomainPublishOps()
	baseChmod := ops.chmod0644
	baseMove := ops.moveReplace
	chmodCalls := 0
	moveCalls := 0
	ops.chmod0644 = func(path string) error {
		chmodCalls++
		if filepath.Base(path) == "groups.new" {
			if moveCalls != 1 {
				t.Fatalf("groups.new chmod occurred after %d renames, want exactly one", moveCalls)
			}
			return errors.New("injected groups chmod failure")
		}
		return baseChmod(path)
	}
	ops.moveReplace = func(src, dst string) error {
		moveCalls++
		return baseMove(src, dst)
	}
	err := publishDomainPairWithOps(domains, groups, []byte("new domains\n"), []byte("new groups\n"), work, ops)
	if err == nil || err.Error() != "category-group publish failed; previous database restored" {
		t.Fatalf("publish error=%v, want original groups-chmod failure message", err)
	}
	if chmodCalls != 2 {
		t.Fatalf("chmod calls=%d, want domains chmod before first rename and groups chmod after it", chmodCalls)
	}
	for path, want := range map[string]struct {
		data []byte
		mode os.FileMode
	}{
		domains: {data: []byte("old domains\n"), mode: 0o600},
		groups:  {data: []byte("old groups\n"), mode: 0o640},
	} {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if !bytes.Equal(data, want.data) || info.Mode().Perm() != want.mode {
			t.Fatalf("groups-chmod rollback did not restore %s: data=%q mode=%04o", path, data, info.Mode().Perm())
		}
	}
}

func TestDomainDatabasePublishRollbackRemovesPreviouslyAbsentOutput(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	domains := filepath.Join(dir, "domains")
	groups := filepath.Join(dir, "groups")
	if err := os.WriteFile(groups, []byte("old groups\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(groups, 0o640); err != nil {
		t.Fatal(err)
	}
	calls := 0
	err := publishDomainPairWithRename(domains, groups, []byte("new domains\n"), []byte("new groups\n"), work, func(oldPath, newPath string) error {
		calls++
		if calls == 2 {
			return errors.New("injected second rename failure")
		}
		return os.Rename(oldPath, newPath)
	})
	if err == nil || err.Error() != "category-group publish failed; previous database restored" {
		t.Fatalf("publish error=%v, want category-group failure with rollback", err)
	}
	if _, statErr := os.Lstat(domains); !os.IsNotExist(statErr) {
		t.Fatalf("previously absent domains output remains after rollback: %v", statErr)
	}
	data, readErr := os.ReadFile(groups)
	if readErr != nil || string(data) != "old groups\n" {
		t.Fatalf("groups rollback data=%q, err=%v", data, readErr)
	}
	info, statErr := os.Stat(groups)
	if statErr != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("groups rollback mode/info=%v, err=%v", info, statErr)
	}
}

func TestDomainDatabasePublishRollbackFailureUsesOriginalIncompleteMessage(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	domains := filepath.Join(dir, "domains")
	groups := filepath.Join(dir, "groups")
	if err := os.WriteFile(domains, []byte("old domains\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groups, []byte("old groups\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	ops := defaultDomainPublishOps()
	baseCopy := ops.copyPreserve
	copyCalls := 0
	ops.copyPreserve = func(src, dst string) error {
		copyCalls++
		if copyCalls == 3 { // First rollback copy (domains), after two backups.
			return errors.New("injected rollback copy failure")
		}
		return baseCopy(src, dst)
	}
	moveCalls := 0
	baseMove := ops.moveReplace
	ops.moveReplace = func(src, dst string) error {
		moveCalls++
		if moveCalls == 2 {
			return errors.New("injected second rename failure")
		}
		return baseMove(src, dst)
	}
	err := publishDomainPairWithOps(domains, groups, []byte("new domains\n"), []byte("new groups\n"), work, ops)
	const want = "category-group publish failed and rollback was incomplete; verify domain database files"
	if err == nil || err.Error() != want {
		t.Fatalf("rollback error=%v, want %q", err, want)
	}
	if copyCalls != 4 {
		t.Fatalf("copy calls=%d, want both rollback copies attempted after the injected failure", copyCalls)
	}
	if moveCalls != 2 {
		t.Fatalf("move calls=%d, want failed second move", moveCalls)
	}
	groupsData, readErr := os.ReadFile(groups)
	if readErr != nil || string(groupsData) != "old groups\n" {
		t.Fatalf("rollback did not attempt/complete groups restore: data=%q err=%v", groupsData, readErr)
	}
}

func TestDomainDatabasePublishBackupFailuresUseOriginalMessages(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	domains := filepath.Join(dir, "domains")
	groups := filepath.Join(dir, "groups")
	if err := os.Mkdir(domains, 0o700); err != nil {
		t.Fatal(err)
	}
	err := publishDomainPair(domains, groups, []byte("new domains\n"), []byte("new groups\n"), work)
	if err == nil || err.Error() != "cannot back up existing domain rules before publish" {
		t.Fatalf("domain backup error=%v, want original failure text", err)
	}

	if err := os.Remove(domains); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(domains, []byte("old domains\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(groups, 0o700); err != nil {
		t.Fatal(err)
	}
	err = publishDomainPair(domains, groups, []byte("new domains\n"), []byte("new groups\n"), work)
	if err == nil || err.Error() != "cannot back up existing category groups before publish" {
		t.Fatalf("groups backup error=%v, want original failure text", err)
	}
	data, readErr := os.ReadFile(domains)
	if readErr != nil || string(data) != "old domains\n" {
		t.Fatalf("live domains changed after backup failure: data=%q err=%v", data, readErr)
	}
}
