package traffic

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParsePersistTimeoutMatchesShellNormalization(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{name: "unset uses ten seconds", raw: "", want: 10 * time.Second},
		{name: "invalid uses ten seconds", raw: "nope", want: 10 * time.Second},
		{name: "suffix is invalid", raw: "10s", want: 10 * time.Second},
		{name: "leading whitespace is invalid", raw: " 12", want: 10 * time.Second},
		{name: "zero clamps to three", raw: "0", want: 3 * time.Second},
		{name: "two clamps to three", raw: "2", want: 3 * time.Second},
		{name: "minimum is retained", raw: "3", want: 3 * time.Second},
		{name: "normal value", raw: "17", want: 17 * time.Second},
		{name: "maximum is retained", raw: "120", want: 120 * time.Second},
		{name: "large value clamps to maximum", raw: "121", want: 120 * time.Second},
		{name: "leading zeros are decimal", raw: "00010", want: 10 * time.Second},
		{name: "integer overflow follows failed lower comparison", raw: "18446744073709551616", want: 3 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parsePersistTimeout(tt.raw); got != tt.want {
				t.Fatalf("parsePersistTimeout(%q)=%s, want %s", tt.raw, got, tt.want)
			}
		})
	}
}

func TestLoadConfigReadsPersistTimeoutEnvironmentOverride(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "no-config-file"))
	t.Setenv("PERSIST_TIMEOUT", "27")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("PERSIST_DIR", "")
	t.Setenv("PERSIST_DIR_5M", "")
	t.Setenv("PERSIST_DIR_1H", "")
	t.Setenv("PERSIST_DIR_1D", "")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.PersistTimeout != 27*time.Second {
		t.Fatalf("LoadConfig PersistTimeout=%s, want 27s", cfg.PersistTimeout)
	}
}

func TestLoadConfigReadsPersistTimeoutFromUCIUnlessEnvironmentOverrides(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n option persist_timeout '31'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old, had := os.LookupEnv("PERSIST_TIMEOUT")
	if err := os.Unsetenv("PERSIST_TIMEOUT"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv("PERSIST_TIMEOUT", old)
		} else {
			_ = os.Unsetenv("PERSIST_TIMEOUT")
		}
	})
	t.Setenv("TC_CONF", configPath)
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("OUT_DIR", filepath.Join(root, "out"))
	t.Setenv("PERSIST_DIR", "")
	t.Setenv("PERSIST_DIR_5M", "")
	t.Setenv("PERSIST_DIR_1H", "")
	t.Setenv("PERSIST_DIR_1D", "")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig using UCI value: %v", err)
	}
	if cfg.PersistTimeout != 31*time.Second {
		t.Fatalf("UCI PersistTimeout=%s, want 31s", cfg.PersistTimeout)
	}
	t.Setenv("PERSIST_TIMEOUT", "47")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig using environment override: %v", err)
	}
	if cfg.PersistTimeout != 47*time.Second {
		t.Fatalf("environment override PersistTimeout=%s, want 47s", cfg.PersistTimeout)
	}
}

func TestPersistTimeoutConfigMatchesShippedTCCfg(t *testing.T) {
	bb := requireBusyBox(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bb, filepath.Join(binDir, "sed")); err != nil {
		t.Fatal(err)
	}
	uci := filepath.Join(binDir, "uci")
	uciScript := "#!/bin/sh\n" +
		"case \"$1 $2 $3\" in\n" +
		"  '-q show trafficchart.global') printf \"trafficchart.global.persist_timeout='%s'\\n\" \"$UCI_TEST_TIMEOUT\" ;;\n" +
		"  '-q get trafficchart.global.persist_timeout') printf '%s\\n' \"$UCI_TEST_TIMEOUT\" ;;\n" +
		"esac\n"
	if err := os.WriteFile(uci, []byte(uciScript), 0700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		uci    string
		env    string
		envSet bool
	}{
		{name: "UCI decimal canonicalization", uci: "0017"},
		{name: "UCI lower clamp", uci: "2"},
		{name: "UCI upper clamp", uci: "121"},
		{name: "invalid UCI falls back", uci: "12s"},
		{name: "environment overrides UCI", uci: "22", env: "0002", envSet: true},
		{name: "invalid environment overrides UCI then shell defaults", uci: "22", env: "bad", envSet: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bb, "sh", "-c", `. "$TC_COMMON"; tc_cfg PERSIST_TIMEOUT 10 int; case "$PERSIST_TIMEOUT" in ''|*[!0-9]*) PERSIST_TIMEOUT=10 ;; esac; [ "$PERSIST_TIMEOUT" -ge 3 ] || PERSIST_TIMEOUT=3; [ "$PERSIST_TIMEOUT" -le 120 ] || PERSIST_TIMEOUT=120; printf '%s' "$PERSIST_TIMEOUT"`)
			env := []string{"PATH=" + binDir, "TC_COMMON=" + common, "UCI_TEST_TIMEOUT=" + tc.uci}
			if tc.envSet {
				env = append(env, "PERSIST_TIMEOUT="+tc.env)
			}
			cmd.Env = env
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("run shipped tc_cfg: %v", err)
			}
			lookup := func(name string) (string, bool) {
				if name == "PERSIST_TIMEOUT" && tc.envSet {
					return tc.env, true
				}
				return "", false
			}
			got := parsePersistTimeout(typedSetting("PERSIST_TIMEOUT", "persist_timeout", "10", "int", lookup, map[string]string{"persist_timeout": tc.uci}))
			want, err := time.ParseDuration(strings.TrimSpace(string(out)) + "s")
			if err != nil {
				t.Fatalf("parse shell result %q: %v", out, err)
			}
			if got != want {
				t.Fatalf("Go PERSIST_TIMEOUT=%s for UCI=%q env=%q, shipped tc_cfg gives %s", got, tc.uci, tc.env, want)
			}
		})
	}
}

func TestLoadConfigDetectsMissingTimeoutAppletAndLogsWhenTargetsExist(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "archive")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(root, "logger-args")
	logger := filepath.Join(binDir, "logger")
	loggerScript := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$PERSIST_TEST_LOGGER_ARGS\"\n"
	if err := os.WriteFile(logger, []byte(loggerScript), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir) // deliberately contains logger but no timeout applet
	t.Setenv("PERSIST_TEST_LOGGER_ARGS", capture)
	t.Setenv("TC_CONF", filepath.Join(root, "no-config-file"))
	t.Setenv("TC_PERSIST_ROOTS", root)
	t.Setenv("PERSIST_DIR", target)
	t.Setenv("PERSIST_DIR_5M", "")
	t.Setenv("PERSIST_DIR_1H", "")
	t.Setenv("PERSIST_DIR_1D", "")
	t.Setenv("PERSIST_TIMEOUT", "27")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("OUT_DIR", filepath.Join(root, "out"))

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.PersistTimeoutAppletMissing {
		t.Fatal("missing timeout applet was not detected")
	}
	if cfg.PersistTimeout != 27*time.Second {
		t.Fatalf("PersistTimeout=%s, want 27s", cfg.PersistTimeout)
	}
	got, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("read logger arguments: %v", err)
	}
	want := "-t\ntrafficchart\nno timeout applet: a hanging network share could stall the daemon - use a soft mount\n"
	if string(got) != want {
		t.Fatalf("logger arguments=%q, want %q", got, want)
	}
}

func TestLoadConfigRecognizesTimeoutAppletInPATH(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	timeout := filepath.Join(binDir, "timeout")
	if err := os.WriteFile(timeout, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("TC_CONF", filepath.Join(root, "no-config-file"))
	t.Setenv("PERSIST_DIR", "")
	t.Setenv("PERSIST_DIR_5M", "")
	t.Setenv("PERSIST_DIR_1H", "")
	t.Setenv("PERSIST_DIR_1D", "")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("OUT_DIR", filepath.Join(root, "out"))
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.PersistTimeoutAppletMissing {
		t.Fatal("executable timeout applet in PATH was not recognized")
	}
}

func TestPersistenceOperationTimeoutUsesFourSecondsForFinalFlush(t *testing.T) {
	if got := persistenceOperationTimeout(17*time.Second, false); got != 17*time.Second {
		t.Fatalf("regular persistence timeout=%s, want 17s", got)
	}
	if got := persistenceOperationTimeout(17*time.Second, true); got != 4*time.Second {
		t.Fatalf("final persistence timeout=%s, want 4s", got)
	}
}

func TestPersistHelperProcessPassesFixedArguments(t *testing.T) {
	dir := t.TempDir()
	capture := filepath.Join(dir, "args")
	helper := filepath.Join(dir, "fake-trafficchartd")
	script := "#!/bin/sh\n" +
		"[ \"$1\" = persist ] || exit 91\n" +
		"shift\n" +
		"printf '%s\\n' \"$@\" > \"$PERSIST_TEST_ARGS\"\n" +
		"printf 'helper stderr must be hidden\\n' >&2\n"
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PERSIST_TEST_ARGS", capture)
	store := &historyStore{
		cfg:               Config{PersistTimeout: time.Second},
		persistExecutable: helper,
	}
	if err := store.persist("append", "/tmp/private-source", "/mnt/archive/history.jsonl"); err != nil {
		t.Fatalf("run fake persistence helper: %v", err)
	}
	got, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if want := "append\n/tmp/private-source\n/mnt/archive/history.jsonl\n"; string(got) != want {
		t.Fatalf("helper arguments=%q, want %q", got, want)
	}
}

func TestPersistHelperProcessPropagatesNonzeroExit(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "fake-trafficchartd")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 17\n"), 0700); err != nil {
		t.Fatal(err)
	}
	store := &historyStore{
		cfg:               Config{PersistTimeout: time.Second},
		persistExecutable: helper,
	}
	err := store.persist("check", "/mnt/archive")
	if err == nil || !strings.Contains(err.Error(), "exit status 17") {
		t.Fatalf("nonzero helper exit=%v, want exit status 17", err)
	}
}

func TestPersistHelperProcessIsTerminatedAtDeadline(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "blocking-trafficchartd")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexec sleep 10\n"), 0700); err != nil {
		t.Fatal(err)
	}
	store := &historyStore{
		cfg:               Config{PersistTimeout: 80 * time.Millisecond},
		persistExecutable: helper,
	}
	start := time.Now()
	err := store.persist("check", "/mnt/archive")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline error=%v, want context deadline exceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("helper termination took %s, expected prompt deadline handling", elapsed)
	}
}

func TestPersistHelperProcessDoesNotEscalatePastBusyBoxDefaultSIGTERM(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "term-ignoring-trafficchartd")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\ntrap '' TERM\nsleep 0.6\n"), 0700); err != nil {
		t.Fatal(err)
	}
	store := &historyStore{
		cfg:               Config{PersistTimeout: 60 * time.Millisecond},
		persistExecutable: helper,
	}
	start := time.Now()
	if err := store.persist("check", "/mnt/archive"); err != nil {
		t.Fatalf("TERM-ignoring helper should exit normally after its sleep: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 500*time.Millisecond {
		t.Fatalf("helper was force-killed after %s; BusyBox timeout without -k only sends SIGTERM", elapsed)
	}
}

func TestMissingTimeoutAppletLeavesHelperUnbounded(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "slow-trafficchartd")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexec sleep 0.15\n"), 0700); err != nil {
		t.Fatal(err)
	}
	store := &historyStore{
		cfg: Config{
			PersistTimeout:              30 * time.Millisecond,
			PersistTimeoutAppletMissing: true,
		},
		persistExecutable: helper,
	}
	start := time.Now()
	if err := store.persist("check", "/mnt/archive"); err != nil {
		t.Fatalf("helper without timeout applet: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 120*time.Millisecond {
		t.Fatalf("helper completed after %s; expected no 30ms timeout", elapsed)
	}
}
