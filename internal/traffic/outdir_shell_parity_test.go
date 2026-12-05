package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type shellEnvValue struct {
	value   string
	present bool
}

const shellOutDirAssignment = `OUT_DIR="${OUT_DIR:-/var/run/trafficchart}"`

func setTestEnvPresence(t *testing.T, key, value string, present bool) {
	t.Helper()
	old, hadOld := os.LookupEnv(key)
	if present {
		if err := os.Setenv(key, value); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadOld {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

// busyBoxShellValue executes the exact parameter-expansion contract shipped
// in the selected source script. Tests compare the Go path with BusyBox ash,
// rather than with a reimplemented Go expectation.
func busyBoxShellValue(t *testing.T, worker string, required []string, snippet string, env map[string]shellEnvValue) string {
	t.Helper()
	bb := requireBusyBox(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	scriptPath := filepath.Join(root, "traffic-chart_original", worker)
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range required {
		if !strings.Contains(string(script), fragment) {
			t.Fatalf("%s no longer contains expected shell fragment %q", worker, fragment)
		}
	}
	cmd := exec.Command(bb, "sh", "-c", snippet)
	cmd.Env = make([]string, 0, len(os.Environ())+len(env))
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if _, replaced := env[key]; !replaced {
			cmd.Env = append(cmd.Env, item)
		}
	}
	for key, value := range env {
		if value.present {
			cmd.Env = append(cmd.Env, key+"="+value.value)
		}
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("BusyBox %s shell reference: %v", worker, err)
	}
	return string(out)
}

func TestAppsOutputDirMatchesBusyBoxShellAndIgnoresUCI(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n option out_dir '/tmp/from-uci'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)

	for _, tc := range []struct {
		name    string
		value   string
		present bool
	}{
		{name: "unset"},
		{name: "empty", value: "", present: true},
		{name: "ordinary", value: "/tmp/apps-out", present: true},
		{name: "whitespace-preserved", value: "  /tmp/apps-out  ", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTestEnvPresence(t, "OUT_DIR", tc.value, tc.present)
			got := appsOutputDir()
			want := busyBoxShellValue(t, "trafficchart-apps", []string{shellOutDirAssignment}, shellOutDirAssignment+`; printf '%s' "$OUT_DIR"`, map[string]shellEnvValue{
				"OUT_DIR": {value: tc.value, present: tc.present},
			})
			if got != want {
				t.Fatalf("appsOutputDir()=%q, BusyBox shell=%q", got, want)
			}
		})
	}
}

func TestCaptureOutputDirMatchesBusyBoxShellAndIgnoresUCI(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n option out_dir '/tmp/from-uci'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)

	for _, tc := range []struct {
		name    string
		value   string
		present bool
	}{
		{name: "unset"},
		{name: "empty", value: "", present: true},
		{name: "ordinary", value: "/tmp/capture-out", present: true},
		{name: "whitespace-preserved", value: "  /tmp/capture-out  ", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTestEnvPresence(t, "OUT_DIR", tc.value, tc.present)
			got := loadCaptureConfig().OutDir
			want := busyBoxShellValue(t, "trafficchart-capture", []string{shellOutDirAssignment}, shellOutDirAssignment+`; printf '%s' "$OUT_DIR"`, map[string]shellEnvValue{
				"OUT_DIR": {value: tc.value, present: tc.present},
			})
			if got != want {
				t.Fatalf("capture OutDir=%q, BusyBox shell=%q", got, want)
			}
		})
	}
}

func TestUnresolvedV6FilePathMatchesBusyBoxHostsShell(t *testing.T) {
	const outAssignment = `OUT_DIR="${OUT_DIR:-/var/run/trafficchart}"`
	const unresolvedAssignment = `UNRESOLVED_FILE="${UNRESOLVED_FILE:-$OUT_DIR/unresolved_v6}"`
	for _, tc := range []struct {
		name   string
		outDir shellEnvValue
		file   shellEnvValue
	}{
		{name: "defaults"},
		{name: "raw-out-dir", outDir: shellEnvValue{value: "  /tmp/hosts  ", present: true}},
		{name: "empty-file-uses-derived-default", outDir: shellEnvValue{value: "/tmp/hosts", present: true}, file: shellEnvValue{value: "", present: true}},
		{name: "explicit-file-preserves-whitespace", outDir: shellEnvValue{value: "/tmp/hosts", present: true}, file: shellEnvValue{value: "  /tmp/unresolved  ", present: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTestEnvPresence(t, "OUT_DIR", tc.outDir.value, tc.outDir.present)
			setTestEnvPresence(t, "UNRESOLVED_FILE", tc.file.value, tc.file.present)
			got := unresolvedV6FilePath()
			want := busyBoxShellValue(t, "trafficchart-hosts", []string{outAssignment, unresolvedAssignment}, outAssignment+"; "+unresolvedAssignment+`; printf '%s' "$UNRESOLVED_FILE"`, map[string]shellEnvValue{
				"OUT_DIR":         tc.outDir,
				"UNRESOLVED_FILE": tc.file,
			})
			if got != want {
				t.Fatalf("unresolvedV6FilePath()=%q, BusyBox shell=%q", got, want)
			}
		})
	}
}

func TestRPCOutputDirMatchesLuCIShellAndDoesNotInheritDaemonOUTDIR(t *testing.T) {
	const assignment = `OUT_DIR="${TC_OUT_DIR:-/var/run/trafficchart}"`
	for _, tc := range []struct {
		name    string
		value   string
		present bool
	}{
		{name: "unset-ignores-daemon-out-dir"},
		{name: "empty", value: "", present: true},
		{name: "ordinary", value: "/tmp/luci-out", present: true},
		{name: "whitespace-preserved", value: "  /tmp/luci-out  ", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTestEnvPresence(t, "OUT_DIR", "/tmp/daemon-out", true)
			setTestEnvPresence(t, "TC_OUT_DIR", tc.value, tc.present)
			got := rpcOutputDir()
			want := busyBoxShellValue(t, "luci.trafficchart", []string{assignment}, assignment+`; printf '%s' "$OUT_DIR"`, map[string]shellEnvValue{
				"OUT_DIR":    {value: "/tmp/daemon-out", present: true},
				"TC_OUT_DIR": {value: tc.value, present: tc.present},
			})
			if got != want {
				t.Fatalf("rpcOutputDir()=%q, BusyBox shell=%q", got, want)
			}
		})
	}
}

func TestCaptureRulesFileMatchesBusyBoxShellAndIgnoresUCI(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n option rules_file '/tmp/from-uci'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	const assignment = `RULES_FILE="${RULES_FILE:-/tmp/trafficchart-db/domains}"`
	for _, tc := range []struct {
		name    string
		value   string
		present bool
	}{
		{name: "unset"},
		{name: "empty", value: "", present: true},
		{name: "normal", value: "/tmp/custom-domains", present: true},
		{name: "whitespace-preserved", value: "  /tmp/custom-domains  ", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTestEnvPresence(t, "RULES_FILE", tc.value, tc.present)
			got := loadCaptureConfig().RulesFile
			want := busyBoxShellValue(t, "trafficchart-dns", []string{assignment}, assignment+`; printf '%s' "$RULES_FILE"`, map[string]shellEnvValue{
				"RULES_FILE": {value: tc.value, present: tc.present},
			})
			if got != want {
				t.Fatalf("capture RulesFile=%q, BusyBox shell=%q", got, want)
			}
		})
	}
}

func busyBoxDNSKeepHours(t *testing.T, value string, present bool) string {
	t.Helper()
	bb := requireBusyBox(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	dnsScript := filepath.Join(root, "traffic-chart_original", "trafficchart-dns")
	dnsSource, err := os.ReadFile(dnsScript)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dnsSource), "tc_cfg DNS_KEEP_HOURS 48 int") {
		t.Fatal("trafficchart-dns no longer contains the expected DNS_KEEP_HOURS tc_cfg call")
	}
	common := filepath.Join(root, "traffic-chart_original", "trafficchart-common")
	snippet := `. "$TC_COMMON"
 tc_cfg DNS_KEEP_HOURS 48 int
 case "$DNS_KEEP_HOURS" in ''|*[!0-9]*) DNS_KEEP_HOURS=48 ;; esac
 { [ "${#DNS_KEEP_HOURS}" -le 4 ] && [ "$DNS_KEEP_HOURS" -le 720 ]; } || DNS_KEEP_HOURS=720
 printf '%s' "$DNS_KEEP_HOURS"`
	cmd := exec.Command(bb, "sh", "-c", snippet)
	cmd.Env = make([]string, 0, len(os.Environ())+2)
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "DNS_KEEP_HOURS=") && !strings.HasPrefix(item, "TC_COMMON=") {
			cmd.Env = append(cmd.Env, item)
		}
	}
	cmd.Env = append(cmd.Env, "TC_COMMON="+common)
	if present {
		cmd.Env = append(cmd.Env, "DNS_KEEP_HOURS="+value)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("BusyBox DNS_KEEP_HOURS tc_cfg reference: %v", err)
	}
	return string(out)
}

func TestCaptureDNSKeepHoursMatchesBusyBoxTCfg(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-trafficchart-config"))
	for _, tc := range []struct {
		name    string
		value   string
		present bool
	}{
		{name: "unset", value: "", present: false},
		{name: "empty", value: "", present: true},
		{name: "normal", value: "72", present: true},
		{name: "leading-zero", value: "0008", present: true},
		{name: "whitespace-invalid", value: " 72 ", present: true},
		{name: "negative-invalid", value: "-1", present: true},
		{name: "zero", value: "0", present: true},
		{name: "over-limit", value: "721", present: true},
		{name: "too-many-digits", value: "10000", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTestEnvPresence(t, "DNS_KEEP_HOURS", tc.value, tc.present)
			cfg := loadCaptureConfig()
			gotSeconds := dnsKeepSeconds(cfg.DNSKeepHours)
			shellHours, err := strconv.ParseInt(busyBoxDNSKeepHours(t, tc.value, tc.present), 10, 64)
			if err != nil {
				t.Fatalf("parse BusyBox DNS_KEEP_HOURS: %v", err)
			}
			wantSeconds := shellHours * 3600
			if gotSeconds != wantSeconds {
				t.Fatalf("DNS_KEEP_HOURS=%q => %d seconds, BusyBox tc_cfg => %d seconds", tc.value, gotSeconds, wantSeconds)
			}
		})
	}
}
