package traffic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestResolveNSSLogicalInterfaceMatchesDeviceAndL3Device(t *testing.T) {
	dump := []byte(`{
	  "interface": [
	    {"interface":"lan","proto":"static","device":"br-lan","l3_device":"br-lan"},
	    {"interface":"wanb","proto":"pppoe","device":"eth1.2","l3_device":"pppoe-wanb"},
	    {"interface":"wan6","proto":"dhcpv6","device":"pppoe-wanb","l3_device":"pppoe-wanb"}
	  ]
	}`)
	if got := resolveNSSLogicalInterface(dump, "eth1", "eth1.2"); got != "wanb" {
		t.Fatalf("match by raw physical device = %q, want wanb", got)
	}
	if got := resolveNSSLogicalInterface(dump, "pppoe-wanb", "eth1.2"); got != "wanb" {
		t.Fatalf("match by L3 device = %q, want wanb", got)
	}
	if got := resolveNSSLogicalInterface(dump, "eth9", "eth9"); got != "" {
		t.Fatalf("unmatched interface = %q, want empty for caller fallback", got)
	}
}

func TestResolveNSSPPPoEDeviceFromUbusDump(t *testing.T) {
	dump := []byte(`{"interface":[
		{"interface":"wan","proto":"pppoe","device":"eth0.2","l3_device":"pppoe-wan"},
		{"interface":"wanb","proto":"pppoe","device":"eth1.2","l3_device":"pppoe-wanb"}
	]}`)
	if got := resolveNSSPPPoEDeviceFromDump(dump, "eth1", "eth1.2"); got != "pppoe-wanb" {
		t.Fatalf("PPPoE device = %q, want pppoe-wanb", got)
	}
	if got := resolveNSSPPPoEDeviceFromDump(dump, "eth9", "eth9"); got != "" {
		t.Fatalf("unmatched PPPoE device = %q, want empty", got)
	}
	if got := resolveNSSPPPoEDeviceFromDump([]byte(`invalid`), "eth0", "eth0"); got != "" {
		t.Fatalf("malformed dump result = %q, want empty", got)
	}
}

func TestResolveNSSPPPoEDevicePrefersExactRawDeviceAcrossMultiWANList(t *testing.T) {
	// The stripped-device match intentionally comes first in ubus order. The
	// original shell performs an exact raw-device query first, so eth1.2 must
	// win even though eth1 appears earlier in the response.
	dump := []byte(`{"interface":[
		{"interface":"wanA","proto":"pppoe","device":"eth1","l3_device":"pppoe-wanA"},
		{"interface":"wanB","proto":"pppoe","device":"eth1.2","l3_device":"pppoe-wanB"}
	]}`)
	shadow := resolveNSSPPPoEDeviceFromDump(dump, "eth1", "eth1.2")
	if shadow != "pppoe-wanB" {
		t.Fatalf("exact raw-device PPPoE match = %q, want pppoe-wanB", shadow)
	}
	cfg, _, err := nssQoSConfigFromOptions("eth1", "eth1.2", shadow, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, `"pppoe-wanB"`) || strings.Contains(rules, `"pppoe-wanA"`) {
		t.Fatalf("generated nft policy does not use the exact raw-device PPPoE shadow:\n%s", rules)
	}
}

func TestResolveNSSPPPoEDeviceFallsBackToStrippedDeviceOnlyWhenRawMissing(t *testing.T) {
	dump := []byte(`{"interface":[
		{"interface":"wanA","proto":"pppoe","device":"eth1","l3_device":"pppoe-wanA"},
		{"interface":"wanB","proto":"pppoe","device":"eth2.2","l3_device":"pppoe-wanB"}
	]}`)
	if got := resolveNSSPPPoEDeviceFromDump(dump, "eth1", "eth1.2"); got != "pppoe-wanA" {
		t.Fatalf("stripped-device fallback = %q, want pppoe-wanA", got)
	}
}

func TestResolveNSSPPPoEDeviceKeepsExistingPPPoEInterface(t *testing.T) {
	if got := resolveNSSPPPoEDeviceFromDump([]byte(`{}`), "pppoe-wan", "eth0"); got != "" {
		t.Fatalf("dump-only resolver unexpectedly returns %q", got)
	}
	// The runtime resolver short-circuits a PPPoE L3 interface before it needs
	// to query ubus, which is exercised through this small helper contract.
	if got := resolveNSSPPPoEDeviceValue("pppoe-wan", "eth0", nil); got != "pppoe-wan" {
		t.Fatalf("already-PPPoE interface = %q", got)
	}
}

func TestParseNSSNetworkStatusRecognizesEitherAddressFamily(t *testing.T) {
	v4, err := parseNSSNetworkStatus([]byte(`{"up":true,"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":[]}`))
	if err != nil || !v4.hasAddress() {
		t.Fatalf("IPv4 status not ready: %+v err=%v", v4, err)
	}
	v6, err := parseNSSNetworkStatus([]byte(`{"up":true,"ipv4-address":[],"ipv6-address":[{"address":"2001:db8::1"}]}`))
	if err != nil || !v6.hasAddress() {
		t.Fatalf("IPv6 status not ready: %+v err=%v", v6, err)
	}
	empty, err := parseNSSNetworkStatus([]byte(`{"up":true,"ipv4-address":[],"ipv6-address":[]}`))
	if err != nil || empty.hasAddress() {
		t.Fatalf("addressless status incorrectly ready: %+v err=%v", empty, err)
	}
	if _, err := parseNSSNetworkStatus([]byte(`not-json`)); err == nil {
		t.Fatal("malformed network status accepted")
	}
}

func TestNSSNetworkStatusReadinessMatchesShellFirstAddressChecks(t *testing.T) {
	tests := []struct {
		name string
		json string
		want bool
	}{
		{
			name: "first IPv4 entry is empty even if a later one has an address",
			json: `{"ipv4-address":[{"address":""},{"address":"192.0.2.2"}],"ipv6-address":[]}`,
			want: false,
		},
		{
			name: "first IPv6 entry is empty even if a later one has an address",
			json: `{"ipv4-address":[],"ipv6-address":[{"address":""},{"address":"2001:db8::2"}]}`,
			want: false,
		},
		{
			name: "first IPv4 entry empty but first IPv6 entry present",
			json: `{"ipv4-address":[{"address":""},{"address":"192.0.2.2"}],"ipv6-address":[{"address":"2001:db8::1"}]}`,
			want: true,
		},
		{
			name: "whitespace is non-empty to the shell test",
			json: `{"ipv4-address":[{"address":"  "}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "carriage return is retained by command substitution",
			json: `{"ipv4-address":[{"address":"\r"}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "trailing line feeds are removed by command substitution",
			json: `{"ipv4-address":[{"address":"\n"}],"ipv6-address":[]}`,
			want: false,
		},
		{
			name: "leading line feed remains when followed by a space",
			json: `{"ipv4-address":[{"address":"\n "}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "first entry present regardless of later entries",
			json: `{"ipv4-address":[{"address":"192.0.2.1"},{"address":"192.0.2.2"}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "address is sufficient even when interface is marked down",
			json: `{"up":false,"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "address readiness ignores an unexpected up field type",
			json: `{"up":{"unexpected":"object"},"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "numeric address is stringified by jsonfilter",
			json: `{"up":true,"ipv4-address":[{"address":123}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "boolean address is stringified by jsonfilter",
			json: `{"up":true,"ipv4-address":[{"address":true}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "boolean false address is still non-empty jsonfilter text",
			json: `{"up":true,"ipv4-address":[{"address":false}],"ipv6-address":[]}`,
			want: true,
		},
		{
			name: "null address has no jsonfilter output",
			json: `{"up":true,"ipv4-address":[{"address":null}],"ipv6-address":[]}`,
			want: false,
		},
		{
			name: "wrong IPv4 list type does not hide a valid IPv6 address",
			json: `{"up":true,"ipv4-address":{"address":"192.0.2.1"},"ipv6-address":[{"address":"2001:db8::1"}]}`,
			want: true,
		},
		{
			name: "wrong IPv6 list type does not hide a valid IPv4 address",
			json: `{"up":true,"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":"2001:db8::1"}`,
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, err := parseNSSNetworkStatus([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			if got := status.hasAddress(); got != tt.want {
				t.Fatalf("hasAddress()=%t, want %t for %s", got, tt.want, tt.json)
			}
		})
	}
}

func TestNSSNetworkStatusReadinessMatchesShippedShellFirstAddressQueries(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the ash shell reference")
	}
	jqPath, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("jq is required by the jsonfilter compatibility shim")
	}

	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../../.."))
	shellSource, err := os.ReadFile(filepath.Join(projectRoot, "traffic-chart_original", "nss-trafficchart.qos"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(shellSource)
	functionStart := strings.Index(source, "check_wan() {")
	if functionStart < 0 {
		t.Fatal("check_wan() not found in shipped NSS SQM script")
	}
	functionEndRelative := strings.Index(source[functionStart:], "\n}")
	if functionEndRelative < 0 {
		t.Fatal("end of shipped check_wan() not found")
	}
	checkWAN := source[functionStart : functionStart+functionEndRelative+2]

	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeExecutable := func(name, contents string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte(contents), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExecutable("ubus", `#!/bin/sh
case "$2:$3" in
  network.interface:dump) printf '%s\n' '{"interface":[{"interface":"wan","device":"eth0","l3_device":"eth0"}]}' ;;
  network.interface.wan:status) printf '%s\n' "$STATUS_JSON" ;;
  *) exit 1 ;;
esac
`)
	writeExecutable("jsonfilter", `#!/bin/sh
[ "$1" = "-e" ] || exit 2
case "$2" in
  '@["ipv4-address"][0].address') exec jq -r 'if .["ipv4-address"][0].address == null then empty else .["ipv4-address"][0].address end' ;;
  '@["ipv6-address"][0].address') exec jq -r 'if .["ipv6-address"][0].address == null then empty else .["ipv6-address"][0].address end' ;;
  '@.up') exec jq -r 'if .up == null then empty else .up end' ;;
  *) printf 'wan\n' ;;
esac
`)
	writeExecutable("sleep", "#!/bin/sh\nexit 0\n")
	if err := os.Symlink(busybox, filepath.Join(bin, "head")); err != nil {
		t.Fatal(err)
	}

	// Execute the original check_wan() function. Only OpenWrt service commands
	// are shimmed; source expressions, command substitutions, retries and
	// `[ -n ]` checks come from the shipped file itself.
	shell := checkWAN + `
IFACE='eth0'
IFACE_RAW='eth0'
sqm_debug() { case "$*" in *" ready ("*) printf 'READY\n' ;; esac; }
sqm_warn() { printf 'TIMEOUT\n'; }
check_wan
`
	tests := []struct {
		name string
		json string
	}{
		{
			name: "first IPv4 entry empty, later entry populated",
			json: `{"up":true,"ipv4-address":[{"address":""},{"address":"192.0.2.2"}],"ipv6-address":[]}`,
		},
		{
			name: "first IPv6 entry empty, later entry populated",
			json: `{"up":true,"ipv4-address":[],"ipv6-address":[{"address":""},{"address":"2001:db8::2"}]}`,
		},
		{
			name: "first IPv4 empty and first IPv6 populated",
			json: `{"up":true,"ipv4-address":[{"address":""},{"address":"192.0.2.2"}],"ipv6-address":[{"address":"2001:db8::1"}]}`,
		},
		{
			name: "whitespace in first address is non-empty",
			json: `{"up":true,"ipv4-address":[{"address":"  "}],"ipv6-address":[]}`,
		},
		{
			name: "carriage return remains non-empty",
			json: `{"up":true,"ipv4-address":[{"address":"\r"}],"ipv6-address":[]}`,
		},
		{
			name: "trailing line feeds are removed by command substitution",
			json: `{"up":true,"ipv4-address":[{"address":"\n"}],"ipv6-address":[]}`,
		},
		{
			name: "leading line feed remains when followed by a space",
			json: `{"up":true,"ipv4-address":[{"address":"\n "}],"ipv6-address":[]}`,
		},
		{
			name: "ordinary first address",
			json: `{"up":true,"ipv4-address":[{"address":"192.0.2.1"},{"address":"192.0.2.2"}],"ipv6-address":[]}`,
		},
		{
			name: "address wins even if ubus up flag is false",
			json: `{"up":false,"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":[]}`,
		},
		{
			name: "unexpected up type does not hide a valid address",
			json: `{"up":{"unexpected":"object"},"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":[]}`,
		},
		{
			name: "numeric address is emitted as non-empty text",
			json: `{"up":true,"ipv4-address":[{"address":123}],"ipv6-address":[]}`,
		},
		{
			name: "boolean true address is emitted as non-empty text",
			json: `{"up":true,"ipv4-address":[{"address":true}],"ipv6-address":[]}`,
		},
		{
			name: "boolean false address is emitted as non-empty text",
			json: `{"up":true,"ipv4-address":[{"address":false}],"ipv6-address":[]}`,
		},
		{
			name: "wrong IPv4 list type does not hide the IPv6 query",
			json: `{"up":true,"ipv4-address":{"address":"192.0.2.1"},"ipv6-address":[{"address":"2001:db8::1"}]}`,
		},
		{
			name: "wrong IPv6 list type does not hide the IPv4 query",
			json: `{"up":true,"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":"2001:db8::1"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(busybox, "ash", "-c", shell)
			path := bin + string(os.PathListSeparator) + filepath.Dir(jqPath) + string(os.PathListSeparator) + os.Getenv("PATH")
			cmd.Env = append(os.Environ(), "PATH="+path, "STATUS_JSON="+tt.json)
			want, err := cmd.Output()
			if err != nil {
				t.Fatalf("run shipped check_wan(): %v", err)
			}
			status, err := parseNSSNetworkStatus([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			got := "TIMEOUT\n"
			if status.hasAddress() {
				got = "READY\n"
			}
			if got != string(want) {
				t.Fatalf("WAN readiness differs from shipped check_wan(): Go=%q shell=%q", got, want)
			}
		})
	}
}

func TestCountEnabledSQMInstances(t *testing.T) {
	sections := parseUCIConfigSections(`
config queue 'wan'
	option enabled '1'
config queue 'wan6'
	option enabled '0'
config queue
	option enabled '1'
config queue 'disabled'
	option enabled 'true'
config queue 'whitespace-enabled'
	option enabled ' 1 '
config queue 'list-enabled'
	list enabled '0'
	list enabled '1'
	list enabled '1'
`)
	if got := countEnabledSQMInstances(sections); got != 4 {
		t.Fatalf("countEnabledSQMInstances()=%d, want 4 (two options plus two matching list entries)", got)
	}
}

func TestCountEnabledSQMInstancesMatchesBusyBoxGrepForLists(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the shell reference")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	uci := filepath.Join(bin, "uci")
	uciScript := `#!/bin/sh
printf '%s\n' "sqm.queue.wan.enabled='1'" "sqm.queue.wan6.enabled='0'" "sqm.queue.whitespace-enabled.enabled=' 1 '" "sqm.queue.list-enabled.enabled='0'" "sqm.queue.list-enabled.enabled='1'" "sqm.queue.list-enabled.enabled='1'"
`
	if err := os.WriteFile(uci, []byte(uciScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(busybox, filepath.Join(bin, "grep")); err != nil {
		t.Fatal(err)
	}
	shell := `count="$(uci -q show sqm 2>/dev/null | grep -c "\.enabled='1'")"
printf '%s\n' "$count"
`
	cmd := exec.Command(busybox, "ash", "-c", shell)
	cmd.Env = []string{"PATH=" + bin + ":/bin", "LC_ALL=C"}
	shellOutput, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original UCI grep pipeline: %v (%s)", err, shellOutput)
	}

	sections := parseUCIConfigSections(`
config queue 'wan'
	option enabled '1'
config queue 'wan6'
	option enabled '0'
config queue 'whitespace-enabled'
	option enabled ' 1 '
config queue 'list-enabled'
	list enabled '0'
	list enabled '1'
	list enabled '1'
`)
	goOutput := []byte(fmt.Sprintf("%d\n", countEnabledSQMInstances(sections)))
	if !bytes.Equal(goOutput, shellOutput) {
		t.Fatalf("enabled SQM count differs from BusyBox grep\nshell: %q\nGo: %q", shellOutput, goOutput)
	}
}

func TestNSSQoSCheckInstancesSuppressesUCIQueryErrorsLikeShippedShell(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the shell reference")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	uci := filepath.Join(bin, "uci")
	if err := os.WriteFile(uci, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(uci, 0o755); err != nil {
		t.Fatal(err)
	}
	shell := `count="$(uci -q show sqm 2>/dev/null | grep -c "\.enabled='1'")"
if [ "$count" -gt 1 ]; then
  echo "more than one SQM queue is enabled" >&2
fi
`
	cmd := exec.Command(busybox, "ash", "-c", shell)
	cmd.Env = []string{"PATH=" + bin + ":/bin", "LC_ALL=C"}
	shellOutput, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original UCI diagnostic pipeline: %v (%s)", err, shellOutput)
	}

	// A directory at the config-file path makes the native UCI reader fail
	// with EISDIR, analogous to uci failing to load the package. The original
	// pipeline suppresses that error and observes grep's count of zero.
	uciConfigDir := filepath.Join(root, "etc", "config")
	if err := os.MkdirAll(uciConfigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(uciConfigDir, "sqm"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UCI_CONFIG_DIR", uciConfigDir)

	readStderr, writeStderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writeStderr
	runErr := RunNSSQoSCheckInstances(nil)
	_ = writeStderr.Close()
	os.Stderr = previousStderr
	goOutput, readErr := io.ReadAll(readStderr)
	_ = readStderr.Close()
	if runErr != nil {
		t.Fatalf("UCI diagnostic unexpectedly blocked startup: %v", runErr)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(goOutput, shellOutput) {
		t.Fatalf("UCI read failure output differs from shell\nshell: %q\nGo: %q", shellOutput, goOutput)
	}
}

func TestNSSNetworkStatusUpFlagMatchesShellTextComparison(t *testing.T) {
	tests := []struct {
		name string
		json string
		want bool
	}{
		{name: "JSON boolean true", json: `{"up":true}`, want: true},
		{name: "string true", json: `{"up":"true"}`, want: true},
		{name: "string true with trailing LF", json: `{"up":"true\n"}`, want: true},
		{name: "JSON false", json: `{"up":false}`, want: false},
		{name: "uppercase string", json: `{"up":"TRUE"}`, want: false},
		{name: "numeric one", json: `{"up":1}`, want: false},
		{name: "null", json: `{"up":null}`, want: false},
		{name: "missing", json: `{}`, want: false},
		{name: "object", json: `{"up":{"value":true}}`, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, err := parseNSSNetworkStatus([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			if got := status.isUp(); got != tt.want {
				t.Fatalf("isUp()=%t, want %t for %s", got, tt.want, tt.json)
			}
		})
	}
}

func TestWaitForNSSWANAddressSleepsAfterEveryFailedAttempt(t *testing.T) {
	status, err := parseNSSNetworkStatus([]byte(`{"up":true,"ipv4-address":[],"ipv6-address":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	queries, sleeps := 0, 0
	var attempts []int
	gotStatus, ready := waitForNSSWANAddress(
		context.Background(),
		func(context.Context) (nssNetworkStatus, error) {
			queries++
			return status, nil
		},
		func(_ context.Context, duration time.Duration) error {
			if duration != nssQoSWANWaitInterval {
				t.Fatalf("sleep duration=%s, want %s", duration, nssQoSWANWaitInterval)
			}
			sleeps++
			return nil
		},
		func(attempt int, observed nssNetworkStatus) {
			attempts = append(attempts, attempt)
			if !observed.isUp() {
				t.Fatalf("attempt %d lost up=true status", attempt)
			}
		},
	)
	if ready {
		t.Fatal("addressless WAN unexpectedly became ready")
	}
	if queries != nssQoSWANWaitAttempts {
		t.Fatalf("status queries=%d, want %d", queries, nssQoSWANWaitAttempts)
	}
	if sleeps != nssQoSWANWaitAttempts {
		t.Fatalf("sleep calls=%d, want %d (including after the final attempt)", sleeps, nssQoSWANWaitAttempts)
	}
	if len(attempts) != nssQoSWANWaitAttempts || attempts[0] != 1 || attempts[len(attempts)-1] != nssQoSWANWaitAttempts {
		t.Fatalf("wait diagnostic attempts=%v, want 1..%d", attempts, nssQoSWANWaitAttempts)
	}
	if gotStatus.hasAddress() {
		t.Fatalf("returned failed status unexpectedly has an address: %+v", gotStatus)
	}
}

func TestWaitForNSSWANAddressTreatsQueryErrorsAsSilentNotReady(t *testing.T) {
	queries, sleeps, waits := 0, 0, 0
	_, ready := waitForNSSWANAddress(
		context.Background(),
		func(context.Context) (nssNetworkStatus, error) {
			queries++
			return nssNetworkStatus{}, fmt.Errorf("ubus unavailable")
		},
		func(_ context.Context, duration time.Duration) error {
			if duration != nssQoSWANWaitInterval {
				t.Fatalf("sleep duration=%s, want %s", duration, nssQoSWANWaitInterval)
			}
			sleeps++
			return nil
		},
		func(attempt int, status nssNetworkStatus) {
			waits++
			if status.hasAddress() || status.isUp() {
				t.Fatalf("failed ubus query produced status data on attempt %d: %+v", attempt, status)
			}
			if got := nssQoSWANWaitMessage("wan", attempt, status); !strings.Contains(got, "not ready yet") {
				t.Fatalf("query error diagnostic=%q, want ordinary not-ready branch", got)
			}
		},
	)
	if ready {
		t.Fatal("WAN became ready after every status query failed")
	}
	if queries != nssQoSWANWaitAttempts || sleeps != nssQoSWANWaitAttempts || waits != nssQoSWANWaitAttempts {
		t.Fatalf("query/sleep/wait counts=%d/%d/%d, want %d each", queries, sleeps, waits, nssQoSWANWaitAttempts)
	}
}

func TestWaitForNSSWANAddressReturnsWithoutSleepingWhenReady(t *testing.T) {
	status, err := parseNSSNetworkStatus([]byte(`{"up":false,"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	queries, sleeps := 0, 0
	gotStatus, ready := waitForNSSWANAddress(
		context.Background(),
		func(context.Context) (nssNetworkStatus, error) {
			queries++
			return status, nil
		},
		func(context.Context, time.Duration) error {
			sleeps++
			return nil
		},
		nil,
	)
	if !ready || !gotStatus.hasAddress() {
		t.Fatalf("WAN did not become ready: status=%+v ready=%t", gotStatus, ready)
	}
	if queries != 1 || sleeps != 0 {
		t.Fatalf("query/sleep counts=%d/%d, want 1/0", queries, sleeps)
	}
}

func TestNSSWANWaitDiagnosticsAndFinalSleepMatchShippedShell(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the ash shell reference")
	}
	jqPath, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("jq is required by the jsonfilter compatibility shim")
	}
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../../.."))
	shellSource, err := os.ReadFile(filepath.Join(projectRoot, "traffic-chart_original", "nss-trafficchart.qos"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(shellSource)
	functionStart := strings.Index(source, "check_wan() {")
	if functionStart < 0 {
		t.Fatal("check_wan() not found in shipped NSS SQM script")
	}
	functionEndRelative := strings.Index(source[functionStart:], "\n}")
	if functionEndRelative < 0 {
		t.Fatal("end of shipped check_wan() not found")
	}
	checkWAN := source[functionStart : functionStart+functionEndRelative+2]

	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeExecutable := func(name, contents string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte(contents), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExecutable("ubus", `#!/bin/sh
case "$2:$3" in
  network.interface:dump) printf '%s\n' '{"interface":[{"interface":"wan","device":"eth0","l3_device":"eth0"}]}' ;;
  network.interface.wan:status) printf 'query\n' >> "$QUERY_TRACE"; printf '%s\n' "$STATUS_JSON" ;;
  *) exit 1 ;;
esac
`)
	writeExecutable("jsonfilter", `#!/bin/sh
[ "$1" = "-e" ] || exit 2
case "$2" in
  '@["ipv4-address"][0].address') exec jq -r 'if .["ipv4-address"][0].address == null then empty else .["ipv4-address"][0].address end' ;;
  '@["ipv6-address"][0].address') exec jq -r 'if .["ipv6-address"][0].address == null then empty else .["ipv6-address"][0].address end' ;;
  '@.up') exec jq -r 'if .up == null then empty else .up end' ;;
  *) exit 2 ;;
esac
`)
	writeExecutable("sleep", `#!/bin/sh
printf '%s\n' "$1" >> "$SLEEP_TRACE"
`)
	if err := os.Symlink(busybox, filepath.Join(bin, "head")); err != nil {
		t.Fatal(err)
	}

	shell := checkWAN + `
IFACE='eth0'
IFACE_RAW='eth0'
sqm_debug() { printf '%s\n' "$*" >> "$DEBUG_TRACE"; }
sqm_warn() { printf '%s\n' "$*" >> "$DEBUG_TRACE"; }
check_wan
`
	tests := []struct {
		name     string
		json     string
		ready    bool
		wantUp   bool
		wantIPv4 string
		wantIPv6 string
	}{
		{name: "up but addressless", json: `{"up":true,"ipv4-address":[],"ipv6-address":[]}`, wantUp: true},
		{name: "not ready", json: `{"up":false,"ipv4-address":[],"ipv6-address":[]}`},
		{name: "string true", json: `{"up":"true","ipv4-address":[],"ipv6-address":[]}`, wantUp: true},
		{name: "escaped LF true", json: `{"up":"true\n","ipv4-address":[],"ipv6-address":[]}`, wantUp: true},
		{name: "uppercase is not true", json: `{"up":"TRUE","ipv4-address":[],"ipv6-address":[]}`},
		{name: "numeric is not true", json: `{"up":1,"ipv4-address":[],"ipv6-address":[]}`},
		{name: "ready IPv4 despite up false", json: `{"up":false,"ipv4-address":[{"address":"192.0.2.1"}],"ipv6-address":[]}`, ready: true, wantIPv4: "192.0.2.1", wantIPv6: "none"},
		{name: "ready IPv6 only", json: `{"up":false,"ipv4-address":[],"ipv6-address":[{"address":"2001:db8::1"}]}`, ready: true, wantIPv4: "none", wantIPv6: "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			debugTrace := filepath.Join(t.TempDir(), "debug.trace")
			sleepTrace := filepath.Join(t.TempDir(), "sleep.trace")
			queryTrace := filepath.Join(t.TempDir(), "query.trace")
			cmd := exec.Command(busybox, "ash", "-c", shell)
			path := bin + string(os.PathListSeparator) + filepath.Dir(jqPath) + string(os.PathListSeparator) + os.Getenv("PATH")
			cmd.Env = append(os.Environ(),
				"PATH="+path,
				"STATUS_JSON="+tt.json,
				"DEBUG_TRACE="+debugTrace,
				"SLEEP_TRACE="+sleepTrace,
				"QUERY_TRACE="+queryTrace,
			)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("run shipped check_wan(): %v\n%s", err, output)
			}
			readLines := func(path string) []string {
				t.Helper()
				contents, err := os.ReadFile(path)
				if os.IsNotExist(err) {
					return nil
				}
				if err != nil {
					t.Fatal(err)
				}
				text := strings.TrimSuffix(string(contents), "\n")
				if text == "" {
					return nil
				}
				return strings.Split(text, "\n")
			}
			shellDebug := readLines(debugTrace)
			shellSleeps := readLines(sleepTrace)
			shellQueries := readLines(queryTrace)

			status, err := parseNSSNetworkStatus([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			wantDebug := []string{nssQoSWANCheckingMessage("wan", "eth0")}
			wantSleeps := 0
			wantQueries := 1
			if tt.ready {
				wantDebug = append(wantDebug, nssQoSWANReadyMessage("wan", status))
			} else {
				for attempt := 1; attempt <= nssQoSWANWaitAttempts; attempt++ {
					wantDebug = append(wantDebug, nssQoSWANWaitMessage("wan", attempt, status))
				}
				wantDebug = append(wantDebug, nssQoSWANTimeoutMessage("wan"))
				wantSleeps = nssQoSWANWaitAttempts
				wantQueries = nssQoSWANWaitAttempts
			}
			if strings.Join(shellDebug, "\n") != strings.Join(wantDebug, "\n") {
				t.Fatalf("WAN debug output differs from shipped shell\nshell:\n%s\nGo model:\n%s", strings.Join(shellDebug, "\n"), strings.Join(wantDebug, "\n"))
			}
			if len(shellSleeps) != wantSleeps {
				t.Fatalf("shell sleep count=%d, want %d; values=%v", len(shellSleeps), wantSleeps, shellSleeps)
			}
			if len(shellQueries) != wantQueries {
				t.Fatalf("shell query count=%d, want %d", len(shellQueries), wantQueries)
			}
			if status.isUp() != tt.wantUp {
				t.Fatalf("isUp()=%t, want %t", status.isUp(), tt.wantUp)
			}
		})
	}
}
