//go:build linux

package traffic

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseNSSQoSSQMStartArgs(t *testing.T) {
	args := []string{
		"eth0.100", "50000", "100000", "0", "", "1000", "", "interval 100ms",
		"5ms", "1500", "900", "flows 2048", "", "ifup", "wan", "eth0.100",
	}
	cfg, err := parseNSSQoSSQMStartArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IFaceRaw != "eth0.100" || cfg.IFace != "eth0" || cfg.Uplink != 50000 || cfg.Downlink != 100000 {
		t.Fatalf("unexpected parsed interface/rates: %#v", cfg)
	}
	if cfg.Overhead != 0 || cfg.EBurst != 1000 || cfg.IBurst != 1500 || cfg.MinLimit != nssQoSDefaultMinLim {
		t.Fatalf("unexpected parsed SQM defaults: %#v", cfg)
	}
	if cfg.EOpts != "interval 100ms" || cfg.IOpts != "flows 2048" || cfg.HotplugIf != "wan" || cfg.HotplugDevice != "eth0.100" {
		t.Fatalf("unexpected preserved SQM args: %#v", cfg)
	}
	if _, err := parseNSSQoSSQMStartArgs(args[:15]); err == nil {
		t.Fatal("accepted incomplete SQM start argument list")
	}
	bad := append([]string(nil), args...)
	bad[1] = "-1"
	if _, err := parseNSSQoSSQMStartArgs(bad); err == nil {
		t.Fatal("accepted negative upload speed")
	}
	bad = append([]string(nil), args...)
	bad[0] = "eth0/../../lo"
	if _, err := parseNSSQoSSQMStartArgs(bad); err == nil {
		t.Fatal("accepted invalid interface name")
	}
}

func TestStripNSSVLANDeviceMatchesLegacySedExpression(t *testing.T) {
	cases := map[string]string{
		"eth0.7":       "eth0",
		"eth0.100.200": "eth0",
		"pppoe-wan":    "pppoe-wan",
		"eth0.7.abc":   "eth0abc",
	}
	for input, want := range cases {
		if got := stripNSSVLANDevice(input); got != want {
			t.Errorf("stripNSSVLANDevice(%q)=%q, want %q", input, got, want)
		}
	}
}

func TestNSSQoSStartRunsGoOwnedLifecycleInSQMOrder(t *testing.T) {
	cfg := nssQoSSQMConfig{
		IFaceRaw: "eth0.100", IFace: "eth0", Uplink: 50000, Downlink: 100000,
		ETarget: "", EBurst: 1000, ITarget: "", IBurst: 1500,
		MinLimit: nssQoSDefaultMinLim,
	}
	var calls []string
	var installs []struct {
		device                 string
		speed, burst, mtu      uint64
		target, limit, options string
	}
	ops := nssQoSLifecycleOps{
		waitWAN: func(iface, raw string) error {
			calls = append(calls, "wait-wan:"+iface+":"+raw)
			return errors.New("timeout (nonfatal)")
		},
		ensureModule: func(iface string) error {
			calls = append(calls, "module:"+iface)
			return nil
		},
		linkExists: func(name string) bool {
			calls = append(calls, "exists:"+name)
			return false
		},
		linkAdd: func(name, kind string) error {
			calls = append(calls, "add:"+name+":"+kind)
			return nil
		},
		checkInstances: func() { calls = append(calls, "instances") },
		applyPolicy: func(iface, raw string) error {
			calls = append(calls, "policy:"+iface+":"+raw)
			return nil
		},
		postApply: func() { calls = append(calls, "post-apply") },
		getMTU: func(device string) (uint64, error) {
			calls = append(calls, "mtu:"+device)
			return 1500, nil
		},
		installQdisc: func(device string, speed, burst, mtu uint64, target, limit, options string) error {
			calls = append(calls, "install:"+device)
			installs = append(installs, struct {
				device                 string
				speed, burst, mtu      uint64
				target, limit, options string
			}{device, speed, burst, mtu, target, limit, options})
			return nil
		},
		deleteRoot: func(name string) error { calls = append(calls, "delete-root:"+name); return nil },
		linkUp:     func(name string) error { calls = append(calls, "up:"+name); return nil },
		sleep:      func(d time.Duration) { calls = append(calls, "sleep:"+d.String()) },
	}
	if err := runNSSQoSStart(cfg, ops); err != nil {
		t.Fatal(err)
	}
	wantPrefix := []string{
		"wait-wan:eth0:eth0.100", "module:eth0", "exists:nssifb", "add:nssifb:nss_ifb",
		"instances", "policy:eth0:eth0.100", "post-apply", "mtu:eth0", "install:eth0",
		"mtu:nssifb", "install:nssifb", "sleep:1s", "up:nssifb",
	}
	if !reflect.DeepEqual(calls, wantPrefix) {
		t.Fatalf("lifecycle calls\n got: %#v\nwant: %#v", calls, wantPrefix)
	}
	if len(installs) != 2 {
		t.Fatalf("got %d qdisc installs, want 2", len(installs))
	}
	for i, got := range installs {
		if got.mtu != 1518 || got.target != "5ms" {
			t.Errorf("install %d MTU/target=%d/%q, want 1518/5ms", i, got.mtu, got.target)
		}
		wantLimit, err := calculateNSSQoSQueueLimit(got.speed, 1518, nssQoSMaxQLimitMS, nssQoSDefaultMinLim)
		if err != nil {
			t.Fatal(err)
		}
		if got.limit != strings.TrimSpace(stringUint(wantLimit)) {
			t.Errorf("install %d limit=%q, want %d", i, got.limit, wantLimit)
		}
	}
}

func TestNSSQoSStartHotplugLeavesExistingIFBUntouched(t *testing.T) {
	cfg := nssQoSSQMConfig{IFace: "eth0", IFaceRaw: "eth0", Action: "ifup", HotplugIf: "wan", HotplugDevice: "eth0"}
	var calls []string
	ops := nssQoSLifecycleOps{
		showQdisc:    func(name string) error { calls = append(calls, "show-qdisc:"+name); return nil },
		linkExists:   func(name string) bool { calls = append(calls, "exists:"+name); return false },
		waitWAN:      func(string, string) error { calls = append(calls, "unexpected-wait"); return nil },
		ensureModule: func(string) error { calls = append(calls, "unexpected-module"); return nil },
	}
	if err := runNSSQoSStart(cfg, ops); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"show-qdisc:nssifb"}) {
		t.Fatalf("hotplug touched NSS state: %#v", calls)
	}
}

func TestNSSQoSStartHotplugContinuesWhenQdiscShowFailsEvenIfLinkExists(t *testing.T) {
	cfg := nssQoSSQMConfig{IFace: "eth0", IFaceRaw: "eth0", Action: "ifup", HotplugIf: "wan", HotplugDevice: "eth0"}
	var calls []string
	ops := nssQoSLifecycleOps{
		showQdisc: func(name string) error {
			calls = append(calls, "show-qdisc:"+name)
			return errors.New("route-netlink qdisc dump failed")
		},
		waitWAN:      func(string, string) error { calls = append(calls, "wait-wan"); return nil },
		ensureModule: func(string) error { calls = append(calls, "module"); return nil },
		linkExists: func(name string) bool {
			calls = append(calls, "exists:"+name)
			return true
		},
		checkInstances: func() { calls = append(calls, "instances") },
		applyPolicy:    func(string, string) error { calls = append(calls, "policy"); return nil },
		postApply:      func() { calls = append(calls, "post-apply") },
		deleteRoot:     func(name string) error { calls = append(calls, "delete-root:"+name); return nil },
	}
	if err := runNSSQoSStart(cfg, ops); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"show-qdisc:nssifb", "wait-wan", "module", "exists:nssifb", "instances",
		"policy", "post-apply", "delete-root:eth0", "delete-root:nssifb",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("qdisc-show error did not follow shell fallback\n got: %#v\nwant: %#v", calls, want)
	}
}

func TestShowNSSQdiscUsesPerInterfaceNetlinkDumpStatus(t *testing.T) {
	if err := showNSSQdisc("lo"); err != nil {
		t.Fatalf("show qdisc status for existing loopback interface: %v", err)
	}
	if err := showNSSQdisc("trafficchart-no-such-ifb"); err == nil {
		t.Fatal("qdisc show succeeded for a missing interface")
	}
}

func TestNSSHotplugShellGuardUsesTCQdiscShowExitStatus(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the SQM shell reference")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "nss-trafficchart.qos"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	marker := `if [ -n "${ACTION}" ] && [ -n "${INTERFACE}" ] && [ -n "${DEVICE}" ]; then`
	start := strings.Index(source, marker)
	if start < 0 {
		t.Fatal("could not find original NSS SQM hotplug guard")
	}
	relEnd := strings.Index(source[start:], "\nfi\n")
	if relEnd < 0 {
		t.Fatal("could not find end of original NSS SQM hotplug guard")
	}
	guard := source[start : start+relEnd+len("\nfi")]

	tc := filepath.Join(t.TempDir(), "tc")
	if err := os.WriteFile(tc, []byte("#!/bin/sh\nexit \"$TC_EXIT\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, tcExit := range []struct {
		code       string
		wantOutput string
	}{
		{code: "0", wantOutput: "logged\n"},
		{code: "1", wantOutput: "continued\n"},
	} {
		script := "sqm_debug() { :; }\nsqm_log() { printf 'logged\\n'; }\n" + guard + "\nprintf 'continued\\n'\n"
		cmd := exec.Command(busybox, "sh", "-c", script)
		cmd.Env = append(os.Environ(),
			"ACTION=ifup", "INTERFACE=wan", "DEVICE=eth0",
			"SCRIPT=nss-trafficchart.qos", "TC="+tc, "TC_EXIT="+tcExit.code,
		)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("run original hotplug guard with tc exit %s: %v; output=%q", tcExit.code, err, output)
		}
		if string(output) != tcExit.wantOutput {
			t.Fatalf("original hotplug guard with tc exit %s output=%q, want %q", tcExit.code, output, tcExit.wantOutput)
		}
	}
}

func TestNSSQoSStartEmptyInterfaceReturnsBareShellStatusOne(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the SQM shell reference")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "nss-trafficchart.qos"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	start := strings.Index(source, "sqm_start() {")
	if start < 0 {
		t.Fatal("could not find original sqm_start()")
	}
	relEnd := strings.Index(source[start:], "\n}")
	if relEnd < 0 {
		t.Fatal("could not find end of original sqm_start()")
	}
	function := source[start : start+relEnd+2]
	script := "sqm_debug() { :; }\n" + function + "\nIFACE=\nsqm_start\n"
	cmd := exec.Command(busybox, "sh", "-c", script)
	output, shellErr := cmd.CombinedOutput()
	var shellStatus int
	if shellErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(shellErr, &exitErr) {
			t.Fatalf("run original sqm_start: %v; output=%q", shellErr, output)
		}
		shellStatus = exitErr.ExitCode()
	}
	if shellStatus != 1 || len(output) != 0 {
		t.Fatalf("original empty-IFACE result status/output=%d/%q, want 1/empty", shellStatus, output)
	}

	goErr := runNSSQoSStart(nssQoSSQMConfig{}, nssQoSLifecycleOps{})
	if goErr == nil {
		t.Fatal("Go start accepted an empty IFACE; original sqm_start returns 1")
	}
	var exitStatus interface{ ExitStatus() int }
	if !errors.As(goErr, &exitStatus) || exitStatus.ExitStatus() != shellStatus {
		t.Fatalf("Go empty-IFACE status error=%v, want ExitStatus()=%d", goErr, shellStatus)
	}
}

func TestNSSQoSStartReportsQdiscFailureButContinuesOtherDirection(t *testing.T) {
	cfg := nssQoSSQMConfig{IFace: "eth0", IFaceRaw: "eth0", Uplink: 1000, Downlink: 2000, MinLimit: 200}
	var attempted []string
	ops := nssQoSLifecycleOps{
		waitWAN:      func(string, string) error { return nil },
		ensureModule: func(string) error { return nil },
		linkExists:   func(string) bool { return true },
		applyPolicy:  func(string, string) error { return nil },
		getMTU:       func(string) (uint64, error) { return 1500, nil },
		installQdisc: func(device string, _ uint64, _ uint64, _ uint64, _, _, _ string) error {
			attempted = append(attempted, device)
			if device == "eth0" {
				return errors.New("root qdisc busy")
			}
			return nil
		},
		linkUp:     func(string) error { return nil },
		sleep:      func(time.Duration) {},
		deleteRoot: func(string) error { return nil },
	}
	err := runNSSQoSStart(cfg, ops)
	if err == nil || !strings.Contains(err.Error(), "egress shaping") {
		t.Fatalf("got error %v, want egress failure", err)
	}
	if !reflect.DeepEqual(attempted, []string{"eth0", "nssifb"}) {
		t.Fatalf("ingress was not attempted after egress failure: %#v", attempted)
	}
}

func TestNSSQoSStartDeletesDirectionsDisabledByZeroRate(t *testing.T) {
	cfg := nssQoSSQMConfig{IFace: "eth0", IFaceRaw: "eth0"}
	var deleted []string
	ops := nssQoSLifecycleOps{
		waitWAN:      func(string, string) error { return nil },
		ensureModule: func(string) error { return nil },
		linkExists:   func(string) bool { return true },
		applyPolicy:  func(string, string) error { return nil },
		deleteRoot:   func(name string) error { deleted = append(deleted, name); return nil },
	}
	if err := runNSSQoSStart(cfg, ops); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(deleted, []string{"eth0", "nssifb"}) {
		t.Fatalf("disabled directions not deleted: %#v", deleted)
	}
}

func TestNSSQoSStopKeepsIFBOnKernel510AndDeletesOnOtherKernels(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kernel string
		want   []string
	}{
		{"510 workaround", "5.10.201", []string{"qdisc:eth0", "qdisc:nssifb", "table"}},
		{"other kernel", "6.6.80", []string{"qdisc:eth0", "qdisc:nssifb", "table", "down:nssifb", "delete:nssifb"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nssQoSSQMConfig{IFace: "eth0", Downlink: 1000}
			var calls []string
			ops := nssQoSLifecycleOps{
				deleteRoot:    func(name string) error { calls = append(calls, "qdisc:"+name); return errors.New("ignored") },
				deleteTable:   func() error { calls = append(calls, "table"); return nil },
				kernelRelease: func() string { return tc.kernel },
				linkDown:      func(name string) error { calls = append(calls, "down:"+name); return nil },
				linkDelete:    func(name string) error { calls = append(calls, "delete:"+name); return nil },
			}
			if err := runNSSQoSStop(cfg, ops); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("cleanup order %#v, want %#v", calls, tc.want)
			}
		})
	}
}

func TestNSSQoSStopSuppressesNFTDeleteFailureLikeShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	nft := filepath.Join(bin, "nft")
	nftScript := "#!/bin/sh\nprintf 'nft failure must be suppressed\n' >&2\nexit 1\n"
	if err := os.WriteFile(nft, []byte(nftScript), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(nft, 0755); err != nil {
		t.Fatal(err)
	}

	// Run the exact shipped cleanup statement. Its explicit 2>/dev/null and
	// lack of an error handler mean a failed nft delete is silent and cleanup
	// proceeds to the next command.
	shell := exec.Command(busybox, "ash", "-c", `nft delete table inet qos_custom 2>/dev/null; printf 'continued\n'`)
	shell.Env = replaceTestEnv(os.Environ(), map[string]string{"PATH": bin})
	var shellStdout, shellStderr strings.Builder
	shell.Stdout, shell.Stderr = &shellStdout, &shellStderr
	if err := shell.Run(); err != nil {
		t.Fatalf("run shipped nft cleanup statement: %v; stdout=%q stderr=%q", err, shellStdout.String(), shellStderr.String())
	}
	if shellStdout.String() != "continued\n" || shellStderr.Len() != 0 {
		t.Fatalf("shell cleanup output stdout=%q stderr=%q, want continued and silent", shellStdout.String(), shellStderr.String())
	}

	readStderr, writeStderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writeStderr
	goErr := runNSSQoSStop(nssQoSSQMConfig{IFace: "eth0", Downlink: 1000}, nssQoSLifecycleOps{
		deleteRoot:    func(string) error { return nil },
		deleteTable:   func() error { return errors.New("nft delete failed") },
		kernelRelease: func() string { return "6.6.80" },
		linkDown:      func(string) error { return nil },
		linkDelete:    func(string) error { return nil },
	})
	_ = writeStderr.Close()
	os.Stderr = previousStderr
	goStderr, readErr := io.ReadAll(readStderr)
	_ = readStderr.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if goErr != nil {
		t.Fatalf("Go stop returned error after ignored nft failure: %v", goErr)
	}
	if len(goStderr) != 0 {
		t.Fatalf("Go logged suppressed nft delete failure to stderr: %q", goStderr)
	}
}

func TestNSSQoSStartRejectsEffectiveMTUOutOfRange(t *testing.T) {
	cfg := nssQoSSQMConfig{IFace: "eth0", IFaceRaw: "eth0", Uplink: 1000, Overhead: -1500, MinLimit: 200}
	ops := nssQoSLifecycleOps{
		getMTU: func(string) (uint64, error) { return 1500, nil },
		installQdisc: func(string, uint64, uint64, uint64, string, string, string) error {
			t.Fatal("qdisc must not be installed")
			return nil
		},
	}
	if err := installNSSQoSDirection(cfg, "eth0", 1000, 1000, "5ms", "", "", ops); err == nil {
		t.Fatal("accepted nonpositive effective MTU")
	}
}

func stringUint(value uint64) string { return strconv.FormatUint(value, 10) }
