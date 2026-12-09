//go:build linux

package traffic

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNSSQdiscPartialInstallStateMatchesShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "nss-trafficchart.qos"))
	if err != nil {
		t.Fatal(err)
	}
	shellSource := string(source)
	addRoot := extractShellFunction(t, shellSource, "add_nsstbl")
	addLeaf := extractShellFunction(t, shellSource, "add_nssfq_codel")

	for _, tc := range []struct {
		name         string
		failCall     string
		wantStatus   int
		wantCommands []string
		wantGoCalls  []string
	}{
		{
			name:     "root creation failure prevents child attempt",
			failCall: "1", wantStatus: 11,
			wantCommands: []string{"qdisc add dev eth0 root handle 1: nsstbl rate 1000kbit burst 1500 mtu 1500b"},
			wantGoCalls:  []string{"root"},
		},
		{
			name:     "child creation failure leaves root installed",
			failCall: "2", wantStatus: 12,
			wantCommands: []string{
				"qdisc add dev eth0 root handle 1: nsstbl rate 1000kbit burst 1500 mtu 1500b",
				"qdisc add dev eth0 parent 1: handle 10: nssfq_codel limit 200 target 5ms flows 1024 quantum 301 interval 100ms set_default",
			},
			wantGoCalls: []string{"root", "leaf"},
		},
		{
			name:     "both qdiscs install",
			failCall: "0", wantStatus: 0,
			wantCommands: []string{
				"qdisc add dev eth0 root handle 1: nsstbl rate 1000kbit burst 1500 mtu 1500b",
				"qdisc add dev eth0 parent 1: handle 10: nssfq_codel limit 200 target 5ms flows 1024 quantum 301 interval 100ms set_default",
			},
			wantGoCalls: []string{"root", "leaf"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "tc.log")
			tcPath := filepath.Join(dir, "tc")
			stub := `#!/bin/sh
printf '%s\n' "$*" >> "$TC_LOG"
count=$(wc -l < "$TC_LOG")
[ "$count" -ne "$TC_FAIL_CALL" ]
`
			if err := os.WriteFile(tcPath, []byte(stub), 0755); err != nil {
				t.Fatal(err)
			}
			script := strings.Join([]string{
				"sqm_debug() { :; }",
				"get_burst() { printf '%s\\n' 1500; }",
				"get_quantum() { printf 'quantum %s\\n' \"$1\"; }",
				"get_limit() { printf 'limit %s\\n' \"$1\"; }",
				"get_target() { printf 'target %s\\n' \"$1\"; }",
				addRoot,
				addLeaf,
				"add_nsstbl eth0 1000 1000 1500 || exit 11",
				"add_nssfq_codel eth0 1000 5ms 200 1500 'interval 100ms' || exit 12",
			}, "\n")
			cmd := exec.Command(busybox, "ash", "-c", script)
			cmd.Env = replaceTestEnv(os.Environ(), map[string]string{
				"TC": tcPath, "TC_LOG": logPath, "TC_FAIL_CALL": tc.failCall,
			})
			output, runErr := cmd.CombinedOutput()
			shellStatus := 0
			if runErr != nil {
				var exitErr *exec.ExitError
				if !errors.As(runErr, &exitErr) {
					t.Fatalf("run original add_nsstbl/add_nssfq_codel: %v; output=%q", runErr, output)
				}
				shellStatus = exitErr.ExitCode()
			}
			if shellStatus != tc.wantStatus {
				t.Fatalf("shell status=%d, want %d; output=%q", shellStatus, tc.wantStatus, output)
			}
			rawLog, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			var shellCommands []string
			for _, line := range strings.Split(strings.TrimSpace(string(rawLog)), "\n") {
				if line != "" {
					shellCommands = append(shellCommands, line)
				}
			}
			if !reflect.DeepEqual(shellCommands, tc.wantCommands) {
				t.Fatalf("shell tc command sequence=%q, want %q", shellCommands, tc.wantCommands)
			}
			for _, command := range shellCommands {
				if strings.Contains(command, "qdisc del") {
					t.Fatalf("shell unexpectedly rolled back root qdisc: %q", shellCommands)
				}
			}

			var goCalls []string
			rootErr := error(nil)
			leafErr := error(nil)
			if tc.failCall == "1" {
				rootErr = errors.New("synthetic root add failure")
			} else if tc.failCall == "2" {
				leafErr = errors.New("synthetic child add failure")
			}
			goErr := installNSSQdiscPair("eth0", func() error {
				goCalls = append(goCalls, "root")
				return rootErr
			}, func() error {
				goCalls = append(goCalls, "leaf")
				return leafErr
			})
			if tc.wantStatus == 0 && goErr != nil {
				t.Fatalf("Go install returned %v for successful shell install", goErr)
			}
			if tc.wantStatus != 0 && goErr == nil {
				t.Fatalf("Go install succeeded while shell returned %d", tc.wantStatus)
			}
			if !reflect.DeepEqual(goCalls, tc.wantGoCalls) {
				t.Fatalf("Go qdisc sequence=%v, want %v (err=%v)", goCalls, tc.wantGoCalls, goErr)
			}
			if tc.failCall == "2" && strings.Contains(fmt.Sprint(goErr), "rollback") {
				t.Fatalf("Go child failure still reports rollback: %v", goErr)
			}
		})
	}
}

func extractShellFunction(t *testing.T, source, name string) string {
	t.Helper()
	marker := name + "() {"
	start := strings.Index(source, marker)
	if start < 0 {
		t.Fatalf("could not find original shell function %s", name)
	}
	end := strings.Index(source[start:], "\n}")
	if end < 0 {
		t.Fatalf("could not find end of original shell function %s", name)
	}
	return source[start : start+end+2]
}

func TestNSSQoSStartKeepsEgressRootAfterLeafFailureAndContinuesIngress(t *testing.T) {
	cfg := nssQoSSQMConfig{IFace: "eth0", IFaceRaw: "eth0", Uplink: 1000, Downlink: 2000, MinLimit: 200}
	var calls []string
	egressRootRemains := false
	ops := nssQoSLifecycleOps{
		waitWAN:      func(string, string) error { calls = append(calls, "wait-wan"); return nil },
		ensureModule: func(string) error { calls = append(calls, "module"); return nil },
		linkExists:   func(string) bool { return true },
		applyPolicy:  func(string, string) error { calls = append(calls, "policy"); return nil },
		getMTU:       func(string) (uint64, error) { return 1500, nil },
		installQdisc: func(device string, _ uint64, _ uint64, _ uint64, _, _, _ string) error {
			if device == "eth0" {
				return installNSSQdiscPair(device, func() error {
					calls = append(calls, "egress-root-add")
					egressRootRemains = true
					return nil
				}, func() error {
					calls = append(calls, "egress-leaf-add")
					return errors.New("synthetic child qdisc failure")
				})
			}
			calls = append(calls, "ingress-root-add", "ingress-leaf-add")
			return nil
		},
		linkUp: func(name string) error { calls = append(calls, "link-up:"+name); return nil },
		sleep:  func(time.Duration) { calls = append(calls, "sleep") },
	}

	err := runNSSQoSStart(cfg, ops)
	if err == nil || !strings.Contains(err.Error(), "egress shaping") {
		t.Fatalf("start error=%v, want egress shaping failure", err)
	}
	if !egressRootRemains {
		t.Fatal("root qdisc was unexpectedly rolled back after child failure")
	}
	want := []string{
		"wait-wan", "module", "policy", "egress-root-add", "egress-leaf-add",
		"ingress-root-add", "ingress-leaf-add", "sleep", "link-up:nssifb",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("SQM start sequence=%v, want %v", calls, want)
	}
}
