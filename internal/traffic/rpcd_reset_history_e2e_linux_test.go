//go:build linux

package traffic

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

type rpcResetRunResult struct {
	stdout     []byte
	stderr     []byte
	code       int
	processPID int
}

// TestRPCResetHistoryEndToEndMatchesUnmodifiedShell compares the complete
// reset_history RPC with the shipped luci.trafficchart script. Both sides use
// the same /proc process table and their own TC_OUT_DIR, while BusyBox supplies
// the shell utilities used by the original handler.
func TestRPCResetHistoryEndToEndMatchesUnmodifiedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	h := newRPCResetE2EHarness(t, busybox)

	t.Run("missing pid file returns identical JSON and exit 1", func(t *testing.T) {
		want := h.runOriginal(t, filepath.Join(t.TempDir(), "missing"), nil)
		got := h.runGo(t, filepath.Join(t.TempDir(), "missing"), nil)
		assertRPCResetSame(t, want, got)
		if string(got.stdout) != "{\"error\":\"aggregator is not running\"}\n" || got.code != 1 {
			t.Fatalf("unexpected missing-PID result: %+v", got)
		}
	})

	t.Run("invalid PID text", func(t *testing.T) {
		wantDir, gotDir := t.TempDir(), t.TempDir()
		_ = os.WriteFile(filepath.Join(wantDir, "agg.pid"), []byte("123x\n"), 0o600)
		_ = os.WriteFile(filepath.Join(gotDir, "agg.pid"), []byte("123x\n"), 0o600)
		want := h.runOriginal(t, wantDir, nil)
		got := h.runGo(t, gotDir, nil)
		assertRPCResetSame(t, want, got)
	})

	t.Run("PID points to a different process", func(t *testing.T) {
		pid := strconv.Itoa(os.Getpid())
		wantDir, gotDir := t.TempDir(), t.TempDir()
		_ = os.WriteFile(filepath.Join(wantDir, "agg.pid"), []byte(pid+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(gotDir, "agg.pid"), []byte(pid+"\n"), 0o600)
		want := h.runOriginal(t, wantDir, nil)
		got := h.runGo(t, gotDir, nil)
		assertRPCResetSame(t, want, got)
	})

	t.Run("leading-zero PID fails the literal procfs lookup", func(t *testing.T) {
		agg := startRPCResetFakeAggregator(t)
		padded := fmt.Sprintf("000000%d", agg.cmd.Process.Pid)
		wantDir, gotDir := t.TempDir(), t.TempDir()
		_ = os.WriteFile(filepath.Join(wantDir, "agg.pid"), []byte(padded+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(gotDir, "agg.pid"), []byte(padded+"\n"), 0o600)
		want := h.runOriginal(t, wantDir, nil)
		got := h.runGo(t, gotDir, nil)
		assertRPCResetSame(t, want, got)
		if got.code != 1 || string(got.stdout) != "{\"error\":\"aggregator is not running\"}\n" {
			t.Fatalf("unexpected leading-zero PID result: %+v", got)
		}
	})

	t.Run("pending request is not overwritten", func(t *testing.T) {
		agg := startRPCResetFakeAggregator(t)
		wantDir, gotDir := t.TempDir(), t.TempDir()
		for _, dir := range []string{wantDir, gotDir} {
			writeRPCResetPID(t, dir, agg.pidText)
			if err := os.WriteFile(filepath.Join(dir, "reset.req"), []byte("another.request\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want := h.runOriginal(t, wantDir, nil)
		got := h.runGo(t, gotDir, nil)
		assertRPCResetSame(t, want, got)
		if got.code != 1 || string(got.stdout) != "{\"error\":\"another reset request is already pending\"}\n" {
			t.Fatalf("unexpected pending-request result: %+v", got)
		}
	})

	t.Run("symlink output directory is rejected", func(t *testing.T) {
		agg := startRPCResetFakeAggregator(t)
		wantTarget, gotTarget := t.TempDir(), t.TempDir()
		for _, dir := range []string{wantTarget, gotTarget} {
			writeRPCResetPID(t, dir, agg.pidText)
		}
		wantLink := filepath.Join(t.TempDir(), "runtime")
		gotLink := filepath.Join(t.TempDir(), "runtime")
		if err := os.Symlink(wantTarget, wantLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(gotTarget, gotLink); err != nil {
			t.Fatal(err)
		}
		want := h.runOriginal(t, wantLink, nil)
		got := h.runGo(t, gotLink, nil)
		assertRPCResetSame(t, want, got)
		if got.code != 1 || string(got.stdout) != "{\"error\":\"cannot create runtime directory\"}\n" {
			t.Fatalf("unexpected symlink-dir result: %+v", got)
		}
	})

	t.Run("successful acknowledgement preserves token and chmod", func(t *testing.T) {
		agg := startRPCResetFakeAggregator(t)
		wantDir, gotDir := t.TempDir(), t.TempDir()
		for _, dir := range []string{wantDir, gotDir} {
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			writeRPCResetPID(t, dir, agg.pidText)
		}
		wantToken := make(chan string, 1)
		gotToken := make(chan string, 1)
		want := h.runOriginal(t, wantDir, acknowledgeRPCResetRequest(t, wantDir, wantToken))
		got := h.runGo(t, gotDir, acknowledgeRPCResetRequest(t, gotDir, gotToken))
		assertRPCResetSame(t, want, got)
		if got.code != 0 || string(got.stdout) != "{\"result\":\"reset complete\"}\n" {
			t.Fatalf("unexpected acknowledged result: %+v", got)
		}
		for name, ch := range map[string]<-chan string{"shell": wantToken, "Go": gotToken} {
			select {
			case token := <-ch:
				parts := strings.Split(token, ".")
				if len(parts) != 3 {
					t.Fatalf("%s request token has wrong shape: %q", name, token)
				}
				if parts[0] != agg.pidText {
					t.Fatalf("%s token did not preserve raw agg.pid text: %q", name, token)
				}
				var expectedPID int
				if name == "shell" {
					expectedPID = want.processPID
				} else {
					expectedPID = got.processPID
				}
				if parts[1] != strconv.Itoa(expectedPID) {
					t.Fatalf("%s token PID = %q, want rpc process PID %d", name, parts[1], expectedPID)
				}
				sec, err := strconv.ParseInt(parts[2], 10, 64)
				if err != nil || sec < time.Now().Add(-10*time.Second).Unix() || sec > time.Now().Add(10*time.Second).Unix() {
					t.Fatalf("%s token has invalid epoch seconds: %q", name, parts[2])
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s reset request was not observed", name)
			}
			mode, err := os.Stat(map[string]string{"shell": wantDir, "Go": gotDir}[name])
			if err != nil {
				t.Fatal(err)
			}
			if mode.Mode().Perm() != 0o700 {
				t.Fatalf("%s output directory mode = %04o, want 0700", name, mode.Mode().Perm())
			}
		}
	})

	t.Run("24-second timeout cancels only this request", func(t *testing.T) {
		// Preserve all 24 poll checks while accelerating the wall clock in this
		// isolated harness. The Go test binary is built with a 1ms poll interval;
		// the unmodified shell uses this counted no-op sleep shim instead of
		// waiting 24 real seconds.
		sleepPath := filepath.Join(h.binDir, "sleep")
		if err := os.Remove(sleepPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		sleepCountPath := filepath.Join(h.workRoot, "timeout-sleep-count")
		sleepShim := "#!/bin/sh\nprintf x >> '" + sleepCountPath + "'\n"
		if err := os.WriteFile(sleepPath, []byte(sleepShim), 0o700); err != nil {
			t.Fatal(err)
		}
		agg := startRPCResetFakeAggregator(t)
		wantDir, gotDir := t.TempDir(), t.TempDir()
		for _, dir := range []string{wantDir, gotDir} {
			writeRPCResetPID(t, dir, agg.pidText)
		}
		results := make(chan rpcResetRunResult, 2)
		go func() { results <- h.runOriginal(t, wantDir, nil) }()
		go func() { results <- h.runGo(t, gotDir, nil) }()
		want, got := <-results, <-results
		// Identify results by their exact timeout response rather than goroutine
		// completion order; both implementations must produce identical bytes.
		if bytes.Equal(want.stdout, []byte("{\"error\":\"reset request was written, but the aggregator did not confirm it within 24 seconds\"}\n")) {
			want, got = got, want
		}
		assertRPCResetSame(t, want, got)
		if got.code != 1 || !bytes.Contains(got.stdout, []byte("within 24 seconds")) {
			t.Fatalf("unexpected timeout result: %+v", got)
		}
		sleepCalls, err := os.ReadFile(sleepCountPath)
		if err != nil {
			t.Fatalf("read shell sleep counter: %v", err)
		}
		if len(sleepCalls) != rpcResetWaitChecks {
			t.Fatalf("shell timeout performed %d sleep/poll steps, want %d", len(sleepCalls), rpcResetWaitChecks)
		}
		for _, dir := range []string{wantDir, gotDir} {
			if _, err := os.Lstat(filepath.Join(dir, "reset.req")); !os.IsNotExist(err) {
				t.Fatalf("timed-out request was not removed from %s (err=%v)", dir, err)
			}
		}
	})
}

// A separate table test protects the native Go daemon identity accepted by the
// port as well as the legacy trafficchart-agg command-line identity used by the
// shipped shell handler.
func TestRPCResetHistoryAggregatorCommandLineIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		want bool
	}{
		{"legacy process", "/usr/libexec/trafficchart-agg\x0060\x00", true},
		{"native daemon", "/usr/sbin/trafficchartd\x00--once\x00", true},
		{"native helper subcommand", "/usr/sbin/trafficchartd\x00apps\x00", false},
		{"other process", "/bin/sleep\x0060\x00", false},
		{"empty cmdline", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRPCDAggregatorCommandLine([]byte(tc.line)); got != tc.want {
				t.Fatalf("isRPCDAggregatorCommandLine(%q) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}
}

type rpcResetE2EHarness struct {
	busybox  string
	binDir   string
	original string
	goRPC    string
	workRoot string
}

func newRPCResetE2EHarness(t *testing.T, busybox string) *rpcResetE2EHarness {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.Mkdir(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	applets, err := exec.Command(busybox, "--list").Output()
	if err != nil {
		t.Fatalf("list BusyBox applets: %v", err)
	}
	for _, applet := range strings.Fields(string(applets)) {
		if err := os.Symlink(busybox, filepath.Join(binDir, applet)); err != nil && !os.IsExist(err) {
			t.Fatalf("link BusyBox applet %q: %v", applet, err)
		}
	}
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	projectRoot := filepath.Dir(moduleRoot)
	original := filepath.Join(projectRoot, "traffic-chart_original", "luci.trafficchart")
	goBinary := filepath.Join(root, "trafficchartd")
	buildGo := exec.Command("go", "build", "-ldflags=-X=traffic-chart-go/internal/traffic.rpcResetWaitIntervalText=1ms", "-o", goBinary, "./cmd/trafficchartd")
	buildGo.Dir = moduleRoot
	buildGo.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildGo.CombinedOutput(); err != nil {
		t.Fatalf("build Go rpcd entrypoint: %v\n%s", err, out)
	}
	goRPC := filepath.Join(root, "luci.trafficchart")
	if err := os.Symlink(goBinary, goRPC); err != nil {
		t.Fatal(err)
	}
	return &rpcResetE2EHarness{busybox: busybox, binDir: binDir, original: original, goRPC: goRPC, workRoot: root}
}

func (h *rpcResetE2EHarness) runOriginal(t *testing.T, outDir string, afterStart func()) rpcResetRunResult {
	t.Helper()
	return h.run(t, h.busybox, []string{"sh", h.original, "call", "reset_history"}, outDir, afterStart)
}

func (h *rpcResetE2EHarness) runGo(t *testing.T, outDir string, afterStart func()) rpcResetRunResult {
	t.Helper()
	return h.run(t, h.goRPC, []string{"call", "reset_history"}, outDir, afterStart)
}

func (h *rpcResetE2EHarness) run(t *testing.T, executable string, args []string, outDir string, afterStart func()) rpcResetRunResult {
	t.Helper()
	cmd := exec.Command(executable, args...)
	cmd.Env = append(os.Environ(), "PATH="+h.binDir+":"+os.Getenv("PATH"), "TC_OUT_DIR="+outDir, "TZ=UTC")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %q: %v", executable, err)
	}
	if afterStart != nil {
		go afterStart()
	}
	err := cmd.Wait()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("wait %q: %v", executable, err)
		}
	}
	return rpcResetRunResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code, processPID: cmd.Process.Pid}
}

type rpcResetFakeAggregator struct {
	cmd     *exec.Cmd
	pidText string
}

func startRPCResetFakeAggregator(t *testing.T) rpcResetFakeAggregator {
	t.Helper()
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sleep, "60")
	// execve still launches sleep, but the Linux process cmdline is the legacy
	// aggregator identity which the original grep and the Go port validate.
	cmd.Args = []string{"/usr/libexec/trafficchart-agg", "60"}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake aggregator: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return rpcResetFakeAggregator{cmd: cmd, pidText: strconv.Itoa(cmd.Process.Pid)}
}

func writeRPCResetPID(t *testing.T, dir, pidText string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "agg.pid"), []byte(pidText+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func acknowledgeRPCResetRequest(t *testing.T, dir string, observed chan<- string) func() {
	t.Helper()
	return func() {
		deadline := time.Now().Add(5 * time.Second)
		request := filepath.Join(dir, "reset.req")
		for time.Now().Before(deadline) {
			data, err := os.ReadFile(request)
			if err == nil {
				token := shellCommandSubstitution(data)
				if token == "" {
					time.Sleep(2 * time.Millisecond)
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, "reset.ack"), []byte(token+"\n"), 0o600); err != nil {
					return
				}
				select {
				case observed <- token:
				default:
				}
				_ = os.Remove(request)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
}

func assertRPCResetSame(t *testing.T, want, got rpcResetRunResult) {
	t.Helper()
	if !bytes.Equal(got.stdout, want.stdout) || !bytes.Equal(got.stderr, want.stderr) || got.code != want.code {
		t.Fatalf("reset_history differs\n shell stdout: %q\n    Go stdout: %q\n shell stderr: %q\n    Go stderr: %q\n shell exit: %d\n    Go exit: %d",
			want.stdout, got.stdout, want.stderr, got.stderr, want.code, got.code)
	}
}
