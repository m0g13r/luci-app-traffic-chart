//go:build linux

package traffic

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type rpcMutationResult struct {
	stdout []byte
	stderr []byte
	code   int
}

type rpcMutationHarness struct {
	chroot   string
	busybox  string
	original string
	goBinary string
	rootBase string
}

type domainUpdaterTestFixture struct {
	mu       sync.RWMutex
	release  []byte
	yml      []byte
	checksum []byte
}

var domainUpdaterTestFixtures sync.Map // Go binary path -> *domainUpdaterTestFixture

func (f *domainUpdaterTestFixture) set(release, yml, checksum []byte) {
	f.mu.Lock()
	f.release = append(f.release[:0], release...)
	f.yml = append(f.yml[:0], yml...)
	f.checksum = append(f.checksum[:0], checksum...)
	f.mu.Unlock()
}

func (f *domainUpdaterTestFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.RLock()
	release := append([]byte(nil), f.release...)
	yml := append([]byte(nil), f.yml...)
	checksum := append([]byte(nil), f.checksum...)
	f.mu.RUnlock()
	switch r.URL.Path {
	case "/releases/latest":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(release)
	case "/releases/assets/10":
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(yml)
	case "/releases/assets/11", "/releases/assets/12":
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(checksum)
	default:
		http.NotFound(w, r)
	}
}

// TestRPCMutationMethodsEndToEndMatchesUnmodifiedShell compares the two
// mutating RPC methods with the unmodified luci.trafficchart entrypoint. The
// Go binary runs in a private root so the hard-coded updater, init-script,
// runtime-directory and log paths are exercised exactly as on OpenWrt.
func TestRPCMutationMethodsEndToEndMatchesUnmodifiedShell(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chroot-based fixed-path comparison requires root")
	}
	chroot, err := exec.LookPath("chroot")
	if err != nil {
		t.Skipf("chroot unavailable: %v", err)
	}
	bb := requireBusyBox(t)
	h := newRPCMutationHarness(t, chroot, bb)

	t.Run("update_domains", func(t *testing.T) {
		t.Run("creates private runtime directory and launches updater detached", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, true)
			goRoot := h.newRoot(t, true, true)

			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			assertRPCMutationSame(t, "update_domains", want, got)
			if string(got.stdout) != "{\"result\": \"domain update started\"}\n" || got.code != 0 {
				t.Fatalf("unexpected update_domains reply: %+v", got)
			}

			for _, root := range []string{shellRoot, goRoot} {
				h.waitForMarker(t, filepath.Join(root, "tmp/domain-update-child"), "started\n")
				info, err := os.Stat(filepath.Join(root, "var/run/trafficchart"))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o700 {
					t.Fatalf("runtime directory mode = %04o, want 0700", info.Mode().Perm())
				}
				logInfo, err := os.Stat(filepath.Join(root, "var/run/trafficchart/domains-update.log"))
				if err != nil {
					t.Fatal(err)
				}
				if logInfo.Mode().Perm() != 0o600 {
					t.Fatalf("updater log mode = %04o, want 0600", logInfo.Mode().Perm())
				}
				// The detached child writes the log after its start marker; poll
				// instead of racing it (flaky under -race / loaded hosts).
				var logData []byte
				for deadline := time.Now().Add(5 * time.Second); ; {
					logData, err = os.ReadFile(filepath.Join(root, "var/run/trafficchart/domains-update.log"))
					if err != nil {
						t.Fatal(err)
					}
					if string(logData) == "updater stdout\nupdater stderr\n" || time.Now().After(deadline) {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
				if string(logData) != "updater stdout\nupdater stderr\n" {
					t.Fatalf("unexpected updater log: %q", logData)
				}
			}
		})

		t.Run("chmods an existing runtime directory to 0700", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, true)
			goRoot := h.newRoot(t, true, true)
			for _, root := range []string{shellRoot, goRoot} {
				if err := os.Mkdir(filepath.Join(root, "var/run/trafficchart"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(root, "var/run/trafficchart"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			assertRPCMutationSame(t, "update_domains existing directory", want, got)
			for _, root := range []string{shellRoot, goRoot} {
				info, err := os.Stat(filepath.Join(root, "var/run/trafficchart"))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o700 {
					t.Fatalf("runtime directory mode = %04o, want 0700", info.Mode().Perm())
				}
				h.waitForMarker(t, filepath.Join(root, "tmp/domain-update-child"), "started\n")
			}
		})

		t.Run("rejects a symlink runtime directory with exit one", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			for _, root := range []string{shellRoot, goRoot} {
				if err := os.Mkdir(filepath.Join(root, "tmp/runtime-target"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../tmp/runtime-target", filepath.Join(root, "var/run/trafficchart")); err != nil {
					t.Fatal(err)
				}
			}
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			assertRPCMutationSame(t, "update_domains symlink runtime directory", want, got)
			if string(got.stdout) != "{\"error\":\"cannot prepare updater runtime directory\"}\n" || got.code != 1 {
				t.Fatalf("unexpected symlink failure response: %+v", got)
			}
			for _, root := range []string{shellRoot, goRoot} {
				if _, err := os.Stat(filepath.Join(root, "tmp/domain-update-child")); !os.IsNotExist(err) {
					t.Fatalf("updater was launched despite unsafe runtime directory: %v", err)
				}
			}
		})

		t.Run("existing regular file is not accepted as runtime directory", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			for _, root := range []string{shellRoot, goRoot} {
				if err := os.WriteFile(filepath.Join(root, "var/run/trafficchart"), []byte("not a directory"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			assertRPCMutationSame(t, "update_domains file runtime path", want, got)
			if got.code != 1 || string(got.stdout) != "{\"error\":\"cannot prepare updater runtime directory\"}\n" {
				t.Fatalf("unexpected regular-file failure response: %+v", got)
			}
		})

		t.Run("log redirection failure does not alter immediate RPC success", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			for _, root := range []string{shellRoot, goRoot} {
				if err := os.Mkdir(filepath.Join(root, "var/run/trafficchart"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(root, "var/run/trafficchart/domains-update.log"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			assertRPCMutationSame(t, "update_domains log redirection failure", want, got)
			if got.code != 0 || string(got.stdout) != "{\"result\": \"domain update started\"}\n" {
				t.Fatalf("log failure changed immediate reply: %+v", got)
			}
			for _, root := range []string{shellRoot, goRoot} {
				if _, err := os.Stat(filepath.Join(root, "tmp/domain-update-child")); !os.IsNotExist(err) {
					t.Fatalf("updater started although log redirection failed: %v", err)
				}
			}
		})

		t.Run("missing updater records asynchronous exec diagnostic in log", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			assertRPCMutationSame(t, "update_domains missing updater", want, got)
			logs := make([][]byte, 0, 2)
			for _, root := range []string{shellRoot, goRoot} {
				logPath := filepath.Join(root, "var/run/trafficchart/domains-update.log")
				data := h.waitForNonEmptyFile(t, logPath)
				logs = append(logs, data)
			}
			if !bytes.Equal(logs[0], logs[1]) {
				t.Fatalf("missing updater log differs\n shell: %q\n    Go: %q", logs[0], logs[1])
			}
		})

		t.Run("non-executable updater records permission diagnostic in log", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			for _, root := range []string{shellRoot, goRoot} {
				path := filepath.Join(root, "usr/libexec/trafficchart-domains-update")
				if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "update_domains")
			assertRPCMutationSame(t, "update_domains non-executable updater", want, got)
			wantLog := h.waitForNonEmptyFile(t, filepath.Join(shellRoot, "var/run/trafficchart/domains-update.log"))
			gotLog := h.waitForNonEmptyFile(t, filepath.Join(goRoot, "var/run/trafficchart/domains-update.log"))
			if !bytes.Equal(wantLog, gotLog) {
				t.Fatalf("non-executable updater log differs\n shell: %q\n    Go: %q", wantLog, gotLog)
			}
		})
	})

	t.Run("restart", func(t *testing.T) {
		t.Run("starts init restart detached and suppresses child output", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			for _, root := range []string{shellRoot, goRoot} {
				initScript := "#!/bin/sh\nsleep 1.5\nread -r child_pid child_comm child_state child_ppid child_pgid child_sid rest < /proc/$$/stat\nprintf 'called:%s:%s:%s\\n' \"$*\" \"$child_pgid\" \"$child_sid\" >> /tmp/restart-child\nprintf 'init stdout\\n'\nprintf 'init stderr\\n' >&2\nexit 9\n"
				path := filepath.Join(root, "etc/init.d/trafficchart")
				if err := os.WriteFile(path, []byte(initScript), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			shellStarted := time.Now()
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "restart")
			shellElapsed := time.Since(shellStarted)
			goStarted := time.Now()
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "restart")
			goElapsed := time.Since(goStarted)
			assertRPCMutationSame(t, "restart", want, got)
			if shellElapsed >= time.Second || goElapsed >= time.Second {
				t.Fatalf("restart waited for detached init script (shell=%s Go=%s)", shellElapsed, goElapsed)
			}
			if string(got.stdout) != "{\"result\": \"restarting\"}\n" || got.code != 0 || len(got.stderr) != 0 {
				t.Fatalf("unexpected restart response: %+v", got)
			}
			shellChild := h.waitForNonEmptyFile(t, filepath.Join(shellRoot, "tmp/restart-child"))
			goChild := h.waitForNonEmptyFile(t, filepath.Join(goRoot, "tmp/restart-child"))
			if !bytes.Equal(shellChild, goChild) {
				t.Fatalf("detached restart child process-group/session differ\n shell: %q\n    Go: %q", shellChild, goChild)
			}
		})

		t.Run("missing init script still returns original success response", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "restart")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "restart")
			assertRPCMutationSame(t, "restart missing init script", want, got)
			if string(got.stdout) != "{\"result\": \"restarting\"}\n" || got.code != 0 {
				t.Fatalf("missing init script changed response: %+v", got)
			}
		})

		t.Run("failed dev-null redirection preserves shell diagnostic and success", func(t *testing.T) {
			shellRoot := h.newRoot(t, false, false)
			goRoot := h.newRoot(t, true, false)
			for _, root := range []string{shellRoot, goRoot} {
				if err := os.Remove(filepath.Join(root, "dev/null")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(root, "dev/null"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			want := h.run(t, shellRoot, "/bin/sh", "/usr/libexec/rpcd/luci.trafficchart", "call", "restart")
			got := h.run(t, goRoot, "/usr/libexec/rpcd/luci.trafficchart", "call", "restart")
			assertRPCMutationSame(t, "restart dev-null redirection failure", want, got)
			if string(got.stdout) != "{\"result\": \"restarting\"}\n" || got.code != 0 {
				t.Fatalf("dev-null failure changed response: %+v", got)
			}
		})
	})
}

func newRPCMutationHarness(t *testing.T, chroot, busybox string) *rpcMutationHarness {
	t.Helper()
	fixture := &domainUpdaterTestFixture{}
	apiServer := httptest.NewServer(http.HandlerFunc(fixture.serveHTTP))
	t.Cleanup(apiServer.Close)
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	moduleRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	projectRoot := filepath.Dir(moduleRoot)
	original := filepath.Join(projectRoot, "traffic-chart_original", "luci.trafficchart")
	goBinary := filepath.Join(t.TempDir(), "trafficchartd")
	args := []string{"build", "-ldflags", "-X traffic-chart-go/internal/traffic.domainAPIBase=" + apiServer.URL, "-o", goBinary, "./cmd/trafficchartd"}
	buildGo := exec.Command("go", args...)
	buildGo.Dir = moduleRoot
	buildGo.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildGo.CombinedOutput(); err != nil {
		t.Fatalf("build Go RPC binary: %v\n%s", err, out)
	}
	domainUpdaterTestFixtures.Store(goBinary, fixture)
	return &rpcMutationHarness{
		chroot:   chroot,
		busybox:  busybox,
		original: original,
		goBinary: goBinary,
		rootBase: t.TempDir(),
	}
}

func (h *rpcMutationHarness) newRoot(t *testing.T, goRPC, updater bool) string {
	t.Helper()
	root, err := os.MkdirTemp(h.rootBase, "rootfs-")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"bin", "dev", "etc/init.d", "usr/libexec/rpcd", "var/run", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := linkTestFile(h.busybox, filepath.Join(root, "bin/busybox"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ldd, lddErr := exec.Command("ldd", h.busybox).CombinedOutput(); lddErr == nil {
		for _, field := range strings.Fields(string(ldd)) {
			dep := strings.Trim(field, "()")
			if !filepath.IsAbs(dep) {
				continue
			}
			if _, statErr := os.Stat(dep); statErr != nil {
				continue
			}
			dst := filepath.Join(root, strings.TrimPrefix(dep, string(filepath.Separator)))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := linkTestFile(dep, dst, 0o755); err != nil {
				t.Fatalf("copy BusyBox dependency %q: %v", dep, err)
			}
		}
	}
	applets, err := exec.Command(h.busybox, "--list").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, applet := range strings.Fields(string(applets)) {
		link := filepath.Join(root, "bin", applet)
		if _, err := os.Lstat(link); err == nil {
			continue
		}
		if err := os.Symlink("busybox", link); err != nil {
			t.Fatalf("link BusyBox applet %q: %v", applet, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "dev/null"), nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "dev/null"), 0o666); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(root, "usr/libexec/rpcd/luci.trafficchart")
	if goRPC {
		if err := linkTestFile(h.goBinary, pluginPath, 0o755); err != nil {
			t.Fatal(err)
		}
	} else if err := linkTestFile(h.original, pluginPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if updater {
		updaterStub := "#!/bin/sh\nsleep 0.1\nprintf 'started\\n' >> /tmp/domain-update-child\nprintf 'updater stdout\\n'\nprintf 'updater stderr\\n' >&2\nexit 9\n"
		path := filepath.Join(root, "usr/libexec/trafficchart-domains-update")
		if err := os.WriteFile(path, []byte(updaterStub), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func (h *rpcMutationHarness) run(t *testing.T, root string, argv ...string) rpcMutationResult {
	t.Helper()
	cmd := exec.Command(h.chroot, append([]string{root}, argv...)...)
	cmd.Env = []string{"PATH=/bin", "TZ=UTC"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run chroot %q: %v", argv, err)
		}
	}
	return rpcMutationResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: code}
}

func (h *rpcMutationHarness) waitForNonEmptyFile(t *testing.T, path string) []byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			return data
		}
		time.Sleep(5 * time.Millisecond)
	}
	data, err := os.ReadFile(path)
	t.Fatalf("file %q remained empty (data=%q, err=%v)", path, data, err)
	return nil
}

func (h *rpcMutationHarness) waitForMarker(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil && string(data) == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	data, err := os.ReadFile(path)
	t.Fatalf("background child marker %q did not become %q (data=%q, err=%v)", path, want, data, err)
}

func assertRPCMutationSame(t *testing.T, name string, want, got rpcMutationResult) {
	t.Helper()
	if want.code != got.code || !bytes.Equal(want.stdout, got.stdout) || !bytes.Equal(want.stderr, got.stderr) {
		t.Fatalf("%s differs\n shell: code=%d stdout=%q stderr=%q\n    Go: code=%d stdout=%q stderr=%q",
			name, want.code, want.stdout, want.stderr, got.code, got.stdout, got.stderr)
	}
}
