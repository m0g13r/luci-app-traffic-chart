package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestDomainDownloaderOrderAndArgumentsMatchShippedShell(t *testing.T) {
	metadata := domainDownloaders(false)
	if got := downloaderNames(metadata); got != "uclient-fetch,wget,curl" {
		t.Fatalf("metadata downloader order=%q", got)
	}
	assets := domainDownloaders(true)
	if got := downloaderNames(assets); got != "uclient-fetch,curl" {
		t.Fatalf("asset downloader order=%q", got)
	}

	dst, url := "/tmp/domains.out", "https://example.invalid/releases/latest"
	cases := []struct {
		name string
		got  []string
		want string
	}{
		{"metadata uclient-fetch", metadata[0].args(dst, url, false), "-T|20|-O|/tmp/domains.out|https://example.invalid/releases/latest"},
		{"metadata wget", metadata[1].args(dst, url, false), "-T|20|-O|/tmp/domains.out|https://example.invalid/releases/latest"},
		{"metadata curl", metadata[2].args(dst, url, false), "-fsSL|--connect-timeout|15|--max-time|90|-o|/tmp/domains.out|https://example.invalid/releases/latest"},
		{"asset uclient-fetch", assets[0].args(dst, url, true), "--header=Accept: application/octet-stream|-T|45|-O|/tmp/domains.out|https://example.invalid/releases/latest"},
		{"asset curl", assets[1].args(dst, url, true), "-fsSL|-H|Accept: application/octet-stream|--connect-timeout|15|--max-time|90|-o|/tmp/domains.out|https://example.invalid/releases/latest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := strings.Join(tc.got, "|"); got != tc.want {
				t.Fatalf("argv=%q, want %q", got, tc.want)
			}
		})
	}
}

func busyBoxAppletPath(t *testing.T, busybox string) string {
	t.Helper()
	dir := t.TempDir()
	for _, applet := range []string{"cut", "grep", "rm", "sed", "sleep", "tail", "timeout", "tr", "wc"} {
		link := filepath.Join(dir, applet)
		if err := os.Symlink(busybox, link); err != nil {
			t.Fatalf("symlink BusyBox applet %s: %v", applet, err)
		}
	}
	return dir
}

func runShippedDomainFetch(t *testing.T, busybox, bin, trace, dst, work, url string, asset bool, attempts int) (string, string, int) {
	t.Helper()
	path := bin + ":" + busyBoxAppletPath(t, busybox)
	return runShippedDomainFetchWithPath(t, busybox, bin, trace, dst, work, url, asset, attempts, path)
}

func runShippedDomainFetchWithPath(t *testing.T, busybox, bin, trace, dst, work, url string, asset bool, attempts int, path string) (string, string, int) {
	t.Helper()
	sourcePath := filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-domains-update")
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	functions := []string{
		shippedShellFunction(t, string(source), "run_fetch"),
		shippedShellFunction(t, string(source), "download_ok"),
		shippedShellFunction(t, string(source), "fetch_note"),
	}
	if asset {
		functions = append(functions, shippedShellFunction(t, string(source), "fetch_asset"))
	} else {
		functions = append(functions, shippedShellFunction(t, string(source), "fetch"))
	}
	call := fmt.Sprintf("fetch %s %s", shellQuote(url), shellQuote(dst))
	if asset {
		call = fmt.Sprintf("fetch_asset 4 %s fixture", shellQuote(dst))
	}
	script := "set -eu\nFETCH_TRIES=" + strconv.Itoa(attempts) + "\nMAX_DOWNLOAD_BYTES=67108864\nMAX_DOWNLOAD_BLOCKS=131072\nTMPDIR=" + shellQuote(work) + "\nAPI_BASE=https://example.invalid\n" + strings.Join(functions, "\n") + "\nif " + call + "; then rc=0; else rc=$?; fi\nprintf '%s\\n' \"$rc\"\n"
	cmd := exec.Command(busybox, "ash", "-c", script)
	cmd.Env = replaceTestEnv(os.Environ(), map[string]string{
		"PATH":  path,
		"TRACE": trace,
	})
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	processCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			processCode = exitErr.ExitCode()
		} else {
			t.Fatalf("run shipped downloader function: %v\nstdout=%q\nstderr=%q\nscript=%s", err, stdout.String(), stderr.String(), script)
		}
	}
	if parsed, parseErr := strconv.Atoi(strings.TrimSpace(stdout.String())); parseErr == nil {
		processCode = parsed
	}
	return stdout.String(), stderr.String(), processCode
}

func runBusyBoxScriptWithPath(t *testing.T, busybox, path, script string, env []string) string {
	t.Helper()
	cmd := exec.Command(busybox, "ash", "-c", script)
	cmd.Env = replaceTestEnv(os.Environ(), map[string]string{"PATH": path})
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("busybox: %v", err)
		}
	}
	return string(out)
}

func replaceTestEnv(env []string, values map[string]string) []string {
	out := make([]string, 0, len(env)+len(values))
	for _, item := range env {
		key, _, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if _, replace := values[key]; replace {
			continue
		}
		out = append(out, item)
	}
	for key, value := range values {
		out = append(out, key+"="+value)
	}
	return out
}

func downloaderNames(downloaders []domainDownloader) string {
	names := make([]string, 0, len(downloaders))
	for _, downloader := range downloaders {
		names = append(names, downloader.name)
	}
	return strings.Join(names, ",")
}

func TestDomainFetcherReportsDownloaderRedirectFailureLikeShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	writeCommand := func(name, script string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeCommand("curl", `printf 'invoked\n' >> "$TRACE"; exit 99`)
	writeCommand("sleep", `exit 0`)
	t.Setenv("PATH", bin)
	t.Setenv("FETCH_TRIES", "1")
	path := bin + ":" + busyBoxAppletPath(t, busybox)

	shellWork := t.TempDir()
	if err := os.Mkdir(filepath.Join(shellWork, "fetch.one"), 0700); err != nil {
		t.Fatal(err)
	}
	shellTrace := filepath.Join(t.TempDir(), "shell-trace")
	t.Setenv("TRACE", shellTrace)
	shellDst := filepath.Join(t.TempDir(), "shell-download")
	shellStdout, shellStderr, shellCode := runShippedDomainFetchWithPath(
		t, busybox, bin, shellTrace, shellDst, shellWork,
		"https://example.invalid/releases/latest", false, 1, path,
	)
	if shellCode != 1 {
		t.Fatalf("shipped shell fetch code=%d stdout=%q stderr=%q, want failure after redirection error", shellCode, shellStdout, shellStderr)
	}

	goWork := t.TempDir()
	goTrace := filepath.Join(t.TempDir(), "go-trace")
	t.Setenv("TRACE", goTrace)
	if err := os.Mkdir(filepath.Join(goWork, "fetch.one"), 0700); err != nil {
		t.Fatal(err)
	}
	goDst := filepath.Join(t.TempDir(), "go-download")
	readStderr, writeStderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writeStderr
	goDetail, goErr := fetchDomainFile(context.Background(), "https://example.invalid/releases/latest", goDst, goWork, false)
	_ = writeStderr.Close()
	os.Stderr = previousStderr
	goStderr, readErr := io.ReadAll(readStderr)
	_ = readStderr.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if goErr == nil {
		t.Fatalf("Go fetch unexpectedly succeeded; detail=%q", goDetail)
	}
	normalize := func(value, work string) string { return strings.ReplaceAll(value, work, "<WORK>") }
	if normalize(string(goStderr), goWork) != normalize(shellStderr, shellWork) {
		t.Fatalf("fetch.one redirection diagnostic differs:\nGo stderr: %q\nShell stderr: %q", normalize(string(goStderr), goWork), normalize(shellStderr, shellWork))
	}
	for name, trace := range map[string]string{"Go": goTrace, "shell": shellTrace} {
		if data, err := os.ReadFile(trace); err == nil && len(data) != 0 {
			t.Fatalf("%s executed the downloader despite the failed stderr redirection: %q", name, data)
		} else if err != nil && !os.IsNotExist(err) {
			t.Fatalf("read %s downloader trace: %v", name, err)
		}
	}
	goDetailFile, goDetailErr := os.ReadFile(filepath.Join(goWork, "fetch.detail"))
	shellDetailFile, shellDetailErr := os.ReadFile(filepath.Join(shellWork, "fetch.detail"))
	if goDetailErr != nil || shellDetailErr != nil || string(goDetailFile) != string(shellDetailFile) {
		t.Fatalf("fetch.detail differs: Go=%q (%v), shell=%q (%v)", goDetailFile, goDetailErr, shellDetailFile, shellDetailErr)
	}
}

func TestDomainFetcherDetailRedirectFailuresMatchShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	for _, phase := range []string{"initial truncate", "final write"} {
		t.Run(phase, func(t *testing.T) {
			bin := t.TempDir()
			trace := filepath.Join(t.TempDir(), "trace")
			script := `printf 'invoked\n' >> "$TRACE"; printf 'download failed\n' >&2; exit 22`
			if phase == "final write" {
				script = `/bin/rm -f "$DETAIL_PATH"; /bin/mkdir "$DETAIL_PATH"; printf 'invoked\n' >> "$TRACE"; printf 'download failed\n' >&2; exit 22`
			}
			for name, body := range map[string]string{
				"curl":  script,
				"sleep": `exit 0`,
			} {
				path := filepath.Join(bin, name)
				if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			path := bin + ":" + busyBoxAppletPath(t, busybox)
			t.Setenv("PATH", path)
			t.Setenv("FETCH_TRIES", "1")
			t.Setenv("TRACE", trace)

			shellWork := t.TempDir()
			if phase == "initial truncate" {
				if err := os.Mkdir(filepath.Join(shellWork, "fetch.detail"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			shellTrace := filepath.Join(t.TempDir(), "shell-trace")
			t.Setenv("TRACE", shellTrace)
			t.Setenv("DETAIL_PATH", filepath.Join(shellWork, "fetch.detail"))
			shellDst := filepath.Join(t.TempDir(), "shell-download")
			shellStdout, shellStderr, shellCode := runShippedDomainFetchWithPath(
				t, busybox, bin, shellTrace, shellDst, shellWork,
				"https://example.invalid/releases/latest", false, 1, path,
			)
			if shellCode != 1 {
				t.Fatalf("shipped shell fetch code=%d stdout=%q stderr=%q, want failure", shellCode, shellStdout, shellStderr)
			}

			goWork := t.TempDir()
			if phase == "initial truncate" {
				if err := os.Mkdir(filepath.Join(goWork, "fetch.detail"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			goTrace := filepath.Join(t.TempDir(), "go-trace")
			t.Setenv("TRACE", goTrace)
			goDetailPath := filepath.Join(goWork, "fetch.detail")
			t.Setenv("DETAIL_PATH", goDetailPath)
			goDst := filepath.Join(t.TempDir(), "go-download")
			readStderr, writeStderr, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			previousStderr := os.Stderr
			os.Stderr = writeStderr
			goDetail, goErr := fetchDomainFile(context.Background(), "https://example.invalid/releases/latest", goDst, goWork, false)
			_ = writeStderr.Close()
			os.Stderr = previousStderr
			goStderr, readErr := io.ReadAll(readStderr)
			_ = readStderr.Close()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if goErr == nil {
				t.Fatalf("Go fetch unexpectedly succeeded; detail=%q", goDetail)
			}
			var shellAbort *domainShellAbortError
			if phase == "initial truncate" {
				if !errors.As(goErr, &shellAbort) || shellAbort.exitStatus != 1 {
					t.Fatalf("initial : > fetch.detail failure must be a fatal ash abort, got %T: %v", goErr, goErr)
				}
			} else if errors.As(goErr, &shellAbort) {
				t.Fatalf("final echo redirection failure must remain in normal fetch failure path: %v", goErr)
			}
			normalize := func(value, work string) string { return strings.ReplaceAll(value, work, "<WORK>") }
			if normalize(string(goStderr), goWork) != normalize(shellStderr, shellWork) {
				t.Fatalf("fetch.detail redirection diagnostics differ:\nGo stderr: %q\nShell stderr: %q\nGo detail: %q", normalize(string(goStderr), goWork), normalize(shellStderr, shellWork), goDetail)
			}
			goTraceData, goTraceErr := os.ReadFile(goTrace)
			shellTraceData, shellTraceErr := os.ReadFile(shellTrace)
			if phase == "initial truncate" {
				if !os.IsNotExist(goTraceErr) || !os.IsNotExist(shellTraceErr) {
					t.Fatalf("fatal initial redirection should not start downloader: Go trace=%q (%v), shell trace=%q (%v)", goTraceData, goTraceErr, shellTraceData, shellTraceErr)
				}
			} else if goTraceErr != nil || shellTraceErr != nil || string(goTraceData) != string(shellTraceData) || string(goTraceData) != "invoked\n" {
				t.Fatalf("downloader invocation trace differs: Go=%q (%v) Shell=%q (%v)", goTraceData, goTraceErr, shellTraceData, shellTraceErr)
			}
			if goDetail != "" {
				t.Fatalf("failed fetch.detail redirection should leave caller without saved detail, got %q", goDetail)
			}
			if info, err := os.Stat(goDetailPath); phase == "initial truncate" && (err != nil || !info.IsDir()) {
				t.Fatalf("Go fetch.detail path changed unexpectedly: info=%v stat err=%v", info, err)
			}
		})
	}
}

func TestDomainFetchDetailSuffixMatchesShellParameterExpansion(t *testing.T) {
	for _, tc := range []struct{ detail, want string }{
		{"", ""},
		{"curl rc=22", " - curl rc=22"},
		{" ", " -  "},
	} {
		if got := domainFetchDetailSuffix(tc.detail); got != tc.want {
			t.Errorf("domainFetchDetailSuffix(%q)=%q, want %q", tc.detail, got, tc.want)
		}
	}
}

func TestDomainDownloaderFallbackAndRetryOrder(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", trace)
	t.Setenv("FETCH_TRIES", "2")

	writeCommand := func(name, script string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeCommand("timeout", `printf 'timeout' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; shift; exec "$@"`)
	writeCommand("sleep", `printf 'sleep|%s\n' "$*" >> "$TRACE"; exit 0`)
	writeCommand("uclient-fetch", `printf 'uclient-fetch' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'uclient detail one\rline two\nlast line\n' >&2; printf partial > "$4"; exit 7`)
	writeCommand("wget", `printf 'wget' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'wget error\n' >&2; printf partial > "$4"; exit 8`)
	writeCommand("curl", `printf 'curl' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf valid > "$7"; exit 0`)

	dst := filepath.Join(t.TempDir(), "download")
	work := t.TempDir()
	if detail, err := fetchDomainFile(context.Background(), "https://example.invalid/latest", dst, work, false); err != nil {
		t.Fatalf("metadata fallback failed: %v (detail=%q)", err, detail)
	}
	gotData, err := os.ReadFile(dst)
	if err != nil || string(gotData) != "valid" {
		t.Fatalf("download data=%q, err=%v", gotData, err)
	}
	traceData, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(traceData)), "\n")
	if len(lines) != 14 { // 5 timeout/tool pairs and 4 sleeps follow the four failures.
		t.Fatalf("unexpected invocation count (%d):\n%s", len(lines), traceData)
	}
	if !strings.HasPrefix(lines[0], "timeout|100|uclient-fetch|-T|20|-O|") {
		t.Fatalf("first command did not use uclient-fetch metadata argv: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "uclient-fetch|") || !strings.HasPrefix(lines[2], "sleep|2") || !strings.HasPrefix(lines[3], "timeout|100|uclient-fetch|") {
		t.Fatalf("retry order differs: %q", lines)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "timeout|100|wget|-T|20|-O|") || !strings.Contains(strings.Join(lines, "\n"), "timeout|100|curl|-fsSL|--connect-timeout|15|--max-time|90|-o|") {
		t.Fatalf("fallback argv missing from trace:\n%s", traceData)
	}

	shellTrace := filepath.Join(t.TempDir(), "shell-trace")
	shellDst := filepath.Join(t.TempDir(), "shell-download")
	shellWork := t.TempDir()
	shellStdout, shellStderr, shellCode := runShippedDomainFetch(t, busybox, bin, shellTrace, shellDst, shellWork, "https://example.invalid/latest", false, 2)
	if shellCode != 0 || shellStderr != "" {
		t.Fatalf("shipped shell fetch result: code=%d stdout=%q stderr=%q", shellCode, shellStdout, shellStderr)
	}
	goTrace := strings.ReplaceAll(string(traceData), dst, "<DST>")
	refTrace, err := os.ReadFile(shellTrace)
	if err != nil {
		t.Fatal(err)
	}
	shellTraceText := strings.ReplaceAll(string(refTrace), shellDst, "<DST>")
	if goTrace != shellTraceText {
		t.Fatalf("Go downloader invocation trace differs from shipped shell:\nGo:\n%s\nShell:\n%s", goTrace, shellTraceText)
	}
	goData, _ := os.ReadFile(dst)
	shellData, _ := os.ReadFile(shellDst)
	if string(goData) != string(shellData) {
		t.Fatalf("download contents differ: Go=%q shell=%q", goData, shellData)
	}
}

func TestDomainDownloaderAssetSkipsWgetAndUsesAcceptHeader(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", trace)
	t.Setenv("FETCH_TRIES", "1")
	write := func(name, script string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	write("timeout", `shift; exec "$@"`)
	write("sleep", `exit 0`)
	write("uclient-fetch", `printf 'uclient-fetch' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; echo 'uclient failed' >&2; exit 9`)
	write("wget", `echo 'wget must not run' >> "$TRACE"; exit 1`)
	write("curl", `printf 'curl' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'asset' > "$9"; exit 0`)

	dst := filepath.Join(t.TempDir(), "asset")
	if _, err := fetchDomainFile(context.Background(), "https://example.invalid/releases/assets/4", dst, t.TempDir(), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "wget") {
		t.Fatalf("asset fallback invoked wget, which the shell never uses:\n%s", text)
	}
	if !strings.Contains(text, "--header=Accept: application/octet-stream|-T|45|-O|") || !strings.Contains(text, "-H|Accept: application/octet-stream|--connect-timeout|15|--max-time|90|-o|") {
		t.Fatalf("asset Accept header/arguments differ:\n%s", text)
	}
	shellTrace := filepath.Join(t.TempDir(), "asset-shell-trace")
	shellDst := filepath.Join(t.TempDir(), "asset-shell")
	shellStdout, shellStderr, shellCode := runShippedDomainFetch(t, busybox, bin, shellTrace, shellDst, t.TempDir(), "https://example.invalid/releases/assets/4", true, 1)
	if shellCode != 0 || shellStderr != "" {
		t.Fatalf("shipped asset fetch result: code=%d stdout=%q stderr=%q", shellCode, shellStdout, shellStderr)
	}
	goTrace := strings.ReplaceAll(text, dst, "<DST>")
	refTrace, err := os.ReadFile(shellTrace)
	if err != nil {
		t.Fatal(err)
	}
	shellTraceText := strings.ReplaceAll(string(refTrace), shellDst, "<DST>")
	if goTrace != shellTraceText {
		t.Fatalf("Go asset downloader trace differs from shipped shell:\nGo:\n%s\nShell:\n%s", goTrace, shellTraceText)
	}
}

func TestDomainFetchNoteMatchesBusyBoxShell(t *testing.T) {
	busybox := requireBusyBox(t)
	toolPath := busyBoxAppletPath(t, busybox)
	t.Setenv("PATH", toolPath)
	stderrPath := filepath.Join(t.TempDir(), "fetch.one")
	dst := filepath.Join(t.TempDir(), "download")
	if err := os.WriteFile(stderrPath, []byte("progress\rstill progress\nlast useful line\n   \n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	got := domainFetchNote("curl", 0, stderrPath, dst)
	script := `fetch_note() {
  _fn_extra=""
  if [ "$2" -eq 0 ]; then _fn_extra=" size=$(wc -c < "$4" 2>/dev/null || echo 0)"; fi
  printf '[%s rc=%s%s: %s]' "$1" "$2" "$_fn_extra" "$(tr '\r\n' '\n\n' < "$3" 2>/dev/null | grep -v '^[[:space:]]*$' | tail -n 2 | tr '\n' ' ' | cut -c1-160)"
}
fetch_note curl "$RC" "$ERR" "$DST"
`
	want := runBusyBoxScriptWithPath(t, busybox, toolPath, script, []string{"ERR=" + stderrPath, "DST=" + dst, "RC=0"})
	if got != want {
		t.Fatalf("fetch_note mismatch:\nGo:      %q\nBusyBox: %q", got, want)
	}

	// A directory can have a non-zero stat size, but `wc -c < directory`
	// fails in the shell and the `|| echo 0` branch is used.
	directory := filepath.Join(t.TempDir(), "not-a-file")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	got = domainFetchNote("curl", 0, stderrPath, directory)
	want = runBusyBoxScriptWithPath(t, busybox, toolPath, script, []string{"ERR=" + stderrPath, "DST=" + directory, "RC=0"})
	if got != want {
		t.Fatalf("fetch_note directory size mismatch: Go=%q BusyBox=%q", got, want)
	}

	// OpenWrt 24.10 ships BusyBox v1.36.1, whose grep ends a record at a
	// NUL byte. Debian's BusyBox v1.37.0 changed this behavior, so only run
	// this target-specific parity case when the reference applet is v1.36.1.
	version, versionErr := exec.Command(busybox).Output()
	if versionErr != nil {
		t.Fatalf("read BusyBox version: %v", versionErr)
	}
	versionLine := strings.SplitN(strings.TrimSpace(string(version)), "\n", 2)[0]
	if strings.Contains(versionLine, "BusyBox v1.36.1") {
		if err := os.WriteFile(stderrPath, []byte("first\x00line\n\x00\nlast line\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got = domainFetchNote("curl", 7, stderrPath, dst)
		want = runBusyBoxScriptWithPath(t, busybox, toolPath, script, []string{"ERR=" + stderrPath, "DST=" + dst, "RC=7"})
		if got != want {
			t.Fatalf("fetch_note NUL handling mismatch: Go=%q BusyBox=%q", got, want)
		}
	} else {
		t.Logf("skip NUL-specific grep parity: target is BusyBox v1.36.1; installed applet reports %q", versionLine)
	}
}

func TestDomainDownloaderNoToolProducesOriginalDiagnostic(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("FETCH_TRIES", "3")
	work := t.TempDir()
	detail, err := fetchDomainFile(context.Background(), "https://example.invalid/latest", filepath.Join(t.TempDir(), "out"), work, false)
	if err == nil {
		t.Fatal("missing all downloaders unexpectedly succeeded")
	}
	const want = "no downloader found - install uclient-fetch (or wget-ssl / curl)"
	if detail != want {
		t.Fatalf("detail=%q, want %q", detail, want)
	}
	data, readErr := os.ReadFile(filepath.Join(work, "fetch.detail"))
	if readErr != nil || string(data) != want+"\n" {
		t.Fatalf("fetch.detail=%q, err=%v", data, readErr)
	}
}

func TestDomainDownloaderInvalidRetryCountWithoutToolsMatchesShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	toolPath := busyBoxAppletPath(t, busybox)
	path := bin + ":" + toolPath
	t.Setenv("PATH", path)
	t.Setenv("FETCH_TRIES", "0")

	for _, asset := range []bool{false, true} {
		name := "metadata"
		if asset {
			name = "asset"
		}
		t.Run(name, func(t *testing.T) {
			goWork := t.TempDir()
			goDst := filepath.Join(t.TempDir(), "download")
			readStderr, writeStderr, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			previousStderr := os.Stderr
			os.Stderr = writeStderr
			goDetail, goErr := fetchDomainFile(context.Background(), "https://example.invalid/releases", goDst, goWork, asset)
			_ = writeStderr.Close()
			os.Stderr = previousStderr
			goStderr, readErr := io.ReadAll(readStderr)
			_ = readStderr.Close()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if goErr == nil {
				t.Fatal("missing downloader unexpectedly succeeded")
			}

			shellTrace := filepath.Join(t.TempDir(), "shell-trace")
			shellDst := filepath.Join(t.TempDir(), "download")
			shellWork := t.TempDir()
			stdout, stderr, code := runShippedDomainFetchWithPath(t, busybox, bin, shellTrace, shellDst, shellWork, "https://example.invalid/releases", asset, 0, path)
			if code != 1 || strings.TrimSpace(stdout) != "1" {
				t.Fatalf("shell result code/stdout=%d/%q, want 1/1", code, stdout)
			}
			if string(goStderr) != stderr || string(goStderr) != goDetail+"\n" {
				t.Fatalf("no-tool invalid-retry diagnostic differs: Go detail=%q stderr=%q; shell stderr=%q", goDetail, goStderr, stderr)
			}
			for label, work := range map[string]string{"Go": goWork, "shell": shellWork} {
				data, err := os.ReadFile(filepath.Join(work, "fetch.detail"))
				if err != nil {
					t.Fatalf("read %s fetch.detail: %v", label, err)
				}
				if string(data) != goDetail+"\n" {
					t.Fatalf("%s fetch.detail=%q; Go detail=%q", label, data, goDetail)
				}
			}
			if _, err := os.Stat(shellTrace); !os.IsNotExist(err) {
				t.Fatalf("shell invoked downloader despite no installed tools: %v", err)
			}
		})
	}
}

func TestDomainDownloaderFailureDiagnosticsMatchShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	goTrace := filepath.Join(t.TempDir(), "go-trace")
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", goTrace)
	t.Setenv("FETCH_TRIES", "1")
	write := func(name, script string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	write("timeout", `shift; exec "$@"`)
	write("sleep", `printf 'sleep|%s\n' "$*" >> "$TRACE"; exit 0`)
	write("uclient-fetch", `printf 'uclient-fetch' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'first line\rsecond line\nlast line\n  \n' >&2; exit 7`)
	write("wget", `printf 'wget' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'wget warning\n' >&2; exit 8`)
	write("curl", `printf 'curl' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'curl: (35) TLS handshake failed\n' >&2; exit 35`)

	goWork := t.TempDir()
	goDst := filepath.Join(t.TempDir(), "download")
	readStderr, writeStderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writeStderr
	goDetail, goErr := fetchDomainFile(context.Background(), "https://example.invalid/latest", goDst, goWork, false)
	_ = writeStderr.Close()
	os.Stderr = previousStderr
	goStderr, readErr := io.ReadAll(readStderr)
	_ = readStderr.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if goErr == nil || goErr.Error() != goDetail {
		t.Fatalf("Go fetch error=%v, detail=%q", goErr, goDetail)
	}

	shellTrace := filepath.Join(t.TempDir(), "shell-trace")
	shellDst := filepath.Join(t.TempDir(), "shell-download")
	shellWork := t.TempDir()
	shellStdout, shellStderr, shellCode := runShippedDomainFetch(t, busybox, bin, shellTrace, shellDst, shellWork, "https://example.invalid/latest", false, 1)
	if shellCode != 1 || strings.TrimSpace(shellStdout) != "1" {
		t.Fatalf("shell fetch code/stdout=%d/%q, want 1/1", shellCode, shellStdout)
	}
	if string(goStderr) != shellStderr || goDetail+"\n" != shellStderr {
		t.Fatalf("fetch error output differs:\nGo stderr:   %q\nShell stderr: %q\nGo detail: %q", goStderr, shellStderr, goDetail)
	}
	for name, work := range map[string]string{"Go": goWork, "shell": shellWork} {
		data, err := os.ReadFile(filepath.Join(work, "fetch.detail"))
		if err != nil {
			t.Fatalf("read %s fetch.detail: %v", name, err)
		}
		if string(data) != goDetail+"\n" {
			t.Fatalf("%s fetch.detail=%q, want %q", name, data, goDetail+"\n")
		}
	}
	goTraceData, err := os.ReadFile(goTrace)
	if err != nil {
		t.Fatal(err)
	}
	shellTraceData, err := os.ReadFile(shellTrace)
	if err != nil {
		t.Fatal(err)
	}
	goTraceText := strings.ReplaceAll(string(goTraceData), goDst, "<DST>")
	shellTraceText := strings.ReplaceAll(string(shellTraceData), shellDst, "<DST>")
	if goTraceText != shellTraceText {
		t.Fatalf("failure/retry invocation traces differ:\nGo:\n%s\nShell:\n%s", goTraceText, shellTraceText)
	}
}

func TestDomainAssetDownloaderFailureDiagnosticsMatchShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	goTrace := filepath.Join(t.TempDir(), "go-trace")
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", goTrace)
	t.Setenv("FETCH_TRIES", "1")
	write := func(name, script string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	write("timeout", `shift; exec "$@"`)
	write("sleep", `printf 'sleep|%s\n' "$*" >> "$TRACE"; exit 0`)
	write("uclient-fetch", `printf 'uclient-fetch' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'asset uclient failed\n' >&2; exit 7`)
	write("curl", `printf 'curl' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'asset curl failed\n' >&2; exit 35`)

	goWork := t.TempDir()
	goDst := filepath.Join(t.TempDir(), "asset")
	readStderr, writeStderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writeStderr
	goDetail, goErr := fetchDomainFile(context.Background(), "https://example.invalid/releases/assets/4", goDst, goWork, true)
	_ = writeStderr.Close()
	os.Stderr = previousStderr
	goStderr, readErr := io.ReadAll(readStderr)
	_ = readStderr.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if goErr == nil || goErr.Error() != goDetail {
		t.Fatalf("Go asset fetch error=%v, detail=%q", goErr, goDetail)
	}

	shellTrace := filepath.Join(t.TempDir(), "shell-trace")
	shellDst := filepath.Join(t.TempDir(), "shell-asset")
	shellWork := t.TempDir()
	shellStdout, shellStderr, shellCode := runShippedDomainFetch(t, busybox, bin, shellTrace, shellDst, shellWork, "https://example.invalid/releases/assets/4", true, 1)
	if shellCode != 1 || strings.TrimSpace(shellStdout) != "1" {
		t.Fatalf("shell asset fetch code/stdout=%d/%q, want 1/1", shellCode, shellStdout)
	}
	if string(goStderr) != shellStderr || goDetail+"\n" != shellStderr {
		t.Fatalf("asset fetch error output differs:\nGo stderr: %q\nShell stderr: %q\nGo detail: %q", goStderr, shellStderr, goDetail)
	}
	for name, work := range map[string]string{"Go": goWork, "shell": shellWork} {
		data, err := os.ReadFile(filepath.Join(work, "fetch.detail"))
		if err != nil {
			t.Fatalf("read %s fetch.detail: %v", name, err)
		}
		if string(data) != goDetail+"\n" {
			t.Fatalf("%s fetch.detail=%q, want %q", name, data, goDetail+"\n")
		}
	}
	goTraceData, err := os.ReadFile(goTrace)
	if err != nil {
		t.Fatal(err)
	}
	shellTraceData, err := os.ReadFile(shellTrace)
	if err != nil {
		t.Fatal(err)
	}
	goTraceText := strings.ReplaceAll(string(goTraceData), goDst, "<DST>")
	shellTraceText := strings.ReplaceAll(string(shellTraceData), shellDst, "<DST>")
	if goTraceText != shellTraceText {
		t.Fatalf("asset failure/retry invocation traces differ:\nGo:\n%s\nShell:\n%s", goTraceText, shellTraceText)
	}
	if strings.Contains(goDetail, "HTTPS needs ca-bundle") {
		t.Fatalf("asset diagnostics must not append metadata-only TLS advice: %q", goDetail)
	}
}

func TestDomainAssetDownloaderMissingDiagnosticMatchesShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	// The original function unconditionally runs sed and cut to construct an
	// empty diagnostic. Provide only BusyBox applets, not host downloaders.
	toolPath := busyBoxAppletPath(t, busybox)
	t.Setenv("PATH", bin)
	t.Setenv("FETCH_TRIES", "3")
	goWork := t.TempDir()
	goDst := filepath.Join(t.TempDir(), "asset")
	readStderr, writeStderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writeStderr
	goDetail, goErr := fetchDomainFile(context.Background(), "https://example.invalid/releases/assets/4", goDst, goWork, true)
	_ = writeStderr.Close()
	os.Stderr = previousStderr
	goStderr, readErr := io.ReadAll(readStderr)
	_ = readStderr.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if goErr == nil {
		t.Fatal("asset download without tools unexpectedly succeeded")
	}

	shellTrace := filepath.Join(t.TempDir(), "shell-trace")
	shellDst := filepath.Join(t.TempDir(), "shell-asset")
	shellWork := t.TempDir()
	shellStdout, shellStderr, shellCode := runShippedDomainFetchWithPath(t, busybox, bin, shellTrace, shellDst, shellWork, "https://example.invalid/releases/assets/4", true, 3, bin+":"+toolPath)
	if shellCode != 1 || strings.TrimSpace(shellStdout) != "1" {
		t.Fatalf("shell asset fetch code/stdout=%d/%q, want 1/1", shellCode, shellStdout)
	}
	if string(goStderr) != shellStderr || goDetail+"\n" != shellStderr {
		t.Fatalf("missing asset downloader diagnostic differs:\nGo=%q\nShell=%q", goStderr, shellStderr)
	}
	if goDetail != "no supported downloader found for GitHub asset API (uclient-fetch or curl required)" {
		t.Fatalf("unexpected asset missing-downloader message: %q", goDetail)
	}
}

func TestDomainDownloaderSignalExitCodeMatchesShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	curlPath := filepath.Join(bin, "curl")
	if err := os.WriteFile(curlPath, []byte("#!/bin/sh\nkill -TERM $$\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(curlPath, 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	got := runDomainFetchCommand(context.Background(), "curl", []string{"-fsSL", "https://example.invalid"}, io.Discard)

	sourcePath := filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-domains-update")
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	function := shippedShellFunction(t, string(source), "run_fetch")
	script := function + `
if run_fetch curl -fsSL https://example.invalid; then rc=0; else rc=$?; fi
printf '%s\n' "$rc"
`
	cmd := exec.Command(busybox, "ash", "-c", script)
	cmd.Env = replaceTestEnv(os.Environ(), map[string]string{"PATH": bin})
	var output, shellStderr strings.Builder
	cmd.Stdout, cmd.Stderr = &output, &shellStderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run original signal-status fixture: %v, stdout=%q stderr=%q", err, output.String(), shellStderr.String())
	}
	want, err := strconv.Atoi(strings.TrimSpace(output.String()))
	if err != nil {
		t.Fatalf("parse original shell status %q: %v", output.String(), err)
	}
	if got != want {
		t.Fatalf("signaled downloader status Go=%d, shipped shell=%d", got, want)
	}
}

func TestDomainDownloaderFileLimitMatchesShippedShell(t *testing.T) {
	busybox := requireBusyBox(t)
	bin := t.TempDir()
	goTrace := filepath.Join(t.TempDir(), "go-trace")
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", goTrace)
	t.Setenv("FETCH_TRIES", "1")
	write := func(name, script string) {
		t.Helper()
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	write("timeout", `shift; exec "$@"`)
	write("sleep", `exit 0`)
	write("uclient-fetch", `printf 'limit=%s\n' "$(ulimit -f)" >> "$TRACE"; printf data > "$4"`)

	goDst := filepath.Join(t.TempDir(), "download")
	if _, err := fetchDomainFile(context.Background(), "https://example.invalid/latest", goDst, t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	shellTrace := filepath.Join(t.TempDir(), "shell-trace")
	shellDst := filepath.Join(t.TempDir(), "shell-download")
	shellWork := t.TempDir()
	stdout, stderr, code := runShippedDomainFetch(t, busybox, bin, shellTrace, shellDst, shellWork, "https://example.invalid/latest", false, 1)
	if code != 0 || stderr != "" {
		t.Fatalf("shipped shell download result code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	goData, err := os.ReadFile(goTrace)
	if err != nil {
		t.Fatal(err)
	}
	shellData, err := os.ReadFile(shellTrace)
	if err != nil {
		t.Fatal(err)
	}
	if string(goData) != string(shellData) {
		t.Fatalf("download file-size ulimit differs: Go=%q shell=%q", goData, shellData)
	}
	if strings.TrimSpace(string(goData)) != "limit=131072" {
		t.Fatalf("unexpected 512-byte block limit: %q", goData)
	}
}

func TestDomainFetchTLSHintUsesPOSIXCLOCALECaseFolding(t *testing.T) {
	// grep -qiE runs in the OpenWrt C locale: only ASCII letters fold. The
	// Unicode capital dotted I must not turn a non-ASCII word into `certificate`.
	withoutASCII := "[curl rc=35: certifİcate verification failed]"
	withASCII := "[curl rc=35: Certificate verification failed]"
	if got := strings.Contains(asciiLowerDomainFetchText(withoutASCII), "certificate"); got {
		t.Fatalf("non-ASCII case folding created a false TLS match: %q", withoutASCII)
	}
	if got := strings.Contains(asciiLowerDomainFetchText(withASCII), "certificate"); !got {
		t.Fatalf("ASCII case folding missed TLS keyword: %q", withASCII)
	}
}

func TestDomainShellRedirectErrorUnwrapsPathError(t *testing.T) {
	got := domainShellRedirectError(&os.PathError{Op: "open", Path: "/tmp/fetch.one", Err: syscall.EMFILE})
	if got != "Too many open files" {
		t.Fatalf("redirect diagnostic=%q, want underlying ash strerror without Go path prefix", got)
	}
}
