package traffic

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDomainFetcherInvalidRetryCountMatchesBusyBoxAshOrList(t *testing.T) {
	busybox := requireBusyBox(t)
	sourcePath := filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-domains-update")
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	functions := strings.Join([]string{
		shippedShellFunction(t, string(source), "run_fetch"),
		shippedShellFunction(t, string(source), "download_ok"),
		shippedShellFunction(t, string(source), "fetch_note"),
		shippedShellFunction(t, string(source), "fetch"),
	}, "\n")

	for _, raw := range []string{"0", "+0", "-1", "abc", "1.5", "999999999999999999999999", " ", "1\t2"} {
		t.Run(raw, func(t *testing.T) {
			bin := t.TempDir()
			trace := filepath.Join(t.TempDir(), "curl.trace")
			writeExecutableTestFile(t, filepath.Join(bin, "curl"), "#!/bin/sh\nprintf invoked >> \"$TRACE\"\nexit 9\n")
			toolPath := busyBoxAppletPath(t, busybox)
			path := bin + ":" + toolPath
			t.Setenv("PATH", path)
			t.Setenv("TRACE", trace)
			t.Setenv("FETCH_TRIES", raw)

			goWork := t.TempDir()
			goDst := filepath.Join(goWork, "download")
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

			shellWork := t.TempDir()
			script := "set -eu\nFETCH_TRIES=" + shellQuote(raw) + "\n" +
				"MAX_DOWNLOAD_BYTES=67108864\nMAX_DOWNLOAD_BLOCKS=131072\n" +
				"TMPDIR=" + shellQuote(shellWork) + "\nAPI_BASE=https://example.invalid\n" +
				functions + "\nif fetch https://example.invalid/latest " + shellQuote(filepath.Join(shellWork, "download")) + "; then rc=0; else rc=$?; fi\nprintf '%s\\n' \"$rc\"\n"
			cmd := exec.Command(busybox, "ash", "-c", script)
			cmd.Env = replaceTestEnv(os.Environ(), map[string]string{"PATH": path, "TRACE": trace})
			var shellStdout, shellStderr strings.Builder
			cmd.Stdout, cmd.Stderr = &shellStdout, &shellStderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("run original BusyBox ash: %v, stdout=%q stderr=%q", err, shellStdout.String(), shellStderr.String())
			}
			if strings.TrimSpace(shellStdout.String()) != "1" {
				t.Fatalf("original fetch result=%q, want 1", shellStdout.String())
			}
			if !strings.Contains(shellStderr.String(), "rc: parameter not set") {
				t.Fatalf("original ash did not report the unset rc expansion: %q", shellStderr.String())
			}
			if !strings.HasSuffix(string(goStderr), goDetail+"\n") {
				t.Fatalf("Go stderr=%q does not end with fetch detail %q", goStderr, goDetail)
			}
			for name, work := range map[string]string{"Go": goWork, "shell": shellWork} {
				data, err := os.ReadFile(filepath.Join(work, "fetch.detail"))
				if err != nil {
					t.Fatalf("read %s fetch.detail: %v", name, err)
				}
				if string(data) != goDetail+"\n" {
					t.Fatalf("%s fetch.detail=%q, Go detail=%q", name, data, goDetail)
				}
			}
			if _, err := os.Stat(trace); !os.IsNotExist(err) {
				t.Fatalf("downloader ran despite zero/invalid attempts: %v", err)
			}
		})
	}
}
