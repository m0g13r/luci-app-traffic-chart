package traffic

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeRDNSExecutable(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", name, err)
	}
}

func TestRDNSLookupToolSelectionMatchesShippedOrder(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"timeout", "dig", "drill", "nslookup"} {
		writeRDNSExecutable(t, dir, name, "exit 0")
	}

	got, ok := selectRDNSLookupCommand(dir, "192.0.2.53")
	if !ok || got.tool != "dig" || got.timeoutPath == "" || got.server != "192.0.2.53" {
		t.Fatalf("all-tools selection=%+v present=%v, want dig + timeout + configured server", got, ok)
	}

	if err := os.Remove(filepath.Join(dir, "dig")); err != nil {
		t.Fatal(err)
	}
	got, ok = selectRDNSLookupCommand(dir, "192.0.2.53")
	if !ok || got.tool != "drill" {
		t.Fatalf("drill fallback selection=%+v present=%v", got, ok)
	}
	if err := os.Remove(filepath.Join(dir, "drill")); err != nil {
		t.Fatal(err)
	}
	got, ok = selectRDNSLookupCommand(dir, "192.0.2.53")
	if !ok || got.tool != "nslookup" {
		t.Fatalf("nslookup fallback selection=%+v present=%v", got, ok)
	}
	if err := os.Remove(filepath.Join(dir, "nslookup")); err != nil {
		t.Fatal(err)
	}
	if got, ok = selectRDNSLookupCommand(dir, "192.0.2.53"); ok || got.tool != "" {
		t.Fatalf("no-tool selection=%+v present=%v, want disabled", got, ok)
	}
}

func TestRDNSStartupToolSelectionMatchesShippedShell(t *testing.T) {
	bb := requireBusyBox(t)
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-rdns"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	start := strings.Index(src, "\nTO=\"\"\n")
	if start < 0 {
		t.Fatal("TOOL selection block not found in shipped worker")
	}
	start++
	end := strings.Index(src[start:], "\n# prints the PTR name")
	if end < 0 {
		t.Fatal("TOOL selection block has no end marker")
	}
	selectionBlock := src[start : start+end]
	cases := []struct {
		name    string
		tools   []string
		timeout bool
	}{
		{"dig-priority", []string{"dig", "drill", "nslookup"}, true},
		{"drill-fallback", []string{"drill", "nslookup"}, false},
		{"nslookup-fallback", []string{"nslookup"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, tool := range tc.tools {
				writeRDNSExecutable(t, dir, tool, "exit 0")
			}
			if tc.timeout {
				writeRDNSExecutable(t, dir, "timeout", "exit 0")
			}
			goSelection, ok := selectRDNSLookupCommand(dir, "")
			if !ok {
				t.Fatal("Go did not select a resolver tool")
			}
			script := selectionBlock + `
printf '%s|%s\n' "$TOOL" "$TO"`
			cmd := exec.Command(bb, "ash", "-c", script)
			cmd.Env = []string{"PATH=" + dir}
			stdout, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run shipped startup selection: %v; output=%s", err, stdout)
			}
			fields := strings.Split(strings.TrimSpace(string(stdout)), "|")
			if len(fields) != 2 {
				t.Fatalf("unexpected shell selection output %q", stdout)
			}
			if fields[0] != goSelection.tool || (fields[1] == "timeout 3") != (goSelection.timeoutPath != "") {
				t.Fatalf("shell selection=%q Go selection=%+v", stdout, goSelection)
			}
		})
	}
}

func TestRDNSWaitBeforeTrapUsesDefaultSignalHandling(t *testing.T) {
	const helperEnv = "TRAFFICCHART_TEST_RDNS_WAIT_WITHOUT_TRAP"
	if os.Getenv(helperEnv) == "1" {
		waitRDNSWithoutSignalTrap()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRDNSWaitBeforeTrapUsesDefaultSignalHandling$")
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Let the child enter the wait before delivering the signal that the
	// original shell has not trapped at this startup stage.
	time.Sleep(100 * time.Millisecond)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	err := cmd.Wait()
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("child unexpectedly exited cleanly: %v", err)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
		t.Fatalf("child termination status=%v, want default SIGTERM", exitErr.Sys())
	}
}

func TestRDNSLoggerInvocationMatchesShippedShell(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", trace)
	writeRDNSExecutable(t, dir, "logger", `for arg do printf '%s\n' "$arg" >> "$TRACE"; done`)
	message := "reverse DNS disabled: none of dig / drill / nslookup is installed"
	rdnsLogMessage(message)
	data, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(data), "-t\ntrafficchart\n"+message+"\n"; got != want {
		t.Fatalf("logger argv trace=%q want %q", got, want)
	}
}

func TestRDNSResolverSearchPathMatchesShellWhenUnset(t *testing.T) {
	original, hadPath := os.LookupEnv("PATH")
	if err := os.Unsetenv("PATH"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var err error
		if hadPath {
			err = os.Setenv("PATH", original)
		} else {
			err = os.Unsetenv("PATH")
		}
		if err != nil {
			t.Errorf("restore PATH: %v", err)
		}
	})

	want := shellDefaultSearchPath("/bin/sh")
	if want == "" {
		t.Skip("/bin/sh did not provide a default PATH in this test environment")
	}
	if got := rdnsResolverSearchPath(); got != want {
		t.Fatalf("unset PATH resolved to %q, want shell default %q", got, want)
	}
}

func TestRDNSResolverSearchPathPreservesExplicitEmptyPATH(t *testing.T) {
	t.Setenv("PATH", "")
	if got := rdnsResolverSearchPath(); got != "" {
		t.Fatalf("explicitly empty PATH became %q", got)
	}
}

func TestRDNSLookupSelectionHonorsEmptyPATHComponents(t *testing.T) {
	dir := t.TempDir()
	writeRDNSExecutable(t, dir, "dig", "exit 0")
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	for _, path := range []string{"", ":", ":/usr/bin", "."} {
		got, ok := selectRDNSLookupCommand(path, "")
		if !ok || got.tool != "dig" || got.toolPath != filepath.Join(dir, "dig") {
			t.Fatalf("PATH=%q selection=%+v present=%v; want cwd/dig", path, got, ok)
		}
	}
	writeRDNSExecutable(t, dir, "timeout", `shift; exec "$@"`)
	writeRDNSExecutable(t, dir, "dig", `printf 'PTR.EmptyPath.Example.\n'`)
	t.Setenv("PATH", "")
	lookup, ok := selectRDNSLookupCommand(os.Getenv("PATH"), "")
	if !ok || lookup.timeoutPath != filepath.Join(dir, "timeout") {
		t.Fatalf("PATH-empty timeout selection=%+v present=%v", lookup, ok)
	}
	if got := lookup.lookup(context.Background(), "203.0.113.9"); got != "ptr.emptypath.example" {
		t.Fatalf("PATH-empty lookup=%q", got)
	}
}

func TestRDNSLookupExportsSearchPATHToTimeoutChild(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	original, hadPath := os.LookupEnv("PATH")
	if err := os.Unsetenv("PATH"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var err error
		if hadPath {
			err = os.Setenv("PATH", original)
		} else {
			err = os.Unsetenv("PATH")
		}
		if err != nil {
			t.Errorf("restore PATH: %v", err)
		}
	})
	writeRDNSExecutable(t, dir, "timeout", `printf '%s\n' "$PATH" > "$TRACE"; shift; exec "$@"`)
	writeRDNSExecutable(t, dir, "dig", `printf 'PTR.ExportedPath.Example.\n'`)
	t.Setenv("TRACE", trace)
	lookup, ok := selectRDNSLookupCommand(dir, "")
	if !ok || lookup.timeoutPath == "" {
		t.Fatalf("selection=%+v present=%v", lookup, ok)
	}
	if got := lookup.lookup(context.Background(), "203.0.113.9"); got != "ptr.exportedpath.example" {
		t.Fatalf("lookup=%q", got)
	}
	path, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(path)), dir; got != want {
		t.Fatalf("timeout child PATH=%q want %q", got, want)
	}
}

func TestRDNSLookupExecutesDigWithOriginalArgumentsAndTimeout(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", trace)
	writeRDNSExecutable(t, dir, "timeout", `printf 'timeout' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; shift; exec "$@"`)
	writeRDNSExecutable(t, dir, "dig", `printf 'dig' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf 'PTR.Example.Test.\nsecond.example.test.\n'; exit 7`)

	lookup, ok := selectRDNSLookupCommand(dir, "192.0.2.53")
	if !ok {
		t.Fatal("dig was not selected")
	}
	if got := lookup.lookup(context.Background(), "203.0.113.9"); got != "ptr.example.test" {
		t.Fatalf("dig lookup=%q, want first lower-case PTR answer", got)
	}
	data, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	want := "timeout|3|dig|+short|+time=2|+tries=1|@192.0.2.53|-x|203.0.113.9\n" +
		"dig|+short|+time=2|+tries=1|@192.0.2.53|-x|203.0.113.9\n"
	if string(data) != want {
		t.Fatalf("resolver invocation trace:\n%s\nwant:\n%s", data, want)
	}
}

func TestRDNSLookupDrillOutputAndNoTimeoutMatchShellPipeline(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	t.Setenv("PATH", dir) // deliberately no timeout utility
	t.Setenv("TRACE", trace)
	writeRDNSExecutable(t, dir, "drill", `printf '%s\n' "$*" > "$TRACE"; printf ';; server output ignored\n203.0.113.7 60 IN PTR Host.Drill.Example.\n203.0.113.7 60 IN PTR second.example.\n'`)
	lookup, ok := selectRDNSLookupCommand(dir, "2001:db8::53")
	if !ok || lookup.tool != "drill" || lookup.timeoutPath != "" {
		t.Fatalf("drill selection=%+v present=%v", lookup, ok)
	}
	if got := lookup.lookup(context.Background(), "2001:db8::123"); got != "host.drill.example" {
		t.Fatalf("drill PTR extraction=%q", got)
	}
	args, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(args)), "@2001:db8::53 -x 2001:db8::123"; got != want {
		t.Fatalf("drill argv=%q want %q", got, want)
	}
}

func TestRDNSLookupNSLookupOutputAndInvalidServerFallback(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", trace)
	writeRDNSExecutable(t, dir, "nslookup", `printf '%s\n' "$*" > "$TRACE"; printf 'Server: 192.0.2.1\nAddress: 192.0.2.1\n\nName: Host.NSLookup.Example.\nAddress: 203.0.113.8\n'`)
	// The shell case pattern does not accept alphabetic characters outside
	// A-F, so this value is logged as invalid and is not passed to nslookup.
	lookup, ok := selectRDNSLookupCommand(dir, "resolver.example")
	if !ok || lookup.tool != "nslookup" || lookup.server != "" {
		t.Fatalf("nslookup/system-resolver selection=%+v present=%v", lookup, ok)
	}
	if got := lookup.lookup(context.Background(), "203.0.113.8"); got != "host.nslookup.example" {
		t.Fatalf("nslookup PTR extraction=%q", got)
	}
	args, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(args)), "203.0.113.8"; got != want {
		t.Fatalf("invalid RDNS_SERVER was passed to nslookup: argv=%q want %q", got, want)
	}
}

func TestRDNSLookupNSLookupPassesConfiguredServer(t *testing.T) {
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", trace)
	writeRDNSExecutable(t, dir, "nslookup", `printf '%s\n' "$*" > "$TRACE"; printf 'Name: Host.NSLookup.Example.\nAddress: 203.0.113.8\n'`)
	lookup, ok := selectRDNSLookupCommand(dir, "2001:db8::53")
	if !ok || lookup.tool != "nslookup" || lookup.server != "2001:db8::53" {
		t.Fatalf("nslookup selection=%+v present=%v", lookup, ok)
	}
	if got := lookup.lookup(context.Background(), "203.0.113.8"); got != "host.nslookup.example" {
		t.Fatalf("nslookup PTR extraction=%q", got)
	}
	args, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(args)), "203.0.113.8 2001:db8::53"; got != want {
		t.Fatalf("nslookup argv=%q want %q", got, want)
	}
}

func TestRDNSLookupParserRetainsFirstAnswerRejection(t *testing.T) {
	cases := []struct {
		tool, output, want string
	}{
		{"dig", "bad_name.example.\nvalid.example.\n", ""},
		{"drill", ";; ignored\nowner IN A 192.0.2.1\nowner IN PTR Good.Example.\n", "good.example"},
		{"nslookup", "name = first.example.\nName: second.example.\n", "first.example"},
		{"nslookup", "Name: bad_name.example.\nName: valid.example.\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.tool+"/"+tc.output, func(t *testing.T) {
			if got := parseRDNSLookupOutput(tc.tool, tc.output); got != tc.want {
				t.Fatalf("parseRDNSLookupOutput=%q want %q", got, tc.want)
			}
		})
	}
}

func TestRDNSLookupParsersMatchShippedShellFunction(t *testing.T) {
	bb := requireBusyBox(t)
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-rdns"))
	if err != nil {
		t.Fatal(err)
	}
	fn := shippedShellFunction(t, string(source), "rdns_lookup")
	cases := []struct {
		name, output, server string
		withTimeout          bool
		want                 string
	}{
		{"dig", "PTR.Example.Test.\nsecond.example.test.\n", "192.0.2.53", true, "ptr.example.test"},
		{"drill", ";; ignored\n203.0.113.9 60 IN PTR Host.Drill.Example.\n203.0.113.9 60 IN PTR second.example.\n", "2001:db8::53", false, "host.drill.example"},
		{"nslookup", "Server: 192.0.2.1\nAddress: 192.0.2.1\n\nName: Host.NSLookup.Example.\nAddress: 203.0.113.9\n", "", true, "host.nslookup.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			trace := filepath.Join(dir, "trace")
			if err := os.Symlink(bb, filepath.Join(dir, "awk")); err != nil {
				t.Fatal(err)
			}
			if tc.withTimeout {
				writeRDNSExecutable(t, dir, "timeout", `printf 'timeout' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; shift; exec "$@"`)
			}
			writeRDNSExecutable(t, dir, tc.name, `printf '`+tc.name+`' >> "$TRACE"; for arg do printf '|%s' "$arg" >> "$TRACE"; done; printf '\n' >> "$TRACE"; printf '%s' "$RDNS_OUTPUT"; exit 7`)
			t.Setenv("PATH", dir)
			t.Setenv("TRACE", trace)
			t.Setenv("RDNS_OUTPUT", tc.output)

			lookup, ok := selectRDNSLookupCommand(dir, tc.server)
			if !ok || lookup.tool != tc.name || (lookup.timeoutPath != "") != tc.withTimeout {
				t.Fatalf("Go startup selection=%+v present=%v", lookup, ok)
			}
			goName := lookup.lookup(context.Background(), "203.0.113.9")
			goTrace, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(trace, nil, 0o600); err != nil {
				t.Fatal(err)
			}

			to := `TO=""`
			if tc.withTimeout {
				to = `TO="timeout 3"`
			}
			script := to + `; TOOL=` + tc.name + `; SRV=` + shellQuote(tc.server) + `; ` + fn + `
rdns_lookup 203.0.113.9`
			cmd := exec.Command(bb, "ash", "-c", script)
			cmd.Env = []string{"PATH=" + dir, "TRACE=" + trace, "RDNS_OUTPUT=" + tc.output}
			stdout, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run shipped rdns_lookup: %v; output=%s", err, stdout)
			}
			shellTrace, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}
			if goName != tc.want || strings.TrimSuffix(string(stdout), "\n") != tc.want {
				t.Fatalf("lookup mismatch: Go=%q shell=%q want=%q", goName, stdout, tc.want)
			}
			if string(goTrace) != string(shellTrace) {
				t.Fatalf("invocation mismatch:\nGo: %q\nshell: %q", goTrace, shellTrace)
			}
		})
	}
}
