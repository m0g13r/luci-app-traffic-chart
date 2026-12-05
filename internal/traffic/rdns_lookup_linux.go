package traffic

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// rdnsLookupCommand captures the resolver command selected once at worker
// startup, just as trafficchart-rdns chooses TOOL and TO before entering its
// polling loop. The shipped worker deliberately depends on one of dig, drill,
// or nslookup; a native DNS client would change both command availability and
// resolver-specific output semantics.
type rdnsLookupCommand struct {
	tool        string
	toolPath    string
	timeoutPath string
	searchPath  string
	server      string
}

// selectRDNSLookupCommand mirrors command -v's startup selection order and
// the shell's character-only validation of RDNS_SERVER. The caller passes the
// startup PATH so tests can model OpenWrt's installed applets without touching
// the host environment.
func selectRDNSLookupCommand(path, server string) (rdnsLookupCommand, bool) {
	if !rdnsServerToken(server) {
		server = "" // the shell warns and falls back to the system resolver
	}
	cmd := rdnsLookupCommand{server: server, searchPath: path}
	cmd.timeoutPath = executablePathInPath(path, "timeout")
	for _, tool := range []string{"dig", "drill", "nslookup"} {
		if toolPath := executablePathInPath(path, tool); toolPath != "" {
			cmd.tool = tool
			cmd.toolPath = toolPath
			return cmd, true
		}
	}
	return rdnsLookupCommand{}, false
}

// waitRDNSWithoutSignalTrap mirrors the original early sleep loops, which run
// before trafficchart-rdns installs its TERM/INT/HUP trap. The service
// supervisor's default signal delivery terminates this process.
//
// A bare `select {}` is not safe here: in a CGO-free build (the only supported
// OpenWrt build) the runtime's deadlock detector aborts the process with exit
// status 2 ("all goroutines are asleep") instead of waiting for the signal.
// A sleeping timer keeps the process parked like the shell's sleep loop.
func waitRDNSWithoutSignalTrap() {
	for {
		time.Sleep(time.Hour)
	}
}

// rdnsResolverSearchPath returns the PATH that the original /bin/sh worker
// would use. An explicitly empty PATH remains empty (and therefore searches
// the current directory), while an unset PATH is initialized by /bin/sh using
// the target shell's own compiled-in default.
// rdnsLogMessage preserves the shell worker's logger invocation and lets
// /bin/sh produce the same command-not-found diagnostic if logger is absent.
func rdnsLogMessage(message string) {
	cmd := exec.Command("/bin/sh", "-c", `logger -t trafficchart "$1"`, "trafficchart-rdns-logger", message)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()
}

func rdnsResolverSearchPath() string {
	if path, ok := os.LookupEnv("PATH"); ok {
		return path
	}
	return shellDefaultSearchPath("/bin/sh")
}

func shellDefaultSearchPath(shell string) string {
	cmd := exec.Command(shell, "-c", `printf '%s' "$PATH"`)
	cmd.Env = os.Environ() // deliberately do not synthesize PATH
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// executablePathInPath mirrors a non-interactive shell's command search.
// In particular, an empty PATH component denotes the current working
// directory (including PATH=""), rather than meaning "skip this entry".
// Returning an absolute path also avoids Go's exec.ErrDot restriction while
// preserving the command selected by the shell.
func executablePathInPath(path, name string) string {
	if name == "" || strings.ContainsRune(name, filepath.Separator) {
		return ""
	}
	pathEntries := filepath.SplitList(path)
	if len(pathEntries) == 0 {
		pathEntries = []string{""} // PATH="" searches the current directory in ash.
	}
	for _, dir := range pathEntries {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode()&0111 == 0 {
			continue
		}
		absolute, err := filepath.Abs(candidate)
		if err == nil {
			return absolute
		}
	}
	return ""
}

func environmentWithPATH(environment []string, path string) []string {
	result := append([]string(nil), environment...)
	for i, entry := range result {
		if strings.HasPrefix(entry, "PATH=") {
			result[i] = "PATH=" + path
			return result
		}
	}
	return append(result, "PATH="+path)
}

func (r rdnsLookupCommand) args(address string) []string {
	switch r.tool {
	case "dig":
		args := []string{"+short", "+time=2", "+tries=1"}
		if r.server != "" {
			args = append(args, "@"+r.server)
		}
		return append(args, "-x", address)
	case "drill":
		args := make([]string, 0, 3)
		if r.server != "" {
			args = append(args, "@"+r.server)
		}
		return append(args, "-x", address)
	case "nslookup":
		args := []string{address}
		if r.server != "" {
			args = append(args, r.server)
		}
		return args
	default:
		return nil
	}
}

// lookup runs the selected system utility and parses its stdout through the
// same tool-specific awk extraction and common PTR-name filter as
// trafficchart-rdns. Exit status is intentionally ignored: the shell's
// pipelines return the status of the final awk, so stdout can still contain a
// usable name when the resolver command itself exits non-zero.
func (r rdnsLookupCommand) lookup(ctx context.Context, address string) string {
	if r.tool == "" {
		return ""
	}
	program := r.toolPath
	args := r.args(address)
	if r.timeoutPath != "" {
		program = r.timeoutPath
		args = append([]string{"3", r.tool}, args...)
	}

	cmd := exec.CommandContext(ctx, program, args...)
	// The original /bin/sh exports its default PATH even when the daemon's
	// inherited environment did not contain PATH. Pass the exact search path
	// used during command selection to timeout and the resolver child.
	cmd.Env = environmentWithPATH(os.Environ(), r.searchPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard // the original rdns_lookup redirects resolver stderr
	// CommandContext normally kills only the wrapper. The shell's timeout
	// supervises a child process, so kill the whole private process group when
	// the worker itself is stopping.
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	_ = cmd.Run() // only the final awk's stdout is observable in the shell
	if ctx.Err() != nil {
		return ""
	}
	return parseRDNSLookupOutput(r.tool, stdout.String())
}

func parseRDNSLookupOutput(tool, output string) string {
	switch tool {
	case "dig":
		// The common awk consumes the first output record only. Do not skip an
		// empty or malformed first line in favour of a later answer.
		return firstLegacyPTRName(strings.Split(output, "\n"))
	case "drill":
		for _, line := range strings.Split(output, "\n") {
			if strings.HasPrefix(line, ";;") || !hasDrillPTRField(line) {
				continue
			}
			fields := awkFields(line)
			if len(fields) == 0 {
				break
			}
			return firstLegacyPTRName([]string{fields[len(fields)-1]})
		}
	case "nslookup":
		for _, line := range strings.Split(output, "\n") {
			if i := strings.LastIndex(line, "name = "); i >= 0 {
				return firstLegacyPTRName([]string{line[i+len("name = "):]})
			}
			if strings.HasPrefix(line, "Name:") {
				fields := awkFields(line)
				if len(fields) > 1 {
					return firstLegacyPTRName([]string{fields[1]})
				}
				return ""
			}
		}
	}
	return ""
}

// hasDrillPTRField is the byte-level equivalent of AWK's
// /[ \t]PTR[ \t]/ expression, independent of the BusyBox FS setting.
func hasDrillPTRField(line string) bool {
	for i := 1; i+3 < len(line); i++ {
		if (line[i-1] == ' ' || line[i-1] == '\t') &&
			line[i:i+3] == "PTR" && (line[i+3] == ' ' || line[i+3] == '\t') {
			return true
		}
	}
	return false
}
