package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// runPersistHelperProcess executes the fixed native persistence helper in a
// separate process. A network filesystem can block in open/read/write/fsync;
// running that syscall in the daemon itself would make the aggregator
// uninterruptible by its scheduler. The shell original used `timeout` around
// every helper invocation only when `command -v timeout` succeeded. Its default
// behavior sends SIGTERM but does not escalate to SIGKILL (there is no -k
// argument); timeout<=0 models the unbounded system() call when the applet is
// absent. Linux tasks stuck in an uninterruptible kernel D-state can still
// outlive signals until the I/O returns.
func runPersistHelperProcess(timeout time.Duration, executable string, args []string) error {
	if executable == "" {
		var err error
		executable, err = os.Executable()
		if err != nil {
			return fmt.Errorf("locate trafficchartd executable: %w", err)
		}
	}
	argv := make([]string, 1, len(args)+1)
	argv[0] = "persist"
	argv = append(argv, args...)
	var cmd *exec.Cmd
	var ctx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), timeout)
		cmd = exec.CommandContext(ctx, executable, argv...)
	} else {
		// With no timeout applet the shell's TOUT string is empty and system()
		// waits for the helper without a deadline.
		cmd = exec.Command(executable, argv...)
	}
	if cancel != nil {
		defer cancel()
	}
	// sh_t() redirects only stderr (`2>/dev/null`); preserve helper stdout.
	cmd.Stdout = os.Stdout
	cmd.Stderr = io.Discard
	if timeout > 0 {
		// BusyBox timeout sends TERM to the command. Do not add a later SIGKILL:
		// the original invocation has no `-k KILL_SECS` option and waits for the
		// command to exit, even when it ignored TERM.
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return os.ErrProcessDone
			}
			err := cmd.Process.Signal(syscall.SIGTERM)
			if errors.Is(err, os.ErrProcessDone) {
				return os.ErrProcessDone
			}
			return err
		}
	}
	if err := cmd.Run(); err != nil {
		if ctx != nil && ctx.Err() != nil {
			// os/exec reports the context error even when the child handled TERM
			// and subsequently exited successfully. BusyBox timeout preserves
			// that command status, so do not turn a clean post-TERM exit into a
			// persistence failure.
			if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 0 {
				return nil
			}
			return fmt.Errorf("helper exceeded %s deadline: %w", timeout, ctx.Err())
		}
		return fmt.Errorf("helper process failed: %w", err)
	}
	return nil
}

// logNoPersistTimeoutApplet mirrors the shell startup warning, including its
// logger tag and suppressed stderr. It is called only when persistence
// targets are configured and the target shell cannot resolve `timeout`.
func logNoPersistTimeoutApplet() {
	const message = "no timeout applet: a hanging network share could stall the daemon - use a soft mount"
	cmd := exec.Command("/bin/sh", "-c", `logger -t trafficchart "$1" 2>/dev/null`, "trafficchart-persist-logger", message)
	cmd.Stdout = os.Stdout
	cmd.Stderr = io.Discard
	_ = cmd.Run()
}

// persistenceOperationTimeout mirrors the original TOUT/TOUT4 selection.
func persistenceOperationTimeout(configured time.Duration, finalFlush bool) time.Duration {
	if finalFlush {
		return 4 * time.Second
	}
	return configured
}

// logPersistConfigMessage mirrors the direct startup logger calls in
// trafficchart-agg. These are configuration diagnostics, not glog_msg() guard
// messages, and therefore do not consume its process-wide 50-message budget.
func (a *Aggregator) logPersistConfigMessage(message string) {
	if a != nil && a.persistConfigLogf != nil {
		a.persistConfigLogf(message)
		return
	}
	cmd := exec.Command("/bin/sh", "-c", `logger -t trafficchart "$1" 2>/dev/null`, "trafficchart-config-logger", message)
	cmd.Stdout = os.Stdout
	cmd.Stderr = io.Discard
	_ = cmd.Run()
}
