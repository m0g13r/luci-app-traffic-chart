package traffic

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestEnsureDirectoryTreeNoFollowMatchesShippedShellMkdirMode(t *testing.T) {
	bb := requireBusyBox(t)
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Skipf("shipped trafficchart-agg unavailable: %v", err)
	}
	const marker = "_safe_mkdir_flash() {"
	start := strings.Index(string(source), marker)
	if start < 0 {
		t.Fatal("cannot locate _safe_mkdir_flash() in shipped trafficchart-agg")
	}
	end := strings.Index(string(source[start:]), "\n}\n")
	if end < 0 {
		t.Fatal("cannot find end of shipped _safe_mkdir_flash()")
	}
	function := string(source[start : start+end+2])

	shellBase := t.TempDir()
	shellRoot := filepath.Join(shellBase, "trafficchart-data")
	shellTarget := filepath.Join(shellRoot, "daily", "history")
	script := "umask 022\n" + function + `
_safe_mkdir_flash "$1" "$2" || exit 17
stat -c '%a' "$1"
stat -c '%a' "$2"
`
	cmd := exec.Command(bb, "ash", "-c", script, "sh", shellRoot, shellTarget)
	cmd.Env = []string{"PATH=" + filepath.Dir(bb) + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("shipped _safe_mkdir_flash: %v", err)
	}
	shellModes := strings.Fields(string(out))
	if len(shellModes) != 2 {
		t.Fatalf("shell mkdir modes=%q, want two octal modes", out)
	}

	// Procd starts trafficchart-agg without changing its inherited umask before
	// this code runs. Model the default service umask used by the shell source.
	oldMask := syscall.Umask(0022)
	defer syscall.Umask(oldMask)
	goBase := t.TempDir()
	goRoot := filepath.Join(goBase, "trafficchart-data")
	goTarget := filepath.Join(goRoot, "daily", "history")
	if err := ensureDirectoryTreeNoFollow(goRoot, goTarget); err != nil {
		t.Fatal(err)
	}
	goModes := make([]string, 0, 2)
	for _, path := range []string{goRoot, goTarget} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		goModes = append(goModes, fmt.Sprintf("%o", info.Mode().Perm()))
	}
	if strings.Join(goModes, " ") != strings.Join(shellModes, " ") {
		t.Fatalf("directory permissions differ: Go=%v shell=%v; shell mkdir inherits umask, it does not force 0700", goModes, shellModes)
	}
}

func TestInitPersistenceLogsFlashTargetSetupFailureLikeShellOnce(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	targetDir := "/etc/trafficchart-data/daily"
	cfg := Config{
		OutputDir:      t.TempDir(),
		PersistSec:     time.Hour,
		PersistTargets: []HistoryTarget{{Dir: targetDir, Tiers: [3]bool{false, false, true}}},
	}
	var messages []string
	a := &Aggregator{
		cfg: cfg,
		ensureFlashTargetFn: func(string) error {
			return errors.New("test symlink component")
		},
		persistConfigLogf: func(message string) {
			messages = append(messages, message)
		},
	}
	a.initPersistenceAt(now)
	want := "config: cannot create '/etc/trafficchart-data/daily' safely (symlink in the path?) - target not created"
	if len(messages) != 1 || messages[0] != want {
		t.Fatalf("startup diagnostics=%q, want exactly %q", messages, want)
	}
	if len(a.historyStore.targets) != 1 {
		t.Fatalf("target removed after setup failure: %#v", a.historyStore.targets)
	}
	target := a.historyStore.targets[0]
	if target.state != "err" || !target.nextTry.Equal(now.Add(300*time.Second)) {
		t.Fatalf("failed target state=%q retry=%v; want err and %v", target.state, target.nextTry, now.Add(300*time.Second))
	}

	// Later persist_tick() retries do not repeat _safe_mkdir_flash()'s startup
	// logger message. The shell performs that diagnostic only while building
	// PERSIST_TARGETS, not on every five-minute reattach attempt.
	a.FlushPersistence(now.Add(300*time.Second), false)
	if len(messages) != 1 {
		t.Fatalf("startup diagnostic repeated on retry: %q", messages)
	}
}

func TestInternalFlashSetupErrorUnwrapsCause(t *testing.T) {
	cause := errors.New("setup failed")
	err := internalFlashTargetSetupError{target: "/etc/trafficchart-data/daily", err: cause}
	if !errors.Is(err, cause) {
		t.Fatalf("setup error does not unwrap cause: %v", err)
	}
}
