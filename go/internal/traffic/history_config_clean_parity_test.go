package traffic

import (
	"bytes"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// cleanPersistList must behave like _clean() of the shipped trafficchart-agg:
// same accepted list and the same diagnostics, for lexical cases that need no
// real directories below /mnt.

func TestPersistTargetSectionsDoNotTruncateAfterLongUCIValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	config := "config unrelated 'large'\n option comment '" + strings.Repeat("x", 70*1024) + "'\n" +
		"config persist_target 'later'\n option path '/mnt/history'\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	got5m, got1h, got1d := persistTargetSectionLists(path)
	if got5m != "/mnt/history" || got1h != "/mnt/history" || got1d != "/mnt/history" {
		t.Fatalf("persist targets after long line = %q / %q / %q", got5m, got1h, got1d)
	}
}

func TestCleanPersistListMatchesShippedShellClean(t *testing.T) {
	bb := requireBusyBox(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "_tree_ok() {")
	end := strings.Index(src, "# One list per history resolution")
	if start < 0 || end < start {
		t.Fatal("cannot locate _tree_ok/_persist_path_allowed/_clean in the shipped script")
	}
	functions := src[start:end]

	inputs := []string{
		"", "   ", "/mnt/a", "/mnt/a /mnt/b", "/mnt/a,/mnt/b", "/mnt/a;/mnt/b", "/mnt/a\t/mnt/b",
		"/mnt//a///b/", "/mnt/./a", "/mnt/a/.", "/mnt/a/./././b", "/mnt/a/././", "/mnt/../etc", "/mnt/a/../b",
		"/mnt", "/mnt/", "/", "//", "/media/x /media/x", "/media/x /media//x/", "/media/x/ /media/x/.",
		"mnt/a", "./mnt/a", "/mnt/a b", "/mnt/a\\b", "/mnt/\u00e4", "/mnt/a$b", "/mnt/a'b",
		"/tmp/mnt/usb", "/tmp/mnt", "/tmp/x", "/etc/trafficchart-data", "/etc/trafficchart-data/daily",
		"/var/lib/x", "/mntx/a", "/media", "/media/..", "/mnt/-x/_y/.z",
	}
	for _, allowFlash := range []bool{false, true} {
		flag := "0"
		if allowFlash {
			flag = "1"
		}
		for _, in := range inputs {
			logFile := filepath.Join(t.TempDir(), "log")
			script := "logger() { shift 2; printf '%s\\n' \"$1\" >> \"$LOGF\"; }\n" + functions +
				"_allow_flash=" + flag + "\nout=$(_clean \"$LIST\")\nprintf '%s' \"$out\"\n"
			cmd := exec.Command(bb, "ash", "-c", script)
			cmd.Env = []string{"PATH=" + filepath.Dir(bb) + ":/usr/bin:/bin", "LIST=" + in, "LOGF=" + logFile}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("shell _clean(%q): %v", in, err)
			}
			wantLog, _ := os.ReadFile(logFile)

			var buf bytes.Buffer
			old := log.Writer()
			log.SetOutput(&buf)
			got := strings.Join(cleanPersistList(in, allowFlash), " ")
			log.SetOutput(old)
			var gotLog []string
			for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
				if line != "" {
					gotLog = append(gotLog, strings.TrimPrefix(line[strings.Index(line, "trafficchart: ")+len("trafficchart: "):], ""))
				}
			}
			if got != string(out) {
				t.Errorf("allowFlash=%s %q: list Go=%q shell=%q", flag, in, got, out)
			}
			if g, w := strings.Join(gotLog, "\n"), strings.TrimSpace(string(wantLog)); g != w {
				t.Errorf("allowFlash=%s %q: diagnostics differ\n Go:    %q\n shell: %q", flag, in, g, w)
			}
		}
	}
}

// TestHistoryTargetsFinalMergeMatchesShippedShell compares the final
// PERSIST_TARGETS assembly itself. _clean() has already produced each tier
// list; this catches the second-stage spelling-vs-filesystem-identity rule.
func TestHistoryTargetsFinalMergeMatchesShippedShell(t *testing.T) {
	bb := requireBusyBox(t)
	scriptPath := filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-agg")
	src, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	const startMarker = `# PERSIST_TARGETS = "path:mask ..."`
	const endMarker = `# every access to a target`
	start := strings.Index(string(src), startMarker)
	end := strings.Index(string(src), endMarker)
	if start < 0 || end <= start {
		t.Fatal("cannot locate final PERSIST_TARGETS assembly in shipped script")
	}
	assembly := string(src[start:end])

	storageRoot := filepath.Join(t.TempDir(), "storage")
	t.Setenv("TC_PERSIST_ROOTS", storageRoot)
	if err := os.MkdirAll(storageRoot, 0700); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(storageRoot, "history")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(storageRoot, "history-alias")
	if err := os.Symlink(realDir, alias); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(t.TempDir(), "trafficchart")
	config := "config trafficchart 'global'\n" +
		" option persist_dir_5m '" + realDir + "'\n" +
		" option persist_dir_1h '" + alias + "'\n" +
		" option persist_dir_1d '" + alias + "'\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	gotTargets := loadHistoryTargets(configPath, "", "", "", "")
	var got []string
	for _, target := range gotTargets {
		mask := "000"
		for i, enabled := range target.Tiers {
			if enabled {
				mask = mask[:i] + "1" + mask[i+1:]
			}
		}
		got = append(got, target.Dir+":"+mask)
	}

	cmd := exec.Command(bb, "ash", "-c", assembly+`printf '%s' "$PERSIST_TARGETS"`)
	cmd.Env = []string{
		"PATH=" + filepath.Dir(bb) + ":/usr/bin:/bin",
		"PERSIST_DIR=",
		"PERSIST_DIR_5M=" + realDir,
		"PERSIST_DIR_1H=" + alias,
		"PERSIST_DIR_1D=" + alias,
	}
	want, err := cmd.Output()
	if err != nil {
		t.Fatalf("run shipped PERSIST_TARGETS assembly: %v", err)
	}
	if gotString := strings.Join(got, " "); gotString != string(want) {
		t.Fatalf("Go final merge=%q, shipped shell=%q", gotString, want)
	}
}

func TestCleanPersistListRejectsUnicodeWhitespaceRetainedByShellTokenization(t *testing.T) {
	for _, raw := range []string{
		"/mnt/usb/trafficchart\u00a0",
		"\u00a0/mnt/usb/trafficchart",
		"/mnt/usb/trafficchart\u2009",
	} {
		if got := cleanPersistList(raw, false); len(got) != 0 {
			t.Errorf("cleanPersistList(%q) = %#v, want invalid token rejected", raw, got)
		}
	}
}
