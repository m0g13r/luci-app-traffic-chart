//go:build linux

package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// TestRunPersistMatchesShippedPersistExec runs the shipped
// trafficchart-persist-exec under BusyBox sh and RunPersist on identically
// built directory trees and compares success/failure, every resulting file
// (content, permission bits, type, symlink target) and leftover temporary
// files.
//
// The shell helper hard-codes /mnt, /media, /tmp/mnt and
// /etc/trafficchart-data as storage trees, so the fixtures live below
// /tmp/mnt and the Go side runs with its default roots.
func TestRunPersistMatchesShippedPersistExec(t *testing.T) {
	busybox := requireBusyBox(t)
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	script := filepath.Join(filepath.Clean(filepath.Join(filepath.Dir(source), "..", "..", "..")),
		"traffic-chart_original", "trafficchart-persist-exec")
	if _, err := os.Stat(script); err != nil {
		t.Skipf("original shell source unavailable: %v", err)
	}
	t.Setenv("TC_PERSIST_ROOTS", "")

	createdBase := false
	if _, err := os.Lstat("/tmp/mnt"); os.IsNotExist(err) {
		if err := os.Mkdir("/tmp/mnt", 0755); err != nil {
			t.Skipf("cannot create /tmp/mnt storage tree: %v", err)
		}
		createdBase = true
	}
	t.Cleanup(func() {
		if createdBase {
			_ = os.Remove("/tmp/mnt")
		}
	})

	type fixture struct {
		t *testing.T
		r string
	}
	sub := func(f fixture, s string) string { return strings.ReplaceAll(s, "{R}", f.r) }
	mkdir := func(f fixture, rel string) {
		if err := os.MkdirAll(filepath.Join(f.r, rel), 0700); err != nil {
			f.t.Fatal(err)
		}
	}
	file := func(f fixture, rel, content string, mode os.FileMode) {
		p := filepath.Join(f.r, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			f.t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			f.t.Fatal(err)
		}
	}
	link := func(f fixture, rel, target string) {
		p := filepath.Join(f.r, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			f.t.Fatal(err)
		}
		if err := os.Symlink(sub(f, target), p); err != nil {
			f.t.Fatal(err)
		}
	}
	fifo := func(f fixture, rel string) {
		p := filepath.Join(f.r, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			f.t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0600); err != nil {
			f.t.Fatal(err)
		}
	}
	base := func(f fixture) {
		mkdir(f, "store")
		mkdir(f, "run")
	}
	big := strings.Repeat("{\"k\":1234567890}\n", 20000)

	cases := []struct {
		name  string
		setup func(f fixture)
		op    string
		a, b  string
		cwd   string // relative to the fixture root; "" = fixture root
	}{
		// ---- check ----
		{name: "check ok", setup: base, op: "check", a: "{R}/store"},
		{name: "check missing", setup: base, op: "check", a: "{R}/nope"},
		{name: "check is file", setup: func(f fixture) { base(f); file(f, "store/f", "x", 0600) }, op: "check", a: "{R}/store/f"},
		{name: "check outside tree", setup: base, op: "check", a: "/tmp"},
		{name: "check root", setup: base, op: "check", a: "/"},
		{name: "check symlink inside tree", setup: func(f fixture) { base(f); link(f, "alias", "{R}/store") }, op: "check", a: "{R}/alias"},
		{name: "check symlink to outside", setup: func(f fixture) { base(f); link(f, "alias", "/tmp") }, op: "check", a: "{R}/alias"},
		{name: "check trailing slash", setup: base, op: "check", a: "{R}/store/"},
		{name: "check dotdot", setup: base, op: "check", a: "{R}/store/../store"},
		{name: "check dotdot leaves tree", setup: base, op: "check", a: "{R}/../.."},
		{name: "check relative path", setup: base, op: "check", a: "store"},
		{name: "check relative dot", setup: base, op: "check", a: "."},
		{name: "check empty", setup: base, op: "check", a: ""},
		{name: "check dir with space", setup: func(f fixture) { mkdir(f, "my store") }, op: "check", a: "{R}/my store"},
		{name: "unknown op", setup: base, op: "bogus", a: "{R}/store", b: "{R}/run/x"},

		// ---- read ----
		{name: "read ok", setup: func(f fixture) { base(f); file(f, "store/h.jsonl", "a\nb\n", 0644) }, op: "read", a: "{R}/store/h.jsonl", b: "{R}/run/out"},
		{name: "read missing is empty", setup: base, op: "read", a: "{R}/store/h.jsonl", b: "{R}/run/out"},
		{name: "read empty file", setup: func(f fixture) { base(f); file(f, "store/h", "", 0600) }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read binary no newline", setup: func(f fixture) { base(f); file(f, "store/h", "a\x00b\xff", 0600) }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read large", setup: func(f fixture) { base(f); file(f, "store/h", big, 0600) }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read name with space", setup: func(f fixture) { base(f); file(f, "store/a b", "x", 0600) }, op: "read", a: "{R}/store/a b", b: "{R}/run/out"},
		{name: "read name with plus", setup: func(f fixture) { base(f); file(f, "store/a+b", "x", 0600) }, op: "read", a: "{R}/store/a+b", b: "{R}/run/out"},
		{name: "read name non-ascii", setup: func(f fixture) { base(f); file(f, "store/é", "x", 0600) }, op: "read", a: "{R}/store/é", b: "{R}/run/out"},
		{name: "read name dot", setup: base, op: "read", a: "{R}/store/.", b: "{R}/run/out"},
		{name: "read name dotdot", setup: base, op: "read", a: "{R}/store/..", b: "{R}/run/out"},
		{name: "read trailing slash", setup: func(f fixture) { base(f); file(f, "store/h/h", "inner", 0600) }, op: "read", a: "{R}/store/h/", b: "{R}/run/out"},
		{name: "read double slash", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "{R}/store//h", b: "{R}/run/out"},
		{name: "read relative storage path", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "store/h", b: "{R}/run/out"},
		{name: "read final symlink to inside", setup: func(f fixture) { base(f); file(f, "store/real", "x", 0600); link(f, "store/h", "{R}/store/real") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read final symlink to outside", setup: func(f fixture) { base(f); file(f, "run/secret", "s", 0600); link(f, "store/h", "/etc/hostname") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read dangling symlink", setup: func(f fixture) { base(f); link(f, "store/h", "{R}/store/none") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read final is dir", setup: func(f fixture) { base(f); mkdir(f, "store/h") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read final is fifo", setup: func(f fixture) { base(f); fifo(f, "store/h") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read parent symlink inside", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600); link(f, "alias", "{R}/store") }, op: "read", a: "{R}/alias/h", b: "{R}/run/out"},
		{name: "read parent symlink outside", setup: func(f fixture) { base(f); link(f, "alias", "/tmp") }, op: "read", a: "{R}/alias/h", b: "{R}/run/out"},
		{name: "read parent missing", setup: base, op: "read", a: "{R}/nodir/h", b: "{R}/run/out"},
		{name: "read parent is file", setup: func(f fixture) { base(f); file(f, "store/f", "x", 0600) }, op: "read", a: "{R}/store/f/h", b: "{R}/run/out"},
		{name: "read parent outside tree", setup: base, op: "read", a: "/tmp/h", b: "{R}/run/out"},
		{name: "read dest symlink", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600); link(f, "run/out", "{R}/run/other") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read dest dangling symlink", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600); link(f, "run/out", "{R}/run/none") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read dest is dir", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600); mkdir(f, "run/out") }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read dest parent missing", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "{R}/store/h", b: "{R}/nodir/out"},
		{name: "read dest replaces regular", setup: func(f fixture) { base(f); file(f, "store/h", "new", 0600); file(f, "run/out", "old", 0644) }, op: "read", a: "{R}/store/h", b: "{R}/run/out"},
		{name: "read dest with space", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "{R}/store/h", b: "{R}/run/out file"},
		{name: "read dest with plus", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "{R}/store/h", b: "{R}/run/out+1"},
		{name: "read dest non-ascii", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "{R}/store/h", b: "{R}/run/é"},
		{name: "read dest relative dot-slash", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "{R}/store/h", b: "./run/out"},
		{name: "read dest relative bare", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600) }, op: "read", a: "{R}/store/h", b: "out"},
		{name: "read dest via symlinked dir", setup: func(f fixture) { base(f); file(f, "store/h", "x", 0600); link(f, "runalias", "{R}/run") }, op: "read", a: "{R}/store/h", b: "{R}/runalias/out"},

		// ---- append ----
		{name: "append to missing", setup: func(f fixture) { base(f); file(f, "run/src", "n1\n", 0600) }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append to empty", setup: func(f fixture) { base(f); file(f, "run/src", "n1\n", 0600); file(f, "store/h", "", 0600) }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append after newline", setup: func(f fixture) { base(f); file(f, "run/src", "n1\n", 0600); file(f, "store/h", "o1\n", 0644) }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append after torn record", setup: func(f fixture) { base(f); file(f, "run/src", "n1\n", 0600); file(f, "store/h", "o1", 0644) }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append empty source to torn record", setup: func(f fixture) { base(f); file(f, "run/src", "", 0600); file(f, "store/h", "o1", 0600) }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append source without newline", setup: func(f fixture) { base(f); file(f, "run/src", "n1", 0600); file(f, "store/h", "o1\n", 0600) }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append large", setup: func(f fixture) { base(f); file(f, "run/src", big, 0600); file(f, "store/h", big[:len(big)-1], 0600) }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append source symlink", setup: func(f fixture) { base(f); file(f, "run/real", "x\n", 0600); link(f, "run/src", "{R}/run/real") }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append source dir", setup: func(f fixture) { base(f); mkdir(f, "run/src") }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append source fifo", setup: func(f fixture) { base(f); fifo(f, "run/src") }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append source missing", setup: base, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append source relative", setup: func(f fixture) { base(f); file(f, "run/src", "n1\n", 0600) }, op: "append", a: "./run/src", b: "{R}/store/h"},
		{name: "append source name with space", setup: func(f fixture) { base(f); file(f, "run/s r c", "n1\n", 0600) }, op: "append", a: "{R}/run/s r c", b: "{R}/store/h"},
		{name: "append source is target", setup: func(f fixture) { base(f); file(f, "store/h", "o\n", 0600) }, op: "append", a: "{R}/store/h", b: "{R}/store/h"},
		{name: "append source alias of target", setup: func(f fixture) { base(f); file(f, "store/h", "o\n", 0600); link(f, "alias", "{R}/store") }, op: "append", a: "{R}/alias/h", b: "{R}/store/h"},
		{name: "append target symlink", setup: func(f fixture) {
			base(f)
			file(f, "run/src", "n\n", 0600)
			file(f, "store/real", "o\n", 0600)
			link(f, "store/h", "{R}/store/real")
		}, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append target dangling symlink", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600); link(f, "store/h", "{R}/store/none") }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append target dir", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600); mkdir(f, "store/h") }, op: "append", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "append target bad name", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600) }, op: "append", a: "{R}/run/src", b: "{R}/store/h h"},
		{name: "append target trailing slash", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600); mkdir(f, "store/h") }, op: "append", a: "{R}/run/src", b: "{R}/store/h/"},
		{name: "append target outside tree", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600) }, op: "append", a: "{R}/run/src", b: "/tmp/tcpar-should-not-exist"},
		{name: "append target relative", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600) }, op: "append", a: "{R}/run/src", b: "store/h"},

		// ---- replace ----
		{name: "replace missing target", setup: func(f fixture) { base(f); file(f, "run/src", "n1\n", 0600) }, op: "replace", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "replace existing target", setup: func(f fixture) { base(f); file(f, "run/src", "n1", 0600); file(f, "store/h", "old\n", 0644) }, op: "replace", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "replace empty source", setup: func(f fixture) { base(f); file(f, "run/src", "", 0600); file(f, "store/h", "old\n", 0644) }, op: "replace", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "replace large", setup: func(f fixture) { base(f); file(f, "run/src", big, 0600) }, op: "replace", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "replace source is target", setup: func(f fixture) { base(f); file(f, "store/h", "same\n", 0644) }, op: "replace", a: "{R}/store/h", b: "{R}/store/h"},
		{name: "replace source symlink", setup: func(f fixture) { base(f); file(f, "run/real", "x\n", 0600); link(f, "run/src", "{R}/run/real") }, op: "replace", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "replace source relative", setup: func(f fixture) { base(f); file(f, "run/src", "n1\n", 0600) }, op: "replace", a: "run/src", b: "{R}/store/h"},
		{name: "replace target symlink", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600); link(f, "store/h", "/etc/hostname") }, op: "replace", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "replace target dir", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600); mkdir(f, "store/h") }, op: "replace", a: "{R}/run/src", b: "{R}/store/h"},
		{name: "replace target bad name", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600) }, op: "replace", a: "{R}/run/src", b: "{R}/store/h+"},
		{name: "replace target trailing slash", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600); mkdir(f, "store/h") }, op: "replace", a: "{R}/run/src", b: "{R}/store/h/"},
		{name: "replace target parent symlink outside", setup: func(f fixture) { base(f); file(f, "run/src", "n\n", 0600); link(f, "alias", "/tmp") }, op: "replace", a: "{R}/run/src", b: "{R}/alias/tcpar-should-not-exist"},
	}

	snapshot := func(r string) string {
		var lines []string
		_ = filepath.WalkDir(r, func(p string, d os.DirEntry, err error) error {
			if err != nil || p == r {
				return nil
			}
			rel, _ := filepath.Rel(r, p)
			name := filepath.Base(rel)
			if strings.HasPrefix(name, ".trafficchart-") {
				rel = filepath.Join(filepath.Dir(rel), ".trafficchart-<tmp>")
			}
			info, ierr := os.Lstat(p)
			if ierr != nil {
				lines = append(lines, rel+" ?")
				return nil
			}
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				target, _ := os.Readlink(p)
				lines = append(lines, rel+" L "+strings.ReplaceAll(target, r, "<R>"))
			case info.IsDir():
				lines = append(lines, rel+" D")
			case info.Mode().IsRegular():
				data, _ := os.ReadFile(p)
				sum := sha256.Sum256(data)
				lines = append(lines, fmt.Sprintf("%s F %04o %d %s", rel, info.Mode().Perm(), len(data), hex.EncodeToString(sum[:6])))
			default:
				lines = append(lines, fmt.Sprintf("%s ? %v", rel, info.Mode()))
			}
			return nil
		})
		sort.Strings(lines)
		return strings.Join(lines, "\n")
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			shellRoot, err := os.MkdirTemp("/tmp/mnt", "tcpar-sh-")
			if err != nil {
				t.Skipf("cannot create fixture under /tmp/mnt: %v", err)
			}
			goRoot, err := os.MkdirTemp("/tmp/mnt", "tcpar-go-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(shellRoot); _ = os.RemoveAll(goRoot) })
			for _, r := range []string{shellRoot, goRoot} {
				tc.setup(fixture{t: t, r: r})
			}
			before := snapshot(shellRoot)
			if beforeGo := strings.ReplaceAll(snapshot(goRoot), goRoot, shellRoot); beforeGo != before {
				t.Fatalf("fixture builders diverged:\n%s\n--\n%s", before, beforeGo)
			}

			aShell, bShell := strings.ReplaceAll(tc.a, "{R}", shellRoot), strings.ReplaceAll(tc.b, "{R}", shellRoot)
			cmd := exec.Command(busybox, "sh", script, tc.op, aShell, bShell, "x")
			cmd.Dir = filepath.Join(shellRoot, tc.cwd)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			shellErr := cmd.Run()

			aGo, bGo := strings.ReplaceAll(tc.a, "{R}", goRoot), strings.ReplaceAll(tc.b, "{R}", goRoot)
			oldWD, _ := os.Getwd()
			if err := os.Chdir(filepath.Join(goRoot, tc.cwd)); err != nil {
				t.Fatal(err)
			}
			var goErr error
			switch tc.op {
			case "check":
				goErr = RunPersist([]string{"check", aGo})
			default:
				goErr = RunPersist([]string{tc.op, aGo, bGo})
			}
			_ = os.Chdir(oldWD)

			shellOK, goOK := shellErr == nil, goErr == nil
			if shellOK != goOK {
				t.Fatalf("outcome mismatch for %s %q %q\n shell ok=%v (%v) stderr=%q\n go    ok=%v (%v)",
					tc.op, tc.a, tc.b, shellOK, shellErr, strings.TrimSpace(stderr.String()), goOK, goErr)
			}
			after := snapshot(shellRoot)
			afterGo := strings.ReplaceAll(snapshot(goRoot), goRoot, shellRoot)
			if after != afterGo {
				t.Fatalf("resulting tree differs for %s %q %q (ok=%v)\n--- shell ---\n%s\n--- go ---\n%s",
					tc.op, tc.a, tc.b, shellOK, after, afterGo)
			}
		})
	}
}
