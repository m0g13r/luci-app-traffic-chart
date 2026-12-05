package traffic

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnsureDirectoryTreeNoFollowCreatesNestedDirectories(t *testing.T) {
	root := filepath.Join(t.TempDir(), "flash-root")
	target := filepath.Join(root, "trafficchart", "history")
	if err := ensureDirectoryTreeNoFollow(root, target); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil || !info.IsDir() {
		t.Fatalf("target directory not created: info=%v err=%v", info, err)
	}
}

func TestEnsureDirectoryTreeNoFollowRejectsSymlinkComponent(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "flash-root")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := ensureDirectoryTreeNoFollow(root, filepath.Join(root, "link", "history")); err == nil {
		t.Fatal("symlinked path component was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "history")); !os.IsNotExist(err) {
		t.Fatalf("symlink target was modified: %v", err)
	}
}

func TestEnsureDirectoryTreeNoFollowRejectsEscapingTarget(t *testing.T) {
	root := filepath.Join(t.TempDir(), "flash-root")
	if err := ensureDirectoryTreeNoFollow(root, filepath.Join(root, "..", "outside")); err == nil {
		t.Fatal("escaping target was accepted")
	}
}

func TestReadHistoryJSONLStatusTracksFutureRowsWithUnknownClock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.jsonl")
	row := `{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	if err := os.WriteFile(path, []byte(row+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := readHistoryJSONLStatus(path, time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.rows) != 1 || !result.future || result.futureMax != 1800000000 {
		t.Fatalf("pre-NTP archive state=%#v", result)
	}
}
