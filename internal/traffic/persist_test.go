package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistAppendAddsSafeRecordDelimiter(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	dir := filepath.Join(root, "history")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "history.jsonl")
	source := filepath.Join(t.TempDir(), "new.jsonl")
	if err := os.WriteFile(target, []byte(`{"old":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("{\"new\":2}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RunPersist([]string{"append", source, target}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\"old\":1}\n{\"new\":2}\n" {
		t.Fatalf("unexpected appended content: %q", got)
	}
}

func TestPersistReadAndReplace(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	dir := filepath.Join(root, "disk")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "snapshot.json")
	source := filepath.Join(t.TempDir(), "snapshot.new")
	dest := filepath.Join(t.TempDir(), "snapshot.copy")
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RunPersist([]string{"read", target, dest}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != "old" {
		t.Fatalf("read copied %q", got)
	}
	if err := os.WriteFile(source, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RunPersist([]string{"replace", source, target}); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "replacement" {
		t.Fatalf("replace wrote %q", got)
	}
}

func TestPersistRejectsSymlinkAndOutsideStorage(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	dir := filepath.Join(root, "disk")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := RunPersist([]string{"read", link, filepath.Join(t.TempDir(), "copy")}); err == nil {
		t.Fatal("read followed storage symlink")
	}
	if err := RunPersist([]string{"check", filepath.Dir(outside)}); err == nil {
		t.Fatal("accepted directory outside the approved storage tree")
	}
	if err := RunPersist([]string{"read", filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "copy")}); err == nil {
		t.Fatal("accepted target outside the approved storage tree")
	}
	got, _ := os.ReadFile(outside)
	if !strings.EqualFold(string(got), "secret") {
		t.Fatalf("outside file changed: %q", got)
	}
}

func TestPersistCheckAllowsStorageTree(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	if err := RunPersist([]string{"check", root}); err != nil {
		t.Fatal(err)
	}
}

func TestPersistReadMissingFileYieldsEmptyDestination(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TC_PERSIST_ROOTS", root)
	dir := filepath.Join(root, "disk")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "out.tmp")
	if err := RunPersist([]string{"read", filepath.Join(dir, "history-5m.jsonl"), dest}); err != nil {
		t.Fatalf("reading a not yet existing archive must succeed: %v", err)
	}
	info, err := os.Stat(dest)
	if err != nil || info.Size() != 0 {
		t.Fatalf("expected empty destination file, info=%v err=%v", info, err)
	}
}

func TestPersistSourceDescriptorMustMatchPrevalidatedPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source.jsonl")
	if err := os.WriteFile(path, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if err := verifyOpenedSourcePath(fd, canonical); err != nil {
		t.Fatalf("unchanged source descriptor rejected: %v", err)
	}

	// Replacing the pathname after the descriptor has been opened must fail
	// closed. This is the deterministic equivalent of the race guarded by
	// verify_fd 4 "$SRC_CANON" in the shipped BusyBox shell helper.
	replacementPath := path + ".replacement"
	if err := os.WriteFile(replacementPath, []byte("replacement\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacementPath, path); err != nil {
		t.Fatal(err)
	}
	if err := verifyOpenedSourcePath(fd, canonical); err == nil {
		t.Fatal("accepted an opened descriptor after its validated pathname was replaced")
	}
}

func TestPersistSourceDescriptorRejectsRemovedValidatedPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source.jsonl")
	if err := os.WriteFile(path, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := verifyOpenedSourcePath(fd, path); err == nil {
		t.Fatal("accepted an opened descriptor after its validated pathname was removed")
	}
}

func TestPersistSourceDescriptorRequiresProcFDDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source.jsonl")
	if err := os.WriteFile(path, []byte("source\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	missingProc := filepath.Join(t.TempDir(), "proc", "self", "fd")
	if err := verifyOpenedSourcePathAt(fd, path, missingProc); err == nil {
		t.Fatal("accepted source descriptor without a proc fd directory")
	}
}
