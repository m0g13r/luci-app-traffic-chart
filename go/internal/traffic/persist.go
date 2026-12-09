package traffic

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type storageTarget struct {
	dir      *os.File
	name     string
	fullPath string
}

// RunPersist exposes the native Go storage operations for administration and
// diagnostics. The daemon calls this function directly; no helper process or
// compatibility argument is involved. All mutations are anchored to an
// already-open directory descriptor.
func RunPersist(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: trafficchartd persist check DIR | read SOURCE DEST | append SOURCE DEST | replace SOURCE DEST")
	}
	op, a := args[0], args[1]
	switch op {
	case "check":
		if len(args) != 2 {
			return errors.New("usage: trafficchartd persist check DIR")
		}
		return checkStorageDirectory(a)
	case "read":
		if len(args) != 3 {
			return errors.New("usage: trafficchartd persist read SOURCE DEST")
		}
		return persistRead(a, args[2])
	case "append":
		if len(args) != 3 {
			return errors.New("usage: trafficchartd persist append SOURCE DEST")
		}
		return persistWrite(a, args[2], true)
	case "replace":
		if len(args) != 3 {
			return errors.New("usage: trafficchartd persist replace SOURCE DEST")
		}
		return persistWrite(a, args[2], false)
	default:
		return fmt.Errorf("unsupported persistence operation %q", op)
	}
}

func storageRoots() []string {
	if configured := strings.TrimSpace(os.Getenv("TC_PERSIST_ROOTS")); configured != "" {
		return strings.FieldsFunc(configured, func(r rune) bool { return r == ':' || r == ',' || r == ';' })
	}
	return []string{"/mnt", "/media", "/tmp/mnt", "/etc/trafficchart-data"}
}

func isStorageTree(path string) bool {
	clean := filepath.Clean(path)
	for _, root := range storageRoots() {
		root = filepath.Clean(strings.TrimSpace(root))
		if root == "." || root == string(filepath.Separator) {
			continue
		}
		if clean == root || strings.HasPrefix(clean, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// absoluteForResolution mirrors `readlink -f` for a relative operand: the path
// is made absolute by prefixing the working directory and is NOT lexically
// cleaned, so ".." components are still resolved physically by
// filepath.EvalSymlinks after symlinks have been followed.
func absoluteForResolution(path string) (string, error) {
	if strings.HasPrefix(path, "/") {
		return path, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return wd + "/" + path, nil
}

// checkStorageDirectory follows the shipped helper's `check` operation:
//
//	[ -d "$a" ] && [ -w "$a" ] || exit 1
//	rp=$(readlink -f "$a") && storage_tree "$rp"
//
// The operand is not required to be absolute; a relative path is resolved
// against the working directory exactly like readlink -f does.
func checkStorageDirectory(path string) error {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return errors.New("storage path is not a directory")
	}
	if err := syscall.Access(path, 2); err != nil {
		return fmt.Errorf("storage directory is not writable: %w", err)
	}
	abs, err := absoluteForResolution(path)
	if err != nil {
		return fmt.Errorf("resolve storage directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("resolve storage directory: %w", err)
	}
	if !isStorageTree(resolved) {
		return errors.New("storage directory is outside approved storage trees")
	}
	return nil
}

// splitShellPath reproduces `name=${path##*/}` and `parent=${path%/*}` (with the
// `[ -n "$parent" ] || parent=/` fallback) from trafficchart-persist-exec.
// Unlike filepath.Base/Dir it does not drop a trailing slash: "/mnt/x/" has the
// empty name "" and is therefore rejected, instead of silently addressing a
// file inside directory x.
func splitShellPath(path string) (parent, name string) {
	idx := strings.LastIndexByte(path, '/')
	if idx < 0 {
		return path, path
	}
	parent, name = path[:idx], path[idx+1:]
	if parent == "" {
		parent = "/"
	}
	return parent, name
}

func openStorageTarget(path string) (*storageTarget, error) {
	// storage_file(): `case "$path" in /*) ;; *) return 1 ;; esac`
	if !strings.HasPrefix(path, "/") {
		return nil, errors.New("storage path must be absolute")
	}
	parentPath, name := splitShellPath(path)
	if !validStorageName(name) {
		return nil, errors.New("invalid storage filename")
	}
	parent, err := filepath.EvalSymlinks(parentPath)
	if err != nil {
		return nil, fmt.Errorf("resolve storage parent: %w", err)
	}
	if !isStorageTree(parent) {
		return nil, errors.New("storage path is outside approved storage trees")
	}
	fd, err := syscall.Open(parent, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open storage directory: %w", err)
	}
	dir := os.NewFile(uintptr(fd), parent)
	openedInfo, statErr := dir.Stat()
	pathInfo, pathErr := os.Stat(parent)
	if statErr != nil || pathErr != nil || !openedInfo.IsDir() || !os.SameFile(openedInfo, pathInfo) {
		_ = dir.Close()
		return nil, errors.New("storage directory changed during validation")
	}
	full := filepath.Join(parent, name)
	if err := rejectUnsafeFinal(dir, name); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return &storageTarget{dir: dir, name: name, fullPath: full}, nil
}

func validStorageName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return true
}

func rejectUnsafeFinal(dir *os.File, name string) error {
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == syscall.ENOENT {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open storage target without following links: %w", err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("storage target is not a regular file")
	}
	return nil
}

func openSourceFile(path string) (*os.File, string, error) {
	// source_file(): `[ -f "$1" ] && [ ! -L "$1" ]` - the operand may be relative
	// to the working directory. `open_source_fd()` then resolves the pathname
	// *before* opening it and verifies that the descriptor still names that
	// exact path. Keep the order: resolving only after open would accept a
	// regular file atomically substituted between the open and path lookup.
	if info, err := os.Lstat(path); err != nil {
		return nil, "", err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, "", errors.New("source must be a regular non-symlink file")
	}
	abs, err := absoluteForResolution(path)
	if err != nil {
		return nil, "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, "", err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open source file: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, "", err
		}
		return nil, "", errors.New("source is not a regular file")
	}
	if err := verifyOpenedSourcePath(f, resolved); err != nil {
		_ = f.Close()
		return nil, "", err
	}
	return f, resolved, nil
}

// verifyOpenedSourcePath ports verify_fd() from trafficchart-persist-exec:
// the descriptor must still refer to the regular file at the canonical path
// captured before open. Comparing FileInfo identities also detects an inode
// replacement at the same pathname; checking only that both are regular files
// would leave the original shell helper's TOCTOU guard unimplemented.
func verifyOpenedSourcePath(file *os.File, canonicalPath string) error {
	return verifyOpenedSourcePathAt(file, canonicalPath, "/proc/self/fd")
}

func verifyOpenedSourcePathAt(file *os.File, canonicalPath, procFDDir string) error {
	if file == nil {
		return errors.New("source descriptor is unavailable")
	}
	if info, err := os.Stat(procFDDir); err != nil || !info.IsDir() {
		if err != nil {
			return fmt.Errorf("verify opened source descriptor: %s is unavailable: %w", procFDDir, err)
		}
		return fmt.Errorf("verify opened source descriptor: %s is not a directory", procFDDir)
	}
	fdPath := filepath.Join(procFDDir, fmt.Sprintf("%d", file.Fd()))
	resolvedFD, err := filepath.EvalSymlinks(fdPath)
	if err != nil {
		return fmt.Errorf("resolve opened source descriptor: %w", err)
	}
	if resolvedFD != canonicalPath {
		return errors.New("opened source descriptor no longer matches its validated path")
	}
	openedInfo, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat opened source: %w", err)
	}
	if !openedInfo.Mode().IsRegular() {
		return errors.New("opened source is not a regular file")
	}
	pathInfo, err := os.Stat(canonicalPath)
	if err != nil {
		return fmt.Errorf("verify opened source path: %w", err)
	}
	if !pathInfo.Mode().IsRegular() || !os.SameFile(openedInfo, pathInfo) {
		return errors.New("opened source no longer matches its validated file")
	}
	return nil
}

func persistRead(storagePath, destination string) error {
	target, err := openStorageTarget(storagePath)
	if err != nil {
		return err
	}
	defer target.dir.Close()
	var source *os.File
	fd, openErr := syscall.Openat(int(target.dir.Fd()), target.name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if openErr == nil {
		source = os.NewFile(uintptr(fd), target.fullPath)
		defer source.Close()
		info, statErr := source.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			return errors.New("storage source is not a regular file")
		}
	} else if openErr != syscall.ENOENT {
		return fmt.Errorf("open storage file: %w", openErr)
	}
	// A missing storage file is a valid empty read (first use of a target).
	// Never pass a nil *os.File as io.Reader: the interface would be non-nil
	// and io.Copy would fail with "invalid argument".
	if source == nil {
		return writePrivateDestination(destination, nil)
	}
	return writePrivateDestination(destination, source)
}

// writePrivateDestination follows the shipped helper's `read` tail:
//
//	[ ! -L "$b" ] && [ ! -d "$b" ] || exit 1
//	outdir=${b%/*}; [ -d "$outdir" ] || exit 1
//	tmp=$(mktemp "$outdir/.trafficchart-read.XXXXXX"); ...; mv -f "$tmp" "$b"
//
// The destination is a private runtime file chosen by the root daemon, so the
// helper puts no character-set or absoluteness restriction on it; only
// symlinks and directories are refused. A destination without any slash makes
// outdir equal to the destination itself (shell parameter-expansion quirk),
// which can never be both a directory and an acceptable destination.
func writePrivateDestination(destination string, source io.Reader) error {
	if info, err := os.Lstat(destination); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return errors.New("destination is a symlink or directory")
		}
	}
	outdir := destination
	if idx := strings.LastIndexByte(destination, '/'); idx >= 0 {
		outdir = destination[:idx]
	}
	if info, err := os.Stat(outdir); err != nil || !info.IsDir() {
		return errors.New("destination directory does not exist")
	}
	f, err := os.CreateTemp(outdir, ".trafficchart-read.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if source != nil {
		if _, err := io.Copy(f, source); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, destination); err != nil {
		return err
	}
	ok = true
	return nil
}

func persistWrite(sourcePath, storagePath string, appendMode bool) error {
	source, sourceResolved, err := openSourceFile(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := openStorageTarget(storagePath)
	if err != nil {
		return err
	}
	defer target.dir.Close()
	// Only `append` compares the resolved paths ("appending a file to itself
	// would duplicate every record"); `replace` has no such check and publishing
	// a file over itself is a harmless no-op in the shipped helper.
	if appendMode && sourceResolved == target.fullPath {
		return errors.New("source and storage target are the same file")
	}
	return publishStorageFile(target, source, appendMode)
}

func publishStorageFile(target *storageTarget, source *os.File, appendMode bool) error {
	return publishStorageFileWithDirectorySync(target, source, appendMode, target.dir.Sync)
}

// publishStorageFileWithDirectorySync makes the post-rename durability barrier
// injectable. A successful file Sync is not sufficient to make the rename
// durable across power loss; the containing directory must also be synced.
// Some removable/network filesystems do not implement directory fsync and
// report EINVAL/ENOTSUP, which is treated as unsupported rather than as an
// I/O failure. Real I/O errors must reach the persistence retry state machine.
func publishStorageFileWithDirectorySync(target *storageTarget, source *os.File, appendMode bool, syncDirectory func() error) error {
	var existing *os.File
	if appendMode {
		fd, err := syscall.Openat(int(target.dir.Fd()), target.name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if err == nil {
			existing = os.NewFile(uintptr(fd), target.fullPath)
			defer existing.Close()
			info, statErr := existing.Stat()
			if statErr != nil || !info.Mode().IsRegular() {
				return errors.New("existing storage file is not regular")
			}
		} else if err != syscall.ENOENT {
			return fmt.Errorf("open existing storage file: %w", err)
		}
	}
	if err := rejectUnsafeFinal(target.dir, target.name); err != nil {
		return err
	}

	var tmpName string
	var tmp *os.File
	for attempt := 0; attempt < 100; attempt++ {
		var token [8]byte
		if _, err := rand.Read(token[:]); err != nil {
			return err
		}
		tmpName = ".trafficchart-persist-" + hex.EncodeToString(token[:])
		fd, err := syscall.Openat(int(target.dir.Fd()), tmpName,
			syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
		if err == syscall.EEXIST {
			continue
		}
		if err != nil {
			return fmt.Errorf("create storage temporary file: %w", err)
		}
		tmp = os.NewFile(uintptr(fd), tmpName)
		break
	}
	if tmp == nil {
		return errors.New("could not allocate a unique storage temporary file")
	}
	published := false
	defer func() {
		_ = tmp.Close()
		if !published {
			_ = syscall.Unlinkat(int(target.dir.Fd()), tmpName)
		}
	}()

	if existing != nil {
		info, err := existing.Stat()
		if err != nil {
			return err
		}
		if _, err := existing.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.Copy(tmp, existing); err != nil {
			return err
		}
		if appendMode && info.Size() > 0 {
			var last [1]byte
			if _, err := existing.ReadAt(last[:], info.Size()-1); err != nil {
				return err
			}
			if last[0] != '\n' {
				if _, err := tmp.Write([]byte{'\n'}); err != nil {
					return err
				}
			}
		}
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.Copy(tmp, source); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := rejectUnsafeFinal(target.dir, target.name); err != nil {
		return err
	}
	if err := syscall.Renameat(int(target.dir.Fd()), tmpName, int(target.dir.Fd()), target.name); err != nil {
		return fmt.Errorf("publish storage file: %w", err)
	}
	published = true
	if syncDirectory != nil {
		if err := syncDirectory(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
			return fmt.Errorf("sync storage directory after publish: %w", err)
		}
	}
	return nil
}
