//go:build linux

package traffic

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const maxNSSModuleBytes = 128 << 20

type nssModuleEntry struct {
	relativePath string
	dependencies []string
}

type nssModuleIndex struct {
	root    string
	entries map[string]nssModuleEntry
	order   []string
}

// RunNSSQoSModule ensures the NSS IFB kernel module and its dependencies are
// loaded, then best-effort assigns the selected hardware interface through
// its writable module parameter, matching sqm_prepare_script().
func RunNSSQoSModule(args []string) error {
	if len(args) != 2 || args[0] != "ensure" {
		return fmt.Errorf("usage: trafficchartd sqm-nss-module ensure <hardware-interface>")
	}
	iface := strings.TrimSpace(args[1])
	if !validNetlinkInterfaceName(iface) {
		return fmt.Errorf("invalid hardware interface name %q", args[1])
	}
	return ensureNSSQoSModule(iface, ensureNSSIFBModuleLoaded, setNSSIFBDevice, os.Stderr)
}

// ensureNSSQoSModule follows sqm_prepare_script(): failure to load nss_ifb is
// fatal, but writing nss_dev_name is not a fatal preparation error. BusyBox
// ash still emits its redirection diagnostic when opening the sysfs target
// fails, then continues with interface creation and nftables setup.
func ensureNSSQoSModule(iface string, ensure func() error, setDevice func(string) error, stderr io.Writer) error {
	if err := ensure(); err != nil {
		return err
	}
	if err := setDevice(iface); err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && pathErr.Op == "open" && stderr != nil {
			_, _ = fmt.Fprintf(stderr, "sh: can't create %s: %s\n", pathErr.Path, nssBusyBoxErrorText(pathErr.Err))
		}
	}
	return nil
}

func nssBusyBoxErrorText(err error) string {
	if errno, ok := err.(syscall.Errno); ok {
		switch errno {
		case syscall.EPERM:
			return "Operation not permitted"
		case syscall.ENOENT:
			return "No such file or directory"
		case syscall.EIO:
			return "Input/output error"
		case syscall.EBADF:
			return "Bad file descriptor"
		case syscall.EACCES:
			return "Permission denied"
		case syscall.EEXIST:
			return "File exists"
		case syscall.ENOTDIR:
			return "Not a directory"
		case syscall.EISDIR:
			return "Is a directory"
		case syscall.EINVAL:
			return "Invalid argument"
		case syscall.EMFILE:
			return "Too many open files"
		case syscall.ENOSPC:
			return "No space left on device"
		case syscall.EROFS:
			return "Read-only file system"
		case syscall.EPIPE:
			return "Broken pipe"
		}
	}
	if err == nil {
		return "Success"
	}
	message := err.Error()
	if message != "" {
		return strings.ToUpper(message[:1]) + message[1:]
	}
	return message
}

func ensureNSSIFBModuleLoaded() error {
	root, err := nssModulesRoot()
	if err != nil {
		return err
	}
	return ensureNSSIFBModuleLoadedAt(root, nssModuleSysfsRoot(), loadNSSKernelModule)
}

func nssModulesRoot() (string, error) {
	root := strings.TrimSpace(os.Getenv("NSS_MODULE_ROOT"))
	if root == "" {
		release, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err != nil {
			return "", fmt.Errorf("read running kernel release: %w", err)
		}
		root = filepath.Join("/lib/modules", strings.TrimSpace(string(release)))
	}
	return filepath.Clean(root), nil
}

// ensureNSSIFBModuleLoadedAt is kept independent from init_module so that the
// module dependency graph and load order can be tested without CAP_SYS_MODULE.
func ensureNSSIFBModuleLoadedAt(root, sysfsRoot string, load func(path string, image []byte) error) error {
	// Preserve the fast path from Go44: when nss_ifb is already active, its
	// dependency graph has necessarily been resolved by the kernel loader.
	// This also avoids requiring modules.dep just to reapply nss_dev_name.
	if info, err := os.Stat(filepath.Join(sysfsRoot, "nss_ifb")); err == nil && info.IsDir() {
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect loaded NSS IFB kernel module: %w", err)
	}

	index, err := readNSSModuleIndex(root)
	if err != nil {
		return err
	}
	target, err := index.findNSSIFBModule()
	if err != nil {
		return err
	}
	order, err := index.loadOrder(target)
	if err != nil {
		return err
	}
	for _, relativePath := range order {
		moduleName := nssModuleNameFromPath(relativePath)
		moduleSysfs := filepath.Join(sysfsRoot, moduleName)
		if info, statErr := os.Stat(moduleSysfs); statErr == nil && info.IsDir() {
			continue
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect loaded kernel module %s: %w", moduleName, statErr)
		}

		modulePath := filepath.Join(index.root, filepath.FromSlash(relativePath))
		info, statErr := os.Stat(modulePath)
		if statErr != nil {
			return fmt.Errorf("stat NSS module %s: %w", modulePath, statErr)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("NSS module %s is not a regular file", modulePath)
		}
		image, readErr := readNSSModuleImage(modulePath)
		if readErr != nil {
			return readErr
		}
		if len(image) == 0 {
			return fmt.Errorf("NSS module image %s is empty", modulePath)
		}
		if len(image) > maxNSSModuleBytes {
			return fmt.Errorf("NSS module image %s exceeds %d bytes", modulePath, maxNSSModuleBytes)
		}
		if loadErr := load(modulePath, image); loadErr != nil && !errors.Is(loadErr, syscall.EEXIST) {
			return fmt.Errorf("load NSS kernel module %s: %w", modulePath, loadErr)
		}
		loadedInfo, loadedErr := os.Stat(moduleSysfs)
		if loadedErr != nil || !loadedInfo.IsDir() {
			if loadedErr == nil {
				loadedErr = fmt.Errorf("sysfs entry is not a directory")
			}
			return fmt.Errorf("NSS kernel module %s did not appear in %s after load: %w", moduleName, moduleSysfs, loadedErr)
		}
	}
	return nil
}

func loadNSSKernelModule(_ string, image []byte) error {
	// init_module expects a NUL-terminated parameter string. Dependencies are
	// loaded without parameters; nss_dev_name is set after nss_ifb is present.
	params := []byte{0}
	_, _, errno := syscall.Syscall(
		syscall.SYS_INIT_MODULE,
		uintptr(unsafe.Pointer(&image[0])),
		uintptr(len(image)),
		uintptr(unsafe.Pointer(&params[0])),
	)
	runtime.KeepAlive(image)
	runtime.KeepAlive(params)
	if errno != 0 && errno != syscall.EEXIST {
		return fmt.Errorf("init_module syscall: %w", errno)
	}
	return nil
}

func nssModuleSysfsRoot() string {
	root := strings.TrimSpace(os.Getenv("NSS_MODULE_SYSFS_ROOT"))
	if root == "" {
		root = "/sys/module"
	}
	return root
}

func nssModuleSysfsPath(suffix string) string {
	if suffix == "" {
		return filepath.Join(nssModuleSysfsRoot(), "nss_ifb")
	}
	return filepath.Join(nssModuleSysfsRoot(), "nss_ifb", suffix)
}

func setNSSIFBDevice(iface string) error {
	path := nssModuleSysfsPath(filepath.Join("parameters", "nss_dev_name"))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, writeErr := io.WriteString(f, iface)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func findNSSIFBModule() (string, error) {
	root, err := nssModulesRoot()
	if err != nil {
		return "", err
	}
	index, err := readNSSModuleIndex(root)
	if err != nil {
		return "", err
	}
	relativePath, err := index.findNSSIFBModule()
	if err != nil {
		return "", err
	}
	return filepath.Join(index.root, filepath.FromSlash(relativePath)), nil
}

func readNSSModuleIndex(root string) (*nssModuleIndex, error) {
	root = filepath.Clean(root)
	depPath := filepath.Join(root, "modules.dep")
	depFile, err := os.Open(depPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// OpenWrt's kmodloader does not require the conventional depmod
			// text index. It scans ELF .modinfo sections for depends= and
			// builds the dependency graph in memory. Reproduce that native
			// behavior here; modules.dep.bb is BusyBox's private format and
			// is deliberately not treated as modules.dep.
			return readNSSModuleIndexFromModInfo(root)
		}
		return nil, fmt.Errorf("open %s: %w", depPath, err)
	}
	defer depFile.Close()

	index := &nssModuleIndex{
		root:    root,
		entries: make(map[string]nssModuleEntry),
	}
	scanner := bufio.NewScanner(depFile)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		moduleRaw, dependenciesRaw, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("parse %s: malformed modules.dep line %q", depPath, line)
		}
		moduleRel, err := cleanNSSModuleRelativePath(unescapeNSSModuleDepPath(moduleRaw))
		if err != nil {
			return nil, fmt.Errorf("parse %s module path: %w", depPath, err)
		}
		if _, exists := index.entries[moduleRel]; exists {
			return nil, fmt.Errorf("parse %s: duplicate module entry %q", depPath, moduleRel)
		}
		entry := nssModuleEntry{relativePath: moduleRel}
		seenDependencies := make(map[string]bool)
		for _, rawDependency := range strings.Fields(dependenciesRaw) {
			dependencyRel, err := cleanNSSModuleRelativePath(unescapeNSSModuleDepPath(rawDependency))
			if err != nil {
				return nil, fmt.Errorf("parse %s dependency for %s: %w", depPath, moduleRel, err)
			}
			if !seenDependencies[dependencyRel] {
				entry.dependencies = append(entry.dependencies, dependencyRel)
				seenDependencies[dependencyRel] = true
			}
		}
		index.entries[moduleRel] = entry
		index.order = append(index.order, moduleRel)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", depPath, err)
	}
	return index, nil
}

// readNSSModuleIndexFromModInfo mirrors OpenWrt kmodloader's dependency
// discovery. OpenWrt commonly ships no depmod modules.dep; kmodloader scans
// kernel module ELF files and reads the .modinfo "depends=" property.
func readNSSModuleIndexFromModInfo(root string) (*nssModuleIndex, error) {
	root = filepath.Clean(root)
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("inspect kernel module directory %s: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("kernel module path %s is not a directory", root)
	}

	type discoveredModule struct {
		relativePath string
		dependencies []string
	}
	modulesByName := make(map[string]discoveredModule)
	var discovered int
	var targetParseErr error

	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".ko") && !strings.HasSuffix(name, ".ko.gz") {
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}

		relative, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		relativePath, cleanErr := cleanNSSModuleRelativePath(filepath.ToSlash(relative))
		if cleanErr != nil {
			return cleanErr
		}
		moduleName := normalizeNSSModuleName(nssModuleNameFromPath(relativePath))
		image, imageErr := readNSSModuleImage(path)
		if imageErr != nil {
			if moduleName == "nss_ifb" {
				targetParseErr = imageErr
			}
			return nil
		}
		dependencies, parseErr := parseNSSModuleDependencies(image)
		if parseErr != nil {
			if moduleName == "nss_ifb" {
				targetParseErr = fmt.Errorf("read .modinfo from %s: %w", relativePath, parseErr)
			}
			return nil
		}
		discovered++
		// filepath.WalkDir visits entries in lexical order. Keep the first
		// path for duplicate module names, matching kmodloader's stable
		// name-based lookup instead of depending on filesystem enumeration.
		if _, exists := modulesByName[moduleName]; !exists {
			modulesByName[moduleName] = discoveredModule{
				relativePath: relativePath,
				dependencies: dependencies,
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan kernel modules under %s: %w", root, err)
	}
	if targetParseErr != nil {
		return nil, targetParseErr
	}
	if discovered == 0 {
		return nil, fmt.Errorf("%s/modules.dep is missing and no readable ELF kernel modules with .modinfo were found", root)
	}

	index := &nssModuleIndex{
		root:    root,
		entries: make(map[string]nssModuleEntry, len(modulesByName)),
	}
	for moduleName, module := range modulesByName {
		entry := nssModuleEntry{relativePath: module.relativePath}
		seen := make(map[string]bool)
		for _, dependencyName := range module.dependencies {
			dependencyName = normalizeNSSModuleName(dependencyName)
			if dependencyName == "" || seen[dependencyName] {
				continue
			}
			seen[dependencyName] = true
			dependency, exists := modulesByName[dependencyName]
			if !exists {
				return nil, fmt.Errorf("kernel module %s depends on %s, but no matching .ko file exists under %s", moduleName, dependencyName, root)
			}
			entry.dependencies = append(entry.dependencies, dependency.relativePath)
		}
		index.entries[module.relativePath] = entry
		index.order = append(index.order, module.relativePath)
	}
	sort.Strings(index.order)
	return index, nil
}

// parseNSSModuleDependencies reads the NUL-delimited .modinfo section emitted
// by the Linux kernel module build system.
func parseNSSModuleDependencies(image []byte) ([]string, error) {
	module, err := elf.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, fmt.Errorf("parse module ELF: %w", err)
	}
	defer module.Close()
	section := module.Section(".modinfo")
	if section == nil {
		return nil, errors.New("module ELF has no .modinfo section")
	}
	data, err := section.Data()
	if err != nil {
		return nil, fmt.Errorf("read module .modinfo section: %w", err)
	}
	var dependencies []string
	seen := make(map[string]bool)
	for _, field := range bytes.Split(data, []byte{0}) {
		if !bytes.HasPrefix(field, []byte("depends=")) {
			continue
		}
		value := strings.TrimSpace(string(field[len("depends="):]))
		if value == "" || value == "-" {
			continue
		}
		for _, dependency := range strings.Split(value, ",") {
			dependency = normalizeNSSModuleName(dependency)
			if dependency == "" || seen[dependency] {
				continue
			}
			if strings.ContainsAny(dependency, "/\\\x00 \t\r\n") {
				return nil, fmt.Errorf("invalid module dependency name %q", dependency)
			}
			seen[dependency] = true
			dependencies = append(dependencies, dependency)
		}
	}
	return dependencies, nil
}

func normalizeNSSModuleName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "-", "_")
	return name
}

func cleanNSSModuleRelativePath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("empty or invalid module path")
	}
	path := filepath.Clean(filepath.FromSlash(raw))
	if filepath.IsAbs(path) || path == "." || path == ".." || strings.HasPrefix(path, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("module path %q escapes the modules directory", raw)
	}
	return filepath.ToSlash(path), nil
}

func unescapeNSSModuleDepPath(path string) string {
	return strings.NewReplacer(
		`\x20`, " ",
		`\x09`, "\t",
		`\x0a`, "\n",
		`\x5c`, `\`,
	).Replace(path)
}

func (index *nssModuleIndex) findNSSIFBModule() (string, error) {
	for _, relativePath := range index.order {
		if !isNSSIFBModuleFilename(filepath.Base(relativePath)) {
			continue
		}
		modulePath := filepath.Join(index.root, filepath.FromSlash(relativePath))
		if info, err := os.Stat(modulePath); err == nil && info.Mode().IsRegular() {
			return relativePath, nil
		}
	}
	return "", fmt.Errorf("NSS IFB kernel module not found or unreadable under %s", index.root)
}

// loadOrder returns a dependency-first postorder. A cycle is rejected before
// any init_module call so a malformed modules.dep cannot partially load a tree.
func (index *nssModuleIndex) loadOrder(target string) ([]string, error) {
	state := make(map[string]uint8, len(index.entries))
	order := make([]string, 0, len(index.entries))
	var visit func(string) error
	visit = func(relativePath string) error {
		switch state[relativePath] {
		case 1:
			return fmt.Errorf("cyclic NSS kernel module dependency involving %s", relativePath)
		case 2:
			return nil
		}
		entry, ok := index.entries[relativePath]
		if !ok {
			return fmt.Errorf("NSS kernel module dependency %s is missing from the dependency index for %s", relativePath, index.root)
		}
		state[relativePath] = 1
		for _, dependency := range entry.dependencies {
			if err := visit(dependency); err != nil {
				return err
			}
		}
		state[relativePath] = 2
		order = append(order, entry.relativePath)
		return nil
	}
	if err := visit(target); err != nil {
		return nil, err
	}
	return order, nil
}

func nssModuleNameFromPath(relativePath string) string {
	name := filepath.Base(relativePath)
	for _, suffix := range []string{".gz", ".xz", ".zst", ".ko"} {
		name = strings.TrimSuffix(name, suffix)
	}
	return strings.ReplaceAll(name, "-", "_")
}

func isNSSIFBModuleFilename(name string) bool {
	return nssModuleNameFromPath(name) == "nss_ifb"
}

func readNSSModuleImage(path string) ([]byte, error) {
	if !strings.HasSuffix(path, ".ko") && !strings.HasSuffix(path, ".ko.gz") {
		return nil, fmt.Errorf("unsupported NSS module image format %s (supported: .ko and .ko.gz)", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open NSS module %s: %w", path, err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxNSSModuleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read NSS module %s: %w", path, err)
	}
	if len(data) > maxNSSModuleBytes {
		return nil, fmt.Errorf("NSS module image %s exceeds %d bytes", path, maxNSSModuleBytes)
	}
	if strings.HasSuffix(path, ".gz") {
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("open compressed NSS module %s: %w", path, err)
		}
		defer reader.Close()
		decoded, err := io.ReadAll(io.LimitReader(reader, maxNSSModuleBytes+1))
		if err != nil {
			return nil, fmt.Errorf("decompress NSS module %s: %w", path, err)
		}
		if len(decoded) > maxNSSModuleBytes {
			return nil, fmt.Errorf("decompressed NSS module %s exceeds %d bytes", path, maxNSSModuleBytes)
		}
		return decoded, nil
	}
	return data, nil
}
