package traffic

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var netifyAddressGroupFileRE = regexp.MustCompile(`^([0-9]{2})-([A-Za-z0-9][A-Za-z0-9_.-]*)\.conf$`)

type netifyAddressGroupFile struct {
	name     string
	tag      string
	priority int
}

// loadNetifyAddressGroupsDir reads stateful Netify v5 address groups. Files
// follow the documented NN-tag.conf naming convention; each non-empty line
// is one IPv4, IPv6, CIDR, or 48-bit MAC member. Files are applied in numeric
// priority order, then lexical filename order. Files with other names and
// non-regular entries are ignored. A malformed member rejects the complete
// new generation, leaving the currently published table untouched.
func loadNetifyAddressGroupsDir(dir string) (*netifyAddressGroups, error) {
	next := newNetifyAddressGroups()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return next, nil
		}
		return nil, fmt.Errorf("read Netify address-groups directory %q: %w", dir, err)
	}
	files := make([]netifyAddressGroupFile, 0, len(entries))
	for _, entry := range entries {
		match := netifyAddressGroupFileRE.FindStringSubmatch(entry.Name())
		if match == nil || entry.IsDir() {
			continue
		}
		priority, _ := strconv.Atoi(match[1])
		files = append(files, netifyAddressGroupFile{name: entry.Name(), tag: match[2], priority: priority})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].priority != files[j].priority {
			return files[i].priority < files[j].priority
		}
		return files[i].name < files[j].name
	})
	for _, file := range files {
		path := filepath.Join(dir, file.name)
		info, statErr := os.Stat(path)
		if statErr != nil {
			return nil, fmt.Errorf("stat Netify address-group file %q: %w", path, statErr)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := parseNetifyAddressGroupFile(path, file.tag, next); err != nil {
			return nil, err
		}
	}
	return next, nil
}

func parseNetifyAddressGroupFile(path, tag string, groups *netifyAddressGroups) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open Netify address-group file %q: %w", path, err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := groups.Add(tag, line); err != nil {
			return fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read Netify address-group file %q: %w", path, err)
	}
	return nil
}

// ReloadNetifyAddressGroupsDir atomically replaces the stateful address-group
// table loaded from the Agent's address-groups.d directory. Runtime-populated
// (stateless) groups supplied with SetNetifyAddressGroups remain active and
// are merged with the newly loaded stateful generation.
func (a *Aggregator) ReloadNetifyAddressGroupsDir(dir string) error {
	if a == nil {
		return fmt.Errorf("aggregator is nil")
	}
	next, err := loadNetifyAddressGroupsDir(dir)
	if err != nil {
		return err
	}
	a.netifyConfigurationMu.Lock()
	defer a.netifyConfigurationMu.Unlock()
	a.netifyAddressGroupsMu.Lock()
	a.netifyAddressGroupsStateful = next
	a.netifyAddressGroups = mergeNetifyAddressGroups(a.netifyAddressGroupsStateful, a.netifyAddressGroupsStateless)
	a.netifyAddressGroupsMu.Unlock()
	return nil
}
