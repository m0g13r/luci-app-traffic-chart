package traffic

import (
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type HistoryTarget struct {
	Dir   string
	Tiers [3]bool
}

// loadHistoryTargets ports the persistence-target configuration stage of
// trafficchart-agg (_clean(), the PERSIST_TARGETS assembly) and of
// tc_load_persist_targets(). Both the legacy per-tier path options and LuCI's
// persist_target sections are supported.
//
// Like the shell, every list is split at whitespace only ("a,b" is one invalid
// word), each word is normalized and validated by cleanPersistList (which logs
// the original diagnostics), and the paths of persist_target sections are
// appended to the per-tier lists before that cleaning. A section's tier flag is
// enabled only by the exact value "1" (a missing option counts as 1).
//
// The shell performs a second, cross-tier de-duplication by the exact cleaned
// path spelling (not by canonical filesystem identity). Preserve that detail:
// two symlink spellings in different tier lists remain two targets, while an
// identical spelling shared by tiers is merged into one target. Each
// individual list has already applied _clean()'s own canonical de-duplication.
func loadHistoryTargets(configPath, all, tier5m, tier1h, tier1d string) []HistoryTarget {
	if all == "" {
		all = readGlobalOption(configPath, "persist_dir")
	}
	if tier5m == "" {
		tier5m = readGlobalOption(configPath, "persist_dir_5m")
	}
	if tier1h == "" {
		tier1h = readGlobalOption(configPath, "persist_dir_1h")
	}
	if tier1d == "" {
		tier1d = readGlobalOption(configPath, "persist_dir_1d")
	}
	sec5m, sec1h, sec1d := persistTargetSectionLists(configPath)

	// Same order as the shell: PERSIST_DIR, 5M, 1H, then the daily-only list,
	// the only one that may live on internal flash.
	lists := [4][]string{
		cleanPersistList(all, false),
		cleanPersistList(tier5m+" "+sec5m, false),
		cleanPersistList(tier1h+" "+sec1h, false),
		cleanPersistList(tier1d+" "+sec1d, true),
	}

	byPath := make(map[string]*HistoryTarget)
	var order []*HistoryTarget
	for listIndex, list := range lists {
		for _, dir := range list {
			target := byPath[dir]
			if target == nil {
				target = &HistoryTarget{Dir: dir}
				byPath[dir] = target
				order = append(order, target)
			}
			if listIndex == 0 { // PERSIST_DIR: all resolutions
				target.Tiers = [3]bool{true, true, true}
			} else {
				target.Tiers[listIndex-1] = true
			}
		}
	}
	out := make([]HistoryTarget, 0, len(order))
	for _, target := range order {
		out = append(out, *target)
	}
	return out
}

// persistTargetSectionLists ports tc_load_persist_targets(): the raw paths of
// all persist_target sections in file order, split per enabled tier.
func persistTargetSectionLists(configPath string) (tier5m, tier1h, tier1d string) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return "", "", ""
	}
	type section struct {
		kind, path   string
		v5, v1h, v1d string
	}
	var current *section
	appendPath := func(list *string, path string) {
		if *list != "" {
			*list += " "
		}
		*list += path
	}
	flush := func() {
		if current == nil || current.kind != "persist_target" || current.path == "" {
			return
		}
		if current.v5 == "1" {
			appendPath(&tier5m, current.path)
		}
		if current.v1h == "1" {
			appendPath(&tier1h, current.path)
		}
		if current.v1d == "1" {
			appendPath(&tier1d, current.path)
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		tokens, valid := parseUCIStatement(line)
		if !valid || len(tokens) == 0 {
			continue
		}
		if tokens[0] == "config" {
			flush()
			// A missing tier option uses the enabled default of the LuCI form.
			current = &section{v5: "1", v1h: "1", v1d: "1"}
			if len(tokens) >= 2 {
				current.kind = tokens[1]
			}
			continue
		}
		if current == nil || current.kind != "persist_target" || tokens[0] != "option" || len(tokens) != 3 {
			continue
		}
		switch tokens[1] {
		case "path":
			current.path = tokens[2]
		case "tier_5m":
			current.v5 = tokens[2]
		case "tier_1h":
			current.v1h = tokens[2]
		case "tier_1d":
			current.v1d = tokens[2]
		}
	}
	flush()
	return tier5m, tier1h, tier1d
}

var (
	persistSlashRunRE = regexp.MustCompile(`//+`)
	persistDotMidRE   = regexp.MustCompile(`/\./`)
	persistDotEndRE   = regexp.MustCompile(`/\.$`)
)

// normalizePersistWord ports the lexical part of _clean(): repeated slashes,
// "/./" and a trailing "/." (repeated until stable) and trailing slashes are
// removed; the result must be an absolute path with at least one more
// character made only of [A-Za-z0-9._/-]. An empty result means invalid.
func normalizePersistWord(word string) string {
	w := persistSlashRunRE.ReplaceAllString(word, "/")
	for {
		next := persistDotEndRE.ReplaceAllString(persistDotMidRE.ReplaceAllString(w, "/"), "")
		if next == w {
			break
		}
		w = next
	}
	for w != "" && strings.HasSuffix(w, "/") {
		w = strings.TrimSuffix(w, "/")
	}
	if len(w) < 2 || w[0] != '/' {
		return ""
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '/' || c == '-') {
			return ""
		}
	}
	return w
}

// persistTreeOK is _tree_ok(): the storage trees; internal flash only while the
// daily-only list is cleaned.
func persistTreeOK(path string, allowFlash bool) bool {
	if isInternalFlashTarget(path) {
		return allowFlash && isStorageTree(path)
	}
	return isStorageTree(path)
}

// persistPathAllowed is _persist_path_allowed(): no ".." component, a storage
// tree, and for an existing directory also its resolved (readlink -f) path.
func persistPathAllowed(path string, allowFlash bool) bool {
	if strings.Contains("/"+path+"/", "/../") {
		return false
	}
	if !persistTreeOK(path, allowFlash) {
		return false
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		return true // not (yet) a directory, e.g. an unmounted target
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	return persistTreeOK(filepath.Clean(resolved), allowFlash)
}

// cleanPersistList is _clean(): shell word splitting at whitespace,
// normalization, validation and de-duplication within one list (existing
// directories by their resolved path). The diagnostics are the original
// logger lines.
func cleanPersistList(raw string, allowFlash bool) []string {
	var out []string
	seen := make(map[string]bool)
	for _, word := range strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
		normalized := normalizePersistWord(word)
		if normalized == "" {
			log.Printf("trafficchart: config: ignoring invalid persistence path '%s'", word)
			continue
		}
		if !persistPathAllowed(normalized, allowFlash) {
			log.Printf("trafficchart: config: ignoring persistence path '%s': must be below /mnt, /media, or /tmp/mnt", word)
			continue
		}
		key := normalized
		if info, err := os.Stat(normalized); err == nil && info.IsDir() {
			if resolved, err := filepath.EvalSymlinks(normalized); err == nil && resolved != "" {
				key = filepath.Clean(resolved)
			}
		}
		if seen[key] {
			log.Printf("trafficchart: config: ignoring duplicate persistence path '%s'", word)
			continue
		}
		seen[key] = true
		out = append(out, normalized)
	}
	return out
}

func readGlobalOption(path, key string) string {
	return loadGlobalUCI(path)[key]
}

func parseUCIOption(line string) (string, string, bool) {
	tokens, ok := parseUCIStatement(line)
	if !ok || len(tokens) != 3 || tokens[0] != "option" || tokens[1] == "" {
		return "", "", false
	}
	return tokens[1], tokens[2], true
}

// normalizeHistoryTargetPath applies the same lexical restrictions as the
// original OpenWrt configuration helper before any filesystem resolution.
// The persist helper revalidates before storage I/O.
func normalizeHistoryTargetPath(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if !filepath.IsAbs(raw) || strings.ContainsAny(raw, "\\\r\n\t ") {
		return "", false
	}
	for _, part := range strings.Split(raw, "/") {
		if part == ".." {
			return "", false
		}
		if part == "" || part == "." {
			continue
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
				return "", false
			}
		}
	}
	clean := filepath.Clean(raw)
	if clean == "/" {
		return "", false
	}
	return clean, isStorageTree(clean)
}

func isInternalFlashTarget(path string) bool {
	return path == "/etc/trafficchart-data" || strings.HasPrefix(path, "/etc/trafficchart-data/")
}
