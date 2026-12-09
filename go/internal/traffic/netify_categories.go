package traffic

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	netifyCategoryFileRE = regexp.MustCompile(`^([0-9]+)-([a-z0-9][a-z0-9_-]*)\.conf$`)
	netifyCategoryTagRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
)

type netifyCategoryDefinition struct {
	ID          uint32
	Tag         string
	Label       string
	Description string
}

type netifyCategoryRuleKind uint8

const (
	netifyCategoryDomain netifyCategoryRuleKind = iota + 1
	netifyCategoryRegex
	netifyCategoryNetwork
)

type netifyCategoryRule struct {
	kind       netifyCategoryRuleKind
	category   netifyCategoryDefinition
	domain     string
	expression *regexp.Regexp
	prefix     netip.Prefix
}

type netifyCategoryMatch struct {
	ID  uint32
	Tag string
}

type flowCategoryMetadata struct {
	Application uint32 `json:"application"`
	Protocol    uint32 `json:"protocol"`
	Domain      uint32 `json:"domain"`
}

// netifyCategoryLists is an immutable generation built from the v5 category
// configuration and category-index inputs. Its rules retain the
// priority/file/line order of the source directory.
type netifyCategoryLists struct {
	definitions     map[string]netifyCategoryDefinition
	byID            map[uint32]netifyCategoryDefinition
	applicationByID map[uint32]netifyCategoryMatch
	protocolByID    map[uint32]netifyCategoryMatch
	rules           []netifyCategoryRule
}

func newNetifyCategoryLists() *netifyCategoryLists {
	lists := &netifyCategoryLists{
		definitions:     make(map[string]netifyCategoryDefinition),
		byID:            make(map[uint32]netifyCategoryDefinition),
		applicationByID: make(map[uint32]netifyCategoryMatch),
		protocolByID:    make(map[uint32]netifyCategoryMatch),
	}
	// Built-in application category IDs/tags published by the Netify Agent v5
	// Application Categories reference. Category lists only use application
	// categories; custom IDs start at 10001.
	for _, category := range []netifyCategoryDefinition{
		{2, "adult", "Adult", ""},
		{3, "advertiser", "Advertiser", ""},
		{4, "entertainment", "Entertainment", ""},
		{5, "business", "Business", ""},
		{35, "cdn", "CDN", ""},
		{6, "education", "Education", ""},
		{30, "cybersecurity", "Cybersecurity", ""},
		{33, "device-iot", "Device IoT", ""},
		{10, "file-sharing", "File Sharing", ""},
		{9, "financial", "Financial", ""},
		{11, "gambling", "Gambling", ""},
		{12, "games", "Games", ""},
		{13, "government", "Government", ""},
		{36, "hosting", "Hosting", ""},
		{37, "telco", "Telco", ""},
		{15, "mail", "Mail", ""},
		{16, "malware", "Malware", ""},
		{17, "messaging", "Messaging", ""},
		{18, "news", "News", ""},
		{31, "os-software-updates", "OS Software Updates", ""},
		{19, "portal", "Portal", ""},
		{20, "recreation", "Recreation", ""},
		{21, "reference", "Reference", ""},
		{34, "remote-desktop", "Remote Desktop", ""},
		{23, "shopping", "Shopping", ""},
		{24, "social-media", "Social Media", ""},
		{26, "sports", "Sports", ""},
		{29, "streaming-media", "Streaming Media", ""},
		{27, "technology", "Technology", ""},
		{28, "vpn-and-proxy", "VPN and Proxy", ""},
		{32, "voip", "VoIP", ""},
	} {
		lists.definitions[category.Tag] = category
		lists.byID[category.ID] = category
	}
	return lists
}

func loadNetifyCategoryIndexFile(path string, lists *netifyCategoryLists) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read Netify category index %q: %w", path, err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse Netify category index %q: %w", path, err)
	}
	if _, ok := document["last_update"]; !ok {
		return fmt.Errorf("parse Netify category index %q: missing last_update", path)
	}
	var lastUpdate uint64
	if err := json.Unmarshal(document["last_update"], &lastUpdate); err != nil {
		return fmt.Errorf("parse Netify category index %q: invalid last_update: %w", path, err)
	}
	_ = lastUpdate

	parseTagIndex := func(key string) (map[string]uint32, error) {
		var tags map[string]uint32
		if err := json.Unmarshal(document[key], &tags); err != nil {
			return nil, fmt.Errorf("parse Netify category index %q field %s: %w", path, key, err)
		}
		if tags == nil {
			return nil, fmt.Errorf("parse Netify category index %q field %s is not an object", path, key)
		}
		return tags, nil
	}
	parseCategoryIndex := func(key string) (map[uint32][]uint32, error) {
		var raw map[string][]uint32
		if err := json.Unmarshal(document[key], &raw); err != nil {
			return nil, fmt.Errorf("parse Netify category index %q field %s: %w", path, key, err)
		}
		if raw == nil {
			return nil, fmt.Errorf("parse Netify category index %q field %s is not an object", path, key)
		}
		index := make(map[uint32][]uint32, len(raw))
		for rawID, members := range raw {
			id, err := strconv.ParseUint(rawID, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("parse Netify category index %q field %s: invalid category ID %q", path, key, rawID)
			}
			index[uint32(id)] = members
		}
		return index, nil
	}

	buildLookup := func(tags map[string]uint32, index map[uint32][]uint32) map[uint32]netifyCategoryMatch {
		tagByID := make(map[uint32]string, len(tags))
		tagNames := make([]string, 0, len(tags))
		for tag := range tags {
			tagNames = append(tagNames, tag)
		}
		sort.Strings(tagNames)
		for _, tag := range tagNames {
			id := tags[tag]
			if _, exists := tagByID[id]; !exists {
				tagByID[id] = tag
			}
		}
		lookup := make(map[uint32]netifyCategoryMatch)
		categoryIDs := make([]uint32, 0, len(index))
		for id := range index {
			categoryIDs = append(categoryIDs, id)
		}
		sort.Slice(categoryIDs, func(i, j int) bool { return categoryIDs[i] < categoryIDs[j] })
		for _, categoryID := range categoryIDs {
			if categoryID == 0 {
				continue
			}
			category := netifyCategoryMatch{ID: categoryID, Tag: tagByID[categoryID]}
			for _, memberID := range index[categoryID] {
				if _, exists := lookup[memberID]; !exists {
					lookup[memberID] = category
				}
			}
		}
		return lookup
	}

	if _, hasApplicationTags := document["application_tag_index"]; !hasApplicationTags {
		return loadLegacyNetifyCategoryIndex(path, document, lists, buildLookup)
	}
	if _, hasProtocolTags := document["protocol_tag_index"]; !hasProtocolTags {
		return loadLegacyNetifyCategoryIndex(path, document, lists, buildLookup)
	}
	applicationTags, err := parseTagIndex("application_tag_index")
	if err != nil {
		return err
	}
	protocolTags, err := parseTagIndex("protocol_tag_index")
	if err != nil {
		return err
	}
	applicationIndex, err := parseCategoryIndex("application_index")
	if err != nil {
		return err
	}
	protocolIndex, err := parseCategoryIndex("protocol_index")
	if err != nil {
		return err
	}
	lists.applicationByID = buildLookup(applicationTags, applicationIndex)
	lists.protocolByID = buildLookup(protocolTags, protocolIndex)
	return nil
}

func loadLegacyNetifyCategoryIndex(
	path string,
	document map[string]json.RawMessage,
	lists *netifyCategoryLists,
	buildLookup func(map[string]uint32, map[uint32][]uint32) map[uint32]netifyCategoryMatch,
) error {
	for _, categoryType := range []struct {
		indexKey string
		lookup   *map[uint32]netifyCategoryMatch
	}{
		{indexKey: "application_index", lookup: &lists.applicationByID},
		{indexKey: "protocol_index", lookup: &lists.protocolByID},
	} {
		raw, ok := document[categoryType.indexKey]
		if !ok {
			return fmt.Errorf("parse legacy Netify category index %q: missing %s", path, categoryType.indexKey)
		}
		var byTag map[string]json.RawMessage
		if err := json.Unmarshal(raw, &byTag); err != nil || byTag == nil {
			if err == nil {
				err = fmt.Errorf("expected an object")
			}
			return fmt.Errorf("parse legacy Netify category index %q field %s: %w", path, categoryType.indexKey, err)
		}
		tags := make(map[string]uint32, len(byTag))
		index := make(map[uint32][]uint32, len(byTag))
		tagNames := make([]string, 0, len(byTag))
		for tag := range byTag {
			tagNames = append(tagNames, tag)
		}
		sort.Strings(tagNames)
		nextID := uint32(1)
		for _, tag := range tagNames {
			var members []uint32
			if err := json.Unmarshal(byTag[tag], &members); err != nil || members == nil {
				if err == nil {
					err = fmt.Errorf("expected an array of IDs")
				}
				return fmt.Errorf("parse legacy Netify category index %q field %s tag %q: %w", path, categoryType.indexKey, tag, err)
			}
			tags[tag] = nextID
			index[nextID] = members
			nextID++
		}
		*categoryType.lookup = buildLookup(tags, index)
	}
	return nil
}

// stripNetifyJSONComments removes // and /* */ comments while preserving
// quoted strings and line breaks. Netify Agent v5.2 explicitly added comments
// to JSON configuration files; the JSON decoder still receives ordinary JSON.
func stripNetifyJSONComments(input []byte) ([]byte, error) {
	output := make([]byte, len(input))
	copy(output, input)
	inString, escaped := false, false
	lineComment, blockComment := false, false
	for i := 0; i < len(input); i++ {
		c := input[i]
		if lineComment {
			if c == '\n' || c == '\r' {
				lineComment = false
			} else {
				output[i] = ' '
			}
			continue
		}
		if blockComment {
			if c == '*' && i+1 < len(input) && input[i+1] == '/' {
				output[i], output[i+1] = ' ', ' '
				i++
				blockComment = false
				continue
			}
			if c != '\n' && c != '\r' {
				output[i] = ' '
			}
			continue
		}
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c == '/' && i+1 < len(input) {
			switch input[i+1] {
			case '/':
				output[i], output[i+1] = ' ', ' '
				i++
				lineComment = true
			case '*':
				output[i], output[i+1] = ' ', ' '
				i++
				blockComment = true
			}
		}
	}
	if blockComment {
		return nil, fmt.Errorf("unterminated block comment")
	}
	return output, nil
}

type netifyCustomCategoryJSON struct {
	ID          uint32 `json:"id"`
	Tag         string `json:"tag"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

func loadNetifyCustomCategoriesFile(path string, lists *netifyCategoryLists) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read Netify custom categories %q: %w", path, err)
	}
	data, err = stripNetifyJSONComments(data)
	if err != nil {
		return fmt.Errorf("parse comments in Netify custom categories %q: %w", path, err)
	}
	var categories []netifyCustomCategoryJSON
	if err := json.Unmarshal(data, &categories); err != nil {
		return fmt.Errorf("parse Netify custom categories %q: %w", path, err)
	}
	seenTags := make(map[string]struct{}, len(categories))
	seenIDs := make(map[uint32]struct{}, len(categories))
	for i, category := range categories {
		category.Tag = strings.TrimSpace(category.Tag)
		category.Label = strings.TrimSpace(category.Label)
		category.Description = strings.TrimSpace(category.Description)
		if category.ID < 10001 {
			return fmt.Errorf("%s: category %d has ID %d; custom IDs must be >= 10001", path, i, category.ID)
		}
		if !netifyCategoryTagRE.MatchString(category.Tag) || category.Tag != strings.ToLower(category.Tag) {
			return fmt.Errorf("%s: category %d has invalid lowercase tag %q", path, i, category.Tag)
		}
		if category.Label == "" || category.Description == "" {
			return fmt.Errorf("%s: category %q requires label and description", path, category.Tag)
		}
		if _, ok := seenTags[category.Tag]; ok {
			return fmt.Errorf("%s: duplicate custom category tag %q", path, category.Tag)
		}
		if _, ok := seenIDs[category.ID]; ok {
			return fmt.Errorf("%s: duplicate custom category ID %d", path, category.ID)
		}
		if _, ok := lists.definitions[category.Tag]; ok {
			return fmt.Errorf("%s: custom category tag %q conflicts with a built-in category", path, category.Tag)
		}
		if _, ok := lists.byID[category.ID]; ok {
			return fmt.Errorf("%s: custom category ID %d conflicts with an existing category", path, category.ID)
		}
		definition := netifyCategoryDefinition{
			ID: category.ID, Tag: category.Tag, Label: category.Label, Description: category.Description,
		}
		lists.definitions[definition.Tag] = definition
		lists.byID[definition.ID] = definition
		seenTags[definition.Tag] = struct{}{}
		seenIDs[definition.ID] = struct{}{}
	}
	return nil
}

type netifyCategoryFile struct {
	name     string
	tag      string
	priority uint64
}

// loadNetifyCategoryListsDir loads the v5 categories.d format. It preserves
// the documented numeric priority and source line order, supports dom:/rxp:/
// net: records, and rejects malformed rule payloads rather than publishing a
// partially loaded generation.
func loadNetifyCategoryListsDir(dir, customCategoriesFile string) (*netifyCategoryLists, error) {
	return loadNetifyCategoryLists(dir, customCategoriesFile, "")
}

func loadNetifyCategoryLists(dir, customCategoriesFile, categoryIndexFile string) (*netifyCategoryLists, error) {
	next := newNetifyCategoryLists()
	if err := loadNetifyCustomCategoriesFile(customCategoriesFile, next); err != nil {
		return nil, err
	}
	if err := loadNetifyCategoryIndexFile(categoryIndexFile, next); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read Netify categories directory %q: %w", dir, err)
	}
	files := make([]netifyCategoryFile, 0, len(entries))
	for _, entry := range entries {
		match := netifyCategoryFileRE.FindStringSubmatch(entry.Name())
		if match == nil || entry.IsDir() {
			continue
		}
		priority, parseErr := strconv.ParseUint(match[1], 10, 64)
		if parseErr != nil {
			continue
		}
		files = append(files, netifyCategoryFile{name: entry.Name(), tag: match[2], priority: priority})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].priority != files[j].priority {
			return files[i].priority < files[j].priority
		}
		return files[i].name < files[j].name
	})
	for _, file := range files {
		category, ok := next.definitions[file.tag]
		if !ok {
			return nil, fmt.Errorf("Netify category list %q references unknown application category %q", file.name, file.tag)
		}
		path := filepath.Join(dir, file.name)
		info, statErr := os.Stat(path)
		if statErr != nil {
			return nil, fmt.Errorf("stat Netify category list %q: %w", path, statErr)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := parseNetifyCategoryListFile(path, category, next); err != nil {
			return nil, err
		}
	}
	return next, nil
}

func parseNetifyCategoryListFile(path string, category netifyCategoryDefinition, lists *netifyCategoryLists) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open Netify category list %q: %w", path, err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, value, ok := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		if !ok || value == "" {
			return fmt.Errorf("%s:%d: expected dom:, rxp:, or net: entry", path, lineNo)
		}
		rule := netifyCategoryRule{category: category}
		switch kind {
		case "dom":
			domain := normalizeNetifyCategoryDomain(value)
			if domain == "" || strings.ContainsAny(domain, " /\\") {
				return fmt.Errorf("%s:%d: invalid category domain %q", path, lineNo, value)
			}
			rule.kind, rule.domain = netifyCategoryDomain, domain
		case "rxp":
			re, compileErr := regexp.CompilePOSIX(value)
			if compileErr != nil {
				return fmt.Errorf("%s:%d: invalid POSIX extended regular expression %q: %w", path, lineNo, value, compileErr)
			}
			rule.kind, rule.expression = netifyCategoryRegex, re
		case "net":
			prefix, parseErr := parseSoftIPPrefix(value)
			if parseErr != nil {
				return fmt.Errorf("%s:%d: invalid network %q: %w", path, lineNo, value, parseErr)
			}
			rule.kind, rule.prefix = netifyCategoryNetwork, prefix
		default:
			return fmt.Errorf("%s:%d: unsupported category rule type %q", path, lineNo, kind)
		}
		lists.rules = append(lists.rules, rule)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read Netify category list %q: %w", path, err)
	}
	return nil
}

func normalizeNetifyCategoryDomain(domain string) string {
	domain = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(domain), "."))
	return strings.TrimPrefix(domain, ".")
}

func (lists *netifyCategoryLists) MatchDomain(host string) netifyCategoryMatch {
	if lists == nil {
		return netifyCategoryMatch{}
	}
	host = normalizeNetifyCategoryDomain(host)
	if host == "" {
		return netifyCategoryMatch{}
	}
	for _, rule := range lists.rules {
		matched := false
		switch rule.kind {
		case netifyCategoryDomain:
			matched = host == rule.domain || strings.HasSuffix(host, "."+rule.domain)
		case netifyCategoryRegex:
			matched = rule.expression != nil && rule.expression.MatchString(host)
		}
		if matched {
			return netifyCategoryMatch{ID: rule.category.ID, Tag: rule.category.Tag}
		}
	}
	return netifyCategoryMatch{}
}

func (lists *netifyCategoryLists) MatchApplication(id uint32) netifyCategoryMatch {
	if lists == nil {
		return netifyCategoryMatch{}
	}
	return lists.applicationByID[id]
}

func (lists *netifyCategoryLists) MatchProtocol(id uint32) netifyCategoryMatch {
	if lists == nil {
		return netifyCategoryMatch{}
	}
	return lists.protocolByID[id]
}

func (a *Aggregator) flowCategoryMetadata(app, host string, protocolID uint16) flowCategoryMetadata {
	if a == nil {
		return flowCategoryMetadata{}
	}
	var metadata flowCategoryMetadata
	if categories := a.netifyCategoryListsSnapshot(); categories != nil {
		metadata.Application = categories.MatchApplication(netifySoftApplicationID(a.netifyAppSignatures, app)).ID
		metadata.Protocol = categories.MatchProtocol(uint32(protocolID)).ID
		metadata.Domain = categories.MatchDomain(host).ID
	}
	// Protocols introduced in newer Netify catalogs may not yet be present in
	// an older on-disk category index. Keep the published application/protocol
	// categories attached to the event rather than silently dropping them.
	if info, ok := netifyProtocolForApp(app); ok && metadata.Application == 0 {
		metadata.Application = info.ApplicationCategoryID
	}
	if info, ok := netifyApplicationMetadataForLabel(app); ok && metadata.Application == 0 {
		metadata.Application = info.ApplicationCategoryID
	}
	if metadata.Protocol == 0 && protocolID != 0 {
		if info, ok := netifyProtocolInfoByID(protocolID); ok {
			metadata.Protocol = info.ProtocolCategoryID
		}
	}
	return metadata
}

func (lists *netifyCategoryLists) MatchNetwork(address netip.Addr) netifyCategoryMatch {
	if lists == nil || !address.IsValid() {
		return netifyCategoryMatch{}
	}
	for _, rule := range lists.rules {
		if rule.kind == netifyCategoryNetwork && softPrefixContains(rule.prefix, address) {
			return netifyCategoryMatch{ID: rule.category.ID, Tag: rule.category.Tag}
		}
	}
	return netifyCategoryMatch{}
}

// ReloadNetifyCategoryLists atomically replaces custom category definitions
// and the ordered categories.d matcher. It retains the previous generation
// if either input file set is invalid.
func (a *Aggregator) ReloadNetifyCategoryLists(categoriesDir, customCategoriesFile string) error {
	if a == nil {
		return fmt.Errorf("aggregator is nil")
	}
	next, err := loadNetifyCategoryListsDir(categoriesDir, customCategoriesFile)
	if err != nil {
		return err
	}
	a.netifyCategoriesMu.Lock()
	a.netifyCategories = next
	a.netifyCategoriesMu.Unlock()
	return nil
}

func (a *Aggregator) netifyCategoryListsSnapshot() *netifyCategoryLists {
	if a == nil {
		return nil
	}
	a.netifyCategoriesMu.RLock()
	lists := a.netifyCategories
	a.netifyCategoriesMu.RUnlock()
	return lists
}

func (a *Aggregator) netifyConfigurationSnapshot() (*netifyAddressGroups, *netifyCategoryLists) {
	if a == nil {
		return nil, nil
	}
	a.netifyConfigurationMu.RLock()
	groups := a.netifyAddressGroupsSnapshot()
	categories := a.netifyCategoryListsSnapshot()
	a.netifyConfigurationMu.RUnlock()
	return groups, categories
}

func netifyConfigurationFingerprint(addressGroupsDir, categoriesDir, customCategoriesFile, categoryIndexFile string) (string, error) {
	var fingerprint strings.Builder
	appendFile := func(label, path string, info os.FileInfo) error {
		fmt.Fprintf(&fingerprint, "%s:%d:%d:%d", label, info.Size(), info.ModTime().UnixNano(), info.Mode())
		if info.Mode().IsRegular() {
			contents, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read Netify configuration file %q: %w", path, err)
			}
			fmt.Fprintf(&fingerprint, ":%x", sha256.Sum256(contents))
		}
		fingerprint.WriteByte('\n')
		return nil
	}
	appendDirectory := func(path string, pattern *regexp.Regexp) error {
		fmt.Fprintf(&fingerprint, "dir:%s\n", path)
		entries, err := os.ReadDir(path)
		if err != nil {
			if os.IsNotExist(err) {
				fingerprint.WriteString("missing\n")
				return nil
			}
			return fmt.Errorf("read Netify configuration directory %q: %w", path, err)
		}
		for _, entry := range entries {
			if pattern != nil && pattern.FindStringSubmatch(entry.Name()) == nil {
				continue
			}
			info, err := os.Stat(filepath.Join(path, entry.Name()))
			if err != nil {
				return fmt.Errorf("stat Netify configuration file %q: %w", filepath.Join(path, entry.Name()), err)
			}
			if err := appendFile(entry.Name(), filepath.Join(path, entry.Name()), info); err != nil {
				return err
			}
		}
		return nil
	}
	if err := appendDirectory(addressGroupsDir, netifyAddressGroupFileRE); err != nil {
		return "", err
	}
	if err := appendDirectory(categoriesDir, netifyCategoryFileRE); err != nil {
		return "", err
	}
	fmt.Fprintf(&fingerprint, "custom:%s:", customCategoriesFile)
	if customCategoriesFile == "" {
		fingerprint.WriteString("unset\n")
	} else if info, err := os.Stat(customCategoriesFile); err == nil {
		if err := appendFile("custom", customCategoriesFile, info); err != nil {
			return "", err
		}
	} else if os.IsNotExist(err) {
		fingerprint.WriteString("missing\n")
	} else {
		return "", fmt.Errorf("stat Netify custom categories %q: %w", customCategoriesFile, err)
	}
	fmt.Fprintf(&fingerprint, "category-index:%s:", categoryIndexFile)
	if categoryIndexFile == "" {
		fingerprint.WriteString("unset\n")
	} else if info, err := os.Stat(categoryIndexFile); err == nil {
		if err := appendFile("category-index", categoryIndexFile, info); err != nil {
			return "", err
		}
	} else if os.IsNotExist(err) {
		fingerprint.WriteString("missing\n")
	} else {
		return "", fmt.Errorf("stat Netify category index %q: %w", categoryIndexFile, err)
	}
	return fingerprint.String(), nil
}

// ReloadNetifyConfiguration builds the persistent v5 configuration tables
// before publishing them. A parse/load failure leaves every prior table active.
// Both tables are published under a shared configuration lock so flow
// expressions observe one complete generation.
func (a *Aggregator) ReloadNetifyConfiguration() error {
	if a == nil {
		return fmt.Errorf("aggregator is nil")
	}
	groups, err := loadNetifyAddressGroupsDir(a.cfg.NetifyAddressGroupsDir)
	if err != nil {
		a.setNetifyConfigLoadError(err)
		return err
	}
	categories, err := loadNetifyCategoryLists(a.cfg.NetifyCategoriesDir, a.cfg.NetifyCustomCategoriesFile, a.cfg.NetifyCategoryIndexFile)
	if err != nil {
		a.setNetifyConfigLoadError(err)
		return err
	}
	a.netifyConfigurationMu.Lock()
	defer a.netifyConfigurationMu.Unlock()
	a.netifyAddressGroupsMu.Lock()
	a.netifyAddressGroupsStateful = groups
	a.netifyAddressGroups = mergeNetifyAddressGroups(a.netifyAddressGroupsStateful, a.netifyAddressGroupsStateless)
	a.netifyAddressGroupsMu.Unlock()
	a.netifyCategoriesMu.Lock()
	a.netifyCategories = categories
	a.netifyCategoriesMu.Unlock()
	a.setNetifyConfigLoadError(nil)
	return nil
}

// ReloadNetifyConfigurationIfChanged checks the source files and reloads both
// tables when their directory entries or file metadata change.
func (a *Aggregator) ReloadNetifyConfigurationIfChanged() error {
	if a == nil {
		return fmt.Errorf("aggregator is nil")
	}
	fingerprint, err := netifyConfigurationFingerprint(
		a.cfg.NetifyAddressGroupsDir, a.cfg.NetifyCategoriesDir, a.cfg.NetifyCustomCategoriesFile, a.cfg.NetifyCategoryIndexFile,
	)
	if err != nil {
		a.setNetifyConfigLoadError(err)
		return err
	}
	a.netifyConfigFingerprintMu.Lock()
	if fingerprint == a.netifyConfigFingerprint {
		a.netifyConfigFingerprintMu.Unlock()
		return nil
	}
	a.netifyConfigFingerprint = fingerprint
	a.netifyConfigFingerprintMu.Unlock()
	return a.ReloadNetifyConfiguration()
}

func (a *Aggregator) setNetifyConfigLoadError(err error) {
	if a == nil {
		return
	}
	a.netifyConfigErrMu.Lock()
	a.netifyConfigErr = err
	a.netifyConfigErrMu.Unlock()
}

// NetifyConfigurationError returns the most recent error from the startup or
// explicit reload of Netify's persistent Address Groups / Category Lists.
func (a *Aggregator) NetifyConfigurationError() error {
	if a == nil {
		return fmt.Errorf("aggregator is nil")
	}
	a.netifyConfigErrMu.RLock()
	err := a.netifyConfigErr
	a.netifyConfigErrMu.RUnlock()
	return err
}
