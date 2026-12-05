package traffic

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	netifyUnknownApplicationID uint32 = 0
	netifyAppSignatureMaxLine         = 4 << 20
)

var errNetifyAppSignaturesEmpty = errors.New("Netify application signature file contains no application definitions")

// resolveNetifyAppsSignaturePath prefers the configured file, but also finds
// the Netify Agent community database at its documented installation path.
// Older Traffic Chart packages used /etc/trafficchart/netify-apps.conf; keep
// that path as a migration fallback rather than silently disabling signatures.
func resolveNetifyAppsSignaturePath(configured string) string {
	return firstRegularNetifyAppsFile(configured, []string{
		"/etc/netifyd/netify-apps.dat",
		"/etc/netifyd/netify-apps.conf",
		"/etc/trafficchart/netify-apps.conf",
	})
}

func firstRegularNetifyAppsFile(configured string, fallbacks []string) string {
	candidates := make([]string, 0, len(fallbacks)+1)
	if strings.TrimSpace(configured) != "" {
		candidates = append(candidates, strings.TrimSpace(configured))
	}
	candidates = append(candidates, fallbacks...)
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() {
			return candidate
		}
	}
	return strings.TrimSpace(configured)
}

// netifyApplicationSignatureStats mirrors the five counters exposed by
// ndApplications::Encode() in Netify Agent 4.5.13.
type netifyApplicationSignatureStats struct {
	Apps           int
	Domains        int
	Networks       int
	SoftDissectors int
	Transforms     int
}

type netifyDomainTransform struct {
	pattern     string
	re          *regexp.Regexp
	replacement string
}

type netifySoftDissector struct {
	ApplicationID int32
	ProtocolID    int32
	Expression    string
}

// netifyApplicationSignatures is the Go representation of Netify Agent's
// ndApplications database. It consumes the same line-oriented signature
// records (app/dom/net/xfm/nsd), including external application/domain/network
// records. No signature corpus is redistributed here. When Netify Agent is
// installed, the default path is its documented Community dataset at
// /etc/netifyd/netify-apps.dat; the Agent also supports separately licensed
// commercial updates. A user-provided compatible file remains supported.
type netifyApplicationSignatures struct {
	appsByID   map[uint32]string
	appsByTag  map[string]uint32
	domains    map[string]uint32
	tlds       map[string]struct{}
	networks   map[netip.Prefix]uint32
	transforms []netifyDomainTransform
	soft       []netifySoftDissector
}

func newNetifyApplicationSignatures() *netifyApplicationSignatures {
	return &netifyApplicationSignatures{
		appsByID:  make(map[uint32]string),
		appsByTag: make(map[string]uint32),
		domains:   make(map[string]uint32),
		tlds:      make(map[string]struct{}),
		networks:  make(map[netip.Prefix]uint32),
	}
}

// parseNetifyApplicationSignatures ports the input format and core loading
// semantics from Netify Agent 4.5.13 src/nd-apps.cpp. Unknown record types and
// malformed records are ignored as in the reference loader. A file is usable
// only when it defines at least one application tag.
func parseNetifyApplicationSignatures(src io.Reader) (*netifyApplicationSignatures, netifyApplicationSignatureStats, error) {
	db := newNetifyApplicationSignatures()
	var stats netifyApplicationSignatureStats
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 64*1024), netifyAppSignatureMaxLine)
	for scanner.Scan() {
		line := strings.TrimLeft(scanner.Text(), " \t\r\n\v\f")
		if line == "" || line[0] == '#' {
			continue
		}
		typeEnd := strings.IndexByte(line, ':')
		if typeEnd < 0 {
			continue
		}
		recordType := line[:typeEnd]
		line = line[typeEnd+1:]
		switch recordType {
		case "app", "dom", "net":
			separator := strings.IndexByte(line, ':')
			if separator < 0 {
				continue
			}
			id, ok := parseNetifyAppID(line[:separator])
			if !ok || id == netifyUnknownApplicationID {
				// Application ID zero is Netify's unknown sentinel, not a
				// usable catalog entry. Do not let app/dom/net records turn it
				// into a visible application label.
				continue
			}
			value := line[separator+1:]
			switch recordType {
			case "app":
				if _, exists := db.appsByID[id]; exists {
					continue
				}
				if _, duplicateTag := db.appsByTag[value]; duplicateTag || value == "" || isZeroAppLabel(value) {
					continue
				}
				db.appsByID[id] = value
				db.appsByTag[value] = id
				stats.Apps++
			case "dom":
				value = strings.ToLower(value)
				if _, exists := db.domains[value]; !exists {
					db.domains[value] = id
					stats.Domains++
				}
				if !strings.Contains(value, ".") {
					db.tlds[value] = struct{}{}
				}
			case "net":
				if db.addNetwork(id, value) {
					stats.Networks++
				}
			}
		case "xfm":
			separator := strings.IndexByte(line, ':')
			if separator < 0 {
				continue
			}
			if db.addTransform(line[:separator], line[separator+1:]) {
				stats.Transforms++
			}
		case "nsd":
			last := strings.LastIndexByte(line, ':')
			if last < 0 {
				continue
			}
			encoded := line[last+1:]
			prefix := line[:last]
			middle := strings.LastIndexByte(prefix, ':')
			if middle < 0 {
				continue
			}
			aid, errA := strconv.ParseInt(strings.TrimSpace(prefix[:middle]), 0, 32)
			pid, errP := strconv.ParseInt(strings.TrimSpace(prefix[middle+1:]), 0, 32)
			if errA != nil || errP != nil || (aid < 0 && pid < 0) {
				continue
			}
			expression, ok := decodeNetifySoftDissectorExpression(encoded)
			if !ok {
				continue
			}
			db.soft = append(db.soft, netifySoftDissector{
				ApplicationID: int32(aid), ProtocolID: int32(pid), Expression: expression,
			})
			stats.SoftDissectors++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, netifyApplicationSignatureStats{}, fmt.Errorf("read Netify application signatures: %w", err)
	}
	if stats.Apps == 0 {
		return nil, stats, errNetifyAppSignaturesEmpty
	}
	return db, stats, nil
}

func parseNetifyAppID(raw string) (uint32, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	id, err := strconv.ParseUint(raw, 0, 32)
	return uint32(id), err == nil
}

func decodeNetifySoftDissectorExpression(encoded string) (string, bool) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func (db *netifyApplicationSignatures) addNetwork(id uint32, raw string) bool {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		addr, addrErr := netip.ParseAddr(strings.TrimSpace(raw))
		if addrErr != nil {
			return false
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	prefix = prefix.Masked()
	db.networks[prefix] = id
	return true
}

func (db *netifyApplicationSignatures) addTransform(pattern, replacement string) bool {
	if pattern == "" {
		return false
	}
	for _, current := range db.transforms {
		if current.pattern == pattern {
			return false
		}
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return false
	}
	// std::regex_replace uses $& for the whole match; Go's regexp package
	// spells the same expansion $0. Keep the common numbered capture syntax.
	replacement = strings.ReplaceAll(replacement, "$&", "$0")
	db.transforms = append(db.transforms, netifyDomainTransform{
		pattern: pattern, re: re, replacement: replacement,
	})
	return true
}

func (db *netifyApplicationSignatures) LookupID(id uint32) (string, bool) {
	if db == nil {
		return "", false
	}
	tag, ok := db.appsByID[id]
	return tag, ok
}

func (db *netifyApplicationSignatures) LookupTag(tag string) (uint32, bool) {
	if db == nil {
		return netifyUnknownApplicationID, false
	}
	id, ok := db.appsByTag[tag]
	return id, ok
}

// FindDomain follows ndApplications::Find(domain): apply each configured
// domain transform, then try the full hostname and successive suffixes. A
// bare final label is considered only when it was explicitly registered as a
// top-level domain record.
func (db *netifyApplicationSignatures) FindDomain(raw string) (uint32, bool) {
	if db == nil || raw == "" {
		return netifyUnknownApplicationID, false
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if domain == "" {
		return netifyUnknownApplicationID, false
	}
	candidates := make([]string, 0, len(db.transforms)+1)
	for _, transform := range db.transforms {
		result := transform.re.ReplaceAllString(domain, transform.replacement)
		if result != "" {
			candidates = append(candidates, strings.ToLower(result))
		}
	}
	// Netify Agent's ndApplications::Find falls back to the original hostname
	// whenever no transform yielded a non-empty candidate, including when
	// transforms are configured but none matches or all replacements are empty.
	if len(candidates) == 0 {
		candidates = append(candidates, domain)
	}
	for _, candidate := range candidates {
		for current := candidate; current != ""; {
			dot := strings.IndexByte(current, '.')
			if dot < 0 {
				if _, tld := db.tlds[current]; !tld {
					break
				}
			}
			if id, ok := db.domains[current]; ok {
				return id, true
			}
			if dot < 0 {
				break
			}
			current = current[dot+1:]
		}
	}
	return netifyUnknownApplicationID, false
}

// FindIP uses longest-prefix matching for both IPv4 and IPv6, matching the
// radix-tree lookup used by Netify Agent's ndApplications::Find(ndAddr).
func (db *netifyApplicationSignatures) FindIP(addr netip.Addr) (uint32, bool) {
	if db == nil || !addr.IsValid() {
		return netifyUnknownApplicationID, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	// Check the most-specific prefix first. This is equivalent to the
	// longest_match() query against Netify Agent's IPv4/IPv6 radix trees and
	// avoids a linear scan over the full network signature table.
	for bits := addr.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(addr, bits).Masked()
		if id, ok := db.networks[prefix]; ok {
			return id, true
		}
	}
	return netifyUnknownApplicationID, false
}

// netifyApplicationSignatureStore reloads a complete signature generation
// after the configured file changes. An unreadable or partial replacement
// never destroys the last successfully parsed generation.
type netifyApplicationSignatureStore struct {
	mu          sync.RWMutex
	path        string
	fileInfo    os.FileInfo
	size        int64
	modTime     time.Time
	contentHash [32]byte
	nextCheck   time.Time
	generation  uint64
	db          *netifyApplicationSignatures
	lastError   string
}

func (store *netifyApplicationSignatureStore) refresh(path string, now time.Time) {
	if store == nil || strings.TrimSpace(path) == "" {
		return
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.path != path {
		if store.path != "" {
			store.path = path
			store.fileInfo = nil
			store.size = 0
			store.modTime = time.Time{}
			store.contentHash = [32]byte{}
			store.db = nil
			store.generation++
			store.lastError = ""
		}
		store.path = path
		store.nextCheck = time.Time{}
	}
	if now.Before(store.nextCheck) {
		return
	}
	store.nextCheck = now.Add(3 * time.Second)
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		if err != nil {
			store.lastError = err.Error()
		} else {
			store.lastError = "signature path is not a regular file"
		}
		return
	}
	file, err := os.Open(path)
	if err != nil {
		store.lastError = err.Error()
		return
	}
	contents, readErr := io.ReadAll(file)
	closeErr := file.Close()
	if readErr != nil {
		store.lastError = readErr.Error()
		return
	}
	if closeErr != nil {
		store.lastError = closeErr.Error()
		return
	}
	contentHash := sha256.Sum256(contents)
	if store.db != nil && store.fileInfo != nil && os.SameFile(info, store.fileInfo) &&
		info.Size() == store.size && info.ModTime().Equal(store.modTime) && contentHash == store.contentHash {
		return
	}
	db, _, parseErr := parseNetifyApplicationSignatures(bytes.NewReader(contents))
	if parseErr != nil {
		store.lastError = parseErr.Error()
		return
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		store.lastError = "signature file changed during reload"
		return
	}
	store.db = db
	store.fileInfo = after
	store.size = after.Size()
	store.modTime = after.ModTime()
	store.contentHash = contentHash
	store.generation++
	store.lastError = ""
}

func (store *netifyApplicationSignatureStore) findDomain(host string) (string, bool) {
	if store == nil {
		return "", false
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.db == nil {
		return "", false
	}
	id, ok := store.db.FindDomain(host)
	if !ok {
		return "", false
	}
	tag, ok := store.db.LookupID(id)
	if !ok {
		return "", false
	}
	return cleanAppLabel(tag), true
}

func (store *netifyApplicationSignatureStore) findIP(addr netip.Addr) (string, bool) {
	if store == nil {
		return "", false
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.db == nil {
		return "", false
	}
	id, ok := store.db.FindIP(addr)
	if !ok {
		return "", false
	}
	tag, ok := store.db.LookupID(id)
	if !ok {
		return "", false
	}
	return cleanAppLabel(tag), true
}

func (store *netifyApplicationSignatureStore) generationID() uint64 {
	if store == nil {
		return 0
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	return store.generation
}
