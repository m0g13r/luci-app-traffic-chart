package traffic

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	sniInvalidationFile = "sni.invalidate"
	maxSNIInvalidations = 4096
	sniCacheMaxAge      = 7 * 24 * time.Hour
)

type sniInvalidationState struct {
	Version   uint64
	AllBefore int64
	Keys      map[string]int64
}

func readSNIInvalidationState(path string) (sniInvalidationState, error) {
	state := sniInvalidationState{Keys: make(map[string]int64)}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 512*1024)
	first := true
	for s.Scan() {
		fields := strings.Split(s.Text(), "\t")
		if first {
			first = false
			if len(fields) != 2 || fields[0] != "version" {
				return state, fmt.Errorf("invalid SNI invalidation header")
			}
			v, parseErr := strconv.ParseUint(fields[1], 10, 64)
			if parseErr != nil || v == 0 {
				return state, fmt.Errorf("invalid SNI invalidation version")
			}
			state.Version = v
			continue
		}
		if len(fields) == 2 && fields[0] == "all" {
			cutoff, parseErr := strconv.ParseInt(fields[1], 10, 64)
			if parseErr != nil {
				return state, fmt.Errorf("invalid SNI global invalidation timestamp")
			}
			state.AllBefore = cutoff
			continue
		}
		if len(fields) != 5 {
			return state, fmt.Errorf("invalid SNI tuple invalidation row")
		}
		client, server := canonicalDNSIP(fields[0]), canonicalDNSIP(fields[1])
		sport, e1 := strconv.ParseUint(fields[2], 10, 16)
		dport, e2 := strconv.ParseUint(fields[3], 10, 16)
		cutoff, e3 := strconv.ParseInt(fields[4], 10, 64)
		if client == "" || server == "" || e1 != nil || e2 != nil || e3 != nil || cutoff <= 0 {
			return state, fmt.Errorf("invalid SNI tuple invalidation values")
		}
		key := sniTupleKey(client, server, uint16(sport), uint16(dport))
		if cutoff > state.Keys[key] {
			state.Keys[key] = cutoff
		}
	}
	if err := s.Err(); err != nil {
		return state, err
	}
	return state, nil
}

func (a *Aggregator) loadSNIInvalidations() {
	if a.sniInvalidationLoaded {
		return
	}
	state, err := readSNIInvalidationState(filepath.Join(a.cfg.OutputDir, sniInvalidationFile))
	if err != nil {
		// A damaged invalidation snapshot must fail closed. Ignoring it could
		// revive a hostname belonging to a destroyed/reused connection tuple.
		a.sniInvalidateAll = time.Now().UnixNano()
		a.sniInvalidations = make(map[string]int64)
		a.sniInvalidationLoaded = true
		a.sniInvalidationsDirty = true
		return
	}
	a.sniInvalidateVersion = state.Version
	a.sniInvalidateAll = state.AllBefore
	a.sniInvalidations = state.Keys
	if a.sniInvalidations == nil {
		a.sniInvalidations = make(map[string]int64)
	}
	a.sniInvalidationLoaded = true
}

func (a *Aggregator) isSNIInvalidated(key string, learnedAt int64) bool {
	cutoff := a.sniInvalidateAll
	if perKey := a.sniInvalidations[key]; perKey > cutoff {
		cutoff = perKey
	}
	return cutoff > 0 && learnedAt <= cutoff
}

func (a *Aggregator) invalidateSNITuples(keys []string, now time.Time) {
	a.loadSNIInvalidations()
	cutoff := now.UnixNano()
	if cutoff <= 0 {
		return
	}
	oldest := cutoff - int64(sniCacheMaxAge)
	for key, at := range a.sniInvalidations {
		if at < oldest {
			delete(a.sniInvalidations, key)
		}
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		if cutoff > a.sniInvalidations[key] {
			a.sniInvalidations[key] = cutoff
		}
	}
	if len(a.sniInvalidations) > maxSNIInvalidations {
		// The cache is bounded. A global cutoff is a safe fail-closed fallback:
		// it may discard cached hostnames, but cannot leak a stale name onto a
		// replacement connection.
		a.sniInvalidateAll = cutoff
		a.sniInvalidations = make(map[string]int64)
	}
	a.sniInvalidationsDirty = true
	_ = a.writeSNIInvalidations()
}

func (a *Aggregator) invalidateAllSNITuples(now time.Time) {
	a.loadSNIInvalidations()
	cutoff := now.UnixNano()
	if cutoff <= 0 {
		return
	}
	a.sniInvalidateAll = cutoff
	a.sniInvalidations = make(map[string]int64)
	a.sniInvalidationsDirty = true
	_ = a.writeSNIInvalidations()
}

func (a *Aggregator) writeSNIInvalidations() error {
	nextVersion := a.sniInvalidateVersion + 1
	if nextVersion == 0 {
		nextVersion = 1
	}
	keys := make([]string, 0, len(a.sniInvalidations))
	for key := range a.sniInvalidations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "version\t%d\n", nextVersion)
	if a.sniInvalidateAll > 0 {
		fmt.Fprintf(&b, "all\t%d\n", a.sniInvalidateAll)
	}
	for _, key := range keys {
		parts := strings.Split(key, "|")
		if len(parts) != 4 {
			continue
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%d\n", parts[0], parts[1], parts[2], parts[3], a.sniInvalidations[key])
	}
	if err := atomicWrite(filepath.Join(a.cfg.OutputDir, sniInvalidationFile), []byte(b.String()), 0600); err != nil {
		return err
	}
	a.sniInvalidateVersion = nextVersion
	a.sniInvalidationsDirty = false
	return nil
}

func sniTupleKey(client, server string, sport, dport uint16) string {
	// Identical to Sprintf("%s|%s|%d|%d", ...), built in one buffer.
	var buf [128]byte
	b := append(buf[:0], client...)
	b = append(b, '|')
	b = append(b, server...)
	b = append(b, '|')
	b = appendUint16(b, sport)
	b = append(b, '|')
	b = appendUint16(b, dport)
	return string(b)
}

func flowSNITupleKeys(f Flow) [2]string {
	if f.Protocol != "tcp" {
		return [2]string{}
	}
	var keys [2]string
	var tupleBuf [2]sniFlowTuple
	n := flowSNITuplesInto(f, &tupleBuf)
	i := 0
	for _, tuple := range tupleBuf[:n] {
		// The AWK aggregator checks and invalidates the exact SNI tuple for
		// every TCP destination port. Only the capture-side SNI learner has
		// a TLS-port allowlist. Keep invalidation aligned with the aggregator
		// reader so a valid externally published map row cannot go stale.
		if i >= len(keys) {
			continue
		}
		keys[i] = sniTupleKey(tuple.client, tuple.server, tuple.sport, tuple.dport)
		i++
	}
	return keys
}

// captureGenerationCurrent rejects publication by a reader that outlived its
// capture supervisor generation. Empty generations preserve direct helper CLI
// compatibility for manual stdin-based use and older init scripts.
func captureGenerationCurrent(outDir, expected string) bool {
	if expected == "" {
		return true
	}
	b, err := os.ReadFile(filepath.Join(outDir, "capture.generation"))
	return err == nil && strings.TrimSpace(string(b)) == expected
}

func formatCaptureMapVersion(generation string, timestamp int64, sequence uint64) string {
	if generation == "" {
		return fmt.Sprintf("%d.%d\n", timestamp, sequence)
	}
	return fmt.Sprintf("capture:%s:%d.%d\n", generation, timestamp, sequence)
}
