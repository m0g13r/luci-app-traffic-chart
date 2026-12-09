package traffic

import (
	"os"
	"sort"
	"strings"
	"time"
)

type nativeAppKeyword struct {
	term string
	app  string
}

// nativeAppRules is the Go-native application-name resolver. It consumes the
// same compiled V2Fly domain TSV as trafficchart-dns, but can classify a TLS
// SNI hostname even when the client DNS request was not observed (or DNS name
// recording is disabled). Netify DPI remains a higher-priority source.
//
// The domain table can contain well over 100k rows. Exact and suffix rules are
// indexed as maps, keyword rows are sorted once, and per-host results are
// cached with a hard bound so classification remains cheap on busy routers.
type nativeAppRules struct {
	path       string
	exact      map[string]string
	suffix     map[string]string
	keywords   []nativeAppKeyword
	hostCache  map[string]string
	cacheMiss  map[string]bool
	loaded     bool
	modTime    time.Time
	size       int64
	fileInfo   os.FileInfo
	nextCheck  time.Time
	generation uint64
}

func (r *nativeAppRules) refresh(path string, now time.Time) {
	if r == nil || path == "" || now.Before(r.nextCheck) {
		return
	}
	r.path = path
	r.nextCheck = now.Add(3 * time.Second)
	info, err := os.Stat(path)
	if err != nil {
		return // retain the last complete rule generation during transient absence
	}
	if r.loaded && r.fileInfo != nil && os.SameFile(info, r.fileInfo) &&
		info.Size() == r.size && info.ModTime().Equal(r.modTime) {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	exact := make(map[string]string)
	suffix := make(map[string]string)
	keywords := make([]nativeAppKeyword, 0, 256)
	readErr := forEachAWKLine(f, func(record string) {
		line := strings.TrimSpace(record)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 || fields[0] == "" {
			return
		}
		key := strings.ToLower(strings.TrimSpace(fields[0]))
		if key == "" {
			return
		}
		app := strings.TrimSpace(fields[1])
		switch {
		case strings.HasPrefix(key, "="):
			// dnsObserver keeps the last matching exact row.
			exact[strings.TrimPrefix(key, "=")] = app
		case strings.HasPrefix(key, "~"):
			if term := strings.TrimPrefix(key, "~"); term != "" {
				keywords = append(keywords, nativeAppKeyword{term: term, app: app})
			}
		case strings.HasPrefix(key, "r:"):
			// Regexp rows carry V2Fly warning groups, not application names.
		default:
			// dnsObserver keeps the first row when suffix keys have equal length.
			if _, exists := suffix[key]; !exists {
				suffix[key] = app
			}
		}
	})
	closeErr := f.Close()
	if readErr != nil || closeErr != nil {
		return // publish only a complete file, matching DNS rule reload semantics
	}
	// Verify the path still names the file we opened. The updater publishes by
	// atomic rename; don't attach old descriptor data to replacement metadata.
	after, statErr := os.Stat(path)
	if statErr != nil || !os.SameFile(info, after) {
		return
	}
	// The domain compiler emits deterministic data. Longest keyword wins;
	// lexical order breaks equal-length ties, as in classifyDomainApp().
	sort.SliceStable(keywords, func(i, j int) bool {
		if len(keywords[i].term) != len(keywords[j].term) {
			return len(keywords[i].term) > len(keywords[j].term)
		}
		return keywords[i].term < keywords[j].term
	})
	r.exact = exact
	r.suffix = suffix
	r.keywords = keywords
	r.hostCache = make(map[string]string, 256)
	r.cacheMiss = make(map[string]bool, 64)
	r.loaded = true
	r.fileInfo = after
	r.modTime = after.ModTime()
	r.size = after.Size()
	r.generation++
}

func (r *nativeAppRules) remember(host, app string) {
	const maxCachedHosts = 8192
	if len(r.hostCache)+len(r.cacheMiss) >= maxCachedHosts {
		r.hostCache = make(map[string]string, 256)
		r.cacheMiss = make(map[string]bool, 64)
	}
	if app == "" {
		r.cacheMiss[host] = true
		return
	}
	r.hostCache[host] = app
}

func (r *nativeAppRules) classify(host string) string {
	if r == nil || !r.loaded {
		return ""
	}
	host = cleanNetifyHost(host)
	if host == "" {
		return ""
	}
	if app, ok := r.hostCache[host]; ok {
		return app
	}
	if r.cacheMiss[host] {
		return ""
	}
	if app, ok := r.exact[host]; ok && app != "" {
		r.remember(host, app)
		return app
	}
	keywordApp := ""
	for _, entry := range r.keywords {
		if strings.Contains(host, entry.term) {
			keywordApp = entry.app
			break
		}
	}
	// A domain suffix overrides a keyword, and the first (longest) matching
	// suffix wins. Walking hostname labels is O(number of labels), rather than
	// scanning the full 100k+ V2Fly table for every conntrack flow.
	for candidate := host; candidate != ""; {
		if app, ok := r.suffix[candidate]; ok {
			r.remember(host, app)
			return app
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}
	r.remember(host, keywordApp)
	return keywordApp
}
