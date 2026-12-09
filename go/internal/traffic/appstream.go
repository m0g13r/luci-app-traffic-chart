package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	appFlushEvery = 500 * time.Millisecond
	appIdleExpiry = 30 * time.Second
	appDeadGrace  = 30 * time.Second
)

type appTupleValue struct {
	App  string
	Host string
	Kind string
}

// appMapIndexRow preserves one accepted AWK load_map() input row. The shell
// implementation observes every row (including duplicate tuple keys and rows
// whose key cannot be used as a TCP/UDP tuple) before assigning amap[key]. A
// Go map alone cannot retain that evidence or the original row count.
type appMapIndexRow struct {
	App, Host, Kind string
	Proto, Src, Dst string
	PairEligible    bool
}

type appStream struct {
	path       string
	values     map[string]appTupleValue
	valueOrder *busyboxAWKArray
	digestKeys map[string]string
	keyRefs    map[string]int
	noDigest   map[string]time.Time
	dead       map[string]time.Time
	dirty      bool
	lastFlush  time.Time
	flushEvery time.Duration
	version    string
	sequence   uint64
}

func newAppStream(path string) *appStream {
	return newAppStreamWithFlushInterval(path, appFlushEvery)
}

func newAppStreamWithFlushInterval(path string, interval time.Duration) *appStream {
	if interval < time.Second {
		interval = time.Second
	}
	now := time.Now()
	return &appStream{
		path: path, values: map[string]appTupleValue{}, valueOrder: newBusyBoxAWKArray(), digestKeys: map[string]string{},
		keyRefs: map[string]int{}, noDigest: map[string]time.Time{}, dead: map[string]time.Time{},
		lastFlush: now, flushEvery: interval,
		version: fmt.Sprintf("%d.%d", now.Unix(), os.Getpid()),
	}
}

func (s *appStream) reset() error {
	s.values = map[string]appTupleValue{}
	s.valueOrder = newBusyBoxAWKArray()
	s.digestKeys = map[string]string{}
	s.keyRefs = map[string]int{}
	s.noDigest = map[string]time.Time{}
	s.dead = map[string]time.Time{}
	s.dirty = true
	return s.flush(time.Now(), true)
}

func (s *appStream) process(raw []byte, wall time.Time) error {
	root, err := decodeOrderedJSON(raw)
	if err != nil {
		return fmt.Errorf("decode Netify JSON record: %w", err)
	}
	event := jsonString(root, "type")
	if event == "" {
		if jsonNumber(root, "ip_protocol") >= 0 && jsonString(root, "local_ip") != "" && jsonString(root, "other_ip") != "" {
			event = "flow"
		} else {
			return nil
		}
	}
	now := wall
	switch event {
	case "flow", "flow_dpi_update", "flow_dpi_complete":
		// trafficchart-apps uses lastflush when last_seen_at is absent. The
		// timestamp field belongs to agent_status and is in seconds, not the
		// millisecond unit used by last_seen_at.
		now = s.lastFlush
		if ms := jsonNumber(root, "last_seen_at"); ms >= 0 {
			now = time.UnixMilli(int64(ms))
		}
		if err := s.onFlow(root, now); err != nil {
			return err
		}
	case "flow_purge":
		now = s.lastFlush
		if ms := jsonNumber(root, "last_seen_at"); ms >= 0 {
			now = time.UnixMilli(int64(ms))
		}
		s.onPurge(root, now)
	case "agent_status":
		// The shell reader multiplies the agent_status timestamp (seconds)
		// by 1000 before comparing it with its millisecond lastflush clock.
		seconds := jsonNumber(root, "timestamp")
		now = time.UnixMilli(int64(seconds * 1000))
	default:
		return nil
	}
	if (s.dirty || len(s.dead) > 0 || len(s.noDigest) > 0) && (now.Sub(s.lastFlush) >= s.flushEvery || now.Before(s.lastFlush)) {
		return s.flush(now, false)
	}
	return nil
}

func (s *appStream) onFlow(root any, now time.Time) error {
	protoNum := jsonNumber(root, "ip_protocol")
	proto := ""
	switch int(protoNum) {
	case 6:
		proto = "tcp"
	case 17:
		proto = "udp"
	default:
		return nil
	}

	app := jsonString(root, "detected_application_name")
	kind := "a"
	if app == "" || app == "Unknown" || isZeroAppLabel(app) {
		app = strings.TrimSpace(jsonString(root, "detected_protocol_name"))
		kind = "p"
	}
	if app == "" || isZeroAppLabel(app) {
		app = "Unknown"
	}
	app = cleanAppLabel(app)

	host := cleanNetifyHost(jsonString(root, "host_server_name"))
	if host == "" {
		host = cleanNetifyHost(jsonString(root, "client_sni"))
	}
	if host == "" {
		host = cleanNetifyHost(jsonString(root, "dns_host_name"))
	}
	if host == "" {
		host = hostFromURL(jsonString(root, "url"))
	}
	if host == "" && jsonFieldExists(root, "mdns") {
		host = cleanNetifyHost(jsonString(root, "answer"))
	}
	if isDNSLabel(app, jsonString(root, "detected_protocol_name")) {
		host = ""
	}

	localIP, otherIP := jsonString(root, "local_ip"), jsonString(root, "other_ip")
	localPort, otherPort := jsonNumber(root, "local_port"), jsonNumber(root, "other_port")
	replyDstIP, replySrcIP := jsonString(root, "reply_dst_ip"), jsonString(root, "reply_src_ip")
	replyDstPort, replySrcPort := jsonNumber(root, "reply_dst_port"), jsonNumber(root, "reply_src_port")
	var key string
	if replyDstIP != "" && replySrcIP != "" && replyDstPort >= 0 && replySrcPort >= 0 {
		key = tupleKey(proto, replyDstIP, replySrcIP, int(replyDstPort), int(replySrcPort))
	} else {
		if localIP == "" || otherIP == "" || localPort < 0 || otherPort < 0 {
			return nil
		}
		key = tupleKey(proto, localIP, otherIP, int(localPort), int(otherPort))
	}
	if key == "" {
		return nil
	}

	value := appTupleValue{App: app, Host: host, Kind: kind}
	digest := flowDigest(root)
	if digest != "" {
		delete(s.noDigest, key)
		if oldKey, exists := s.digestKeys[digest]; exists {
			if oldKey != key {
				if s.keyRefs[oldKey] > 0 {
					s.keyRefs[oldKey]--
				}
				if s.keyRefs[oldKey] <= 0 {
					delete(s.keyRefs, oldKey)
					s.dead[oldKey] = now
				}
				s.keyRefs[key]++
			}
		} else {
			s.keyRefs[key]++
		}
		s.digestKeys[digest] = key
	} else if s.keyRefs[key] == 0 {
		s.noDigest[key] = now
	} else {
		delete(s.noDigest, key)
	}
	delete(s.dead, key)
	if old, ok := s.values[key]; !ok || old != value {
		if !ok {
			s.valueOrder.Insert(key)
		}
		s.values[key] = value
		s.dirty = true
	}
	return nil
}

func (s *appStream) onPurge(root any, now time.Time) {
	digest := flowDigest(root)
	key, ok := s.digestKeys[digest]
	if !ok || digest == "" {
		return
	}
	delete(s.digestKeys, digest)
	s.keyRefs[key]--
	if s.keyRefs[key] <= 0 {
		delete(s.keyRefs, key)
		s.dead[key] = now
		s.dirty = true
	}
}

func (s *appStream) flush(now time.Time, force bool) error {
	for key, at := range s.dead {
		if now.Sub(at) > appDeadGrace {
			delete(s.dead, key)
			delete(s.values, key)
			s.valueOrder.Delete(key)
			s.dirty = true
		}
	}
	for key, at := range s.noDigest {
		if now.Sub(at) > appIdleExpiry {
			delete(s.noDigest, key)
			if _, exists := s.dead[key]; !exists {
				s.dead[key] = now
			}
		}
	}
	if !s.dirty && !force {
		s.lastFlush = now
		return nil
	}
	// trafficchart-apps writes `for (k in map)` directly. Preserve the
	// BusyBox awk hash-walk order rather than imposing Go's lexical order.
	if s.valueOrder == nil {
		s.valueOrder = newBusyBoxAWKArray()
	}
	for key := range s.values {
		if !s.valueOrder.Contains(key) {
			s.valueOrder.Insert(key)
		}
	}
	for _, key := range s.valueOrder.Keys() {
		if _, exists := s.values[key]; !exists {
			s.valueOrder.Delete(key)
		}
	}
	keys := s.valueOrder.Keys()
	var b strings.Builder
	for _, key := range keys {
		v := s.values[key]
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", key, cleanAppLabel(v.App), v.Host, v.Kind)
	}
	if err := atomicWrite(s.path, []byte(b.String()), 0600); err != nil {
		s.dirty = true
		return err
	}
	s.sequence++
	ver := fmt.Sprintf("%s.%d\n", s.version, s.sequence)
	if err := atomicWrite(s.path+".ver", []byte(ver), 0600); err != nil {
		s.dirty = true
		return err
	}
	s.dirty = false
	s.lastFlush = now
	return nil
}

func tupleKey(proto, src, dst string, srcPort, dstPort int) string {
	// trafficchart-apps uses its own v6full() string transformation here. It
	// deliberately preserves IPv4-mapped IPv6 as IPv6 and does not reject
	// non-canonical colon text or strip zone suffixes. Port values are only
	// required to be non-negative by jnum(); the shell does not impose uint16
	// bounds before constructing the tuple key.
	if src == "" || dst == "" || srcPort < 0 || dstPort < 0 {
		return ""
	}
	sip := src
	if strings.ContainsRune(src, ':') {
		sip = legacyV6Full(src, true)
	}
	dip := dst
	if strings.ContainsRune(dst, ':') {
		dip = legacyV6Full(dst, true)
	}
	var buf [160]byte
	b := append(buf[:0], proto...)
	b = append(b, '|')
	b = append(b, sip...)
	b = append(b, '|')
	b = append(b, dip...)
	b = append(b, '|')
	b = strconv.AppendInt(b, int64(srcPort), 10)
	b = append(b, '|')
	b = strconv.AppendInt(b, int64(dstPort), 10)
	return string(b)
}

func flowDigest(root any) string {
	if digest, ok := jsonLookupDigestPrev(root); ok {
		return digest
	}
	return jsonString(root, "digest")
}

// jsonMember/jsonObject retain the source order of JSON object members. The
// legacy trafficchart-apps reader searches the complete JSON text and takes
// the first occurrence of a field name. Decoding into map[string]any loses
// that ordering and Go deliberately randomizes map iteration, which can make
// duplicate field names in Netify's nested flow/conntrack objects resolve to
// different tuple endpoints between runs.
type jsonMember struct {
	Key   string
	Value any
}

type jsonObject []jsonMember

func decodeOrderedJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := decodeOrderedValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, errors.New("multiple JSON values in Netify record")
		}
		return nil, err
	}
	return value, nil
}

func decodeOrderedValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, compound := tok.(json.Delim)
	if !compound {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(jsonObject, 0, 8)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, errors.New("non-string JSON object key")
			}
			value, err := decodeOrderedValue(dec)
			if err != nil {
				return nil, err
			}
			obj = append(obj, jsonMember{Key: key, Value: value})
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			if err != nil {
				return nil, err
			}
			return nil, errors.New("unterminated JSON object")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0, 4)
		for dec.More() {
			value, err := decodeOrderedValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, value)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			if err != nil {
				return nil, err
			}
			return nil, errors.New("unterminated JSON array")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func jsonLookupValue(value any, key string) (any, bool) {
	switch v := value.(type) {
	case jsonObject:
		// JSON text order is depth-first: a member's value is encountered
		// before the next sibling key. This mirrors the shell reader's first
		// textual key match, including duplicate keys at different nesting levels.
		for _, member := range v {
			if member.Key == key {
				return member.Value, true
			}
			if found, ok := jsonLookupValue(member.Value, key); ok {
				return found, true
			}
		}
	case map[string]any:
		// Compatibility path for callers that decode unrelated JSON into maps.
		if found, ok := v[key]; ok {
			return found, true
		}
		keys := make([]string, 0, len(v))
		for childKey := range v {
			keys = append(keys, childKey)
		}
		sort.Strings(keys)
		for _, childKey := range keys {
			if found, ok := jsonLookupValue(v[childKey], key); ok {
				return found, true
			}
		}
	case []any:
		for _, child := range v {
			if found, ok := jsonLookupValue(child, key); ok {
				return found, true
			}
		}
	}
	return nil, false
}

func jsonString(value any, key string) string {
	found, ok := jsonLookupStringValue(value, key)
	if !ok {
		return ""
	}
	return found
}

// jsonLookupStringValue follows the legacy jstr() behavior: search members in
// JSON source order and accept the first occurrence whose value is a string.
// A same-named null/object/number does not mask a later string occurrence.
func jsonLookupStringValue(value any, key string) (string, bool) {
	switch v := value.(type) {
	case jsonObject:
		for _, member := range v {
			if member.Key == key {
				if text, ok := member.Value.(string); ok {
					return text, true
				}
			}
			if text, ok := jsonLookupStringValue(member.Value, key); ok {
				return text, true
			}
		}
	case map[string]any:
		// Compatibility path for callers that decode unrelated JSON into maps.
		// Map input has no source order, so use the direct member first and then
		// recurse through sorted keys deterministically.
		if found, ok := v[key]; ok {
			if text, ok := found.(string); ok {
				return text, true
			}
		}
		keys := make([]string, 0, len(v))
		for childKey := range v {
			if childKey != key {
				keys = append(keys, childKey)
			}
		}
		sort.Strings(keys)
		for _, childKey := range keys {
			if text, ok := jsonLookupStringValue(v[childKey], key); ok {
				return text, true
			}
		}
	case []any:
		for _, child := range v {
			if text, ok := jsonLookupStringValue(child, key); ok {
				return text, true
			}
		}
	}
	return "", false
}

func jsonNumber(value any, key string) float64 {
	if number, ok := jsonLookupNumberValue(value, key); ok {
		return number
	}
	return -1
}

// jsonLookupNumberValue mirrors jnum() rather than accepting arbitrary Go
// numeric conversions. The shell reader skips occurrences that are not
// non-negative integer tokens; for JSON decimals/exponents it consumes the
// leading digit run, exactly as its [0-9]+ match does.
func jsonLookupNumberValue(value any, key string) (float64, bool) {
	switch v := value.(type) {
	case jsonObject:
		for _, member := range v {
			if member.Key == key {
				if number, ok := legacyNumberPrefix(member.Value); ok {
					return number, true
				}
			}
			if number, ok := jsonLookupNumberValue(member.Value, key); ok {
				return number, true
			}
		}
	case map[string]any:
		if found, ok := v[key]; ok {
			if number, ok := legacyNumberPrefix(found); ok {
				return number, true
			}
		}
		keys := make([]string, 0, len(v))
		for childKey := range v {
			if childKey != key {
				keys = append(keys, childKey)
			}
		}
		sort.Strings(keys)
		for _, childKey := range keys {
			if number, ok := jsonLookupNumberValue(v[childKey], key); ok {
				return number, true
			}
		}
	case []any:
		for _, child := range v {
			if number, ok := jsonLookupNumberValue(child, key); ok {
				return number, true
			}
		}
	}
	return 0, false
}

func legacyNumberPrefix(value any) (float64, bool) {
	var raw string
	switch number := value.(type) {
	case json.Number:
		raw = number.String()
	case float64:
		raw = strconv.FormatFloat(number, 'f', -1, 64)
	case float32:
		raw = strconv.FormatFloat(float64(number), 'f', -1, 32)
	case int:
		raw = strconv.Itoa(number)
	case int8:
		raw = strconv.FormatInt(int64(number), 10)
	case int16:
		raw = strconv.FormatInt(int64(number), 10)
	case int32:
		raw = strconv.FormatInt(int64(number), 10)
	case int64:
		raw = strconv.FormatInt(number, 10)
	case uint:
		raw = strconv.FormatUint(uint64(number), 10)
	case uint8:
		raw = strconv.FormatUint(uint64(number), 10)
	case uint16:
		raw = strconv.FormatUint(uint64(number), 10)
	case uint32:
		raw = strconv.FormatUint(uint64(number), 10)
	case uint64:
		raw = strconv.FormatUint(number, 10)
	default:
		return 0, false
	}
	end := 0
	for end < len(raw) && raw[end] >= '0' && raw[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	number, err := strconv.ParseFloat(raw[:end], 64)
	return number, err == nil
}

// jsonLookupDigestPrev follows flow_digest() in trafficchart-apps: use the
// first digest_prev occurrence whose value begins with an array containing a
// non-empty string as its first item. Invalid occurrences are skipped, after
// which the ordinary digest field remains the fallback.
func jsonLookupDigestPrev(value any) (string, bool) {
	switch v := value.(type) {
	case jsonObject:
		for _, member := range v {
			if member.Key == "digest_prev" {
				if list, ok := member.Value.([]any); ok && len(list) > 0 {
					if digest, ok := list[0].(string); ok && digest != "" {
						return digest, true
					}
				}
			}
			if digest, ok := jsonLookupDigestPrev(member.Value); ok {
				return digest, true
			}
		}
	case map[string]any:
		if found, ok := v["digest_prev"]; ok {
			if list, ok := found.([]any); ok && len(list) > 0 {
				if digest, ok := list[0].(string); ok && digest != "" {
					return digest, true
				}
			}
		}
		keys := make([]string, 0, len(v))
		for childKey := range v {
			if childKey != "digest_prev" {
				keys = append(keys, childKey)
			}
		}
		sort.Strings(keys)
		for _, childKey := range keys {
			if digest, ok := jsonLookupDigestPrev(v[childKey]); ok {
				return digest, true
			}
		}
	case []any:
		for _, child := range v {
			if digest, ok := jsonLookupDigestPrev(child); ok {
				return digest, true
			}
		}
	}
	return "", false
}

func jsonFieldExists(value any, key string) bool {
	_, ok := jsonLookupValue(value, key)
	return ok
}

// isZeroAppLabel recognizes the reserved Netify unknown-application sentinel
// when it leaks into a textual label. The optional prefix and warning marker
// are stripped only for this check; ordinary numeric application names remain
// untouched.
func isZeroAppLabel(raw string) bool {
	raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), warningMarker))
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "netify."))
	return raw == "0"
}

func cleanAppLabel(raw string) string {
	if isZeroAppLabel(raw) {
		return "Unknown"
	}
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "netify."))
	if raw == "" || raw == "0" {
		return "Unknown"
	}
	if len(raw) > 128 {
		raw = raw[:128]
	}
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || r < 0x20 {
			return ' '
		}
		return r
	}, raw)
}

func cleanNetifyHost(raw string) string {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if host == "" || host == "unknown" || host == "none" || host == "n/a" || len(host) > 253 {
		return ""
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && ip.IsValid() {
		return ""
	}
	return cleanHostName(host)
}

func hostFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	host := u.Hostname()
	return cleanNetifyHost(host)
}

func isDNSLabel(app, proto string) bool {
	for _, value := range []string{app, strings.TrimSpace(proto)} {
		switch strings.ToLower(strings.TrimPrefix(value, "netify.")) {
		case "dns", "mdns", "llmnr":
			return true
		}
	}
	return false
}

// appsOutputDir mirrors trafficchart-apps' OUT_DIR default for legacy map fixtures.
// It is not used by a runtime Netify reader; native DPI publishes dpi.map itself.
func appsOutputDir() string {
	return shellDefaultEnv(os.Getenv("OUT_DIR"), "/var/run/trafficchart")
}
