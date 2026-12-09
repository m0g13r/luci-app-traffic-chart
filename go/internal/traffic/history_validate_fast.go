package traffic

import (
	"bytes"
	"math"
)

// historyJSONCursor validates the compact history wire format without building
// the nested maps/slices that encoding/json would allocate for every row.
// Escapes and control bytes are forbidden by the persisted history contract,
// so string tokens can be represented as views into the original line.
type historyJSONCursor struct {
	data     []byte
	pos      int
	fallback bool // duplicate map keys need the legacy last-key-wins decoder
}

func (p *historyJSONCursor) take(want byte) bool {
	if p.pos >= len(p.data) || p.data[p.pos] != want {
		return false
	}
	p.pos++
	return true
}

func (p *historyJSONCursor) key(want string) bool {
	got, ok := p.stringToken()
	return ok && bytes.Equal(got, []byte(want)) && p.take(':')
}

func (p *historyJSONCursor) stringToken() ([]byte, bool) {
	if !p.take('"') {
		return nil, false
	}
	start := p.pos
	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b == '"' {
			value := p.data[start:p.pos]
			p.pos++
			return value, true
		}
		// The row-level preflight already rejects backslashes and control
		// bytes. Retain the checks here so this cursor stays safe if reused.
		if b == '\\' || b < 0x20 || b == 0x7f {
			return nil, false
		}
		p.pos++
	}
	return nil, false
}

func (p *historyJSONCursor) uint64() (uint64, bool) {
	if p.pos >= len(p.data) {
		return 0, false
	}
	start := p.pos
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return 0, false
		}
		return 0, true
	}
	if p.data[p.pos] < '1' || p.data[p.pos] > '9' {
		return 0, false
	}
	var value uint64
	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b < '0' || b > '9' {
			break
		}
		digit := uint64(b - '0')
		if value > (math.MaxUint64-digit)/10 {
			return 0, false
		}
		value = value*10 + digit
		p.pos++
	}
	if p.pos == start {
		return 0, false
	}
	return value, true
}

func (p *historyJSONCursor) uintArray(want int) bool {
	if !p.take('[') {
		return false
	}
	for i := 0; i < want; i++ {
		if _, ok := p.uint64(); !ok {
			return false
		}
		if i+1 < want && !p.take(',') {
			return false
		}
	}
	return p.take(']')
}

// countMap validates app/host [in,out,(related)] maps and device
// [in,out,(label),(related)] maps. Keys are retained as byte slices into the
// input solely to preserve encoding/json's last-key-wins behavior for the
// unusual duplicate-key case; normal rows allocate no per-key strings.
func (p *historyJSONCursor) countMap(deviceLabels bool) bool {
	if !p.take('{') {
		return false
	}
	if p.take('}') {
		return true
	}
	var keyHashes [512]uint64
	var keyBytes [512][]byte
	for {
		key, ok := p.stringToken()
		if !ok || len(key) == 0 || !p.take(':') {
			return false
		}
		hash := historyMapKeyHash(key)
		bucket := int(hash & uint64(len(keyBytes)-1))
		inserted := false
		for probes := 0; probes < len(keyBytes); probes++ {
			if keyBytes[bucket] == nil {
				keyHashes[bucket] = hash
				keyBytes[bucket] = key
				inserted = true
				break
			}
			if keyHashes[bucket] == hash && bytes.Equal(keyBytes[bucket], key) {
				p.fallback = true
				return false
			}
			bucket = (bucket + 1) & (len(keyBytes) - 1)
		}
		if !inserted {
			// Pathological maps are rare, but keep the fast parser bounded.
			// The legacy decoder below handles them without changing semantics.
			p.fallback = true
			return false
		}
		if !p.countTuple(deviceLabels) {
			return false
		}
		if p.take('}') {
			return true
		}
		if !p.take(',') {
			return false
		}
	}
}

func historyMapKeyHash(key []byte) uint64 {
	// FNV-1a is used only for the small fixed duplicate-key set. Hash
	// collisions are resolved by comparing the original key bytes.
	h := uint64(14695981039346656037)
	for _, b := range key {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return h
}

func (p *historyJSONCursor) countTuple(deviceLabels bool) bool {
	if !p.take('[') {
		return false
	}
	if _, ok := p.uint64(); !ok || !p.take(',') {
		return false
	}
	if _, ok := p.uint64(); !ok {
		return false
	}
	if p.take(']') {
		return true
	}
	if !p.take(',') {
		return false
	}
	if !deviceLabels {
		return p.relatedList() && p.take(']')
	}
	if p.pos < len(p.data) && p.data[p.pos] == '"' {
		if _, ok := p.stringToken(); !ok {
			return false
		}
		if p.take(']') { // the optional third member is a device label
			return true
		}
		return p.take(',') && p.relatedList() && p.take(']')
	}
	// For a three-member device tuple the third value may instead be the
	// optional related-list payload.
	return p.relatedList() && p.take(']')
}

func (p *historyJSONCursor) relatedList() bool {
	if !p.take('[') {
		return false
	}
	// Empty related arrays are invalid in the original history contract.
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		return false
	}
	for {
		if !p.take('[') {
			return false
		}
		if _, ok := p.stringToken(); !ok || !p.take(',') {
			return false
		}
		if _, ok := p.uint64(); !ok || !p.take(',') {
			return false
		}
		if _, ok := p.uint64(); !ok {
			return false
		}
		if p.take(',') {
			if _, ok := p.stringToken(); !ok {
				return false
			}
		}
		if !p.take(']') {
			return false
		}
		if p.take(']') {
			return true
		}
		if !p.take(',') {
			return false
		}
	}
}

func (p *historyJSONCursor) shaper() bool {
	if !p.take('{') || !p.key("rx") || !p.uintArray(3) || !p.take(',') ||
		!p.key("tx") || !p.uintArray(3) || !p.take('}') {
		return false
	}
	return true
}

func (p *historyJSONCursor) row() bool {
	if !p.take('{') || !p.key("t") {
		return false
	}
	t, ok := p.uint64()
	if !ok || t < uint64(historyWallPlausibleEpoch) || t > math.MaxInt64 || !p.take(',') || !p.key("dt") {
		return false
	}
	dt, ok := p.uint64()
	if !ok || dt == 0 || dt > uint64(math.MaxInt) || !p.take(',') || !p.key("in") {
		return false
	}
	if _, ok := p.uint64(); !ok || !p.take(',') || !p.key("out") {
		return false
	}
	if _, ok := p.uint64(); !ok || !p.take(',') || !p.key("a") || !p.countMap(false) ||
		!p.take(',') || !p.key("d") || !p.countMap(true) ||
		!p.take(',') || !p.key("h") || !p.countMap(false) ||
		!p.take(',') || !p.key("sh") || !p.shaper() || !p.take('}') {
		return false
	}
	return p.pos == len(p.data)
}

// historyRowCompactBytesValid combines the previous escape/control-byte and
// compact-whitespace checks into one pass. Escapes are unsupported by the
// persisted format, so quote tracking does not need an escape-state machine.
func historyRowCompactBytesValid(raw []byte) bool {
	inString := false
	for _, b := range raw {
		if b == '\\' || b < 0x20 || b == 0x7f {
			return false
		}
		if b == '"' {
			inString = !inString
			continue
		}
		if !inString && (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
			return false
		}
	}
	return !inString
}

func validHistoryRowShapeFast(raw []byte) (valid, fallback bool) {
	p := historyJSONCursor{data: raw}
	valid = p.row()
	return valid, p.fallback
}

// historyTimestampFast reads the fixed leading `t` field without allocating a
// temporary struct or invoking encoding/json. Callers still validate the full
// row wherever archive integrity is required.
func historyTimestampFast(raw []byte) int64 {
	const prefix = `{"t":`
	if !bytes.HasPrefix(raw, []byte(prefix)) {
		return 0
	}
	p := historyJSONCursor{data: raw, pos: len(prefix)}
	value, ok := p.uint64()
	if !ok || value > math.MaxInt64 || p.pos >= len(raw) || raw[p.pos] != ',' && raw[p.pos] != '}' {
		return 0
	}
	return int64(value)
}
