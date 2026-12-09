package traffic

// busyboxAWKArray models the associative-array traversal used by BusyBox awk.
// OpenWrt invokes the original trafficchart-agg with BusyBox awk. Its for-in
// walker copies array keys by visiting hash buckets in ascending order and
// each bucket's linked list from head to tail. hash_find() prepends new keys;
// hash_rebuild() rehashes by visiting old buckets/chains and prepending again.
//
// This is deliberately not a general AWK abstraction: it captures the BusyBox
// hash-table behavior needed for observable host_gc() victim order.
type busyboxAWKArray struct {
	buckets [][]string
	primes  []int
	next    int
	count   int
	present map[string]struct{}
}

func newBusyBoxAWKArray() *busyboxAWKArray {
	return &busyboxAWKArray{
		buckets: make([][]string, 61), // BusyBox FIRST_PRIME
		primes:  []int{251, 1021, 4093, 16381, 65521},
		present: make(map[string]struct{}),
	}
}

// Insert adds a key exactly as BusyBox awk hash_find() does. The element count
// is incremented before testing the 8x load threshold and a rebuild happens
// before the new node is linked into the new bucket array.
func (a *busyboxAWKArray) Insert(key string) {
	if a == nil {
		return
	}
	if a.buckets == nil {
		*a = *newBusyBoxAWKArray()
	}
	if _, exists := a.present[key]; exists {
		return
	}
	a.count++
	if a.count > len(a.buckets)*8 && a.next < len(a.primes) {
		a.rebuild(a.primes[a.next])
		a.next++
	}
	idx := int(busyBoxAWKHash(key) % uint32(len(a.buckets)))
	// Chains are stored tail-first: BusyBox prepends to a chain's head, which
	// is an append to the stored slice. All walkers read chains back to front.
	a.buckets[idx] = append(a.buckets[idx], key)
	a.present[key] = struct{}{}
}

// Delete mirrors hash_remove(): it removes the node from its bucket chain but
// does not shrink or otherwise rebuild the hash table.
func (a *busyboxAWKArray) Delete(key string) {
	if a == nil || a.buckets == nil {
		return
	}
	if _, exists := a.present[key]; !exists {
		return
	}
	idx := int(busyBoxAWKHash(key) % uint32(len(a.buckets)))
	chain := a.buckets[idx]
	for i, candidate := range chain {
		if candidate == key {
			copy(chain[i:], chain[i+1:])
			chain = chain[:len(chain)-1]
			if len(chain) == 0 {
				a.buckets[idx] = nil
			} else {
				a.buckets[idx] = chain
			}
			delete(a.present, key)
			a.count--
			return
		}
	}
	// Keep the membership index authoritative if a test or a caller seeded
	// it directly. Production insertion/deletion always follows the buckets.
	delete(a.present, key)
	a.count--
}

// Clear mirrors `split("", array)`, `delete array` and clear_array(): all
// elements disappear, but BusyBox keeps the bucket array it already grew to.
// A cleared array therefore keeps walking keys in the order of its large
// table, while a function-local array starts again with the initial size.
func (a *busyboxAWKArray) Clear() {
	if a == nil || a.buckets == nil {
		return
	}
	for i := range a.buckets {
		a.buckets[i] = nil
	}
	a.count = 0
	a.present = make(map[string]struct{})
}

func (a *busyboxAWKArray) Contains(key string) bool {
	if a == nil {
		return false
	}
	_, ok := a.present[key]
	return ok
}

// Keys returns the same snapshot that BusyBox hashwalk_init() constructs for
// `for (key in array)`: ascending bucket number, then current chain order.
func (a *busyboxAWKArray) Keys() []string {
	if a == nil || a.buckets == nil {
		return nil
	}
	keys := make([]string, 0, a.count)
	for _, chain := range a.buckets {
		for i := len(chain) - 1; i >= 0; i-- {
			keys = append(keys, chain[i])
		}
	}
	return keys
}

// AppendKeysInto writes the same snapshot as Keys() into dst (reusing its
// backing storage when large enough) and returns the populated slice.
func (a *busyboxAWKArray) AppendKeysInto(dst []string) []string {
	if a == nil || a.buckets == nil {
		return dst[:0]
	}
	dst = dst[:0]
	if cap(dst) < a.count {
		dst = make([]string, 0, a.count)
	}
	for _, chain := range a.buckets {
		for i := len(chain) - 1; i >= 0; i-- {
			dst = append(dst, chain[i])
		}
	}
	return dst
}

// Range visits the keys in exactly the order Keys() returns them, without
// copying the key list. fn must not insert into or delete from the array and
// returns false to stop early. Use Keys() when the walk mutates the array
// (BusyBox walks a snapshot in that case).
func (a *busyboxAWKArray) Range(fn func(key string) bool) {
	if a == nil || a.buckets == nil {
		return
	}
	for _, chain := range a.buckets {
		for i := len(chain) - 1; i >= 0; i-- {
			if !fn(chain[i]) {
				return
			}
		}
	}
}

func (a *busyboxAWKArray) rebuild(newSize int) {
	old := a.buckets
	next := make([][]string, newSize)
	for _, chain := range old {
		for i := len(chain) - 1; i >= 0; i-- { // visit each chain head to tail
			key := chain[i]
			idx := int(busyBoxAWKHash(key) % uint32(newSize))
			next[idx] = append(next[idx], key) // prepend in BusyBox == append here
		}
	}
	a.buckets = next
}

// BusyBox awk hashidx() uses an unsigned 32-bit accumulator and multiplies by
// 63 for each byte. OpenWrt's BusyBox build treats key bytes as unsigned chars.
func busyBoxAWKHash(key string) uint32 {
	var hash uint32
	for i := 0; i < len(key); i++ {
		hash = hash*63 + uint32(key[i])
	}
	return hash
}
