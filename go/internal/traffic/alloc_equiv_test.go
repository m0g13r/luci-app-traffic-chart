package traffic

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// refAWKArray is the previous implementation (chains stored head-first).
type refAWKArray struct {
	buckets [][]string
	primes  []int
	next    int
	count   int
	present map[string]struct{}
}

func newRefAWKArray() *refAWKArray {
	return &refAWKArray{buckets: make([][]string, 61), primes: []int{251, 1021, 4093, 16381, 65521}, present: map[string]struct{}{}}
}

func (a *refAWKArray) Insert(key string) {
	if _, ok := a.present[key]; ok {
		return
	}
	a.count++
	if a.count > len(a.buckets)*8 && a.next < len(a.primes) {
		old := a.buckets
		next := make([][]string, a.primes[a.next])
		for _, chain := range old {
			for _, k := range chain {
				idx := int(busyBoxAWKHash(k) % uint32(len(next)))
				next[idx] = append([]string{k}, next[idx]...)
			}
		}
		a.buckets = next
		a.next++
	}
	idx := int(busyBoxAWKHash(key) % uint32(len(a.buckets)))
	a.buckets[idx] = append([]string{key}, a.buckets[idx]...)
	a.present[key] = struct{}{}
}

func (a *refAWKArray) Delete(key string) {
	if _, ok := a.present[key]; !ok {
		return
	}
	idx := int(busyBoxAWKHash(key) % uint32(len(a.buckets)))
	chain := a.buckets[idx]
	for i, c := range chain {
		if c == key {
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
	delete(a.present, key)
	a.count--
}

func (a *refAWKArray) Clear() {
	for i := range a.buckets {
		a.buckets[i] = nil
	}
	a.count = 0
	a.present = map[string]struct{}{}
}

func (a *refAWKArray) Keys() []string {
	keys := make([]string, 0, a.count)
	for _, chain := range a.buckets {
		keys = append(keys, chain...)
	}
	return keys
}

func TestBusyBoxAWKArrayMatchesHeadFirstReference(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for iter := 0; iter < 60; iter++ {
		got, want := newBusyBoxAWKArray(), newRefAWKArray()
		universe := 50 + rng.Intn(6000) // crosses the 488 / 2008 / 8168 rebuild thresholds
		for step := 0; step < 9000; step++ {
			key := fmt.Sprintf("host-%d.example", rng.Intn(universe))
			switch r := rng.Intn(100); {
			case r < 70:
				got.Insert(key)
				want.Insert(key)
			case r < 99:
				got.Delete(key)
				want.Delete(key)
			default:
				got.Clear()
				want.Clear()
			}
			if step%97 == 0 || step > 8990 {
				gk, wk := got.Keys(), want.Keys()
				if len(gk) != len(wk) || (len(wk) > 0 && !reflect.DeepEqual(gk, wk)) {
					t.Fatalf("iter %d step %d: Keys differ", iter, step)
				}
				var viaRange, viaAppend []string
				got.Range(func(k string) bool { viaRange = append(viaRange, k); return true })
				viaAppend = got.AppendKeysInto(nil)
				if len(wk) > 0 && (!reflect.DeepEqual(viaRange, wk) || !reflect.DeepEqual(viaAppend, wk)) {
					t.Fatalf("iter %d step %d: Range/AppendKeysInto differ", iter, step)
				}
				if got.count != want.count || len(got.buckets) != len(want.buckets) || got.next != want.next {
					t.Fatalf("iter %d step %d: count/size/next differ", iter, step)
				}
			}
		}
	}
}

func appKeyReference(a string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(a) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestAppKeyMatchesReference(t *testing.T) {
	alphabet := []string{"a", "Z", "k", "K", "\u212a", "\u0130", "I", "i", "5", " ", "-", "_", ".", "[", "(", "é", "É", "ß", "\u1e9e", "中", "\x00", "\xff", "Ⅻ", "ǅ", "x"}
	rng := rand.New(rand.NewSource(5))
	for iter := 0; iter < 300000; iter++ {
		var sb strings.Builder
		n := rng.Intn(80)
		if rng.Intn(20) == 0 {
			n = 60 + rng.Intn(10) // around the 64-byte stack buffer limit
		}
		for i := 0; i < n; i++ {
			if rng.Intn(3) == 0 {
				sb.WriteString(alphabet[rng.Intn(len(alphabet))])
			} else {
				sb.WriteByte(byte('A' + rng.Intn(58)))
			}
		}
		in := sb.String()
		if got, want := appKey(in), appKeyReference(in); got != want {
			t.Fatalf("appKey(%q) = %q, want %q", in, got, want)
		}
	}
}
