package traffic

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

// Reference implementations: the exact code that was replaced. The optimized
// versions must produce byte-identical text for every input.

func oldFlowKey(f Flow) string {
	key := fmt.Sprintf("%s|%s|%s|%d|%d|zone=%s|%s",
		f.Protocol, f.Src, f.Dst, f.SrcPort, f.DstPort,
		f.Zone, f.ExtraID)
	if f.HasVLANID {
		key += fmt.Sprintf("|vlan=%d", f.VLANID)
	}
	return key
}

func oldExpandIPv6(ip netip.Addr) string {
	if !ip.Is6() {
		return ip.String()
	}
	b := ip.As16()
	parts := make([]string, 8)
	for i := 0; i < 8; i++ {
		parts[i] = fmt.Sprintf("%04x", uint16(b[2*i])<<8|uint16(b[2*i+1]))
	}
	return strings.Join(parts, ":")
}

func oldFlowSNITuples(f Flow) []sniFlowTuple {
	var tuples []sniFlowTuple
	add := func(client, server netip.Addr, sport, dport uint16) {
		if !client.IsValid() || !server.IsValid() || dport == 0 {
			return
		}
		candidate := sniFlowTuple{client: oldAppTupleAddrKey(client), server: oldAppTupleAddrKey(server), sport: sport, dport: dport}
		for _, old := range tuples {
			if old == candidate {
				return
			}
		}
		tuples = append(tuples, candidate)
	}
	add(f.Src, f.Dst, f.SrcPort, f.DstPort)
	add(f.ReplyDst, f.ReplySrc, f.ReplyDPort, f.ReplySPort)
	return tuples
}

func oldAppTupleAddrKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	if ip.Is6() {
		return oldExpandIPv6(ip)
	}
	return ip.String()
}

func randomAddr(r *rand.Rand) netip.Addr {
	switch r.Intn(7) {
	case 0:
		return netip.Addr{} // invalid
	case 1, 2:
		return netip.AddrFrom4([4]byte{byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))})
	case 3:
		var b [16]byte
		r.Read(b[:])
		return netip.AddrFrom16(b)
	case 4:
		// IPv4-mapped IPv6
		return netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: byte(r.Intn(256)), 13: byte(r.Intn(256)), 14: byte(r.Intn(256)), 15: byte(r.Intn(256))})
	case 5:
		var b [16]byte
		r.Read(b[:])
		return netip.AddrFrom16(b).WithZone([]string{"br-lan", "eth0", "1"}[r.Intn(3)])
	default:
		// sparse IPv6 with zero groups (exercises compression in String()).
		var b [16]byte
		b[0], b[1] = 0x20, 0x01
		b[15] = byte(r.Intn(256))
		return netip.AddrFrom16(b)
	}
}

func TestOptimizedAddressTextMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(418))
	protos := []string{"tcp", "udp", "icmp", "icmpv6", "sctp", ""}
	// Run well past the cache bound so eviction and restart are exercised.
	for i := 0; i < 60000; i++ {
		f := Flow{
			Protocol: protos[r.Intn(len(protos))],
			Src:      randomAddr(r), Dst: randomAddr(r),
			ReplySrc: randomAddr(r), ReplyDst: randomAddr(r),
			SrcPort: uint16(r.Intn(65536)), DstPort: uint16(r.Intn(65536)),
			ReplySPort: uint16(r.Intn(65536)), ReplyDPort: uint16(r.Intn(65536)),
		}
		if r.Intn(3) == 0 {
			f.Zone = fmt.Sprint(r.Intn(5))
		}
		if r.Intn(3) == 0 {
			f.ExtraID = fmt.Sprintf("x%d|y", r.Intn(9))
		}
		if r.Intn(4) == 0 {
			f.HasVLANID, f.VLANID = true, uint16(r.Intn(4096))
		}
		if got, want := f.Key(), oldFlowKey(f); got != want {
			t.Fatalf("Flow.Key mismatch\n got %q\nwant %q", got, want)
		}
		for _, ip := range []netip.Addr{f.Src, f.Dst, f.ReplySrc} {
			if got, want := expandIPv6(ip), oldExpandIPv6(ip); got != want {
				t.Fatalf("expandIPv6(%v) = %q, want %q", ip, got, want)
			}
			if got, want := appTupleAddrKey(ip), oldAppTupleAddrKey(ip); got != want {
				t.Fatalf("appTupleAddrKey(%v) = %q, want %q", ip, got, want)
			}
		}
		oldT, newT := oldFlowSNITuples(f), flowSNITuples(f)
		if len(oldT) != len(newT) {
			t.Fatalf("flowSNITuples len %d, want %d (%+v)", len(newT), len(oldT), f)
		}
		for j := range oldT {
			if oldT[j] != newT[j] {
				t.Fatalf("flowSNITuples[%d] = %+v, want %+v", j, newT[j], oldT[j])
			}
			want := fmt.Sprintf("%s|%s|%d|%d", oldT[j].client, oldT[j].server, oldT[j].sport, oldT[j].dport)
			if got := sniTupleKey(oldT[j].client, oldT[j].server, oldT[j].sport, oldT[j].dport); got != want {
				t.Fatalf("sniTupleKey = %q, want %q", got, want)
			}
		}
		spec := "p|" + oldAppTupleAddrKey(f.Src) + "|" + oldAppTupleAddrKey(f.Dst)
		var kb [160]byte
		got := string(appendNetifyTupleKey(kb[:0], "p", oldAppTupleAddrKey(f.Src), oldAppTupleAddrKey(f.Dst), f.SrcPort, f.DstPort))
		want := spec + fmt.Sprintf("|%d|%d", f.SrcPort, f.DstPort)
		if got != want {
			t.Fatalf("appendNetifyTupleKey = %q, want %q", got, want)
		}
	}
}

func TestAddrTextCacheStaysBounded(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 3*addrTextCacheMax; i++ {
		addrString(netip.AddrFrom4([4]byte{10, byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))}))
	}
	addrStringCache.mu.RLock()
	n := len(addrStringCache.m)
	addrStringCache.mu.RUnlock()
	if n > addrTextCacheMax {
		t.Fatalf("cache grew to %d entries, bound %d", n, addrTextCacheMax)
	}
}

// TestBusyBoxAWKArrayRangeMatchesKeys proves that the allocation-free walk used
// by host GC visits keys in the same order as the snapshot, across inserts,
// deletes, rebuilds and a Clear.
func TestBusyBoxAWKArrayRangeMatchesKeys(t *testing.T) {
	r := rand.New(rand.NewSource(99))
	arr := newBusyBoxAWKArray()
	live := map[string]bool{}
	check := func() {
		var walked []string
		arr.Range(func(k string) bool { walked = append(walked, k); return true })
		keys := arr.Keys()
		if len(walked) != len(keys) {
			t.Fatalf("Range visited %d keys, Keys has %d", len(walked), len(keys))
		}
		for i := range keys {
			if walked[i] != keys[i] {
				t.Fatalf("order differs at %d: %q vs %q", i, walked[i], keys[i])
			}
		}
	}
	for step := 0; step < 6000; step++ {
		k := fmt.Sprintf("host-%d.example", r.Intn(1500))
		if r.Intn(3) == 0 && live[k] {
			arr.Delete(k)
			delete(live, k)
		} else {
			arr.Insert(k)
			live[k] = true
		}
		if step%250 == 0 {
			check()
		}
		if step == 3000 {
			arr.Clear()
			live = map[string]bool{}
		}
	}
	check()
	// early stop
	n := 0
	arr.Range(func(string) bool { n++; return n < 3 })
	if n != 3 && len(arr.Keys()) >= 3 {
		t.Fatalf("early stop visited %d keys", n)
	}
}

// TestOldestHostVictimMatchesSnapshotWalk compares against the previous
// implementation (walk of a Keys() snapshot, strict "<", skip (other)).
func TestOldestHostVictimMatchesSnapshotWalk(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	for round := 0; round < 200; round++ {
		a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 1e9, HostMax: 64})
		a.pollSequence = uint64(100 + r.Intn(50))
		a.hostAWKOrder = newBusyBoxAWKArray()
		a.hostLastSeenPoll = map[string]uint64{}
		for i := 0; i < 5+r.Intn(200); i++ {
			k := fmt.Sprintf("h%d", r.Intn(300))
			a.hostAWKOrder.Insert(k)
			a.hostLastSeenPoll[k] = uint64(r.Intn(int(a.pollSequence) + 1))
		}
		if r.Intn(2) == 0 {
			a.hostAWKOrder.Insert(otherHostKey)
			a.hostLastSeenPoll[otherHostKey] = 0
		}
		want, oldest := "", a.pollSequence+1
		for _, key := range a.hostAWKOrder.Keys() {
			if key == otherHostKey {
				continue
			}
			if last := a.hostLastSeenPoll[key]; last < oldest {
				want, oldest = key, last
			}
		}
		if got := a.oldestHostVictim(); got != want {
			t.Fatalf("round %d: victim %q, want %q", round, got, want)
		}
	}
}

// TestHostGCBatchVictimsMatchStepByStep runs the production collector with the
// single-pass victim selection and with the original step-by-step selection on
// identically seeded aggregators and requires identical outcomes (folded hosts,
// remaining rows, "(other)" totals and budget), including tied ages, an existing
// or missing "(other)" bucket, and tables large enough to cross BusyBox rebuild
// thresholds.
func TestHostGCBatchVictimsMatchStepByStep(t *testing.T) {
	defer func(old bool) { hostGCBatchVictims = old }(hostGCBatchVictims)
	r := rand.New(rand.NewSource(2026))
	type outcome struct {
		budget int
		hosts  map[string]uint64
		order  []string
	}
	run := func(seed int64, batch bool, hostMax, n int, withOther bool) outcome {
		hostGCBatchVictims = batch
		rr := rand.New(rand.NewSource(seed))
		a := NewAggregator(Config{
			OutputDir: t.TempDir(), Interval: 4e9, HostMax: hostMax,
			TooltipOptionsSet: true, TooltipIdleLong: 0, TooltipIdleShort: 0,
		})
		a.pollSequence = 1000
		// Nothing is idle by threshold, so the LRU stage decides.
		a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls = 1<<40, 1<<40, 1<<40
		if withOther {
			a.hosts[otherHostKey] = &HostRow{Name: otherHostKey}
			a.hostLastSeenPoll[otherHostKey] = 1000
			a.hostAWKOrder.Insert(otherHostKey)
		}
		for i := 0; i < n; i++ {
			key := fmt.Sprintf("host-%04d.example", i)
			a.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: uint64(i + 1)}}
			a.hostLastSeenPoll[key] = uint64(rr.Intn(40)) // many ties
			a.hostAWKOrder.Insert(key)
		}
		budget := a.collectHostGarbage()
		out := outcome{budget: budget, hosts: map[string]uint64{}}
		for k, row := range a.hosts {
			out.hosts[k] = row.InBytes
		}
		out.order = a.hostAWKOrder.Keys()
		return out
	}
	for round := 0; round < 60; round++ {
		hostMax := []int{20, 64, 512, 600, 2100}[r.Intn(5)]
		n := hostMax
		if r.Intn(3) == 0 {
			n = hostMax + r.Intn(40) // slightly above HOST_MAX
		}
		withOther := r.Intn(2) == 0
		seed := int64(1000 + round)
		stepwise := run(seed, false, hostMax, n, withOther)
		batched := run(seed, true, hostMax, n, withOther)
		if stepwise.budget != batched.budget {
			t.Fatalf("round %d (max=%d n=%d other=%v): budget %d vs %d", round, hostMax, n, withOther, batched.budget, stepwise.budget)
		}
		if len(stepwise.hosts) != len(batched.hosts) {
			t.Fatalf("round %d: %d hosts vs %d", round, len(batched.hosts), len(stepwise.hosts))
		}
		for k, v := range stepwise.hosts {
			if got, ok := batched.hosts[k]; !ok || got != v {
				t.Fatalf("round %d: host %q = %d (present=%v), want %d", round, k, got, ok, v)
			}
		}
		if fmt.Sprint(stepwise.order) != fmt.Sprint(batched.order) {
			t.Fatalf("round %d: BusyBox key order differs after GC", round)
		}
	}
}

func oldHistorySafeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\\' || r == '"' || r < 0x20 || r == 0x7f {
			b.WriteByte('_')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func oldAppKey(a string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(a) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestTextFastPathsMatchReference(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	alphabet := []string{"a", "z", "0", "9", "Q", "-", " ", "_", ".", "\\", "\"", "\n", "\x7f", "é", "K", "\u212a", "\ufffd", "\xff", "\xc3", "日", "😀"}
	for i := 0; i < 200000; i++ {
		var sb strings.Builder
		for j, n := 0, r.Intn(12); j < n; j++ {
			sb.WriteString(alphabet[r.Intn(len(alphabet))])
		}
		s := sb.String()
		if got, want := historySafeText(s), oldHistorySafeText(s); got != want {
			t.Fatalf("historySafeText(%q) = %q, want %q", s, got, want)
		}
		if got, want := appKey(s), oldAppKey(s); got != want {
			t.Fatalf("appKey(%q) = %q, want %q", s, got, want)
		}
	}
}
