package traffic

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// IPv6 extension of the aggregator seed differential: the shipped
// trafficchart-agg and the Go aggregator see the same expanded %pI6 conntrack
// lines, the same neighbour inventory and the same LAN GUA prefix.

// x6 returns the zero-padded, fully expanded form used by /proc/net/nf_conntrack.
// It is deliberately independent of the production expandIPv6.
func x6(s string) string {
	b := netip.MustParseAddr(s).As16()
	parts := make([]string, 8)
	for i := range parts {
		parts[i] = fmt.Sprintf("%02x%02x", b[2*i], b[2*i+1])
	}
	return strings.Join(parts, ":")
}

const (
	v6GUAPrefix = "^2001:0db8:0001:"

	v6Laptop     = "2001:db8:1:0:a8bb:ccff:fedd:ee01" // GUA, EUI-64, no neighbour entry
	v6LaptopULA  = "fd12:3456:789a:1:a8bb:ccff:fedd:ee01"
	v6LaptopIID  = "2001:db8:1:5:a8bb:ccff:fedd:ee01"  // other /64, same interface ID
	v6Phone      = "2001:db8:1:0:1a2b:3c4d:5e6f:7081"  // GUA in neighbour table
	v6TVOld      = "2001:db8:99:0:aa00:11ff:fe22:3303" // old prefix, only in neighbour table
	v6Privacy    = "2001:db8:1:0:9c1d:77aa:41e2:b605"  // GUA, unknown IID, no entry
	v6UnknownLAN = "2001:db8:1:0:dead:beef:0:1"
	v6Router     = "2001:db8:1:0:0:0:0:1"
	v6RouterULA  = "fd12:3456:789a:1:0:0:0:1"

	// Variant "ambiguous": a second MAC owns the same interface ID under another
	// ULA prefix, so the IID must stop resolving (iidamb).
	v6AmbigULA = "fd12:3456:789a:2:a8bb:ccff:fedd:ee01"
	// IPv4-mapped IPv6 spellings of LAN and WAN hosts.
	v6MappedLAN  = "::ffff:192.168.1.10"
	v6MappedPeer = "::ffff:93.184.216.34"
)

// v6Variant selects optional extras; the zero value is the Go158 baseline.
type v6Variant struct{ ambiguous, mapped bool }

var v6Peers = []string{"2606:4700:4700::1111", "2a00:1450:4001:81b::200e", "2620:fe::fe", "2001:4860:4860::8888", "2a03:2880:f12f:83:face:b00c:0:25de"}

func seedHostsOutV6(v v6Variant) string {
	extra := ""
	if v.ambiguous {
		extra = "I\t" + x6(v6AmbigULA) + "\taa:bb:cc:dd:ee:04\n"
	}
	return seedHostsOut + extra +
		"I\t" + x6(v6LaptopULA) + "\taa:bb:cc:dd:ee:01\n" +
		"I\t" + x6(v6Phone) + "\taa:bb:cc:dd:ee:02\n" +
		"I\t" + x6(v6TVOld) + "\taa:bb:cc:dd:ee:03\n" +
		"R\t" + x6(v6Router) + "\n"
}

func setupSeedV6(v v6Variant) func(a *Aggregator, t0 time.Time) {
	return func(a *Aggregator, t0 time.Time) { setupSeedV6Variant(a, t0, v) }
}

func setupSeedV6Variant(a *Aggregator, t0 time.Time, v v6Variant) {
	neigh := map[string]string{
		v6LaptopULA: "aa:bb:cc:dd:ee:01", v6Phone: "aa:bb:cc:dd:ee:02", v6TVOld: "aa:bb:cc:dd:ee:03",
	}
	if v.ambiguous {
		neigh[v6AmbigULA] = "aa:bb:cc:dd:ee:04"
	}
	for ip, mac := range neigh {
		a.ipMAC[hostIdentityAddrKey(netip.MustParseAddr(ip))] = mac
	}
	a.helperRouterIPs[netip.MustParseAddr(v6Router)] = true
	a.guaRE = regexp.MustCompile(v6GUAPrefix)
	a.learnV6Identity(t0)
}

type seedFlow6 struct {
	proto          string
	src, dst       string // original direction
	sport, dport   int
	start, end     int // end exclusive, 0 = until the end
	unreplied      bool
	ob, rb, op, rp uint64
	ttype          int // icmpv6 echo id
}

func (f *seedFlow6) line() string {
	src, dst := x6(f.src), x6(f.dst)
	switch f.proto {
	case "icmpv6":
		return fmt.Sprintf("ipv6     10 icmpv6   58 29 src=%s dst=%s type=128 code=0 id=%d packets=%d bytes=%d src=%s dst=%s type=129 code=0 id=%d packets=%d bytes=%d mark=0 use=1",
			src, dst, f.ttype, f.op, f.ob, dst, src, f.ttype, f.rp, f.rb)
	case "tcp":
		state, tail := "ESTABLISHED", "[ASSURED]"
		if f.unreplied {
			state, tail = "SYN_SENT", "[UNREPLIED]"
		}
		return fmt.Sprintf("ipv6     10 tcp      6 300 %s src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d %s src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d mark=0 use=2",
			state, src, dst, f.sport, f.dport, f.op, f.ob, "", dst, src, f.dport, f.sport, f.rp, f.rb) + " " + tail
	}
	tail := "[ASSURED]"
	if f.unreplied {
		tail = "[UNREPLIED]"
	}
	return fmt.Sprintf("ipv6     10 udp      17 20 src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d %s mark=0 use=2",
		src, dst, f.sport, f.dport, f.op, f.ob, dst, src, f.dport, f.sport, f.rp, f.rb, tail)
}

func genSeedSnapshotsV6(seed int64, polls int, v v6Variant) []string {
	rng := rand.New(rand.NewSource(seed))
	lan := []string{v6Laptop, v6LaptopULA, v6LaptopIID, v6Phone, v6TVOld, v6Privacy, v6UnknownLAN}
	if v.mapped {
		lan = append(lan, v6MappedLAN)
	}
	peers := v6Peers
	if v.mapped {
		peers = append(append([]string{}, v6Peers...), v6MappedPeer)
	}
	ports := []int{443, 80, 53, 22, 5000, 51413, 123, 3478, 8443}
	var flows []*seedFlow6
	n := 10 + rng.Intn(8)
	for i := 0; i < n; i++ {
		f := &seedFlow6{
			proto: []string{"tcp", "tcp", "udp", "icmpv6"}[rng.Intn(4)],
			src:   lan[rng.Intn(len(lan))],
			dst:   peers[rng.Intn(len(peers))],
			sport: 30000 + rng.Intn(30000), dport: ports[rng.Intn(len(ports))],
			ttype: 1000 + rng.Intn(60000),
		}
		switch rng.Intn(10) {
		case 0: // WAN-initiated to a LAN host
			f.src, f.dst = f.dst, f.src
		case 1: // unanswered inbound probe
			f.src, f.dst = f.dst, f.src
			f.unreplied = true
		case 2: // LAN <-> LAN over ULA / mixed
			f.dst = lan[rng.Intn(len(lan))]
		case 3: // router originated
			f.src = v6Router
		case 4: // towards the router
			f.src, f.dst = f.dst, v6Router
		case 5: // control traffic that must never count
			f.dst = []string{"ff02::fb", "fe80::1", "ff02::1:2", "::"}[rng.Intn(4)]
			f.proto = "udp"
		case 6: // router ULA
			f.dst = v6RouterULA
		}
		f.start = rng.Intn(polls / 2)
		if rng.Intn(4) == 0 {
			f.end = f.start + 2 + rng.Intn(polls-f.start-1)
		}
		flows = append(flows, f)
	}
	out := make([]string, polls)
	for p := range out {
		var b strings.Builder
		for _, f := range flows {
			if p < f.start || (f.end != 0 && p >= f.end) {
				continue
			}
			f.op += uint64(1 + rng.Intn(40))
			f.ob += f.op * uint64(60+rng.Intn(1400)) / 8
			if !f.unreplied {
				f.rp += uint64(1 + rng.Intn(60))
				f.rb += f.rp * uint64(60+rng.Intn(1400)) / 8
			}
			b.WriteString(f.line())
			b.WriteByte('\n')
		}
		out[p] = b.String()
	}
	return out
}

func TestAggregatorSeedIPv6TotalsMatchShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	runSeedIPv6(t, "base", v6Variant{}, v6SeedList())
}

func TestAggregatorSeedIPv6AmbiguousIIDMatchesShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	runSeedIPv6(t, "ambiguous", v6Variant{ambiguous: true}, sweepSeeds([]int64{41, 42, 43}))
}

func TestAggregatorSeedIPv4MappedIPv6MatchesShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	runSeedIPv6(t, "mapped", v6Variant{mapped: true}, sweepSeeds([]int64{51, 52, 53}))
}

func runSeedIPv6(t *testing.T, name string, v v6Variant, seeds []int64) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	for _, seed := range seeds {
		seed := seed
		t.Run(fmt.Sprintf("%s_seed%d", name, seed), func(t *testing.T) {
			snapshots := genSeedSnapshotsV6(seed, 6, v)
			helper := filepath.Join(t.TempDir(), "v6prefixes.sh")
			if err := os.WriteFile(helper, []byte("#!/bin/sh\necho '"+v6GUAPrefix+"'\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOutV6(v), "", "V6HELPER="+helper)
			compareGoWithShipped(t, snapshots, want, "", "", setupSeedV6(v))
		})
	}
}

// v6SeedList is the fixed regression set; SEED_SWEEP=a-b adds that inclusive
// range for exploratory runs (each seed costs about five seconds).
func v6SeedList() []int64 {
	seeds := []int64{21, 22, 23, 24}
	var lo, hi int64
	if _, err := fmt.Sscanf(os.Getenv("SEED_SWEEP"), "%d-%d", &lo, &hi); err == nil {
		for s := lo; s <= hi; s++ {
			seeds = append(seeds, s)
		}
	}
	return seeds
}
