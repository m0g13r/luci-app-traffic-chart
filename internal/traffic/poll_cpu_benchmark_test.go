package traffic

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// benchPollFlows builds n established TCP/UDP flows from LAN clients to
// distinct public servers, the typical steady-state conntrack shape.
func benchPollFlows(n int) []Flow {
	flows := make([]Flow, 0, n)
	for i := 0; i < n; i++ {
		src := netip.AddrFrom4([4]byte{192, 168, 1, byte(10 + i%200)})
		dst := netip.AddrFrom4([4]byte{198, 51, byte(100 + (i>>8)%100), byte(i)})
		proto := "tcp"
		dport := uint16(443)
		if i%4 == 3 {
			proto, dport = "udp", 443
		}
		sport := uint16(20000 + i)
		flows = append(flows, Flow{
			Protocol: proto, State: "ESTABLISHED",
			Src: src, Dst: dst, SrcPort: sport, DstPort: dport,
			ReplySrc: dst, ReplyDst: src, ReplySPort: dport, ReplyDPort: sport,
			Bytes: [2]uint64{1000, 5000}, Packets: [2]uint64{10, 20},
			ConntrackID: uint32(i + 1), HasConntrackID: true,
		})
	}
	return flows
}

func benchmarkPoll(b *testing.B, nFlows int, activeEvery int, mapsLoaded bool) {
	cfg := Config{
		OutputDir: b.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	if mapsLoaded {
		// Steady state of a running daemon: DNS and SNI map snapshots are loaded,
		// so per-flow lookups are gated by map generations instead of running on
		// every poll.
		a.dnsMapVersion, a.dnsOldMapVersion, a.sniMapVersion = "v1", "v0", "v1"
	}
	flows := benchPollFlows(nFlows)
	t0 := time.Now()
	a.Poll(flows, t0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := range flows {
			if activeEvery > 0 && j%activeEvery == 0 {
				flows[j].Bytes[0] += 1500
				flows[j].Bytes[1] += 9000
				flows[j].Packets[0]++
				flows[j].Packets[1] += 6
			}
		}
		a.Poll(flows, t0.Add(time.Duration(i+1)*time.Second))
	}
}

func BenchmarkAggregatorPoll(b *testing.B) {
	for _, n := range []int{500, 2000} {
		for _, every := range []int{0, 10, 1} {
			b.Run(fmt.Sprintf("flows=%d/active-1-of-%d", n, every), func(b *testing.B) {
				benchmarkPoll(b, n, every, true)
			})
		}
	}
}
