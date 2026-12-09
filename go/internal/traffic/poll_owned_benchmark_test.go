package traffic

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// benchmarkPollOwned mirrors the production call in cmd/trafficchartd, which
// hands its reusable conntrack buffer to PollWithWiFiAtEpochOwned (no slice
// copy). BenchmarkAggregatorPoll goes through Poll and therefore also pays a
// defensive copy that the daemon never makes.
func benchmarkPollOwned(b *testing.B, nFlows int, activeEvery int, fast bool) {
	cfg := Config{
		OutputDir: b.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
		FastPath:    fast,
	}
	a := NewAggregator(cfg)
	a.dnsMapVersion, a.dnsOldMapVersion, a.sniMapVersion = "v1", "v0", "v1"
	flows := benchPollFlows(nFlows)
	t0 := time.Now()
	a.PollWithWiFiAtEpochOwned(flows, nil, false, t0, t0.Unix())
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
		now := t0.Add(time.Duration(i+1) * time.Second)
		a.PollWithWiFiAtEpochOwned(flows, nil, false, now, now.Unix())
	}
}

func BenchmarkAggregatorPollOwned(b *testing.B) {
	for _, fast := range []bool{false, true} {
		for _, n := range []int{500, 2000} {
			for _, every := range []int{0, 10, 1} {
				b.Run(fmt.Sprintf("fast=%v/flows=%d/active-1-of-%d", fast, n, every), func(b *testing.B) {
					benchmarkPollOwned(b, n, every, fast)
				})
			}
		}
	}
}
