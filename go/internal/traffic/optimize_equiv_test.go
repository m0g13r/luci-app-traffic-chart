package traffic

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fbnameReference is the pre-optimization implementation, kept to prove the
// allocation-free version returns byte-identical labels.
func fbnameReference(sv, proto string) string {
	if i := strings.IndexByte(sv, '|'); i >= 0 {
		pt, _ := strconv.Atoi(sv[i+1:])
		if v, ok := portNames[proto+"/"+strconv.Itoa(pt)]; ok {
			return v
		}
		if pt < 32768 {
			return "[" + sv[:i] + "/" + strconv.Itoa(pt) + "]"
		}
	}
	return "[" + proto + "]"
}

func TestFbnameMatchesReference(t *testing.T) {
	protos := []string{"tcp", "udp", "icmp", "sctp", "", "gre", "a-very-long-protocol-name-exceeding-the-stack-buffer"}
	ports := []string{"0", "22", "53", "443", "8443", "5353", "32767", "32768", "65535", "-1", "x", "", "99999"}
	for _, p := range protos {
		for _, sp := range protos {
			for _, port := range ports {
				for _, sv := range []string{sp + "|" + port, port, "|" + port, sp + "|"} {
					if got, want := fbname(sv, p), fbnameReference(sv, p); got != want {
						t.Fatalf("fbname(%q,%q)=%q want %q", sv, p, got, want)
					}
				}
			}
		}
	}
}

func TestLegacyIPv6ShortIPv4UsesSameText(t *testing.T) {
	for _, s := range []string{"192.168.1.1", "0.0.0.0", "255.255.255.255", "10.0.0.7"} {
		ip := netip.MustParseAddr(s)
		for i := 0; i < 2; i++ { // second call is served from the cache
			if got := legacyIPv6Short(ip); got != ip.String() {
				t.Fatalf("legacyIPv6Short(%s)=%q want %q", s, got, ip.String())
			}
		}
	}
}

// TestScratchMapsReusedWithoutStaleState polls a changing flow set and checks
// that the recycled seen/FASTPATH maps never leak entries from earlier polls.
func TestScratchMapsReusedWithoutStaleState(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, FastPath: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	t0 := time.Now()
	all := benchPollFlows(40)
	a.PollWithWiFiAtEpochOwned(append([]Flow(nil), all...), nil, false, t0, t0.Unix())
	for i := 1; i <= 6; i++ {
		// Alternate between the full set and a disjoint subset.
		set := append([]Flow(nil), all...)
		if i%2 == 0 {
			set = set[:5]
		}
		now := t0.Add(time.Duration(i) * time.Second)
		a.PollWithWiFiAtEpochOwned(set, nil, false, now, now.Unix())
		if len(a.fastEligible) > len(set) {
			t.Fatalf("poll %d: fastEligible holds %d entries for %d flows (stale entries leaked)", i, len(a.fastEligible), len(set))
		}
		for k := range a.fastEligible {
			found := false
			for _, f := range set {
				if f.Key() == k {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("poll %d: stale fastEligible key %q", i, k)
			}
		}
	}
}
