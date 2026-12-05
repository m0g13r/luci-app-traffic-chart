package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Inbound (WAN-initiated, DNAT) flows reach the per-flow resolver with the
// original tuple src = WAN peer. The shipped trafficchart-agg names such a flow
// through the same SNI fallbacks as an outbound one, in particular the global
// server-address fallback (sni_ipname, DNS_ANY_CLIENT) that does not depend on
// the client. The randomized SNI seeds never produce an SNI row for the peer of
// an inbound flow, so this fixed scenario compares that path explicitly.

func seedCTLine(proto, osrc, odst string, osp, odp int, rsrc, rdst string, rsp, rdp int, op, ob, rp, rb int) string {
	state, ttl, pnum := "", "20", "17"
	if proto == "tcp" {
		state, ttl, pnum = " ESTABLISHED", "300", "6"
	}
	return fmt.Sprintf("ipv4     2 %s      %s %s%s src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d [ASSURED] mark=0 use=2",
		proto, pnum, ttl, state, osrc, odst, osp, odp, op, ob, rsrc, rdst, rsp, rdp, rp, rb)
}

func seedInboundSNISnapshots(polls int) []string {
	out := make([]string, polls)
	for p := 0; p < polls; p++ {
		k := p + 1
		lines := []string{
			// WAN peer -> router:8080, DNAT to 192.168.1.12:25565
			seedCTLine("tcp", "1.1.1.1", "203.0.113.5", 36720, 8080, "192.168.1.12", "1.1.1.1", 25565, 36720, 10*k, 4000*k, 12*k, 9000*k),
			// outbound flows to the same server address
			seedCTLine("tcp", "192.168.1.13", "1.1.1.1", 56566, 25565, "1.1.1.1", "203.0.113.5", 25565, 56566, 7*k, 1500*k, 9*k, 6500*k),
			seedCTLine("tcp", "192.168.1.77", "1.1.1.1", 34127, 22, "1.1.1.1", "203.0.113.5", 22, 34127, 5*k, 900*k, 6*k, 1100*k),
			// a second inbound flow from a peer without any SNI evidence
			seedCTLine("tcp", "198.51.100.7", "203.0.113.5", 40001, 8080, "192.168.1.12", "198.51.100.7", 25565, 40001, 3*k, 700*k, 4*k, 2100*k),
		}
		out[p] = strings.Join(lines, "\n") + "\n"
	}
	return out
}

func TestAggregatorSeedInboundFlowSNIFallbacksMatchShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	for _, tc := range []struct {
		name string
		rows func(exp int64) string
	}{
		{"single SNI name for the server address (global fallback)", func(exp int64) string {
			return fmt.Sprintf("192.168.1.77\t1.1.1.1\t34127\t22\twww.other.example.net\t%d\n", exp)
		}},
		{"two different SNI names make the server address ambiguous", func(exp int64) string {
			return fmt.Sprintf("192.168.1.77\t1.1.1.1\t34127\t22\twww.other.example.net\t%d\n", exp) +
				fmt.Sprintf("192.168.1.10\t1.1.1.1\t41000\t443\tmedia.streamco.tv\t%d\n", exp)
		}},
		{"expired SNI name is ignored", func(exp int64) string {
			return fmt.Sprintf("192.168.1.77\t1.1.1.1\t34127\t22\twww.other.example.net\t%d\n", exp-7300)
		}},
		{"SNI row for the translated inbound tuple", func(exp int64) string {
			return fmt.Sprintf("192.168.1.12\t1.1.1.1\t36720\t25565\tbackend.example.org\t%d\n", exp)
		}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			snapshots := seedInboundSNISnapshots(5)
			// Keep the path shell-safe: this directory is passed to the shipped
			// BusyBox script, while t.TempDir includes the subtest name (with
			// parentheses in the global-fallback case).
			dir, err := os.MkdirTemp("", "trafficchart-agg-sni-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			now := time.Now().Unix()
			sni := filepath.Join(dir, "sni.map")
			if err := os.WriteFile(sni, []byte(tc.rows(now+7200)), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sni+".ver", []byte("1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, dir)
			compareGoWithShipped(t, snapshots, want, "", "", func(a *Aggregator, _ time.Time) {
				a.cfg.SNIMap = sni
				a.cfg.OutputDir = dir
			})
		})
	}
}
