package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// QUIC has no ClientHello of its own in trafficchart-agg. The shipped
// aggregator may reuse an unambiguous TCP SNI observation for the same
// client/server pair, or (when DNS_ANY_CLIENT is enabled) an unambiguous
// global server-IP observation. A stronger client-scoped DNS hostname must
// still win. Compare these rules end-to-end against the unmodified AWK code.
func TestAggregatorSeedQUICSNIFallbacksMatchShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}

	client, server := "192.168.1.77", "1.1.1.1"
	for _, tc := range []struct {
		name      string
		dnsHost   string
		global    bool
		inbound   bool
		ambiguous bool
	}{
		{name: "unambiguous TCP SNI names same-client QUIC flow"},
		{name: "client-scoped DNS hostname remains authoritative for QUIC", dnsHost: "dns.example.net"},
		{name: "inbound QUIC uses raw remote key for global SNI fallback", global: true, inbound: true},
		{name: "ambiguous global SNI does not name inbound QUIC", global: true, inbound: true, ambiguous: true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "trafficchart-agg-quic-sni-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })

			now := time.Now().Unix()
			expiry := now + 7200
			sniMap := filepath.Join(dir, "sni.map")
			// In the first two cases, the SNI row belongs to the same client
			// and server but a different TCP source port. For inbound global
			// fallback it deliberately belongs to a different client: only
			// the raw remote IP can make the lookup succeed.
			sniClient := client
			sniRows := fmt.Sprintf("%s\t%s\t34127\t443\tquic.example.org\t%d\n", sniClient, server, expiry)
			if tc.inbound {
				sniRows = fmt.Sprintf("%s\t%s\t34127\t443\tbackend.example.org\t%d\n", client, server, expiry)
				if tc.ambiguous {
					sniRows += fmt.Sprintf("192.168.1.10\t%s\t41000\t443\tsecond.example.net\t%d\n", server, expiry)
				}
			}
			if err := os.WriteFile(sniMap, []byte(sniRows), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sniMap+".ver", []byte("1\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			dnsMap := filepath.Join(dir, "dns.map")
			dnsOld := filepath.Join(dir, "dns.old")
			if tc.dnsHost != "" {
				dnsRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", client, server, tc.dnsHost, expiry, expiry)
				if err := os.WriteFile(dnsMap, []byte(dnsRow), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dnsMap+".ver", []byte("1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dnsOld, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dnsOld+".ver", []byte("1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var snapshots []string
			for poll := 1; poll <= 5; poll++ {
				var line string
				if tc.inbound {
					// WAN peer -> public endpoint:443, DNAT to LAN:443.
					line = seedCTLine("udp", server, "203.0.113.5", 36720, 443,
						"192.168.1.12", server, 443, 36720,
						2*poll, 800*poll, 3*poll, 1200*poll)
				} else {
					// A single UDP/443 flow deliberately differs from the TCP
					// SNI source-port row, exercising the client/server pair.
					line = seedCTLine("udp", client, server, 34128, 443, server, "203.0.113.5", 443, 34128,
						2*poll, 800*poll, 3*poll, 1200*poll)
				}
				snapshots = append(snapshots, line+"\n")
			}
			extraEnv := []string(nil)
			if tc.global {
				t.Setenv("DNS_ANY_CLIENT", "1")
				extraEnv = append(extraEnv, "DNS_ANY_CLIENT=1")
			}
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, dir, extraEnv...)
			compareGoWithShipped(t, snapshots, want, "", "", func(a *Aggregator, _ time.Time) {
				a.cfg.SNIMap = sniMap
				if tc.global {
					a.cfg.DNSAnyClient = true
				}
				if tc.dnsHost != "" {
					a.cfg.DNSMap = dnsMap
					a.cfg.DNSOldMap = dnsOld
				}
			})
		})
	}
}
