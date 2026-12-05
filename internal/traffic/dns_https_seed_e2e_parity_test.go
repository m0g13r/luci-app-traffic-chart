package traffic

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// Seeded differential for HTTPS/SVCB answers: AliasMode and ServiceMode RRs
// with ipv4hint/ipv6hint in either order, followed by an A answer for the
// target so alias propagation is exercised. Text for trafficchart-dns, wire
// for the native observer; dns.map must agree.

func TestDNSHTTPSSeedMapMatchesShippedTrafficchartDNSUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("seeded shell differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_000_000)
	for seed := int64(1); seed <= 50; seed++ {
		seed := seed
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			r := rand.New(rand.NewSource(seed))
			type step struct {
				text   string
				client string
				sport  uint16
				wire   []byte
				isResp bool
			}
			var steps []step
			ts := now
			client, server := "192.0.2.10", "198.51.100.53"
			for i, n := 0, 2+r.Intn(3); i < n; i++ {
				sport := uint16(41000 + i)
				id := uint16(2000 + r.Intn(60000))
				name := dnsSeedName(r)
				target := []string{".", name, dnsSeedName(r)}[r.Intn(3)]
				priority := []uint16{0, 1, 1, 2, 16}[r.Intn(5)]
				var v4, v6 []string
				var params []byte
				var hintText []string
				kinds := r.Perm(2)
				for _, k := range kinds {
					if k == 0 && r.Intn(3) != 0 {
						var raw []byte
						for j, m := 0, 1+r.Intn(3); j < m; j++ {
							a := dnsSeedAddr(r, false)
							v4 = append(v4, a)
							b := netip.MustParseAddr(a).As4()
							raw = append(raw, b[:]...)
						}
						params = appendSVCBParam(params, 4, raw)
						hintText = append(hintText, "ipv4hint "+strings.Join(v4, ","))
					}
					if k == 1 && r.Intn(3) != 0 {
						var raw []byte
						for j, m := 0, 1+r.Intn(2); j < m; j++ {
							a := dnsSeedAddr(r, true)
							v6 = append(v6, a)
							b := netip.MustParseAddr(a).As16()
							raw = append(raw, b[:]...)
						}
						params = appendSVCBParam(params, 6, raw)
						hintText = append(hintText, "ipv6hint "+strings.Join(v6, ","))
					}
				}
				targetText := "."
				if target != "." {
					targetText = target + "."
				}
				q := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ HTTPS? %s.\n", ts, client, sport, server, id, name)
				rs := fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 %s. 120 IN HTTPS %d %s", ts+1, server, client, sport, id, name, priority, targetText)
				if len(hintText) > 0 {
					rs += " " + strings.Join(hintText, " ")
				}
				rs += "\n"
				steps = append(steps, step{text: q, client: client, sport: sport, wire: testDNSMultiQuestionQuery(id, struct {
					name          string
					qtype, qclass uint16
				}{name, 65, 1})})
				steps = append(steps, step{text: rs, client: client, sport: sport, wire: testDNSSVCBResponse(id, name, priority, target, params), isResp: true})
				ts += 2
				if target != "." && target != name && r.Intn(2) == 0 {
					tx := dnsSeedTx{client: client, server: server, sport: uint16(42000 + i), qid: id + 1, rid: id + 1, qname: target, qtype: "A", query: true,
						answers: []dnsSeedRR{{owner: target, kind: "A", rdata: dnsSeedAddr(r, false), ttl: 300}}}
					steps = append(steps, step{text: tx.queryText(ts), client: client, sport: tx.sport, wire: tx.queryWire()})
					steps = append(steps, step{text: tx.responseText(ts + 1), client: client, sport: tx.sport, wire: tx.responseWire(), isResp: true})
					ts += 2
				}
			}
			var text strings.Builder
			for _, s := range steps {
				text.WriteString(s.text)
			}
			want := runShippedDNSOnce(t, text.String(), now)

			out := t.TempDir()
			observer := newDNSObserver(out, writeFixtureFile(t, out, "domains", ""), 48*3600, nil)
			at := now
			for _, s := range steps {
				if s.isResp {
					observer.processDNSMessage(server, s.client, 53, s.sport, "udp", s.wire, time.Unix(at+1, 0))
					at += 2
				} else {
					observer.processDNSMessage(s.client, server, s.sport, 53, "udp", s.wire, time.Unix(at, 0))
				}
			}
			if err := observer.flush(now, true); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(filepath.Join(out, "dns.map"))
			got := string(raw)
			rows := func(s string) string {
				l := strings.Split(strings.TrimRight(s, "\n"), "\n")
				sort.Strings(l)
				return strings.Join(l, "\n")
			}
			if rows(got) != rows(want) {
				t.Fatalf("dns.map rows differ\ninput:\n%s\nGo:\n%s\nAWK:\n%s", text.String(), got, want)
			}
			if got != want {
				t.Errorf("same rows, different order\nGo:\n%s\nAWK:\n%s", got, want)
			}
		})
	}
}
