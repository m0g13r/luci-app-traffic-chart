package traffic

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The earlier DNS seed differential used IPv4 packet endpoints. This variant
// runs the same query/answer cases through tcpdump's IP6 text form and IPv6
// wire endpoints, so endpoint_ip()/v6full() in the shipped BusyBox reader are
// compared directly with canonicalDNSIP() in the Go observer.
func TestDNSIPv6EndpointSeedMapMatchesShippedTrafficchartDNSUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("seeded shell differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_000_100)

	for _, compressed := range []bool{false, true} {
		name := "uncompressed"
		if compressed {
			name = "compressed"
		}
		t.Run(name, func(t *testing.T) {
			for seed := int64(1); seed <= 60; seed++ {
				seed := seed
				t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
					r := rand.New(rand.NewSource(seed + 81000))
					client := dnsSeedAddr(r, true)
					server := dnsSeedAddr(r, true)
					txs := dnsSeedTransactions(seed)
					for i := range txs {
						txs[i].client = client
						txs[i].server = server
					}

					var text strings.Builder
					ts := now
					for _, tx := range txs {
						if tx.query {
							text.WriteString(tx.queryTextIPv6(ts))
						}
						ts++
						text.WriteString(tx.responseTextIPv6(ts))
						ts++
					}
					want := runShippedDNSOnce(t, text.String(), now)

					out := t.TempDir()
					rules := writeFixtureFile(t, out, "domains", "")
					observer := newDNSObserver(out, rules, 48*3600, nil)
					ts = now
					for _, tx := range txs {
						if tx.query {
							observer.processDNSMessage(tx.client, tx.server, tx.sport, 53, "udp", tx.queryWire(), time.Unix(ts, 0))
						}
						ts++
						wire := tx.responseWire()
						if compressed {
							wire = tx.responseWireCompressed()
						}
						observer.processDNSMessage(tx.server, tx.client, 53, tx.sport, "udp", wire, time.Unix(ts, 0))
						ts++
					}
					if err := observer.flush(now, true); err != nil {
						t.Fatal(err)
					}
					raw, err := os.ReadFile(filepath.Join(out, "dns.map"))
					if err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
					got := string(raw)
					rows := func(s string) []string {
						lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
						sort.Strings(lines)
						return lines
					}
					if strings.Join(rows(got), "\n") != strings.Join(rows(want), "\n") {
						t.Fatalf("dns.map rows differ\ninput:\n%s\nGo:\n%s\nAWK:\n%s", text.String(), got, want)
					}
					if got != want {
						t.Errorf("same rows, different order\nGo:\n%s\nAWK:\n%s", got, want)
					}
				})
			}
		})
	}
}

func (tx dnsSeedTx) queryTextIPv6(ts int64) string {
	return fmt.Sprintf("%d IP6 %s.%d > %s.53: %d+ %s? %s.\n", ts, tx.client, tx.sport, tx.server, tx.qid, tx.qtype, tx.qname)
}

func (tx dnsSeedTx) responseTextIPv6(ts int64) string {
	var rrs []string
	for _, answer := range tx.answers {
		value := answer.rdata
		if answer.kind == "CNAME" {
			value += "."
		}
		rrs = append(rrs, fmt.Sprintf("%s. %d IN %s %s", answer.owner, answer.ttl, answer.kind, value))
	}
	return fmt.Sprintf("%d IP6 %s.53 > %s.%d: %d %d/0/0 %s\n", ts, tx.server, tx.client, tx.sport, tx.rid, len(tx.answers), strings.Join(rrs, ", "))
}
