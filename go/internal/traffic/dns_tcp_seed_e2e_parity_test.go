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

// This differential compares the legacy text reader with the native DNS/TCP
// wire path. The BusyBox side receives tcpdump-shaped TCP summaries both with
// and without a visible DNS ID. Go receives TCP segments carrying the two-byte
// DNS length prefix and the DNS message itself.
func TestDNSOverTCPSeedMapMatchesShippedTrafficchartDNSUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("seeded shell differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_000_500)

	for _, ipv6 := range []bool{false, true} {
		ipVersion := "ipv4"
		protoText := "IP"
		if ipv6 {
			ipVersion = "ipv6"
			protoText = "IP6"
		}
		t.Run(ipVersion, func(t *testing.T) {
			for _, compressed := range []bool{false, true} {
				compression := "uncompressed"
				if compressed {
					compression = "compressed"
				}
				t.Run(compression, func(t *testing.T) {
					for _, idVisible := range []bool{false, true} {
						idMode := "id-omitted"
						if idVisible {
							idMode = "id-visible"
						}
						t.Run(idMode, func(t *testing.T) {
							// Run all 40 deterministic seeds through one shipped-shell
							// oracle invocation. The former per-seed process launch did the
							// same work 40 times per mode and dominated the full suite's
							// runtime without increasing coverage.
							var text strings.Builder
							out := t.TempDir()
							rules := writeFixtureFile(t, out, "domains", "")
							observer := newDNSObserver(out, rules, 48*3600, nil)
							dnsTCP := newDNSTCPAssembler()
							var sni *sniReader

							for seed := int64(1); seed <= 40; seed++ {
								r := rand.New(rand.NewSource(seed + 93000))
								txs := dnsSeedTransactions(seed + 93000)
								ts := now
								client := dnsSeedAddr(r, ipv6)
								server := dnsSeedAddr(r, ipv6)
								sport := uint16(42000 + seed) // unique TCP flow per seed
								clientSeq := uint32(1000)
								serverSeq := uint32(5000)

								for i := range txs {
									tx := txs[i]
									tx.query = true
									tx.rid = tx.qid
									tx.client = client
									tx.server = server
									tx.sport = sport
									// Guarantee one direct address mapping in every transaction,
									// in addition to the seeded CNAME/A/AAAA answer sequence.
									kind := "A"
									if tx.qtype == "AAAA" {
										kind = "AAAA"
									}
									tx.answers = append(tx.answers, dnsSeedRR{
										owner: tx.qname,
										kind:  kind,
										rdata: dnsSeedAddr(r, kind == "AAAA"),
										ttl:   120,
									})

									query := dnsTCPFrame(tx.queryWire())
									responseWire := tx.responseWire()
									if compressed {
										responseWire = tx.responseWireCompressed()
									}
									response := dnsTCPFrame(responseWire)

									text.WriteString(tx.queryTCPText(protoText, ts, clientSeq, query, idVisible))
									rawQuery := dnsSeedTCPPacket(tx.client, tx.server, tx.sport, 53, clientSeq, query, ipv6)
									parsedQuery, ok := parseNetworkPacket(rawQuery)
									if !ok {
										t.Fatal("DNS/TCP query packet did not decode")
									}
									processNativeCapturePacket(observer, sni, dnsTCP, parsedQuery, time.Unix(ts, 0), nil, nil, false)
									clientSeq += uint32(len(query))
									ts++

									text.WriteString(tx.responseTCPText(protoText, ts, serverSeq, response, idVisible))
									rawResponse := dnsSeedTCPPacket(tx.server, tx.client, 53, tx.sport, serverSeq, response, ipv6)
									parsedResponse, ok := parseNetworkPacket(rawResponse)
									if !ok {
										t.Fatal("DNS/TCP response packet did not decode")
									}
									processNativeCapturePacket(observer, sni, dnsTCP, parsedResponse, time.Unix(ts, 0), nil, nil, false)
									serverSeq += uint32(len(response))
									ts++
								}
							}

							want := runShippedDNSOnce(t, text.String(), now)
							if strings.TrimSpace(want) == "" {
								t.Fatal("BusyBox DNS/TCP fixture produced no dns.map rows")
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
								t.Fatalf("DNS/TCP dns.map rows differ across 40 seeds\\nGo:\\n%s\\nAWK:\\n%s", got, want)
							}
							if got != want {
								t.Errorf("DNS/TCP rows match but order differs\\nGo:\\n%s\\nAWK:\\n%s", got, want)
							}
						})
					}
				})
			}
		})
	}
}

func dnsSeedTCPPacket(src, dst string, srcPort, dstPort uint16, seq uint32, payload []byte, ipv6 bool) []byte {
	if ipv6 {
		return makeIPv6TCP(src, dst, srcPort, dstPort, seq, payload)
	}
	return makeIPv4TCP(src, dst, srcPort, dstPort, seq, payload)
}

func (tx dnsSeedTx) queryTCPText(ipVersion string, ts int64, seq uint32, framed []byte, idVisible bool) string {
	id := ""
	if idVisible {
		id = fmt.Sprintf("%d+ ", tx.qid)
	}
	return fmt.Sprintf("%d %s %s.%d > %s.53: Flags [P.], seq %d:%d, ack 1, win 65535, length %d %s%s? %s.\n",
		ts, ipVersion, tx.client, tx.sport, tx.server, seq, seq+uint32(len(framed)), len(framed), id, tx.qtype, tx.qname)
}

func (tx dnsSeedTx) responseTCPText(ipVersion string, ts int64, seq uint32, framed []byte, idVisible bool) string {
	var records []string
	for _, answer := range tx.answers {
		value := answer.rdata
		if answer.kind == "CNAME" {
			value += "."
		}
		records = append(records, fmt.Sprintf("%s. %d IN %s %s", answer.owner, answer.ttl, answer.kind, value))
	}
	id := ""
	if idVisible {
		id = fmt.Sprintf("%d ", tx.rid)
	}
	return fmt.Sprintf("%d %s %s.53 > %s.%d: Flags [P.], seq %d:%d, ack 1, win 65535, length %d %s%d/0/0 %s\n",
		ts, ipVersion, tx.server, tx.client, tx.sport, seq, seq+uint32(len(framed)), len(framed), id, len(tx.answers), strings.Join(records, ", "))
}
