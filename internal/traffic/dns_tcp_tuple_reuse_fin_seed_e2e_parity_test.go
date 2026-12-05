package traffic

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// A delayed FIN from a prior TCP incarnation must not suppress a DNS
// transaction on a subsequently reused 5-tuple. Compare the native wire path
// with the shipped BusyBox reader for both IP versions.
func TestDNSOverTCPStaleFINAfterTupleReuseMatchesBusyBoxReader(t *testing.T) {
	if testing.Short() {
		t.Skip("BusyBox end-to-end differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_003_220)

	for _, ipv6 := range []bool{false, true} {
		ipv6 := ipv6
		ipVersion, protoText := "ipv4", "IP"
		client, server := "192.0.2.30", "198.51.100.53"
		if ipv6 {
			ipVersion, protoText = "ipv6", "IP6"
			client, server = "2001:db8:30::30", "2001:db8:53::53"
		}
		t.Run(ipVersion, func(t *testing.T) {
			tx := dnsSeedTx{
				client: client, server: server, sport: 53031,
				qid: 0x5b31, rid: 0x5b31,
				qname: "tuple-reuse.new.example.test", qtype: "AAAA", query: true,
				answers: []dnsSeedRR{{owner: "tuple-reuse.new.example.test", kind: "AAAA", rdata: "2001:db8::31", ttl: 300}},
			}
			queryFrame := dnsTCPFrame(tx.queryWire())
			responseFrame := dnsTCPFrame(tx.responseWire())
			const oldISN, newISN, serverISN = uint32(310), uint32(300), uint32(900)
			const split = 13
			if len(queryFrame) <= split {
				t.Fatal("query frame too short for tuple-reuse fixture")
			}

			out := t.TempDir()
			rules := writeFixtureFile(t, out, "domains", "")
			observer := newDNSObserver(out, rules, 48*3600, nil)
			assembler := newDNSTCPAssembler()
			var sni *sniReader
			base := time.Unix(now, 0)
			feed := func(src, dst string, srcPort, dstPort uint16, seq uint32, payload []byte, flags byte, at time.Time) {
				t.Helper()
				raw := dnsSeedTCPPacket(src, dst, srcPort, dstPort, seq, payload, ipv6)
				if ipv6 {
					raw[53] = flags
				} else {
					raw[33] = flags
				}
				packet, ok := parseNetworkPacket(raw)
				if !ok {
					t.Fatal("constructed DNS/TCP packet did not decode")
				}
				processNativeCapturePacket(observer, sni, assembler, packet, at, nil, nil, false)
			}

			// An older incarnation has an incomplete DNS frame on the same
			// 5-tuple. Its current receive sequence is retained as the stale FIN
			// sequence that arrives after the new SYN below.
			oldQuery := testDNSQuery(0x5b30, "tuple-reuse.old.example.test", 1)
			oldFrame := dnsTCPFrame(oldQuery)
			oldPrefix := oldFrame[:9]
			feed(client, server, tx.sport, 53, oldISN, nil, 0x02, base)
			feed(client, server, tx.sport, 53, oldISN+1, oldPrefix, 0x18, base.Add(time.Millisecond))
			oldNext := oldISN + 1 + uint32(len(oldPrefix))

			// The same tuple is reopened with a new ISN. A delayed FIN for the
			// old incarnation must be ignored while this query is incomplete.
			feed(client, server, tx.sport, 53, newISN, nil, 0x02, base.Add(2*time.Millisecond))
			feed(client, server, tx.sport, 53, newISN+1, queryFrame[:split], 0x18, base.Add(3*time.Millisecond))
			feed(client, server, tx.sport, 53, oldNext, nil, 0x01, base.Add(4*time.Millisecond))
			middle := 2 * len(queryFrame) / 3
			if middle <= split || newISN+1+uint32(middle) <= oldNext {
				t.Fatalf("fixture does not cross the stale FIN position before DNS frame completion: middle=%d fin=%d", middle, oldNext)
			}
			feed(client, server, tx.sport, 53, newISN+1+uint32(split), queryFrame[split:middle], 0x18, base.Add(5*time.Millisecond))
			feed(client, server, tx.sport, 53, newISN+1+uint32(middle), queryFrame[middle:], 0x18, base.Add(6*time.Millisecond))
			feed(server, client, 53, tx.sport, serverISN+1, responseFrame, 0x18, base.Add(7*time.Millisecond))

			text := tx.queryTCPText(protoText, now, newISN+1, queryFrame, true) +
				tx.responseTCPText(protoText, now, serverISN+1, responseFrame, true)
			want := runShippedDNSOnce(t, text, now)
			if strings.TrimSpace(want) == "" {
				t.Fatal("BusyBox tuple-reuse fixture produced no dns.map rows")
			}
			if err := observer.flush(now+100, true); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(out, "dns.map"))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			got := string(raw)
			rows := func(value string) []string {
				lines := strings.Split(strings.TrimRight(value, "\n"), "\n")
				sort.Strings(lines)
				return lines
			}
			if strings.Join(rows(got), "\n") != strings.Join(rows(want), "\n") {
				t.Fatalf("stale-FIN tuple-reuse dns.map differs\ninput:\n%s\nGo:\n%s\nBusyBox:\n%s", text, got, want)
			}
			if got != want {
				t.Errorf("stale-FIN dns.map rows match but order differs\nGo:\n%s\nBusyBox:\n%s", got, want)
			}
		})
	}
}
