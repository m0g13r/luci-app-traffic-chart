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

// This differential keeps the legacy text input at transaction granularity,
// as tcpdump's DNS decoder presents a completed DNS message. The native side
// receives the exact same DNS/TCP byte stream as TCP packets with coalescing,
// segmentation, reordering, and an identical retransmission.
func TestDNSOverTCPReassemblySeedMapMatchesShippedBusyBoxReader(t *testing.T) {
	if testing.Short() {
		t.Skip("seeded shell differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_001_000)

	for _, ipv6 := range []bool{false, true} {
		ipv6 := ipv6
		name, textProto := "ipv4", "IP"
		client, server := "192.0.2.44", "198.51.100.53"
		if ipv6 {
			name, textProto = "ipv6", "IP6"
			client, server = "2001:db8:44::44", "2001:db8:53::53"
		}
		t.Run(name, func(t *testing.T) {
			r := rand.New(rand.NewSource(310_000 + int64(dnsTestBoolInt(ipv6))))
			txs := make([]dnsSeedTx, 6)
			const sport = uint16(43123)
			queryFrames := make([][]byte, len(txs))
			responseFrames := make([][]byte, len(txs))
			var textInput strings.Builder
			clientSeq, serverSeq := uint32(0x10000), uint32(0x90000)
			for i := range txs {
				tx := &txs[i]
				tx.client, tx.server, tx.sport = client, server, sport
				tx.qid = uint16(0x4100 + i)
				tx.rid = tx.qid
				tx.qname = fmt.Sprintf("seg%d-%d.example.test", dnsTestBoolInt(ipv6), i)
				tx.qtype = "A"
				kind := "A"
				if i%2 == 1 {
					tx.qtype, kind = "AAAA", "AAAA"
				}
				tx.query = true
				tx.answers = []dnsSeedRR{{owner: tx.qname, kind: kind, rdata: dnsSeedAddr(r, kind == "AAAA"), ttl: 300}}

				queryFrames[i] = dnsTCPFrame(tx.queryWire())
				responseWire := tx.responseWire()
				if i%2 == 1 {
					responseWire = tx.responseWireCompressed()
				}
				responseFrames[i] = dnsTCPFrame(responseWire)
				textInput.WriteString(tx.queryTCPText(textProto, now, clientSeq, queryFrames[i], true))
				textInput.WriteString(tx.responseTCPText(textProto, now, serverSeq, responseFrames[i], true))
				clientSeq += uint32(len(queryFrames[i]))
				serverSeq += uint32(len(responseFrames[i]))
			}

			out := t.TempDir()
			rules := writeFixtureFile(t, out, "domains", "")
			observer := newDNSObserver(out, rules, 48*3600, nil)
			assembler := newDNSTCPAssembler()
			var sni *sniReader
			base := time.Unix(now, 0)

			feed := func(src, dst string, srcPort, dstPort uint16, seq uint32, payload []byte, at time.Time) {
				t.Helper()
				raw := dnsSeedTCPPacket(src, dst, srcPort, dstPort, seq, payload, ipv6)
				packet, ok := parseNetworkPacket(raw)
				if !ok {
					t.Fatal("constructed DNS/TCP segment did not decode")
				}
				processNativeCapturePacket(observer, sni, assembler, packet, at, nil, nil, false)
			}

			// One segment contains the first two DNS messages (coalesced frames).
			queryPrefix := append(append([]byte(nil), queryFrames[0]...), queryFrames[1]...)
			responsePrefix := append(append([]byte(nil), responseFrames[0]...), responseFrames[1]...)
			feed(client, server, sport, 53, 0x10000, queryPrefix, base)
			feed(server, client, 53, sport, 0x90000, responsePrefix, base.Add(time.Millisecond))

			// The third frame is split into three pieces. Its tail arrives before
			// the middle, and the first piece is retransmitted byte-for-byte.
			queryThirdSeq := uint32(0x10000 + len(queryPrefix))
			responseThirdSeq := uint32(0x90000 + len(responsePrefix))
			queryThird := queryFrames[2]
			responseThird := responseFrames[2]
			q1, q2 := len(queryThird)/3, 2*len(queryThird)/3
			r1, r2 := len(responseThird)/3, 2*len(responseThird)/3
			if q1 == 0 || q2 <= q1 || r1 == 0 || r2 <= r1 {
				t.Fatal("DNS/TCP seed frame too short for segmented fixture")
			}
			feed(client, server, sport, 53, queryThirdSeq+uint32(q2), queryThird[q2:], base.Add(2*time.Millisecond))
			feed(client, server, sport, 53, queryThirdSeq, queryThird[:q1], base.Add(3*time.Millisecond))
			feed(client, server, sport, 53, queryThirdSeq, queryThird[:q1], base.Add(4*time.Millisecond)) // duplicate retransmit
			feed(client, server, sport, 53, queryThirdSeq+uint32(q1), queryThird[q1:q2], base.Add(5*time.Millisecond))

			feed(server, client, 53, sport, responseThirdSeq+uint32(r2), responseThird[r2:], base.Add(6*time.Millisecond))
			feed(server, client, 53, sport, responseThirdSeq, responseThird[:r1], base.Add(7*time.Millisecond))
			feed(server, client, 53, sport, responseThirdSeq, responseThird[:r1], base.Add(8*time.Millisecond)) // duplicate retransmit
			feed(server, client, 53, sport, responseThirdSeq+uint32(r1), responseThird[r1:r2], base.Add(9*time.Millisecond))

			// Remaining query/response frames are each coalesced into one segment.
			var queryRest, responseRest []byte
			for i := 3; i < len(txs); i++ {
				queryRest = append(queryRest, queryFrames[i]...)
				responseRest = append(responseRest, responseFrames[i]...)
			}
			queryRestSeq := queryThirdSeq + uint32(len(queryThird))
			responseRestSeq := responseThirdSeq + uint32(len(responseThird))
			feed(client, server, sport, 53, queryRestSeq, queryRest, base.Add(10*time.Millisecond))
			feed(server, client, 53, sport, responseRestSeq, responseRest, base.Add(11*time.Millisecond))

			want := runShippedDNSOnce(t, textInput.String(), now)
			if strings.TrimSpace(want) == "" {
				t.Fatal("BusyBox DNS/TCP fixture produced no dns.map rows")
			}
			if err := observer.flush(now+100, true); err != nil {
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
				t.Fatalf("segmented/coalesced DNS/TCP dns.map differs\ninput:\n%s\nGo:\n%s\nBusyBox:\n%s", textInput.String(), got, want)
			}
			if got != want {
				t.Errorf("segmented/coalesced DNS/TCP rows match but order differs\nGo:\n%s\nBusyBox:\n%s", got, want)
			}
		})
	}
}

func dnsTestBoolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
