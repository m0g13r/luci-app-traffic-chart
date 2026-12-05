package traffic

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// This end-to-end differential interleaves two independent DNS/TCP 5-tuples.
// Both clients send SYN+payload; one flow retransmits the same SYN+payload
// after an out-of-order tail has been buffered. The legacy BusyBox reader sees
// the same completed DNS transactions as tcpdump-style text summaries.
func TestConcurrentDNSOverTCPFlowsWithSYNPayloadMatchBusyBoxReader(t *testing.T) {
	if testing.Short() {
		t.Skip("BusyBox end-to-end differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_003_120)

	for _, ipv6 := range []bool{false, true} {
		ipv6 := ipv6
		ipVersion := "ipv4"
		protoText := "IP"
		clientA, clientB, server := "192.0.2.10", "192.0.2.11", "198.51.100.53"
		if ipv6 {
			ipVersion, protoText = "ipv6", "IP6"
			clientA, clientB, server = "2001:db8:10::10", "2001:db8:11::11", "2001:db8:53::53"
		}
		t.Run(ipVersion, func(t *testing.T) {
			txs := []dnsSeedTx{
				{
					client: clientA, server: server, sport: 53001, qid: 0x5a01, rid: 0x5a01,
					qname: "flow-a.concurrent.example.test", qtype: "A", query: true,
					answers: []dnsSeedRR{{owner: "flow-a.concurrent.example.test", kind: "A", rdata: "203.0.113.10", ttl: 300}},
				},
				{
					client: clientB, server: server, sport: 53002, qid: 0x5a02, rid: 0x5a02,
					qname: "flow-b.concurrent.example.test", qtype: "AAAA", query: true,
					answers: []dnsSeedRR{{owner: "flow-b.concurrent.example.test", kind: "AAAA", rdata: "2001:db8::22", ttl: 300}},
				},
			}
			queryFrames := make([][]byte, len(txs))
			responseFrames := make([][]byte, len(txs))
			var textInput strings.Builder
			clientISN := []uint32{1000, 2000}
			serverISN := []uint32{9000, 19000}
			for i := range txs {
				tx := &txs[i]
				queryFrames[i] = dnsTCPFrame(tx.queryWire())
				responseFrames[i] = dnsTCPFrame(tx.responseWire())
				textInput.WriteString(tx.queryTCPText(protoText, now, clientISN[i]+1, queryFrames[i], true))
				textInput.WriteString(tx.responseTCPText(protoText, now, serverISN[i]+1, responseFrames[i], true))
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

			// Flow A begins with SYN+payload. Its final third arrives first,
			// then the identical SYN+payload is retransmitted, and finally the
			// middle third fills the gap and completes exactly one DNS frame.
			qa := queryFrames[0]
			q1, q2 := len(qa)/3, 2*len(qa)/3
			if q1 == 0 || q2 <= q1 {
				t.Fatal("flow A query frame too short for segmented fixture")
			}
			feed(clientA, server, txs[0].sport, 53, clientISN[0], qa[:q1], 0x12, base)

			// Flow B is independent and completes while flow A remains partial.
			feed(clientB, server, txs[1].sport, 53, clientISN[1], queryFrames[1], 0x12, base.Add(time.Millisecond))
			feed(clientA, server, txs[0].sport, 53, clientISN[0]+1+uint32(q2), qa[q2:], 0x18, base.Add(2*time.Millisecond))
			feed(clientA, server, txs[0].sport, 53, clientISN[0], qa[:q1], 0x12, base.Add(3*time.Millisecond))
			feed(clientA, server, txs[0].sport, 53, clientISN[0]+1+uint32(q1), qa[q1:q2], 0x18, base.Add(4*time.Millisecond))

			// Responses use the reverse directional tuples and are interleaved
			// in the same way: A has a partial SYN+payload plus a reordered tail;
			// B completes independently before A's gap is filled.
			ra := responseFrames[0]
			r1, r2 := len(ra)/3, 2*len(ra)/3
			if r1 == 0 || r2 <= r1 {
				t.Fatal("flow A response frame too short for segmented fixture")
			}
			feed(server, clientA, 53, txs[0].sport, serverISN[0], ra[:r1], 0x12, base.Add(5*time.Millisecond))
			feed(server, clientB, 53, txs[1].sport, serverISN[1], responseFrames[1], 0x12, base.Add(6*time.Millisecond))
			feed(server, clientA, 53, txs[0].sport, serverISN[0]+1+uint32(r2), ra[r2:], 0x18, base.Add(7*time.Millisecond))
			feed(server, clientA, 53, txs[0].sport, serverISN[0], ra[:r1], 0x12, base.Add(8*time.Millisecond))
			feed(server, clientA, 53, txs[0].sport, serverISN[0]+1+uint32(r1), ra[r1:r2], 0x18, base.Add(9*time.Millisecond))

			want := runShippedDNSOnce(t, textInput.String(), now)
			if strings.TrimSpace(want) == "" {
				t.Fatal("BusyBox concurrent DNS/TCP fixture produced no dns.map rows")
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
				t.Fatalf("concurrent SYN+payload DNS/TCP dns.map differs\ninput:\n%s\nGo:\n%s\nBusyBox:\n%s", textInput.String(), got, want)
			}
			if got != want {
				t.Errorf("concurrent DNS/TCP rows match but order differs\nGo:\n%s\nBusyBox:\n%s", got, want)
			}
			if len(assembler.streams) != 4 {
				t.Errorf("active directional DNS/TCP streams = %d, want four independent directions", len(assembler.streams))
			}
		})
	}
}
