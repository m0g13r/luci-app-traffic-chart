package traffic

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// A FIN+payload retransmission must not recreate a closed mid-capture stream
// or produce a duplicate DNS transaction. The reverse direction closes at the
// same time independently; compare the resulting map with the shipped reader.
func TestDNSOverTCPSimultaneousFINRetransmissionsMatchBusyBoxReader(t *testing.T) {
	if testing.Short() {
		t.Skip("BusyBox end-to-end differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_003_400)

	for _, ipv6 := range []bool{false, true} {
		ipv6 := ipv6
		name, textProto := "ipv4", "IP"
		client, server := "192.0.2.40", "198.51.100.53"
		if ipv6 {
			name, textProto = "ipv6", "IP6"
			client, server = "2001:db8:40::40", "2001:db8:53::53"
		}
		t.Run(name, func(t *testing.T) {
			tx := dnsSeedTx{
				client: client, server: server, sport: 53040,
				qid: 0x5c40, rid: 0x5c40,
				qname: "simultaneous-fin-retransmit.example.test", qtype: "A", query: true,
				answers: []dnsSeedRR{{owner: "simultaneous-fin-retransmit.example.test", kind: "A", rdata: "203.0.113.40", ttl: 300}},
			}
			queryFrame := dnsTCPFrame(tx.queryWire())
			responseFrame := dnsTCPFrame(tx.responseWire())
			const clientISN, serverISN = uint32(4100), uint32(9100)
			clientDataSeq, serverDataSeq := clientISN+1, serverISN+1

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
					t.Fatal("constructed DNS/TCP segment did not decode")
				}
				processNativeCapturePacket(observer, sni, assembler, packet, at, nil, nil, false)
			}

			// Both directional streams observe the handshake before either side
			// sends its DNS frame and FIN.
			feed(client, server, tx.sport, 53, clientISN, nil, 0x02, base)
			feed(server, client, 53, tx.sport, serverISN, nil, 0x12, base.Add(time.Millisecond))
			feed(client, server, tx.sport, 53, clientDataSeq, queryFrame, 0x19, base.Add(2*time.Millisecond))
			feed(server, client, 53, tx.sport, serverDataSeq, responseFrame, 0x19, base.Add(1*time.Second))

			// Retransmit both original FIN+payload segments. They must be ignored
			// while each direction's own closed-state tombstone remains active.
			feed(client, server, tx.sport, 53, clientDataSeq, queryFrame, 0x19, base.Add(2*time.Second))
			feed(server, client, 53, tx.sport, serverDataSeq, responseFrame, 0x19, base.Add(3*time.Second))
			// A delayed RST must not erase the tombstone and make the next FIN
			// retransmission look like a fresh mid-capture DNS stream.
			feed(client, server, tx.sport, 53, clientDataSeq+uint32(len(queryFrame)), nil, 0x04, base.Add(4*time.Second))
			feed(client, server, tx.sport, 53, clientDataSeq, queryFrame, 0x19, base.Add(5*time.Second))

			forwardKey := strings.Join([]string{client, "53040", server, "53"}, "|")
			reverseKey := strings.Join([]string{server, "53", client, "53040"}, "|")
			for _, key := range []string{forwardKey, reverseKey} {
				if stream := assembler.streams[key]; stream == nil || !stream.closed {
					t.Fatalf("simultaneous FIN did not retain closed directional state for %s: %+v", key, stream)
				}
			}

			text := tx.queryTCPText(textProto, now, clientDataSeq, queryFrame, true) +
				tx.responseTCPText(textProto, now+1, serverDataSeq, responseFrame, true)
			want := runShippedDNSOnce(t, text, now)
			if strings.TrimSpace(want) == "" {
				t.Fatal("BusyBox simultaneous-FIN fixture produced no dns.map rows")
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
				t.Fatalf("simultaneous-FIN/retransmission dns.map differs\ninput:\n%s\nGo:\n%s\nBusyBox:\n%s", text, got, want)
			}
			if got != want {
				t.Errorf("simultaneous-FIN dns.map rows match but order differs\nGo:\n%s\nBusyBox:\n%s", got, want)
			}
		})
	}
}
