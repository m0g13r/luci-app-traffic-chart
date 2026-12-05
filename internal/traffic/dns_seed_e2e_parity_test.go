package traffic

import (
	"encoding/binary"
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

// Seeded differential for the DNS reader: every transaction is rendered once as
// tcpdump text for the unmodified trafficchart-dns (BusyBox awk) and once as
// wire messages for the native observer; the resulting dns.map must agree.

type dnsSeedRR struct {
	owner, kind, rdata string // kind: A, AAAA, CNAME
	ttl                uint32
}

type dnsSeedTx struct {
	client, server string
	sport          uint16
	qid, rid       uint16
	qname          string
	qtype          string // A or AAAA
	query          bool
	answers        []dnsSeedRR
}

func dnsSeedName(r *rand.Rand) string {
	labels := 1 + r.Intn(4)
	parts := make([]string, labels)
	for i := range parts {
		n := 1 + r.Intn(10)
		var b strings.Builder
		for j := 0; j < n; j++ {
			c := "abcdefghijklmnopqrstuvwxyz0123456789"[r.Intn(36)]
			if r.Intn(12) == 0 && j > 0 && j < n-1 {
				c = '-'
			}
			if r.Intn(14) == 0 {
				c = strings.ToUpper(string(c))[0]
			}
			b.WriteByte(c)
		}
		parts[i] = b.String()
	}
	if r.Intn(6) == 0 {
		parts = append(parts, "example", "com")
	}
	return strings.Join(parts, ".")
}

func dnsSeedAddr(r *rand.Rand, v6 bool) string {
	if !v6 {
		return fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(223), r.Intn(256), r.Intn(256), 1+r.Intn(254))
	}
	var b [16]byte
	r.Read(b[:])
	if r.Intn(3) == 0 {
		for i := 4; i < 12; i++ {
			b[i] = 0
		}
	}
	b[0] = 0x20
	return netip.AddrFrom16(b).String()
}

func dnsSeedTTL(r *rand.Rand) uint32 {
	// TTL 1 is left out: whether a one-second row reaches dns.map depends on the
	// reader's periodic flush schedule (FLUSH_S) and not on the parser.
	return []uint32{0, 30, 60, 300, 3600, 86400, 604800, 4294967295, 2147483648}[r.Intn(9)]
}

func dnsSeedTransactions(seed int64) []dnsSeedTx {
	r := rand.New(rand.NewSource(seed))
	var txs []dnsSeedTx
	for i, n := 0, 3+r.Intn(5); i < n; i++ {
		tx := dnsSeedTx{
			client: fmt.Sprintf("192.0.2.%d", 10+r.Intn(4)),
			server: "198.51.100.53",
			sport:  uint16(40000 + i),
			qid:    uint16(1000 + r.Intn(60000)),
			qname:  dnsSeedName(r),
			qtype:  []string{"A", "A", "AAAA"}[r.Intn(3)],
			query:  r.Intn(10) != 0,
		}
		tx.rid = tx.qid
		if r.Intn(10) == 0 {
			tx.rid++ // response ID that matches no pending query
		}
		cur := tx.qname
		for j, k := 0, r.Intn(4); j < k; j++ {
			switch {
			case r.Intn(3) == 0:
				next := dnsSeedName(r)
				tx.answers = append(tx.answers, dnsSeedRR{owner: cur, kind: "CNAME", rdata: next, ttl: dnsSeedTTL(r)})
				cur = next
			default:
				v6 := tx.qtype == "AAAA"
				if r.Intn(8) == 0 {
					v6 = !v6
				}
				owner := cur
				if r.Intn(8) == 0 {
					owner = dnsSeedName(r)
				}
				kind := "A"
				if v6 {
					kind = "AAAA"
				}
				tx.answers = append(tx.answers, dnsSeedRR{owner: owner, kind: kind, rdata: dnsSeedAddr(r, v6), ttl: dnsSeedTTL(r)})
			}
		}
		txs = append(txs, tx)
	}
	return txs
}

func (tx dnsSeedTx) queryText(ts int64) string {
	return fmt.Sprintf("%d IP %s.%d > %s.53: %d+ %s? %s.\n", ts, tx.client, tx.sport, tx.server, tx.qid, tx.qtype, tx.qname)
}

func (tx dnsSeedTx) responseText(ts int64) string {
	var rrs []string
	for _, a := range tx.answers {
		rrs = append(rrs, fmt.Sprintf("%s. %d IN %s %s", a.owner, a.ttl, a.kind, a.rdata+map[bool]string{true: ".", false: ""}[a.kind == "CNAME"]))
	}
	return fmt.Sprintf("%d IP %s.53 > %s.%d: %d %d/0/0 %s\n", ts, tx.server, tx.client, tx.sport, tx.rid, len(tx.answers), strings.Join(rrs, ", "))
}

func (tx dnsSeedTx) queryWire() []byte {
	qt := uint16(1)
	if tx.qtype == "AAAA" {
		qt = 28
	}
	return testDNSMultiQuestionQuery(tx.qid, struct {
		name          string
		qtype, qclass uint16
	}{tx.qname, qt, 1})
}

// responseWireCompressed encodes the same answers with RFC 1035 name pointers,
// the way resolvers actually send them: a name that was written before is
// replaced by a pointer to its first occurrence.
func (tx dnsSeedTx) responseWireCompressed() []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], tx.rid)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], uint16(len(tx.answers)))
	seen := map[string]int{}
	name := func(n string) []byte {
		if off, ok := seen[strings.ToLower(n)]; ok {
			return []byte{0xc0 | byte(off>>8), byte(off)}
		}
		seen[strings.ToLower(n)] = len(msg)
		return testDNSName(n)
	}
	msg = append(msg, name(tx.qname)...)
	qt := uint16(1)
	if tx.qtype == "AAAA" {
		qt = 28
	}
	msg = append(msg, byte(qt>>8), byte(qt), 0, 1)
	for _, a := range tx.answers {
		var typ uint16
		var rdata []byte
		switch a.kind {
		case "A":
			typ = 1
			ip := netip.MustParseAddr(a.rdata).As4()
			rdata = ip[:]
		case "AAAA":
			typ = 28
			ip := netip.MustParseAddr(a.rdata).As16()
			rdata = ip[:]
		}
		msg = append(msg, name(a.owner)...)
		hdrAt := len(msg)
		msg = append(msg, make([]byte, 10)...)
		if a.kind == "CNAME" {
			typ = 5
			rdata = name(a.rdata)
		}
		binary.BigEndian.PutUint16(msg[hdrAt:], typ)
		binary.BigEndian.PutUint16(msg[hdrAt+2:], 1)
		binary.BigEndian.PutUint32(msg[hdrAt+4:], a.ttl)
		binary.BigEndian.PutUint16(msg[hdrAt+8:], uint16(len(rdata)))
		msg = append(msg, rdata...)
	}
	return msg
}

func (tx dnsSeedTx) responseWire() []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], tx.rid)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], uint16(len(tx.answers)))
	msg = append(msg, testDNSName(tx.qname)...)
	qt := uint16(1)
	if tx.qtype == "AAAA" {
		qt = 28
	}
	msg = append(msg, byte(qt>>8), byte(qt), 0, 1)
	for _, a := range tx.answers {
		var typ uint16
		var rdata []byte
		switch a.kind {
		case "A":
			typ = 1
			ip := netip.MustParseAddr(a.rdata).As4()
			rdata = ip[:]
		case "AAAA":
			typ = 28
			ip := netip.MustParseAddr(a.rdata).As16()
			rdata = ip[:]
		default:
			typ = 5
			rdata = testDNSName(a.rdata)
		}
		msg = append(msg, testDNSName(a.owner)...)
		hdr := make([]byte, 10)
		binary.BigEndian.PutUint16(hdr[0:2], typ)
		binary.BigEndian.PutUint16(hdr[2:4], 1)
		binary.BigEndian.PutUint32(hdr[4:8], a.ttl)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))
		msg = append(msg, hdr...)
		msg = append(msg, rdata...)
	}
	return msg
}

func TestDNSSeedMapMatchesShippedTrafficchartDNSUnderBusyBox(t *testing.T) {
	dnsSeedRun(t, false)
}

func TestDNSSeedCompressedMapMatchesShippedTrafficchartDNSUnderBusyBox(t *testing.T) {
	dnsSeedRun(t, true)
}

func dnsSeedRun(t *testing.T, compressed bool) {
	if testing.Short() {
		t.Skip("seeded shell differential")
	}
	requireBusyBox(t)
	const now = int64(1_800_000_000)
	for seed := int64(1); seed <= 60; seed++ {
		seed := seed
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			txs := dnsSeedTransactions(seed)
			var text strings.Builder
			ts := now
			for _, tx := range txs {
				if tx.query {
					text.WriteString(tx.queryText(ts))
				}
				ts++
				text.WriteString(tx.responseText(ts))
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
			// runShippedDNSOnce stubs `date +%s` with now: the shipped reader writes
			// its map at that time, so Go flushes at the same instant.
			if err := observer.flush(now, true); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(filepath.Join(out, "dns.map"))
			got := string(raw)
			rows := func(s string) []string {
				l := strings.Split(strings.TrimRight(s, "\n"), "\n")
				sort.Strings(l)
				return l
			}
			if strings.Join(rows(got), "\n") != strings.Join(rows(want), "\n") {
				t.Fatalf("dns.map rows differ\ninput:\n%s\nGo:\n%s\nAWK:\n%s", text.String(), got, want)
			}
			if got != want {
				t.Errorf("same rows, different order\nGo:\n%s\nAWK:\n%s", got, want)
			}
		})
	}
}
