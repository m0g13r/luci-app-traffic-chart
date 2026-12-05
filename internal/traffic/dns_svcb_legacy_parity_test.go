package traffic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func appendSVCBParam(params []byte, key uint16, value []byte) []byte {
	header := make([]byte, 4)
	binary.BigEndian.PutUint16(header[:2], key)
	binary.BigEndian.PutUint16(header[2:], uint16(len(value)))
	params = append(params, header...)
	return append(params, value...)
}

func TestDNSSVCBHintOrderingAndAliasModeMatchShippedAWK(t *testing.T) {
	const now = int64(1_800_000_100)
	const client, server = "192.0.2.91", "198.51.100.53"
	const port, id = uint16(53091), uint16(2391)
	const name = "service.example"
	const ipv6Hint, ipv4Hint = "2001:db8:abcd::1", "203.0.113.9"

	ipv6 := netip.MustParseAddr(ipv6Hint).As16()
	ipv4 := netip.MustParseAddr(ipv4Hint).As4()
	// Deliberately put key 6 before key 4. trafficchart-dns consumes the
	// tcpdump hint tokens in their displayed order and does not require the
	// RFC 9460 ascending SvcParam-key order.
	params := appendSVCBParam(nil, 6, ipv6[:])
	params = appendSVCBParam(params, 4, ipv4[:])

	tests := []struct {
		name     string
		priority uint16
		target   string
		alias    string
	}{
		{name: "service mode with descending hint keys", priority: 1, target: "."},
		{name: "alias mode still consumes address hints", priority: 0, target: "edge.example", alias: "edge.example"},
		{name: "root alias target still consumes address hints", priority: 0, target: "."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			legacy := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ HTTPS? %s.\n", now, client, port, server, id, name)
			legacy += fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 %s. 120 IN HTTPS %d %s ipv6hint %s ipv4hint %s\n",
				now+1, server, client, port, id, name, tc.priority, tc.target, ipv6Hint, ipv4Hint)
			want := runShippedDNSOnce(t, legacy, now)
			wantRows := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n%s\t%s\t%s\t\t%d\t\t%d\n",
				client, canonicalIP(ipv6Hint), name, now+121, now+121+48*3600,
				client, ipv4Hint, name, now+121, now+121+48*3600)
			if want != wantRows {
				t.Fatalf("shipped trafficchart-dns output changed: got %q, want %q", want, wantRows)
			}

			out := t.TempDir()
			rules := writeFixtureFile(t, out, "domains", "")
			observer := newDNSObserver(out, rules, 48*3600, nil)
			query := testDNSQuery(id, name, 65)
			response := testDNSSVCBResponse(id, name, tc.priority, tc.target, params)
			observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
			observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
			if err := observer.flush(now+1, true); err != nil {
				t.Fatal(err)
			}
			gotBytes, err := os.ReadFile(filepath.Join(out, "dns.map"))
			if err != nil {
				t.Fatal(err)
			}
			if string(gotBytes) != want {
				t.Fatalf("Go SVCB handling differs from shipped BusyBox-AWK:\nGo:  %q\nAWK: %q", gotBytes, want)
			}
			if tc.alias != "" && observer.aliases[client][name] != now+121 {
				t.Fatalf("AliasMode relationship expiry=%d, want %d", observer.aliases[client][name], now+121)
			}
			if tc.alias == "" {
				if _, ok := observer.aliases[client][name]; ok {
					t.Fatal("service mode or root alias target unexpectedly created an alias relationship")
				}
			}
		})
	}
}
