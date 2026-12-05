package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDNSIPv4MappedAAAAAddressMatchesShippedBusyBoxAWK(t *testing.T) {
	const now = int64(1_800_000_500)
	const client, server = "192.0.2.55", "198.51.100.53"
	const port, id = uint16(53055), uint16(0x5a55)
	const name, address = "mapped-aaaa.example", "::ffff:192.0.2.123"

	legacy := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ AAAA? %s.\n", now, client, port, server, id, name)
	legacy += fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 %s. 300 IN AAAA %s\n", now+1, server, client, port, id, name, address)
	want := runShippedDNSOnce(t, legacy, now)
	wantIP := "0000:0000:0000:0000:0000:ffff:c000:027b"
	wantRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", client, wantIP, name, now+301, now+301+48*3600)
	if want != wantRow {
		t.Fatalf("shipped trafficchart-dns did not expand mapped AAAA as IPv6: got %q, want %q", want, wantRow)
	}

	out := t.TempDir()
	rules := writeFixtureFile(t, out, "domains", "")
	observer := newDNSObserver(out, rules, 48*3600, nil)
	query := testDNSQuery(id, name, 28)
	observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
	response := testDNSAAAAResponse(id, name, address, 300)
	observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
	if err := observer.flush(now+1, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("Go mapped-AAAA handling differs from shipped BusyBox-AWK:\nGo:  %q\nAWK: %q", got, want)
	}

	rows, err := readDNSMapEntries(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].IP != wantIP {
		t.Fatalf("aggregator DNS map reader lost IPv4-mapped IPv6: rows=%+v, want IP %q", rows, wantIP)
	}
	agg := &Aggregator{
		dnsMap: map[string]dnsResolved{
			client + "|" + wantIP: {Host: name, Expiry: now + 301, ExpiryAWK: float64(now + 301)},
		},
		dnsOldMap: map[string]dnsResolved{},
	}
	if resolved, ok := agg.dnsFind(client, address, now+2); !ok || resolved.Host != name {
		t.Fatalf("aggregator did not resolve mapped AAAA key: resolved=%+v ok=%v", resolved, ok)
	}
}

func TestDNSIPv4MappedClientAddressMatchesShippedBusyBoxAWK(t *testing.T) {
	const now = int64(1_800_000_600)
	const client, server = "::ffff:192.0.2.55", "198.51.100.53"
	const port, id = uint16(53056), uint16(0x5a56)
	const name, address = "mapped-client.example", "203.0.113.56"
	const wantClient = "0000:0000:0000:0000:0000:ffff:c000:0237"

	legacy := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ A? %s.\n", now, client, port, server, id, name)
	legacy += fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 %s. 300 IN A %s\n", now+1, server, client, port, id, name, address)
	want := runShippedDNSOnce(t, legacy, now)
	wantRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", wantClient, address, name, now+301, now+301+48*3600)
	if want != wantRow {
		t.Fatalf("shipped trafficchart-dns did not expand mapped client as IPv6: got %q, want %q", want, wantRow)
	}

	out := t.TempDir()
	rules := writeFixtureFile(t, out, "domains", "")
	observer := newDNSObserver(out, rules, 48*3600, nil)
	query := testDNSQuery(id, name, 1)
	observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
	response := testDNSAResponse(id, name, address, 300)
	observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
	if err := observer.flush(now+1, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("Go mapped-client handling differs from shipped BusyBox-AWK:\nGo:  %q\nAWK: %q", got, want)
	}
}

func TestTrafficClassDNSRemoteKeyPreservesIPv4MappedIPv6(t *testing.T) {
	src := mustTestAddr(t, "::ffff:203.0.113.10")
	a := &Aggregator{ipMAC: map[string]string{hostIdentityAddrKey(src): "aa:bb:cc:dd:ee:10"}}
	flow := Flow{
		Src:      src,
		Dst:      mustTestAddr(t, "::ffff:198.51.100.8"),
		SrcPort:  53000,
		DstPort:  443,
		Protocol: "tcp",
	}
	class, ok := a.classify(flow)
	if !ok {
		t.Fatal("mapped IPv6 outbound flow was not classified")
	}
	const want = "0000:0000:0000:0000:0000:ffff:c633:6408"
	if class.remoteKey != want {
		t.Fatalf("DNS remote key=%q, want full mapped IPv6 %q (display remote=%q)", class.remoteKey, want, class.remote)
	}
	const wantDisplay = "0:0:0:0:0:ffff:c633:6408"
	if class.remote != wantDisplay {
		t.Fatalf("mapped IPv6 display remote=%q, want legacy v6short() value %q", class.remote, wantDisplay)
	}
	const clientKey = "0000:0000:0000:0000:0000:ffff:cb00:710a"
	dns := &Aggregator{
		dnsMap: map[string]dnsResolved{
			clientKey + "|" + want: {Host: "mapped-flow.example", Expiry: 1_800_000_900, ExpiryAWK: 1_800_000_900},
		},
		dnsOldMap: map[string]dnsResolved{},
	}
	resolved, found := dns.dnsFind(src.String(), flow.Dst.String(), 1_800_000_100)
	if !found || resolved.Host != "mapped-flow.example" {
		t.Fatalf("mapped IPv6 client/remote DNS lookup=%+v found=%v", resolved, found)
	}
}

func mustTestAddr(t *testing.T, raw string) netip.Addr {
	t.Helper()
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ip
}
