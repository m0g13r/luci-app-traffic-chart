package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The shipped aggregator calls mac_of() while loading dns.map and while
// resolving a flow. mac_of() includes the retained IPv6 address (amac) and
// stable interface-ID (iidmac) tables, even after the live neighbour entry
// disappears. These aliases must also invalidate a cached DNS generation.
func TestDNSMACAliasesUseRememberedIPv6IdentityLikeBusyBoxAWK(t *testing.T) {
	_ = requireBusyBox(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	iidOfAWK, err := extractAWKFunction(string(reference), "iid_of")
	if err != nil {
		t.Fatal(err)
	}
	macOfAWK, err := extractAWKFunction(string(reference), "mac_of")
	if err != nil {
		t.Fatal(err)
	}

	const (
		learned = "2001:0db8:0001:0000:0211:22ff:fe33:4455"
		remote  = "198.51.100.20"
		mac     = "aa:bb:cc:dd:ee:42"
		now     = int64(1_700_000_000)
	)
	cases := []struct {
		name   string
		client string
		mode   string
	}{
		{name: "retained-address-MAC", client: learned, mode: "amac"},
		{name: "stable-interface-ID-MAC", client: "2001:0db8:0002:0000:0211:22ff:fe33:4455", mode: "iidmac"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dnsPath := filepath.Join(dir, "dns.map")
			if err := os.WriteFile(dnsPath, []byte(fmt.Sprintf(
				"%s\t%s\tremembered.example.net\tRememberedApp\t%d\t\t%d\n",
				tc.client, remote, now+600, now+3600)), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dnsPath+".ver", []byte("generation-1\n"), 0600); err != nil {
				t.Fatal(err)
			}

			a := NewAggregator(Config{DNSMap: dnsPath, DNSOldMap: filepath.Join(dir, "dns.old")})
			t0 := time.Unix(now, 0)
			// First load caches the map without any MAC identity.
			a.loadDNSMaps(t0)
			if _, ok := a.dnsMap[mac+"|"+remote]; ok {
				t.Fatal("DNS map unexpectedly had a MAC alias before the identity was learned")
			}

			// Learn a live neighbour, then remove it exactly as happens when the
			// NDP entry ages out. The AWK amac/iidmac memory remains authoritative.
			a.ipMAC[learned] = mac
			a.learnV6Identity(t0.Add(time.Second))
			delete(a.ipMAC, learned)

			// The map's commit token is unchanged. A memory-table change alone
			// must force the same alias rebuild as refresh_hosts() in AWK.
			a.loadDNSMaps(t0.Add(2 * time.Second))
			entry, ok := a.dnsMap[mac+"|"+remote]
			if !ok || entry.Host != "remembered.example.net" {
				t.Fatalf("remembered %s identity did not create DNS MAC alias: entry=%#v present=%v", tc.mode, entry, ok)
			}
			if !a.dnsLiveScopes[mac+"|"+remote] {
				t.Fatal("remembered MAC scope is missing from dnsLiveScopes")
			}
			got, found := a.dnsFind(tc.client, remote, now+2)
			if !found || got.Host != "remembered.example.net" || got.App != "RememberedApp" {
				t.Fatalf("DNS lookup did not use remembered %s identity: got=%#v found=%v", tc.mode, got, found)
			}

			// Independently ask the shipped BusyBox-AWK mac_of() for the same
			// query address and compare its result with Aggregator.macOf().
			setup := "BEGIN { "
			switch tc.mode {
			case "amac":
				setup += fmt.Sprintf("amac[%q]=%q; ", learned, mac)
			case "iidmac":
				setup += fmt.Sprintf("iidmac[iid_of(%q)]=%q; ", learned, mac)
			}
			setup += fmt.Sprintf("print mac_of(%q) }\n", tc.client)
			awkRows := runBusyBoxAWK(t, iidOfAWK+"\n"+macOfAWK+"\n"+setup)
			if len(awkRows) != 1 || awkRows[0] != a.macOf(tc.client) {
				t.Fatalf("mac_of mismatch: BusyBox=%q Go=%q", awkRows, a.macOf(tc.client))
			}
		})
	}
}

func TestDNSOldMapMACAliasUsesRememberedIPv6AddressLikeBusyBoxAWK(t *testing.T) {
	const (
		client = "2001:0db8:0001:0000:0211:22ff:fe33:4455"
		remote = "198.51.100.21"
		mac    = "aa:bb:cc:dd:ee:43"
		now    = int64(1_700_000_000)
	)
	dir := t.TempDir()
	dnsPath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	if err := os.WriteFile(dnsPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dnsPath+".ver", []byte("live-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, []byte(fmt.Sprintf(
		"%s\t%s\tretained.example.net\tRetainedApp\t%d\t\t%d\n",
		client, remote, now-60, now+3600)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath+".ver", []byte("old-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	a := NewAggregator(Config{DNSMap: dnsPath, DNSOldMap: oldPath})
	t0 := time.Unix(now, 0)
	a.loadDNSMaps(t0)
	if _, ok := a.dnsOldMap[mac+"|"+remote]; ok {
		t.Fatal("dns.old unexpectedly had a MAC alias before the identity was learned")
	}

	a.ipMAC[client] = mac
	a.learnV6Identity(t0.Add(time.Second))
	delete(a.ipMAC, client)
	a.loadDNSMaps(t0.Add(2 * time.Second))
	entry, ok := a.dnsOldMap[mac+"|"+remote]
	if !ok || entry.Host != "retained.example.net" {
		t.Fatalf("remembered IPv6 MAC did not create dns.old alias: entry=%#v present=%v", entry, ok)
	}
	got, found := a.dnsFind(client, remote, now+2)
	if !found || got.Host != "retained.example.net" || got.App != "RetainedApp" {
		t.Fatalf("dns.old lookup did not use remembered IPv6 MAC: got=%#v found=%v", got, found)
	}
}
