package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuccessfulHostRefreshInvalidatesDNSAndSNIMapsLikeBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	refreshHostsAWK, err := extractAWKFunction(string(source), "refresh_hosts")
	if err != nil {
		t.Fatal(err)
	}
	nonhostAWK, err := extractAWKFunction(string(source), "nonhost")
	if err != nil {
		t.Fatal(err)
	}
	macOKAWK, err := extractAWKFunction(string(source), "mac_ok")
	if err != nil {
		t.Fatal(err)
	}
	// Run the actual shipped refresh_hosts() function with only its unrelated
	// learn/cache helpers stubbed. A successful helper stream must invalidate
	// all three markers even if it returns the same neighbour row.
	awk := nonhostAWK + macOKAWK + `
function iid_learn() {}
function amac_learn() {}
function lcache_clear() {}
function fast_clear() {}
` + refreshHostsAWK + `
BEGIN {
  HOSTS_HELPER = "printf 'I\\t192.168.1.10\\taa:bb:cc:dd:ee:10\\n'"
  dns_map_ver = "dns-g1"; dns_old_ver = "old-g1"; sni_map_ver = "sni-g1"
  rc = refresh_hosts()
  printf "%d|%s|%s|%s\n", rc, dns_map_ver, dns_old_ver, sni_map_ver
  HOSTS_HELPER = "false"
  dns_map_ver = "dns-g2"; dns_old_ver = "old-g2"; sni_map_ver = "sni-g2"
  rc = refresh_hosts()
  printf "%d|%s|%s|%s", rc, dns_map_ver, dns_old_ver, sni_map_ver
}
`
	out := runBusyBoxAWK(t, awk)
	wantAWK := []string{"1|||", "0|dns-g2|old-g2|sni-g2"}
	if strings.Join(out, "\n") != strings.Join(wantAWK, "\n") {
		t.Fatalf("BusyBox refresh_hosts() success/error invalidation=%q, want %q", out, wantAWK)
	}

	const (
		now    = int64(1_700_000_000)
		client = "192.168.1.10"
		remote = "203.0.113.10"
		mac    = "aa:bb:cc:dd:ee:10"
	)
	fx := hostsFixture{
		now:   now,
		neigh: client + " dev br-lan lladdr " + mac + " REACHABLE\n",
	}
	dir := setupHostFixtureEnv(t, fx)
	dnsPath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	sniPath := filepath.Join(dir, "sni.map")
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(dnsPath, fmt.Sprintf("%s\t%s\tdns-before.example.net\tBeforeApp\t%d\t\t%d\n", client, remote, now+1000, now+2000))
	write(dnsPath+".ver", "dns-g1\n")
	write(oldPath, fmt.Sprintf("%s\t%s\told-before.example.net\tOldBeforeApp\t%d\t\t%d\n", client, remote, now-100, now+2000))
	write(oldPath+".ver", "old-g1\n")
	write(sniPath, fmt.Sprintf("%s\t%s\t12345\t443\tsni-before.example.net\t%d\t%d\n", client, remote, now+1000, now))
	write(sniPath+".ver", "sni-g1\n")

	a := NewAggregator(Config{
		OutputDir: dir, DNSMap: dnsPath, DNSOldMap: oldPath, SNIMap: sniPath,
	})
	// Keep the MAC identity unchanged across refreshHosts(), so a signature-
	// only invalidation would not reload these unchanged-version maps.
	a.ipMAC[client] = mac
	a.loadDNSMapsAtEpoch(now)
	a.loadSNIMapAtEpoch(now)
	if got := a.dnsMap[client+"|"+remote].Host; got != "dns-before.example.net" {
		t.Fatalf("initial DNS map host=%q", got)
	}
	if got := a.dnsOldMap[client+"|"+remote].Host; got != "old-before.example.net" {
		t.Fatalf("initial dns.old host=%q", got)
	}
	if got := a.sniMap[client+"|"+remote+"|12345|443"].Host; got != "sni-before.example.net" {
		t.Fatalf("initial SNI map host=%q", got)
	}

	write(dnsPath, fmt.Sprintf("%s\t%s\tdns-after.example.net\tAfterApp\t%d\t\t%d\n", client, remote, now+1000, now+2000))
	write(oldPath, fmt.Sprintf("%s\t%s\told-after.example.net\tOldAfterApp\t%d\t\t%d\n", client, remote, now-100, now+2000))
	write(sniPath, fmt.Sprintf("%s\t%s\t12345\t443\tsni-after.example.net\t%d\t%d\n", client, remote, now+1000, now))
	// Intentionally leave all three .ver files unchanged.
	dnsGenerationBefore, sniGenerationBefore := a.dnsLookupGeneration, a.sniMapGeneration
	if err := a.refreshHosts(); err != nil {
		t.Fatalf("successful refreshHosts: %v", err)
	}
	if a.dnsMapVersion != "" || a.dnsOldMapVersion != "" || a.sniMapVersion != "" {
		t.Fatalf("successful host refresh left markers cached: dns=%q old=%q sni=%q", a.dnsMapVersion, a.dnsOldMapVersion, a.sniMapVersion)
	}
	a.loadDNSMapsAtEpoch(now)
	a.loadSNIMapAtEpoch(now)
	if a.dnsLookupGeneration == dnsGenerationBefore || a.sniMapGeneration == sniGenerationBefore {
		t.Fatalf("successful host refresh did not advance lookup generations: dns=%d->%d sni=%d->%d", dnsGenerationBefore, a.dnsLookupGeneration, sniGenerationBefore, a.sniMapGeneration)
	}
	if got := a.dnsMap[client+"|"+remote].Host; got != "dns-after.example.net" {
		t.Fatalf("same-marker dns.map was not reread after host refresh: got %q", got)
	}
	if got := a.dnsOldMap[client+"|"+remote].Host; got != "old-after.example.net" {
		t.Fatalf("same-marker dns.old was not reread after host refresh: got %q", got)
	}
	if got := a.sniMap[client+"|"+remote+"|12345|443"].Host; got != "sni-after.example.net" {
		t.Fatalf("same-marker sni.map was not reread after host refresh: got %q", got)
	}

	// A failed host refresh must not invalidate generations. AWK returns before
	// assigning the candidate tables or clearing the three markers.
	a.dnsMapVersion, a.dnsOldMapVersion, a.sniMapVersion = "dns-g2", "old-g2", "sni-g2"
	t.Setenv("NEIGH_FILE", filepath.Join(dir, "missing-neighbour-snapshot"))
	if err := a.refreshHosts(); err == nil {
		t.Fatal("refreshHosts unexpectedly succeeded with a missing neighbour snapshot")
	}
	if got := strings.Join([]string{a.dnsMapVersion, a.dnsOldMapVersion, a.sniMapVersion}, "|"); got != "dns-g2|old-g2|sni-g2" {
		t.Fatalf("failed host refresh changed map markers: %q", got)
	}
}
