package traffic

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// DNS / reverse-DNS extension of the aggregator seed differential. Flows are
// named only through dns.map, dns.old and rdns.map (plus apps.map for the
// application where the scenario does not leave it to DNS), so the per-flow
// metadata resolver of the shipped trafficchart-agg is compared end to end.

var seedDNSClientRE = regexp.MustCompile(`^(tcp|udp)\|(192\.168\.1\.\d+)\|(\d+\.\d+\.\d+\.\d+)\|`)

type seedDNSFiles struct {
	appsMap, dnsMap, dnsOld, rdnsMap string
}

func writeSeedDNSFiles(t *testing.T, dir string, snapshots []string, seed int64, now int64) seedDNSFiles {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	sameDomain := []string{"a.example.com", "b.example.com", "cdn.example.com"}
	otherDomains := []string{"video.youtube.com", "r1.googlevideo.com", "edge.cloudflare.net", "foo.github.io", "bar.github.io", "api.service.co.uk"}
	apps := []string{"YouTube", "Netflix", "Zoom", "Spotify", "Steam", "WhatsApp", "Dropbox"}

	var keys []string
	seen := map[string]bool{}
	for _, snap := range snapshots {
		for _, line := range strings.Split(snap, "\n") {
			m := seedTupleRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			key := strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, "|")
			if !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
	}
	sort.Strings(keys)

	var appsMap, dnsMap, dnsOld strings.Builder
	exp, expired, keep := now+7200, now-60, now+7200
	row := func(b *strings.Builder, client, ip, host, app string, expiry, keepUntil int64, old bool) {
		if old {
			fmt.Fprintf(b, "%s\t%s\t%s\t%s\t%d\t\t%d\n", client, ip, host, app, expiry, keepUntil)
			return
		}
		fmt.Fprintf(b, "%s\t%s\t%s\t%s\t%d\t\t%d\n", client, ip, host, app, expiry, keepUntil)
	}
	peers := map[string]bool{}
	for _, key := range keys {
		f := strings.Split(key, "|")
		sp, dp := 0, 0
		fmt.Sscan(f[3], &sp)
		fmt.Sscan(f[4], &dp)
		app := apps[(sp+dp)%len(apps)]
		labelled := true
		if m := seedDNSClientRE.FindStringSubmatch(key); m != nil && f[2] != "203.0.113.5" {
			client, peer := f[1], f[2]
			peers[peer] = true
			same := sameDomain[rng.Intn(len(sameDomain))]
			other := otherDomains[rng.Intn(len(otherDomains))]
			switch rng.Intn(10) {
			case 1:
				row(&dnsMap, client, peer, other, "", exp, keep, false)
			case 2:
				row(&dnsMap, client, peer, same, "", exp, keep, false)
				row(&dnsMap, client, peer, sameDomain[(rng.Intn(2)+1)%3], "", exp-10, keep, false)
			case 3:
				row(&dnsMap, client, peer, same, "", exp, keep, false)
				row(&dnsMap, client, peer, other, "", exp-5, keep, false)
			case 4:
				row(&dnsMap, client, peer, other, "Streamy", exp, keep, false)
			case 5:
				row(&dnsMap, client, peer, other, "DnsApp", exp, keep, false)
				labelled = false
			case 6, 7:
				row(&dnsOld, client, peer, other, "", expired, keep, true)
			case 8:
				row(&dnsMap, "192.168.1.77", peer, other, "", exp, keep, false)
			case 9:
				sibling := map[string]string{"192.168.1.12": "192.168.1.13", "192.168.1.13": "192.168.1.12"}[client]
				if sibling == "" {
					sibling = client
				}
				row(&dnsMap, sibling, peer, other, "", exp, keep, false)
			}
		}
		if labelled {
			fmt.Fprintf(&appsMap, "%s\t%s\t\tflow\n", key, app)
		}
	}
	// Expired and malformed rows must be ignored identically.
	row(&dnsMap, "192.168.1.10", "93.184.216.34", "stale.example.org", "", expired, expired, false)
	dnsMap.WriteString("192.168.1.10\t93.184.216.34\tshort\n")
	dnsOld.WriteString("192.168.1.10\t93.184.216.34\tshort.example.org\t\t1\n")

	var rdns strings.Builder
	var plist []string
	for p := range peers {
		plist = append(plist, p)
	}
	sort.Strings(plist)
	for i, p := range plist {
		switch i % 4 {
		case 0:
			fmt.Fprintf(&rdns, "%s\tptr%d.rdns-%d.example.net\t%d\n", p, i, i, exp)
		case 1:
			fmt.Fprintf(&rdns, "%s\t-\t%d\n", p, exp)
		case 2:
			fmt.Fprintf(&rdns, "%s\texpired.example.net\t%d\n", p, expired)
		}
	}

	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	files := seedDNSFiles{
		appsMap: write("apps.map", appsMap.String()),
		dnsMap:  write("dns.map", dnsMap.String()),
		dnsOld:  write("dns.old", dnsOld.String()),
		rdnsMap: write("rdns.map", rdns.String()),
	}
	write("dns.map.ver", "1\n")
	write("dns.old.ver", "1\n")
	write("rdns.map.ver", "1\n")
	return files
}

func TestAggregatorSeedDNSResolutionMatchesShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	for _, seed := range dnsSeedList() {
		seed := seed
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			snapshots := genSeedSnapshots(seed, 6)
			dir := t.TempDir()
			files := writeSeedDNSFiles(t, dir, snapshots, seed, time.Now().Unix())
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, dir)
			compareGoWithShipped(t, snapshots, want, files.appsMap, "", func(a *Aggregator, _ time.Time) {
				a.cfg.DNSMap = files.dnsMap
				a.cfg.DNSOldMap = files.dnsOld
				a.cfg.OutputDir = dir // rdns.map(.ver) are read from the output directory
			})
		})
	}
}

// dnsSeedList is the fixed regression set; SEED_SWEEP=a-b adds that range.
func dnsSeedList() []int64 {
	seeds := []int64{31, 32, 33, 34}
	var lo, hi int64
	if _, err := fmt.Sscanf(os.Getenv("SEED_SWEEP"), "%d-%d", &lo, &hi); err == nil {
		for s := lo; s <= hi; s++ {
			seeds = append(seeds, s)
		}
	}
	return seeds
}

// writeSeedSNIFile writes sni.map(.ver). Scenarios cover the exact 4-tuple, the
// per-client/server fallback (also used by QUIC), ambiguity, the any-client
// fallback and expired rows.
func writeSeedSNIFile(t *testing.T, dir string, snapshots []string, seed int64, now int64) string {
	t.Helper()
	rng := rand.New(rand.NewSource(seed * 7919))
	names := []string{"sni1.example.org", "sni2.example.org", "media.streamco.tv", "app.github.io", "x.y.cdn-test.net"}
	exp, expired := now+7200, now-60
	seen := map[string]bool{}
	var keys []string
	for _, snap := range snapshots {
		for _, line := range strings.Split(snap, "\n") {
			if m := seedTupleRE.FindStringSubmatch(line); m != nil {
				key := strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, "|")
				if !seen[key] {
					seen[key] = true
					keys = append(keys, key)
				}
			}
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	row := func(client, ip string, sport, dport int, host string, expiry int64) {
		fmt.Fprintf(&b, "%s\t%s\t%d\t%d\t%s\t%d\n", client, ip, sport, dport, host, expiry)
	}
	for _, key := range keys {
		f := strings.Split(key, "|")
		m := seedDNSClientRE.FindStringSubmatch(key)
		if m == nil || f[2] == "203.0.113.5" {
			continue
		}
		client, peer := f[1], f[2]
		sp, dp := 0, 0
		fmt.Sscan(f[3], &sp)
		fmt.Sscan(f[4], &dp)
		host := names[rng.Intn(len(names))]
		switch rng.Intn(8) {
		case 1:
			row(client, peer, sp, dp, host, exp)
		case 2:
			row(client, peer, sp+1, dp, host, exp)
		case 3:
			row(client, peer, sp+1, dp, names[0], exp)
			row(client, peer, sp+2, dp, names[1], exp)
		case 4:
			row("192.168.1.77", peer, 40000+rng.Intn(1000), dp, host, exp)
		case 5:
			row(client, peer, sp, dp, host, expired)
		case 6:
			row(client, peer, sp, dp, "sni-"+sameDomainFor(rng), exp)
		}
	}
	// malformed rows are ignored
	b.WriteString("192.168.1.10\t93.184.216.34\tx\t443\tbad.example.org\t9999999999\n")
	b.WriteString("192.168.1.10\t93.184.216.34\t1234\t0\tbad.example.org\t9999999999\n")
	b.WriteString("192.168.1.10\t93.184.216.34\t1234\t443\n")
	p := filepath.Join(dir, "sni.map")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+".ver", []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func sameDomainFor(rng *rand.Rand) string {
	return []string{"a.example.com", "b.example.com"}[rng.Intn(2)]
}

func TestAggregatorSeedSNIAndDNSPrioritiesMatchShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	for _, seed := range dnsSeedList() {
		seed := seed + 1000
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			snapshots := genSeedSnapshots(seed, 6)
			dir := t.TempDir()
			now := time.Now().Unix()
			files := writeSeedDNSFiles(t, dir, snapshots, seed, now)
			sni := writeSeedSNIFile(t, dir, snapshots, seed, now)
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, dir)
			compareGoWithShipped(t, snapshots, want, files.appsMap, "", func(a *Aggregator, _ time.Time) {
				a.cfg.DNSMap = files.dnsMap
				a.cfg.DNSOldMap = files.dnsOld
				a.cfg.SNIMap = sni
				a.cfg.OutputDir = dir
			})
		})
	}
}
