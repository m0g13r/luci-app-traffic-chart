package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeEpochFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestPollEpochNowIsSharedByDNSSNIRDNSMapLoaders(t *testing.T) {
	dir := t.TempDir()
	const base int64 = 1_800_000_000
	const expiry int64 = base + 100
	const liveKeep int64 = base + 300

	dnsMap := filepath.Join(dir, "dns.map")
	dnsOld := filepath.Join(dir, "dns.old")
	sniMap := filepath.Join(dir, "sni.map")
	writeEpochFixture(t, dnsMap, fmt.Sprintf("192.0.2.10\t198.51.100.20\tlive.example.com\tBrowser\t%d\t\t%d\n", expiry, liveKeep))
	writeEpochFixture(t, dnsMap+".ver", "dns-live-v1\n")
	writeEpochFixture(t, dnsOld, fmt.Sprintf("192.0.2.10\t198.51.100.20\tretained.example.com\tBrowser\t%d\t\t%d\n", expiry, liveKeep))
	writeEpochFixture(t, dnsOld+".ver", "dns-old-v1\n")
	writeEpochFixture(t, sniMap, fmt.Sprintf("192.0.2.10\t198.51.100.20\t51000\t443\tsni.example.com\t%d\n", expiry))
	writeEpochFixture(t, sniMap+".ver", "sni-v1\n")
	writeEpochFixture(t, filepath.Join(dir, "rdns.map"), fmt.Sprintf("198.51.100.20\trdns.example.com\t%d\n", expiry))
	writeEpochFixture(t, filepath.Join(dir, "rdns.map.ver"), "rdns-v1\n")

	cfg := Config{
		OutputDir: dir,
		DNSMap:    dnsMap, DNSOldMap: dnsOld,
		SNIMap:    sniMap,
		RDNSNames: true,
	}
	pollTime := time.Unix(base-10_000, 0) // Deliberately disagrees with cached epoch_now.
	a := NewAggregator(cfg)
	a.PollWithWiFiAtEpoch(nil, nil, false, pollTime, base+200)

	if len(a.dnsMap) != 0 {
		t.Fatalf("live DNS map did not use cached epoch_now: %#v", a.dnsMap)
	}
	if len(a.dnsOldMap) != 1 {
		t.Fatalf("retained DNS map should remain until keep expires: %#v", a.dnsOldMap)
	}
	if len(a.sniMapRows) != 0 || len(a.sniMap) != 0 || len(a.L().sniIP) != 0 {
		t.Fatalf("SNI loaders did not use cached epoch_now: rows=%#v exact=%#v global=%#v", a.sniMapRows, a.sniMap, a.L().sniIP)
	}
	if len(a.L().rmap) != 0 {
		t.Fatalf("RDNS loader did not use cached epoch_now: %#v", a.L().rmap)
	}
	if a.pollEpochNowSet {
		t.Fatal("PollWithWiFiAtEpoch leaked its epoch override after returning")
	}

	incomplete := NewAggregator(cfg)
	incomplete.PollIncompleteAtEpoch(nil, false, pollTime, base+200)
	if len(incomplete.dnsMap) != 0 || len(incomplete.sniMapRows) != 0 || len(incomplete.L().rmap) != 0 {
		t.Fatalf("incomplete poll did not use cached epoch_now: DNS=%#v SNI=%#v RDNS=%#v", incomplete.dnsMap, incomplete.sniMapRows, incomplete.L().rmap)
	}
	if incomplete.pollEpochNowSet {
		t.Fatal("PollIncompleteAtEpoch leaked its epoch override after returning")
	}

	// A zero epoch means that wall time is not trusted yet. The legacy AWK
	// reader then disables TTL expiry rather than consulting the host clock.
	unknownClock := NewAggregator(cfg)
	unknownClock.PollWithWiFiAtEpoch(nil, nil, false, pollTime, 0)
	if len(unknownClock.dnsMap) != 1 || len(unknownClock.sniMapRows) != 1 || len(unknownClock.L().rmap) != 1 {
		t.Fatalf("zero epoch should keep all unexpired-by-unknown-clock map rows: DNS=%#v SNI=%#v RDNS=%#v", unknownClock.dnsMap, unknownClock.sniMapRows, unknownClock.L().rmap)
	}
}

func TestResolveDNSAndSNIUsePollEpochOverride(t *testing.T) {
	const base int64 = 1_800_000_000
	a := NewAggregator(Config{})
	client := "192.0.2.10"
	server := "198.51.100.20"
	a.dnsMap[client+"|"+server] = dnsResolved{
		Host: "dns.example.com", ExpiryAWK: float64(base + 100), KeepAWK: float64(base + 100),
	}
	flow := Flow{
		Protocol: "tcp",
		Src:      netip.MustParseAddr(client), Dst: netip.MustParseAddr(server),
		SrcPort: 51000, DstPort: 443,
	}
	sniKey := fmt.Sprintf("%s|%s|%d|%d", client, server, flow.SrcPort, flow.DstPort)
	a.sniMap[sniKey] = sniMapEntry{Host: "sni.example.com", ExpiryUnix: float64(base + 100)}
	a.sniClientServer[client+"|"+server] = sniMapEntry{Host: "sni.example.com", ExpiryUnix: float64(base + 100)}

	fallbackNow := time.Unix(base-10_000, 0)
	restore := a.setPollEpochNow(base + 200)
	if got := a.resolveDNS(client, server, fallbackNow); got.Host != "" {
		t.Fatalf("DNS resolver used fallback wall time instead of cached epoch: %#v", got)
	}
	if got := a.resolveSNI(flow, trafficClass{}); got != "" {
		t.Fatalf("SNI resolver used fallback wall time instead of cached epoch: %q", got)
	}
	staleLabels := a.resolveLabels(flow, "stale-flow", trafficClass{remote: server, remoteKey: server}, client, fallbackNow)
	if staleLabels.host != "" {
		t.Fatalf("resolveLabels used fallback wall time instead of cached epoch: %#v", staleLabels)
	}
	restore()

	restore = a.setPollEpochNow(base + 50)
	if got := a.resolveDNS(client, server, fallbackNow); got.Host != "dns.example.com" {
		t.Fatalf("DNS resolver did not use live cached epoch: %#v", got)
	}
	if got := a.resolveSNI(flow, trafficClass{}); got != "sni.example.com" {
		t.Fatalf("SNI resolver did not use live cached epoch: %q", got)
	}
	liveLabels := a.resolveLabels(flow, "live-flow", trafficClass{remote: server, remoteKey: server}, client, fallbackNow)
	if liveLabels.host != "sni.example.com" {
		t.Fatalf("resolveLabels did not use live cached epoch and SNI precedence: %#v", liveLabels)
	}
	restore()
}

func TestCachedEpochNowUsesLastWallRefresh(t *testing.T) {
	a := NewAggregator(Config{})
	const base int64 = 1_800_000_000
	const startUptimeCS int64 = 10_000
	if err := a.InitHistoryWallClock(time.Unix(base, 0), startUptimeCS); err != nil {
		t.Fatalf("initial wall refresh: %v", err)
	}

	// wall_ep() uses int(uptime + offset + 0.5), so half-second values round
	// up exactly as in the original AWK implementation.
	if got, want := a.CachedEpochNow(startUptimeCS+50), base+1; got != want {
		t.Fatalf("cached epoch at +0.50s = %d, want %d", got, want)
	}

	// No fresh wall-clock sample is passed here: the next outer poll must keep
	// using the previous refresh's offset, even if the system clock moved.
	if got, want := a.CachedEpochNow(startUptimeCS+6_000), base+60; got != want {
		t.Fatalf("cached epoch at +60s = %d, want %d", got, want)
	}

	a.historyWall.wallOK = false
	if got := a.CachedEpochNow(startUptimeCS + 6_100); got != 0 {
		t.Fatalf("untrusted cached wall clock returned epoch %d, want 0", got)
	}
}
