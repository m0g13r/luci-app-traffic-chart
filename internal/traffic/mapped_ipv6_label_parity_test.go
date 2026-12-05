package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	mappedPrivateClient = "::ffff:192.168.1.22"
	mappedPublicServer  = "::ffff:198.51.100.8"
	mappedClientKey     = "0000:0000:0000:0000:0000:ffff:c0a8:0116"
	mappedServerKey     = "0000:0000:0000:0000:0000:ffff:c633:6408"
)

func TestResolveLabelsUsesMappedIPv6NetifyTupleKey(t *testing.T) {
	dir := t.TempDir()
	appsMap := filepath.Join(dir, "apps.map")
	row := fmt.Sprintf("tcp|%s|%s|53000|443\tMapped Netify App\tmapped-netify.example\tflow\n", mappedClientKey, mappedServerKey)
	if err := os.WriteFile(appsMap, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr(mappedPrivateClient)
	server := netip.MustParseAddr(mappedPublicServer)
	a := NewAggregator(Config{
		OutputDir: dir,
		AppsMap:   appsMap,
		Interval:  time.Second,
		LANPrefixes: []netip.Prefix{
			netip.MustParsePrefix("::ffff:192.168.1.0/120"),
		},
	})
	a.loadAppsMap()
	flow := Flow{Protocol: "tcp", Src: client, Dst: server, SrcPort: 53000, DstPort: 443}
	class, ok := a.classify(flow)
	if !ok {
		t.Fatal("mapped IPv6 LAN flow was not classified")
	}
	state := a.resolveLabels(flow, flow.Key(), class, client.String(), time.Unix(1_800_000_100, 0))
	if state.app != "Mapped Netify App" || state.appSrc != "netify" {
		t.Fatalf("mapped Netify app lookup = %q from %q, want mapped Netify App from netify", state.app, state.appSrc)
	}
	if state.host != "mapped-netify.example" || state.hostSrc != "netify" {
		t.Fatalf("mapped Netify host lookup = %q from %q, want mapped-netify.example from netify", state.host, state.hostSrc)
	}
}

func TestRDNSMapReaderPreservesMappedIPv6KeyLikeBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	functions := make([]string, 0, 4)
	for _, name := range []string{"v6full", "is_ip_literal", "clean_host", "load_rdns_map"} {
		body, extractErr := extractAWKFunction(string(reference), name)
		if extractErr != nil {
			t.Fatalf("extract original %s(): %v", name, extractErr)
		}
		functions = append(functions, body)
	}

	dir := t.TempDir()
	const now = int64(1_800_000_200)
	mapPath := filepath.Join(dir, "rdns.map")
	versionPath := filepath.Join(dir, "rdns.map.ver")
	row := mappedServerKey + "\tmapped.ptr.example\t1800003800\n"
	if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("mapped-generation\n"), 0600); err != nil {
		t.Fatal(err)
	}
	awkProgram := stringsJoinForMappedTest(functions, fmt.Sprintf(`
BEGIN {
  RDNS_NAMES = 1
  RDNSMAPFILE = %s
  RDNSMAPVER = %s
  rdns_map_ver = ""
  epoch_now = %.0f
  load_rdns_map()
  print rmap["%s"]
}`, awkString(mapPath), awkString(versionPath), float64(now), mappedServerKey))
	want := runBusyBoxAWK(t, awkProgram)
	if len(want) != 1 || want[0] != "mapped.ptr.example" {
		t.Fatalf("original BusyBox load_rdns_map() mapped key result: %#v", want)
	}

	a := NewAggregator(Config{OutputDir: dir, RDNSNames: true})
	a.loadRDNS(time.Unix(now, 0))
	if got := a.L().rmap[mappedServerKey]; got != want[0] {
		t.Fatalf("Go mapped RDNS entry=%q, BusyBox AWK=%q (map=%v)", got, want[0], a.L().rmap)
	}
}

func stringsJoinForMappedTest(functions []string, tail string) string {
	all := append(append([]string(nil), functions...), tail)
	return strings.Join(all, "\n")
}

func TestFlowSNILookupUsesMappedIPv6TupleKey(t *testing.T) {
	dir := t.TempDir()
	sniMap := filepath.Join(dir, "sni.map")
	const now = int64(1_800_000_300)
	row := fmt.Sprintf("%s\t%s\t53000\t443\tmapped-sni.example\t%d\t0\n", mappedClientKey, mappedServerKey, now+3600)
	if err := os.WriteFile(sniMap, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sniMap+".ver", []byte("mapped-sni-generation\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{OutputDir: dir, SNIMap: sniMap, Interval: time.Second})
	at := time.Unix(now, 0)
	a.loadSNIMap(at)
	flow := Flow{
		Protocol: "tcp",
		Src:      netip.MustParseAddr(mappedPrivateClient),
		Dst:      netip.MustParseAddr(mappedPublicServer),
		SrcPort:  53000,
		DstPort:  443,
	}
	keys := flowSNITupleKeys(flow)
	wantKey := sniTupleKey(mappedClientKey, mappedServerKey, 53000, 443)
	if keys[0] != wantKey {
		t.Fatalf("mapped flow SNI invalidation key=%q, want %q", keys[0], wantKey)
	}
	if got := a.lookupFlowSNI(flow, "", "", now); got != "mapped-sni.example" {
		t.Fatalf("mapped flow SNI lookup=%q, want mapped-sni.example", got)
	}
}

func TestSNIInvalidationReaderPreservesMappedIPv6TupleKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), sniInvalidationFile)
	const cutoff = int64(1_800_000_400_000_000_000)
	contents := fmt.Sprintf("version\t1\n%s\t%s\t53000\t443\t%d\n", mappedPrivateClient, mappedPublicServer, cutoff)
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := readSNIInvalidationState(path)
	if err != nil {
		t.Fatal(err)
	}
	key := sniTupleKey(mappedClientKey, mappedServerKey, 53000, 443)
	if state.Keys[key] != cutoff {
		t.Fatalf("mapped SNI invalidation=%d for key %q, want %d; state=%v", state.Keys[key], key, cutoff, state.Keys)
	}
}

func TestSkipDiagnosticsKeepsMappedIPv6SeparateFromIPv4(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second})
	a.warm = false
	mapped := publicFlow(mappedPublicServer, "203.0.113.9", [2]uint64{100, 50})
	v4 := publicFlow("198.51.100.8", "203.0.113.9", [2]uint64{200, 80})
	mappedKey, v4Key := skipFlowKey(mapped), skipFlowKey(v4)
	if mappedKey == v4Key {
		t.Fatalf("mapped and IPv4 skip tuple keys collided: %q", mappedKey)
	}
	a.trackUnclassifiedPublicFlow(mapped)
	a.trackUnclassifiedPublicFlow(v4)
	if len(a.skipByIP) != 2 {
		t.Fatalf("skip source map has %d entries, want distinct mapped-IPv6 and IPv4 entries: %#v", len(a.skipByIP), a.skipByIP)
	}
	if a.skipByIP[mappedServerKey] != 150 || a.skipByIP["198.51.100.8"] != 280 {
		t.Fatalf("skip source totals lost address-family identity: %#v", a.skipByIP)
	}
}
