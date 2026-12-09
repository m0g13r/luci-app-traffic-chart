package traffic

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func extractAggregatorDNSReaderFunctions(t *testing.T, names ...string) []string {
	t.Helper()
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	functions := make([]string, 0, len(names))
	for _, name := range names {
		body, extractErr := extractAWKFunction(string(reference), name)
		if extractErr != nil {
			t.Fatalf("extract original %s(): %v", name, extractErr)
		}
		functions = append(functions, body)
	}
	return functions
}

func TestDNSMapExpiryAndKeepNumericCoercionMatchesOriginalBusyBoxAWK(t *testing.T) {
	functions := extractAggregatorDNSReaderFunctions(t, "v6full", "is_ip_literal", "clean_host", "load_dns_map")
	dir := t.TempDir()
	mapPath, versionPath := filepath.Join(dir, "dns.map"), filepath.Join(dir, "dns.map.ver")
	const now int64 = 1_800_000_000
	rows := []string{
		"192.0.2.1\t198.51.100.1\tone.example.com\tAppA\t1800000000.5\tgroups\tnot-digits",
		"192.0.2.2\t198.51.100.2\ttwo.example.com\tAppB\t1.800000002e9\tgroups\t1800000102",
		"192.0.2.3\t198.51.100.3\tthree.example.com\tAppC\t1800000103tail\tgroups\t1800000000",
		"192.0.2.4\t198.51.100.4\tfour.example.com\tAppD\tinf\tgroups\tbad-keep",
		"192.0.2.5\t198.51.100.5\tfive.example.com\tAppE\tnan\tgroups\t1800000200",
		"192.0.2.6\t198.51.100.6\tsix.example.com\tAppF\tinvalid\tgroups\t1800000200",
		"192.0.2.7\t198.51.100.7\tseven.example.com\tAppG\t1800000000\tgroups\t1800000200",
		"192.0.2.8\t198.51.100.8\teight.example.com\tAppH\t1800000300tail\tgroups\t1800000250tail",
	}
	if err := os.WriteFile(mapPath, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("generation-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join(functions, "\n") + fmt.Sprintf(`
function mac_of(ip) { return "" }
function regdom(host) { return host }
function dns_candidate(scope, host, rd, app, expiry, keep, groups) {
  printf "%%s\t%%.17g\t%%.17g\n", host, expiry, keep
}
BEGIN {
  DNSMAPFILE = %s
  DNSMAPVER = %s
  dns_map_ver = ""
  DNS_ANY_CLIENT = 0
  epoch_now = %.0f
  load_dns_map()
}
`, awkString(mapPath), awkString(versionPath), float64(now))
	awkRows := runBusyBoxAWK(t, awkProgram)
	want := make(map[string][2]float64, len(awkRows))
	for _, line := range awkRows {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			t.Fatalf("unexpected BusyBox dns_candidate record %q", line)
		}
		want[fields[0]] = [2]float64{parseAWKTestNumber(t, fields[1]), parseAWKTestNumber(t, fields[2])}
	}

	entries, err := readDNSMapEntries(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string][2]float64)
	for _, resolved := range resolveDNSMapEntries(entries, now, true, false, false) {
		got[resolved.Host] = [2]float64{dnsResolvedExpiryValue(resolved), dnsResolvedKeepValue(resolved)}
	}
	if len(got) != len(want) {
		t.Fatalf("Go live DNS rows=%d, BusyBox AWK rows=%d; Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for host, wantNumbers := range want {
		gotNumbers, ok := got[host]
		if !ok || !sameAWKNumber(gotNumbers[0], wantNumbers[0]) || !sameAWKNumber(gotNumbers[1], wantNumbers[1]) {
			t.Errorf("DNS row %s numeric values: Go=%v BusyBox AWK=%v (present=%v)", host, gotNumbers, wantNumbers, ok)
		}
	}
}

func TestDNSOldMapRequiresSevenFieldsAndDigitKeepLikeOriginalBusyBoxAWK(t *testing.T) {
	functions := extractAggregatorDNSReaderFunctions(t, "v6full", "is_ip_literal", "clean_host", "regdom", "load_dns_old")
	dir := t.TempDir()
	mapPath, versionPath := filepath.Join(dir, "dns.old"), filepath.Join(dir, "dns.old.ver")
	const now int64 = 1_800_000_000
	rows := []string{
		"192.0.2.1\t198.51.100.1\tmissing-keep.example.com\tAppA\t1800000100\tgroups",
		"192.0.2.2\t198.51.100.2\tvalid-keep.example.com\tAppB\t1799990000\tgroups\t1800000200",
		"192.0.2.3\t198.51.100.3\tbad-keep.example.com\tAppC\t1799990000\tgroups\t1800000200tail",
		"192.0.2.4\t198.51.100.4\tequal-keep.example.com\tAppD\t1799990000\tgroups\t1800000000",
		"192.0.2.5\t198.51.100.5\tnan-expiry.example.com\tAppE\tnan\tgroups\t1800000300",
		"192.0.2.6\t198.51.100.6\tinfinity-keep.example.com\tAppF\t1800000100\tgroups\tinf",
	}
	if err := os.WriteFile(mapPath, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("old-generation\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join(functions, "\n") + fmt.Sprintf(`
function mac_of(ip) { return "" }
function old_candidate(scope, host, rd, app, expiry, keep, groups) {
  printf "%%s\t%%.17g\t%%.17g\n", host, expiry, keep
}
BEGIN {
  DNSOLDFILE = %s
  DNSOLDVER = %s
  dns_old_ver = ""
  DNS_ANY_CLIENT = 0
  epoch_now = %.0f
  load_dns_old()
}
`, awkString(mapPath), awkString(versionPath), float64(now))
	awkRows := runBusyBoxAWK(t, awkProgram)
	want := make(map[string][2]float64, len(awkRows))
	for _, line := range awkRows {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			t.Fatalf("unexpected BusyBox old_candidate record %q", line)
		}
		want[fields[0]] = [2]float64{parseAWKTestNumber(t, fields[1]), parseAWKTestNumber(t, fields[2])}
	}

	entries, err := readDNSOldMapEntries(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string][2]float64)
	for _, resolved := range resolveDNSMapEntries(entries, now, false, false, false) {
		got[resolved.Host] = [2]float64{dnsResolvedExpiryValue(resolved), dnsResolvedKeepValue(resolved)}
	}
	if len(got) != len(want) {
		t.Fatalf("Go dns.old rows=%d, BusyBox AWK rows=%d; Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for host, wantNumbers := range want {
		gotNumbers, ok := got[host]
		if !ok || !sameAWKNumber(gotNumbers[0], wantNumbers[0]) || !sameAWKNumber(gotNumbers[1], wantNumbers[1]) {
			t.Errorf("dns.old row %s numeric values: Go=%v BusyBox AWK=%v (present=%v)", host, gotNumbers, wantNumbers, ok)
		}
	}
}

func parseAWKTestNumber(t *testing.T, raw string) float64 {
	t.Helper()
	switch strings.ToLower(raw) {
	case "inf", "+inf":
		return math.Inf(1)
	case "-inf":
		return math.Inf(-1)
	case "nan", "+nan", "-nan":
		return math.NaN()
	default:
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			t.Fatalf("parse AWK test number %q: %v", raw, err)
		}
		return value
	}
}

func sameAWKNumber(a, b float64) bool {
	return a == b || math.IsNaN(a) && math.IsNaN(b)
}
