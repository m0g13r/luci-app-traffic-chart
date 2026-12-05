package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAggregatorSNIMapAddressAndHostnameNormalizationMatchesShippedBusyBoxAWK
// compares the map reader against its actual AWK helpers. v6full() is a
// string transformation, not an IP parser, and clean_host() intentionally
// rejects some dotted/leading-dot forms that generic hostname cleaners accept.
func TestAggregatorSNIMapAddressAndHostnameNormalizationMatchesShippedBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	functions := make([]string, 0, 4)
	for _, name := range []string{"v6full", "is_ip_literal", "clean_host", "load_sni_map"} {
		body, extractErr := extractAWKFunction(string(reference), name)
		if extractErr != nil {
			t.Fatalf("extract original AWK function %s: %v", name, extractErr)
		}
		functions = append(functions, body)
	}

	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	verPath := filepath.Join(dir, "sni.map.ver")
	const now = int64(1_800_000_000)
	cases := []struct {
		client string
		server string
		host   string
	}{
		{"192.0.2.10", "198.51.100.20", "Valid.Example."},
		{"2001:DB8::1", "2001:DB8::2", "ipv6.example"},
		{"::ffff:192.0.2.1", "::ffff:198.51.100.20", "mapped-dotted.example"},
		{"::ffff:c000:201", "::ffff:c633:6414", "mapped-hex.example"},
		{"fe80::1%eth0", "fe80::2%br-lan", "scoped.example"},
		{"192.168.001.010", "198.051.100.020", "leading-zero-ipv4.example"},
		{"CLIENT-NAME", "SERVER-NAME", "invalid-address-text.example"},
		{"not-an-ip", "also-not-an-ip", "not-an-ip.example"},
		{strings.Repeat("x", 70*1024), "server-label", "overlong-record.example"},
		{"192.0.2.10", "198.51.100.20", ".leading-dot.example"},
		{"192.0.2.10", "198.51.100.20", "trailing-dot.."},
		{"192.0.2.10", "198.51.100.20", "192.168.001.010"},
		{"192.0.2.10", "198.51.100.20", "\vvertical-tab.example"},
		{"192.0.2.10", "198.51.100.20", "double..label.example"},
	}
	var rows []string
	for i, tc := range cases {
		rows = append(rows, fmt.Sprintf("%s\t%s\t%d\t443\t%s\t%d", tc.client, tc.server, 52000+i, tc.host, now+100))
	}
	if err := os.WriteFile(mapPath, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(verPath, []byte("generation-host-normalization\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join(functions, "\n") + fmt.Sprintf(`
BEGIN {
  SNIMAPFILE = %s
  SNIMAPVER = %s
  epoch_now = %.0f
  load_sni_map()
  for (k in sni_host) {
    split(k, f, SUBSEP)
    printf "%%s\t%%s\t%%s\t%%s\t%%s\n", f[1], f[2], f[3], f[4], sni_host[k]
  }
}
`, awkString(mapPath), awkString(verPath), float64(now))
	awkRows := runBusyBoxAWK(t, awkProgram)
	want := make(map[string]string, len(awkRows))
	for _, line := range awkRows {
		fields := strings.Split(line, "\t")
		if len(fields) != 5 {
			t.Fatalf("unexpected BusyBox-AWK normalization row %q", line)
		}
		want[strings.Join(fields[:4], "|")] = fields[4]
	}

	a := NewAggregator(Config{SNIMap: mapPath})
	a.loadSNIMap(time.Unix(now, 0))
	got := make(map[string]string, len(a.sniMapRows))
	for _, row := range a.sniMapRows {
		got[row.Key] = row.Host
	}
	if len(got) != len(want) {
		t.Fatalf("Go loaded %d normalized SNI rows, original BusyBox AWK loaded %d; Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for key, host := range want {
		if got[key] != host {
			t.Errorf("SNI normalization key %q: Go host=%q, original BusyBox AWK host=%q", key, got[key], host)
		}
	}
}
