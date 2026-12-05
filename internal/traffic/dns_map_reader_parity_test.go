package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSMapReaderAcceptsLongRecordsLikeOriginalBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	functions := make([]string, 0, 6)
	for _, name := range []string{"v6full", "is_ip_literal", "clean_host", "regdom", "dns_candidate", "load_dns_map"} {
		body, extractErr := extractAWKFunction(source, name)
		if extractErr != nil {
			t.Fatalf("extract original %s(): %v", name, extractErr)
		}
		functions = append(functions, body)
	}

	dir := t.TempDir()
	mapPath := filepath.Join(dir, "dns.map")
	versionPath := mapPath + ".ver"
	const now = int64(1_800_000_000)
	row := strings.Join([]string{
		"192.0.2.10", "198.51.100.20", "video.example", "Example Video",
		fmt.Sprint(now + 100), "category-video", fmt.Sprint(now + 200),
		strings.Repeat("x", 1024*1024),
	}, "\t") + "\n"
	if len(row) <= 1024*1024 {
		t.Fatal("fixture does not exceed the old Scanner limit")
	}
	if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("generation-long-dns\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join([]string{
		strings.Join(functions[:4], "\n"),
		"function mac_of(a) { return \"\" }",
		"function dns_candidate(scope, host, rd, app, expiry, keep, groups) { loaded++; found = host }",
		functions[len(functions)-1],
		fmt.Sprintf(`BEGIN {
  DNSMAPFILE = %s
  DNSMAPVER = %s
  dns_map_ver = ""
  DNS_ANY_CLIENT = 0
  epoch_now = %.0f
  load_dns_map()
  printf "COUNT\t%%d\n", loaded
  printf "HOST\t%%s\n", found
}`, awkString(mapPath), awkString(versionPath), float64(now)),
	}, "\n")
	want := runBusyBoxAWK(t, awkProgram)
	if len(want) != 2 || want[0] != "COUNT\t1" || want[1] != "HOST\tvideo.example" {
		t.Fatalf("original BusyBox load_dns_map() result: %#v", want)
	}

	entries, err := readDNSMapEntries(mapPath)
	if err != nil {
		t.Fatalf("Go readDNSMapEntries(): %v", err)
	}
	if len(entries) != 1 || entries[0].Host != "video.example" || entries[0].App != "Example Video" {
		t.Fatalf("Go did not retain the valid long DNS map record: %#v", entries)
	}
}
