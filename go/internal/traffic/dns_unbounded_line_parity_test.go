package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSRulesReaderAcceptsLongRecordsLikeOriginalBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-dns"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	start := strings.Index(source, "        rules_read = 0")
	if start < 0 {
		t.Fatal("original trafficchart-dns rules_read block not found")
	}
	end := strings.Index(source[start:], "\n\n        # dns.map is the on-disk snapshot")
	if end < 0 {
		t.Fatal("original trafficchart-dns rules_read block terminator not found")
	}
	block := source[start : start+end]

	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "domains")
	longSuffix := strings.Repeat("x", 2*1024*1024+128)
	content := "example.com\tLongApp\tcategory-video\t" + longSuffix + "\n"
	if len(content) <= 2*1024*1024 {
		t.Fatal("fixture does not exceed the old rules Scanner limit")
	}
	if err := os.WriteFile(rulesPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := fmt.Sprintf(`BEGIN {
  RULES = %s
  ALERT_GROUPS = "category-video"
  na = split(ALERT_GROUPS, ag, /[ ,\t\n]+/)
  for (i = 1; i <= na; i++) if (ag[i] != "") wantg[ag[i]] = 1
%s
  printf "OK\t%%d\n", RULES_OK
  printf "APP\t%%s\n", rule["example.com"]
  printf "GROUP\t%%s\n", groups["example.com"]
}`, awkString(rulesPath), block)
	want := runBusyBoxAWK(t, awkProgram)
	if len(want) != 3 || want[0] != "OK\t1" || want[1] != "APP\tLongApp" || want[2] != "GROUP\tcategory-video" {
		t.Fatalf("original BusyBox trafficchart-dns rules reader result: %#v", want)
	}

	observer := newDNSObserver(dir, rulesPath, 3600, []string{"category-video"})
	if !observer.rulesOK {
		t.Fatal("Go rejected a valid long domains rule record")
	}
	if app, groups := observer.classifyDomain("www.example.com"); app != "LongApp" || groups != "category-video" {
		t.Fatalf("Go long rule result = %q / %q, want LongApp / category-video", app, groups)
	}
}

func TestDNSExistingMapReaderAcceptsLongRecordsLikeOriginalBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-dns"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	start := strings.Index(source, "        nfiles = split(MAP")
	if start < 0 {
		t.Fatal("original trafficchart-dns map restore block not found")
	}
	end := strings.Index(source[start:], "\n    # tcpdump -vvv")
	if end < 0 {
		t.Fatal("original trafficchart-dns map restore block terminator not found")
	}
	block := source[start : start+end]

	dir := t.TempDir()
	mapPath := filepath.Join(dir, "dns.map")
	oldPath := filepath.Join(dir, "dns.old")
	const now int64 = 1_800_000_000
	const expiry = now + 3600
	longSuffix := strings.Repeat("x", 1024*1024+128)
	rows := []string{
		fmt.Sprintf("192.0.2.10\t198.51.100.20\tlong.example\tLongApp\t%d\tcategory-video\t%d\t%s", expiry, expiry+600, longSuffix),
		fmt.Sprintf("192.0.2.11\t198.51.100.21\tsecond.example\tSecondApp\t%d", expiry),
	}
	if len(rows[0]) <= 1024*1024 {
		t.Fatal("fixture does not exceed the old DNS map Scanner limit")
	}
	if err := os.WriteFile(mapPath, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, nil, 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := fmt.Sprintf(`BEGIN {
  MAP = %s
  OLD = %s
  now = %.0f
  RULES_OK = 0
%s
END {
  k = "192.0.2.10" SUBSEP "198.51.100.20" SUBSEP "long.example"
  printf "LONG\t%%s\t%%s\t%%d\n", map_app[k], map_groups[k], map_keep[k]
  k = "192.0.2.11" SUBSEP "198.51.100.21" SUBSEP "second.example"
  printf "SECOND\t%%s\n", map_app[k]
}`, awkString(mapPath), awkString(oldPath), float64(now), block)
	want := runBusyBoxAWK(t, awkProgram)
	if len(want) != 2 || want[0] != fmt.Sprintf("LONG\tLongApp\tcategory-video\t%d", expiry+600) || want[1] != "SECOND\tSecondApp" {
		t.Fatalf("original BusyBox trafficchart-dns map restore result: %#v", want)
	}

	observer := newDNSObserver(dir, filepath.Join(dir, "missing-domains"), 3600, nil)
	longEntry, ok := observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.20", "long.example")]
	if !ok || longEntry.App != "LongApp" || longEntry.Groups != "category-video" || longEntry.Keep != expiry+600 {
		t.Fatalf("Go did not restore long DNS map row: %#v", longEntry)
	}
	secondEntry, ok := observer.entries[dnsEntryKey("192.0.2.11", "198.51.100.21", "second.example")]
	if !ok || secondEntry.App != "SecondApp" {
		t.Fatalf("Go did not continue after long DNS map row: %#v", observer.entries)
	}
}
