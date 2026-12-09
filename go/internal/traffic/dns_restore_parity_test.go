package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDNSExistingMapDuplicateRowsUseExpiryGuardLikeOriginalBusyBoxAWK(t *testing.T) {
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
	rows := []string{
		fmt.Sprintf("192.0.2.10\t198.51.100.20\tedge.example.com\tFirstApp\t%d\tfirst-group\t%d", now+200, now+300),
		// Higher keep but lower expiry: original AWK rejects the entire duplicate row.
		fmt.Sprintf("192.0.2.10\t198.51.100.20\tedge.example.com\tSecondApp\t%d\tsecond-group\t%d", now+100, now+400),
	}
	if err := os.WriteFile(mapPath, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, nil, 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := fmt.Sprintf(`function app_of(host) { return "" }
function groups_of(host) { return "" }
BEGIN {
  MAP = %s
  OLD = %s
  now = %.0f
  RULES_OK = 0
%s
END {
  key = "192.0.2.10" SUBSEP "198.51.100.20" SUBSEP "edge.example.com"
  printf "ROW\t%%s\t%%s\t%%.0f\t%%.0f\n", map_app[key], map_groups[key], map_exp[key], map_keep[key]
}`, awkString(mapPath), awkString(oldPath), float64(now), block)
	want := runBusyBoxAWK(t, awkProgram)
	wantRow := fmt.Sprintf("ROW\tFirstApp\tfirst-group\t%d\t%d", now+200, now+300)
	if len(want) != 1 || want[0] != wantRow {
		t.Fatalf("original BusyBox restore duplicate result=%#v want %q", want, wantRow)
	}

	observer := newDNSObserver(dir, filepath.Join(dir, "missing-domains"), 3600, nil)
	got, ok := observer.entries[dnsEntryKey("192.0.2.10", "198.51.100.20", "edge.example.com")]
	if !ok {
		t.Fatal("Go restore dropped duplicate key")
	}
	if got.App != "FirstApp" || got.Groups != "first-group" || dnsMapExpiryValue(got) != float64(now+200) || dnsMapKeepValue(got) != float64(now+300) {
		t.Fatalf("Go restore duplicate result=%#v, original AWK wants first row %#v", got, wantRow)
	}
}

func TestDNSExistingMapRestoreKeepsRawFieldsAndDropsExpiredLikeOriginalBusyBoxAWK(t *testing.T) {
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
	now := time.Now().Unix()
	validExpiry, validKeep := now+600, now+900
	rows := []string{
		fmt.Sprintf("client-token\tpeer-token\tOdd_Host.example\tSavedApp\t%d\tSavedGroup\t%d", validExpiry, validKeep),
		fmt.Sprintf("expired-client\texpired-peer\texpired.example\tExpiredApp\t%d\tExpiredGroup\t%d", now-200, now),
	}
	if err := os.WriteFile(mapPath, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, nil, 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := fmt.Sprintf(`function app_of(host) { return "" }
function groups_of(host) { return "" }
BEGIN {
  MAP = %s
  OLD = %s
  now = %.0f
  RULES_OK = 0
%s
END {
  key = "client-token" SUBSEP "peer-token" SUBSEP "Odd_Host.example"
  printf "ROW\t%%s\t%%s\t%%s\t%%.0f\t%%.0f\n", map_client[key], map_ip[key], map_host[key], map_exp[key], map_keep[key]
  expired = "expired-client" SUBSEP "expired-peer" SUBSEP "expired.example"
  printf "EXPIRED\t%%d\n", (expired in map_exp)
}`, awkString(mapPath), awkString(oldPath), float64(now), block)
	want := runBusyBoxAWK(t, awkProgram)
	wantRow := fmt.Sprintf("ROW\tclient-token\tpeer-token\tOdd_Host.example\t%d\t%d", validExpiry, validKeep)
	if len(want) != 2 || want[0] != wantRow || want[1] != "EXPIRED\t0" {
		t.Fatalf("original BusyBox raw restore result=%#v want %#v", want, []string{wantRow, "EXPIRED\t0"})
	}

	observer := newDNSObserver(dir, filepath.Join(dir, "missing-domains"), 3600, nil)
	got, ok := observer.entries[dnsEntryKey("client-token", "peer-token", "Odd_Host.example")]
	if !ok {
		t.Fatal("Go restore did not retain non-empty raw client/IP/host fields")
	}
	if got.Client != "client-token" || got.IP != "peer-token" || got.Host != "Odd_Host.example" || got.App != "SavedApp" || got.Groups != "SavedGroup" || dnsMapExpiryValue(got) != float64(validExpiry) || dnsMapKeepValue(got) != float64(validKeep) {
		t.Fatalf("Go raw restore result=%#v want row %q", got, wantRow)
	}
	if _, ok := observer.entries[dnsEntryKey("expired-client", "expired-peer", "expired.example")]; ok {
		t.Fatal("Go restore retained a row whose keep timestamp is no longer live")
	}
}
