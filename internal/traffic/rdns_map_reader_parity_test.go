package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRDNSMapReaderAcceptsLongRecordsLikeOriginalBusyBoxAWK(t *testing.T) {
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
	mapPath := filepath.Join(dir, "rdns.map")
	versionPath := filepath.Join(dir, "rdns.map.ver")
	const now = int64(1_800_000_000)
	const expiry = now + 3600
	longSuffix := strings.Repeat("x", 70*1024)
	rows := []string{
		fmt.Sprintf("203.0.113.9\tptr.example.com\t%d\t%s", expiry, longSuffix),
		fmt.Sprintf("198.51.100.7\tsecond.example.net\t%d", expiry),
	}
	content := strings.Join(rows, "\n") + "\n"
	if len(rows[0]) <= 64*1024 {
		t.Fatal("fixture does not exceed the old Scanner limit")
	}
	if err := os.WriteFile(mapPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("generation-long-rdns\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join([]string{
		strings.Join(functions[:3], "\n"),
		functions[3],
		fmt.Sprintf(`BEGIN {
  RDNS_NAMES = 1
  RDNSMAPFILE = %s
  RDNSMAPVER = %s
  rdns_map_ver = ""
  epoch_now = %.0f
  load_rdns_map()
  printf "VERSION\t%%s\n", rdns_map_ver
  printf "FIRST\t%%s\n", rmap["203.0.113.9"]
  printf "SECOND\t%%s\n", rmap["198.51.100.7"]
}`, awkString(mapPath), awkString(versionPath), float64(now)),
	}, "\n")
	want := runBusyBoxAWK(t, awkProgram)
	if len(want) != 3 || want[0] != "VERSION\tgeneration-long-rdns" || want[1] != "FIRST\tptr.example.com" || want[2] != "SECOND\tsecond.example.net" {
		t.Fatalf("original BusyBox load_rdns_map() result: %#v", want)
	}

	a := NewAggregator(Config{OutputDir: dir, RDNSNames: true})
	a.loadRDNS(time.Unix(now, 0))
	got := a.L().rmap
	if a.L().rmapVer != "generation-long-rdns" || got["203.0.113.9"] != "ptr.example.com" || got["198.51.100.7"] != "second.example.net" {
		t.Fatalf("Go loadRDNS() did not read the full AWK-compatible file: version=%q map=%#v", a.L().rmapVer, got)
	}
}

func TestRDNSMapExpiryAndHostCleaningMatchOriginalBusyBoxAWK(t *testing.T) {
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
	mapPath := filepath.Join(dir, "rdns.map")
	versionPath := filepath.Join(dir, "rdns.map.ver")
	const now int64 = 1_800_000_000
	rows := strings.Join([]string{
		"203.0.113.1\t Ptr.Example.com. \t1800000000.5",
		"203.0.113.2\texponent.example\t1.800000001e9",
		"203.0.113.3\tprefix.example\t1800000002tail",
		"203.0.113.4\tbad..example\t1800000100",
		"203.0.113.5\tequal-now.example\t1800000000",
		"203.0.113.6\tnan.example\tnan",
		"203.0.113.7\tinfinity.example\tinf",
		"203.0.113.8\tbad-number.example\tnot-a-number",
	}, "\n") + "\n"
	if err := os.WriteFile(mapPath, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("expiry-generation\n"), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join(functions, "\n") + fmt.Sprintf(`
BEGIN {
  RDNS_NAMES = 1
  RDNSMAPFILE = %s
  RDNSMAPVER = %s
  rdns_map_ver = ""
  epoch_now = %.0f
  load_rdns_map()
  for (ip in rmap) printf "%%s\t%%s\n", ip, rmap[ip]
}
`, awkString(mapPath), awkString(versionPath), float64(now))
	wantRows := runBusyBoxAWK(t, awkProgram)
	want := make(map[string]string, len(wantRows))
	for _, line := range wantRows {
		fields := strings.Split(line, "\t")
		if len(fields) != 2 {
			t.Fatalf("unexpected BusyBox RDNS map row %q", line)
		}
		want[fields[0]] = fields[1]
	}

	a := NewAggregator(Config{OutputDir: dir, RDNSNames: true})
	a.loadRDNS(time.Unix(now, 0))
	got := a.L().rmap
	if len(got) != len(want) {
		t.Fatalf("Go RDNS map has %d entries, BusyBox AWK has %d; Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for ip, name := range want {
		if got[ip] != name {
			t.Errorf("RDNS map %s: Go=%q BusyBox AWK=%q", ip, got[ip], name)
		}
	}
}

func TestRDNSVersionMarkerUsesSingleExactAWKGetline(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "rdns.map")
	verPath := filepath.Join(dir, "rdns.map.ver")
	writeMap := func(name string) {
		t.Helper()
		row := "203.0.113.9\t" + name + "\t1800003600\n"
		if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeVersion := func(value string) {
		t.Helper()
		if err := os.WriteFile(verPath, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const now = int64(1_800_000_000)
	a := NewAggregator(Config{OutputDir: dir, RDNSNames: true})

	writeMap("first.example")
	writeVersion("generation-1 \n")
	a.loadRDNS(time.Unix(now, 0))
	if a.L().rmap["203.0.113.9"] != "first.example" {
		t.Fatalf("initial RDNS map was not loaded: %#v", a.L().rmap)
	}

	generation := "generation-1\n"
	writeMap("second.example")
	writeVersion(generation)
	a.loadRDNS(time.Unix(now, 0))
	if a.L().rmap["203.0.113.9"] != "second.example" {
		t.Fatalf("exact first-line marker change was ignored: %#v", a.L().rmap)
	}

	writeMap("third.example")
	writeVersion("generation-2\nfirst-extra-line\n")
	a.loadRDNS(time.Unix(now, 0))
	if a.L().rmap["203.0.113.9"] != "third.example" {
		t.Fatalf("new first marker record was ignored: %#v", a.L().rmap)
	}
	writeMap("fourth.example")
	writeVersion("generation-2\nsecond-extra-line\n")
	a.loadRDNS(time.Unix(now, 0))
	if a.L().rmap["203.0.113.9"] != "third.example" {
		t.Fatalf("later marker records incorrectly triggered a reload: %#v", a.L().rmap)
	}

	// No successful getline (missing or empty file) clears the map once and
	// sets the original "-" sentinel; repeated no-record polls stay empty.
	writeMap("fifth.example")
	writeVersion("")
	a.loadRDNS(time.Unix(now, 0))
	if a.L().rmapVer != "-" || len(a.L().rmap) != 0 {
		t.Fatalf("empty marker file did not follow AWK no-record path: version=%q map=%v", a.L().rmapVer, a.L().rmap)
	}
	writeMap("sixth.example")
	a.loadRDNS(time.Unix(now, 0))
	if a.L().rmapVer != "-" || len(a.L().rmap) != 0 {
		t.Fatalf("repeated empty marker unexpectedly reloaded map: version=%q map=%v", a.L().rmapVer, a.L().rmap)
	}
}
