package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestSNIReaderMapReloadValidationMatchesOriginalBusyBoxAWK executes the
// original trafficchart-sni map-reload loop and its actual validators. The
// reader is deliberately stricter than the aggregator's separate map reader:
// the SNI capture process only reloads configured TLS ports and lowercase,
// already-normalized names.
func TestSNIReaderMapReloadValidationMatchesOriginalBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-sni"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)

	validStart := strings.Index(source, "    function valid_name(")
	tlsStart := strings.Index(source, "    function tls_port(")
	parserComment := strings.Index(source, "    # Parse one complete TLS record")
	if validStart < 0 || tlsStart < 0 || parserComment < 0 || validStart >= tlsStart || tlsStart >= parserComment {
		t.Fatal("original valid_name()/tls_port() helper region not found")
	}
	validName := source[validStart:tlsStart]
	tlsPort := source[tlsStart:parserComment]
	loopStart := strings.Index(source, "        while ((getline oldline < MAP)>0) {")
	if loopStart < 0 {
		t.Fatal("original SNI map reload loop not found")
	}
	closeAt := strings.Index(source[loopStart:], "        close(MAP)")
	if closeAt < 0 {
		t.Fatal("original SNI map reload loop terminator not found")
	}
	mapLoop := source[loopStart : loopStart+closeAt+len("        close(MAP)")]

	const now = int64(1_800_000_000)
	rows := strings.Join([]string{
		"192.0.2.10\t198.51.100.20\t51000\t443\tvalid.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51000\t443\tduplicate-last.example\t1800000200",
		"192.0.2.10\t198.51.100.20\t51001\t443\tUPPER.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51002\t443\ttrailing-dot.example.\t1800000100",
		"192.0.2.10\t198.51.100.20\t51003\t443\t.leading-dot.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51004\t443\tbad..label.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51005\t443\tbad-label-.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51006\t443\t leading-space.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51007\t443\ttrailing-space.example \t1800000100",
		"192.0.2.10\t198.51.100.20\t51008\t443\tfractional.example\t1800000000.5",
		"192.0.2.10\t198.51.100.20\t51009\t443\texponent.example\t1.800000001e9",
		"192.0.2.10\t198.51.100.20\t51010\t443\tprefix.example\t1800000010tail",
		"192.0.2.10\t198.51.100.20\t51011\t443\tinfinite.example\tinf",
		"192.0.2.10\t198.51.100.20\t51012\t443\tnan.example\tnan",
		"192.0.2.10\t198.51.100.20\t51013\t443\tnonnumeric.example\tnot-a-number",
		"192.0.2.10\t198.51.100.20\t51014\t443\tequal-now.example\t1800000000",
		"192.0.2.10\t198.51.100.20\t51015\t8443\talt-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51016\t80\tnon-tls-port.example\t1800000100",
		"::ffff:192.0.2.1\t::ffff:198.51.100.20\t51017\t443\tmapped-ipv6.example\t1800000100",
		"2001:DB8::1\t2001:DB8::2\t51018\t443\tuppercase-ipv6.example\t1800000100",
		"fe80::1%eth0\tfe80::2%br-lan\t51019\t443\tscoped-ipv6.example\t1800000100",
		"not-an-ip\tserver-label\t51020\t443\ttext-address.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t00080\t000443\tleading-zero-ports.example\t1800000100",
		"client\x1cserver\ttail\t51023\t443\tsubsep-first.example\t1800000100",
		"client\tserver\x1ctail\t51023\t443\tsubsep-last.example\t1800000200",
		"192.0.2.10\t198.51.100.20\t70000\t443\twide-source-port.example\t1800000100",
		strings.Repeat("x", 70*1024) + "\tserver-label\t51021\t443\tlong-record.example\t1800000100",
	}, "\n") + "\n"

	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	if err := os.WriteFile(mapPath, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := strings.Join([]string{validName, tlsPort, fmt.Sprintf(`BEGIN {
  MAP = %s
  TLS_PORTS = "443 8443 9443 4443 7443 2053 2083 2087 2096 465 587 993 995 143 6697 8883"
  MAXMAP = 4096
  now = %.0f
  nmap = 0
`, awkString(mapPath), float64(now)), mapLoop, `}
END {
  printf "COUNT\t%d\n", nmap
  for (k in mexp) printf "ROW\t%s\t%s\t%.17g\n", k, mhost[k], mexp[k]
}`}, "\n")
	awkRows := runBusyBoxAWK(t, awkProgram)
	want := make(map[string]sniEntry)
	wantCount := -1
	for _, line := range awkRows {
		fields := strings.Split(line, "\t")
		if len(fields) == 2 && fields[0] == "COUNT" {
			wantCount, err = strconv.Atoi(fields[1])
			if err != nil {
				t.Fatalf("parse original nmap count %q: %v", fields[1], err)
			}
			continue
		}
		if len(fields) != 4 || fields[0] != "ROW" {
			t.Fatalf("unexpected BusyBox-AWK map-reader row %q", line)
		}
		key := strings.ReplaceAll(fields[1], "\x1c", "|")
		want[key] = sniEntry{host: fields[2], expiryUnix: busyBoxAWKNumericValue(fields[3])}
	}

	r := newSNIReader(dir, 4*time.Hour)
	if err := r.load(time.Unix(now, 0)); err != nil {
		t.Fatalf("Go SNI map load: %v", err)
	}
	if len(r.entries) != len(want) {
		t.Errorf("Go retained %d struct keys, original AWK retained %d composite keys", len(r.entries), len(want))
	}
	if r.mapCount != wantCount {
		t.Errorf("Go SNI nmap count=%d, original BusyBox AWK nmap=%d", r.mapCount, wantCount)
	}
	got := make(map[string]sniEntry, len(r.entries))
	for key, entry := range r.entries {
		got[strings.ReplaceAll(sniAWKArrayKey(key), awkSubsep, "|")] = entry
	}
	if len(got) != len(want) {
		t.Fatalf("Go loaded %d map rows, original BusyBox AWK loaded %d; Go=%v AWK=%v", len(got), len(want), sniEntrySummary(got), sniEntrySummary(want))
	}
	for key, expected := range want {
		actual, ok := got[key]
		if !ok {
			t.Errorf("Go SNI map reader omitted original key %q", key)
			continue
		}
		if actual.host != expected.host {
			t.Errorf("SNI map key %q host: Go=%q AWK=%q", key, actual.host, expected.host)
		}
		if sniEntryExpiry(actual) != expected.expiryUnix {
			t.Errorf("SNI map key %q expiry: Go=%v AWK=%v", key, sniEntryExpiry(actual), expected.expiryUnix)
		}
	}
}

func sniEntrySummary(entries map[string]sniEntry) map[string]string {
	out := make(map[string]string, len(entries))
	for key, entry := range entries {
		out[key] = fmt.Sprintf("%s@%v", entry.host, sniEntryExpiry(entry))
	}
	return out
}

func TestSNIReaderAllPortModeReloadsValidatedAlternativePortSNI(t *testing.T) {
	const now = int64(1_800_000_000)
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	row := "192.0.2.10\t198.51.100.20\t51000\t49152\talt-quic.example\t1800000100\n"
	if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	defaultReader := newSNIReader(dir, time.Hour)
	if err := defaultReader.load(time.Unix(now, 0)); err != nil {
		t.Fatal(err)
	}
	if len(defaultReader.entries) != 0 {
		t.Fatalf("default-port mode accepted non-standard SNI row: %#v", defaultReader.entries)
	}
	allPortReader := newSNIReader(dir, time.Hour)
	allPortReader.allTCPUDP = true
	if err := allPortReader.load(time.Unix(now, 0)); err != nil {
		t.Fatal(err)
	}
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 51000, dport: 49152}
	if got, ok := allPortReader.entries[key]; !ok || got.host != "alt-quic.example" {
		t.Fatalf("all-port SNI reload = %#v, present=%v; want alt-quic.example", got, ok)
	}
}

func TestSNIMapExpiryFormattingMatchesBusyBoxAWK(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{name: "fractional half even", value: "1800000000.5"},
		{name: "fractional half odd", value: "1800000001.5"},
		{name: "positive infinity", value: "inf"},
		{name: "negative infinity", value: "-inf"},
		{name: "not a number", value: "nan"},
	}
	var awk strings.Builder
	awk.WriteString("BEGIN {\n")
	for _, tc := range cases {
		fmt.Fprintf(&awk, "  v = (%s) + 0; printf \"%%.0f\\n\", v\n", awkString(tc.value))
	}
	awk.WriteString("}\n")
	want := runBusyBoxAWK(t, awk.String())
	if len(want) != len(cases) {
		t.Fatalf("BusyBox printf returned %d rows, want %d: %q", len(want), len(cases), want)
	}
	for i, tc := range cases {
		got := formatAWKMapExpiry(busyBoxAWKNumericValue(tc.value))
		if got != want[i] {
			t.Errorf("%.0f formatting for %s: Go=%q BusyBox AWK=%q", busyBoxAWKNumericValue(tc.value), tc.name, got, want[i])
		}
	}
}

func TestSNIReaderRawPortKeysAndFlushFormattingMatchBusyBoxAWK(t *testing.T) {
	const now = int64(1_800_000_000)
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	row := "192.0.2.10\t198.51.100.20\t00080\t000443\tleading-zero.example\t1800000100\n" +
		"::ffff:192.0.2.1\t::ffff:198.51.100.2\t70000\t443\tmapped-wide.example\t1800000100\n"
	if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}

	r := newSNIReader(dir, 4*time.Hour)
	if err := r.load(time.Unix(now, 0)); err != nil {
		t.Fatalf("load SNI map: %v", err)
	}
	leadingZeroKey := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 80, dport: 443, rawSport: "00080", rawDport: "000443"}
	if _, ok := r.entries[leadingZeroKey]; !ok {
		t.Fatalf("raw AWK SNI key %q not retained; loaded=%#v mapCount=%d cleanHost=%q tlsPort=%v expiry=%v", sniAWKArrayKey(leadingZeroKey), r.entries, r.mapCount, cleanStoredSNIName("leading-zero.example"), sniMapTLSPort("000443"), busyBoxAWKNumericValue("1800000100"))
	}
	if _, ok := r.entries[sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 80, dport: 443}]; ok {
		t.Fatal("non-canonical map tuple was normalized into a live packet key")
	}
	mappedKey := sniKey{client: "::ffff:192.0.2.1", server: "::ffff:198.51.100.2", sport: 0, dport: 443, rawSport: "70000"}
	if _, ok := r.entries[mappedKey]; !ok {
		t.Fatal("original IPv4-mapped IPv6 map key was not preserved")
	}

	// The original keeps these raw key strings in memory, but flush() prints
	// the stored ports with printf "%d", removing leading zeroes.
	r.dirty = true
	if err := r.flush(time.Unix(now+1, 0), true); err != nil {
		t.Fatalf("flush SNI map: %v", err)
	}
	written, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(written)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 6 {
			t.Fatalf("unexpected flushed SNI row %q", line)
		}
		seen[strings.Join(fields[:5], "|")] = true
	}
	if !seen["192.0.2.10|198.51.100.20|80|443|leading-zero.example"] {
		t.Fatalf("flush did not apply original %%d port formatting: %s", written)
	}
	if !seen["::ffff:192.0.2.1|::ffff:198.51.100.2|70000|443|mapped-wide.example"] {
		t.Fatalf("flush changed raw mapped IPv6 / wide source-port fields: %s", written)
	}

	ports := []string{"00080", "000443", "70000", "65535", "2147483647", "2147483648", "4294967295"}
	var awk strings.Builder
	awk.WriteString("BEGIN {\n")
	for _, port := range ports {
		fmt.Fprintf(&awk, "  printf \"%%d\\n\", %s\n", awkString(port))
	}
	awk.WriteString("}\n")
	want := runBusyBoxAWK(t, awk.String())
	if len(want) != len(ports) {
		t.Fatalf("BusyBox printf produced %d port rows, want %d", len(want), len(ports))
	}
	for i, port := range ports {
		if got := formatAWKMapPort(port); got != want[i] {
			t.Errorf("AWK %%d port formatting for %q: Go=%q BusyBox=%q", port, got, want[i])
		}
	}
}

func TestSNIDuplicateRowsDriveEvictionCountLikeOriginalBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-sni"))
	if err != nil {
		t.Fatal(err)
	}
	learnAWK, err := extractAWKFunction(string(reference), "learn")
	if err != nil {
		t.Fatalf("extract original SNI learn(): %v", err)
	}
	const nowUnix = int64(1_800_000_000)
	const oldRow = "192.0.2.10\t198.51.100.20\t50000\t443\told.example\t1800000100\n"
	var repeated strings.Builder
	for i := 0; i < sniMaxMaps; i++ {
		repeated.WriteString(oldRow)
	}
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	if err := os.WriteFile(mapPath, []byte(repeated.String()), 0600); err != nil {
		t.Fatal(err)
	}

	awkProgram := learnAWK + fmt.Sprintf(`
BEGIN {
  MAXMAP = %d
  nmap = %d
  now = %.0f
  TTL = 14400
  old = "192.0.2.10" SUBSEP "198.51.100.20" SUBSEP "50000" SUBSEP "443"
  mexp[old] = 1800000100
  mhost[old] = "old.example"
  mclient[old] = "192.0.2.10"
  mip[old] = "198.51.100.20"
  msport[old] = 50000
  mdport[old] = 443
  learn("192.0.2.11", "198.51.100.20", 52000, 443, "new.example")
  printf "COUNT\t%%d\n", nmap
  for (k in mexp) printf "ROW\t%%s\t%%s\n", k, mhost[k]
}
`, sniMaxMaps, sniMaxMaps, float64(nowUnix))
	awkRows := runBusyBoxAWK(t, awkProgram)
	want := map[string]string{}
	wantCount := -1
	for _, line := range awkRows {
		fields := strings.Split(line, "\t")
		switch {
		case len(fields) == 2 && fields[0] == "COUNT":
			wantCount, err = strconv.Atoi(fields[1])
			if err != nil {
				t.Fatalf("parse BusyBox nmap: %v", err)
			}
		case len(fields) == 3 && fields[0] == "ROW":
			want[strings.ReplaceAll(fields[1], "\x1c", "|")] = fields[2]
		default:
			t.Fatalf("unexpected BusyBox learn() result %q", line)
		}
	}

	r := newSNIReader(dir, 4*time.Hour)
	if err := r.load(time.Unix(nowUnix, 0)); err != nil {
		t.Fatalf("load duplicate source rows: %v", err)
	}
	if len(r.entries) != 1 || r.mapCount != sniMaxMaps {
		t.Fatalf("loaded duplicate rows: unique=%d mapCount=%d, want unique=1 mapCount=%d", len(r.entries), r.mapCount, sniMaxMaps)
	}
	r.learn(sniKey{client: "192.0.2.11", server: "198.51.100.20", sport: 52000, dport: 443}, "new.example", time.Unix(nowUnix, 0))
	got := make(map[string]string, len(r.entries))
	for key, entry := range r.entries {
		got[strings.ReplaceAll(sniAWKArrayKey(key), awkSubsep, "|")] = entry.host
	}
	if r.mapCount != wantCount {
		t.Errorf("Go mapCount=%d, BusyBox nmap=%d", r.mapCount, wantCount)
	}
	if len(got) != len(want) {
		t.Fatalf("Go unique entries=%d, BusyBox mexp entries=%d; Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for key, host := range want {
		if got[key] != host {
			t.Errorf("Go entry %q=%q, BusyBox=%q", key, got[key], host)
		}
	}
}

func TestSNIReaderSubsepCollisionUsesLastAWKRowAndPreservesFlushFields(t *testing.T) {
	const now = int64(1_800_000_000)
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	firstKey := sniKey{client: "client\x1cserver", server: "tail", sport: 51023, dport: 443}
	lastKey := sniKey{client: "client", server: "server\x1ctail", sport: 51023, dport: 443}
	compositeKey := sniAWKArrayKey(firstKey)
	if compositeKey != sniAWKArrayKey(lastKey) {
		t.Fatal("test tuples do not collide in the AWK SUBSEP key space")
	}

	// Put a different key in the same BusyBox hash bucket after the colliding
	// key is first inserted. An AWK overwrite retains the original node order;
	// deleting/reinserting it would reverse these two rows at flush time.
	bucket := busyBoxAWKHash(compositeKey) % 61
	var fillerKey sniKey
	for i := 0; ; i++ {
		candidate := sniKey{client: fmt.Sprintf("filler-%d", i), server: "peer", sport: 51024, dport: 443}
		if busyBoxAWKHash(sniAWKArrayKey(candidate))%61 == bucket {
			fillerKey = candidate
			break
		}
	}
	first := firstKey.client + "\t" + firstKey.server + "\t51023\t443\tsubsep-first.example\t1800000100\n"
	fillerLine := fillerKey.client + "\t" + fillerKey.server + "\t51024\t443\tfiller.example\t1800000300\n"
	last := lastKey.client + "\t" + lastKey.server + "\t51023\t443\tsubsep-last.example\t1800000200\n"
	if err := os.WriteFile(mapPath, []byte(first+fillerLine+last), 0600); err != nil {
		t.Fatal(err)
	}

	r := newSNIReader(dir, 4*time.Hour)
	if err := r.load(time.Unix(now, 0)); err != nil {
		t.Fatalf("load SNI map: %v", err)
	}
	if len(r.entries) != 2 {
		t.Fatalf("AWK SUBSEP collision retained %d Go entries, want 2 unique composite keys", len(r.entries))
	}
	if r.mapCount != 3 {
		t.Fatalf("AWK nmap count=%d, want 3 accepted rows", r.mapCount)
	}
	entry, ok := r.entries[lastKey]
	if !ok || entry.host != "subsep-last.example" {
		t.Fatalf("last colliding AWK row not retained: entry=%+v exists=%v", entry, ok)
	}
	if _, ok := r.entries[firstKey]; ok {
		t.Fatal("earlier colliding struct key remained after AWK last-row-wins overwrite")
	}
	wantOrder := []string{sniAWKArrayKey(fillerKey), compositeKey}
	gotOrder := r.entryOrder.Keys()
	if len(gotOrder) != len(wantOrder) {
		t.Fatalf("entry order has %d keys, want %d: %q", len(gotOrder), len(wantOrder), gotOrder)
	}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("AWK overwrite changed BusyBox hash order: got %q, want %q", gotOrder, wantOrder)
		}
	}

	r.dirty = true
	if err := r.flush(time.Unix(now+1, 0), true); err != nil {
		t.Fatalf("flush SNI map: %v", err)
	}
	written, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	want := fillerKey.client + "\t" + fillerKey.server + "\t51024\t443\tfiller.example\t1800000300\t0\n" +
		"client\tserver\x1ctail\t51023\t443\tsubsep-last.example\t1800000200\t0\n"
	if string(written) != want {
		t.Fatalf("flushed AWK composite-key survivors/order differ:\n got %q\nwant %q", written, want)
	}
}
