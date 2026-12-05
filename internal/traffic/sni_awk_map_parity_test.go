package traffic

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestAggregatorSNIMapPortAcceptanceMatchesShippedBusyBoxAWK executes the
// actual load_sni_map(), clean_host(), is_ip_literal(), and v6full() functions
// from trafficchart-agg. It protects the important distinction between the
// capture-side TLS port allowlist and the aggregator's more permissive
// published-map reader.
func TestAggregatorSNIMapPortAcceptanceMatchesShippedBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	functions := make([]string, 0, 4)
	for _, name := range []string{"v6full", "is_ip_literal", "clean_host", "load_sni_map"} {
		body, extractErr := extractAWKFunction(source, name)
		if extractErr != nil {
			t.Fatalf("extract original AWK function %s: %v", name, extractErr)
		}
		functions = append(functions, body)
	}

	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	verPath := filepath.Join(dir, "sni.map.ver")
	now := int64(1_800_000_000)
	rows := strings.Join([]string{
		"192.0.2.10\t198.51.100.20\t51000\t80\tweb.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51001\t8080\tadmin.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51002\t65535\tmaxport.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t70000\t443\twide-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t00080\t443\tleading-zero-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t9007199254740993\t443\tawk-rounded-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t9223372036854775807\t443\tawk-scientific-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t00080\t00080\tleading-zero-destination-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t+80\t443\tinvalid-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51005\t+443\tinvalid-destination-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51003\t0\tzeroport.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51004\t65536\toverflow.example\t1800000100",
	}, "\n") + "\n"
	for path, content := range map[string]string{mapPath: rows, verPath: "generation-1\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	awkProgram := strings.Join(functions, "\n") + fmt.Sprintf(`
BEGIN {
  SNIMAPFILE = %s
  SNIMAPVER = %s
  epoch_now = %.0f
  load_sni_map()
  for (k in sni_host) {
    split(k, f, SUBSEP)
    printf "%%s\t%%s\t%%s\t%%s\t%%s\t%%.0f\n", f[1], f[2], f[3], f[4], sni_host[k], sni_exp[k]
  }
}
`, awkString(mapPath), awkString(verPath), float64(now))
	awkRows := runBusyBoxAWK(t, awkProgram)
	want := make(map[string]string, len(awkRows))
	for _, line := range awkRows {
		fields := strings.Split(line, "\t")
		if len(fields) != 6 {
			t.Fatalf("unexpected BusyBox-AWK SNI row %q", line)
		}
		key := strings.Join(fields[:4], "|")
		want[key] = fields[4]
	}

	a := NewAggregator(Config{SNIMap: mapPath})
	a.loadSNIMap(time.Unix(now, 0))
	got := make(map[string]string, len(a.sniMapRows))
	for _, row := range a.sniMapRows {
		got[row.Key] = row.Host
	}
	if len(got) != len(want) {
		t.Fatalf("Go loaded %d SNI rows, original BusyBox AWK loaded %d; Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for key, host := range want {
		if got[key] != host {
			t.Errorf("SNI map key %q: Go host=%q, original BusyBox AWK host=%q", key, got[key], host)
		}
	}
}

func awkString(value string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(value, `\`, `\\`), `"`, `\"`) + `"`
}

// TestAggregatorSNIMapExpiryNumericCoercionMatchesShippedBusyBoxAWK compares
// expiry-field conversion and lookup visibility against the original awk
// expression `expiry = f[6] + 0` and its subsequent `expiry > epoch_now` test.
func TestAggregatorSNIMapExpiryNumericCoercionMatchesShippedBusyBoxAWK(t *testing.T) {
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
	rows := strings.Join([]string{
		"192.0.2.10\t198.51.100.20\t51000\t443\tfractional.example\t1800000000.5",
		"192.0.2.10\t198.51.100.20\t51001\t443\texponent.example\t1.800000101e9",
		"192.0.2.10\t198.51.100.20\t51002\t443\tleading-space.example\t 1800000102",
		"192.0.2.10\t198.51.100.20\t51003\t443\tnumeric-prefix.example\t1800000103tail",
		"192.0.2.10\t198.51.100.20\t51004\t443\tinf.example\tinf",
		"192.0.2.10\t198.51.100.20\t51005\t443\tnan.example\tnan",
		"192.0.2.10\t198.51.100.20\t51006\t443\tnonnumeric.example\tnot-a-number",
		"192.0.2.10\t198.51.100.20\t51007\t443\tequal-now.example\t1800000000",
		"192.0.2.10\t198.51.100.20\t51008\t443\thex-float-prefix.example\t0x1.8p+31tail",
		"192.0.2.10\t198.51.100.20\t51009\t443\thex-float-significand.example\t0x1.8tail",
	}, "\n") + "\n"
	for path, content := range map[string]string{mapPath: rows, verPath: "generation-expiry\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	awkProgram := strings.Join(functions, "\n") + fmt.Sprintf(`
BEGIN {
  SNIMAPFILE = %s
  SNIMAPVER = %s
  epoch_now = %.0f
  load_sni_map()
  for (k in sni_host) if (sni_exp[k] > epoch_now) {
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
			t.Fatalf("unexpected BusyBox-AWK expiry row %q", line)
		}
		want[strings.Join(fields[:4], "|")] = fields[4]
	}

	a := NewAggregator(Config{SNIMap: mapPath})
	a.loadSNIMap(time.Unix(now, 0))
	got := make(map[string]string, len(a.sniMap))
	for key, entry := range a.sniMap {
		got[key] = entry.Host
	}
	if len(got) != len(want) {
		t.Fatalf("Go exposed %d SNI expiries, original BusyBox AWK exposed %d; Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for key, host := range want {
		if got[key] != host {
			t.Errorf("SNI key %q expiry visibility: Go host=%q, BusyBox AWK host=%q", key, got[key], host)
		}
	}
}

// TestBusyBoxAWKNumericValueMatchesHexFloatPrefixes exercises strtod-style
// hexadecimal floating-point prefixes. BusyBox awk accepts a valid significand
// even when a following p-exponent is incomplete, and stops before trailing
// nonnumeric text. The test compares numeric values, not formatted strings.
func TestBusyBoxAWKNumericValueMatchesHexFloatPrefixes(t *testing.T) {
	cases := []string{
		"0x1.8p+31tail",
		"0x1.8tail",
		"0x1.8p+tail",
		"0x1p",
		"0x1p+",
		"-0x1.8p-1tail",
		"0X.8p2",
		"0x1.fffffffffffffp1023tail",
		"0x1p1024overflow",
	}
	var program strings.Builder
	program.WriteString("BEGIN {\n")
	for _, raw := range cases {
		q := awkString(raw)
		fmt.Fprintf(&program, "  printf \"%%s\\t%%.17g\\n\", %s, (%s + 0)\n", q, q)
	}
	program.WriteString("}\n")
	lines := runBusyBoxAWK(t, program.String())
	if len(lines) != len(cases) {
		t.Fatalf("BusyBox awk returned %d numeric rows, want %d: %v", len(lines), len(cases), lines)
	}
	for i, line := range lines {
		fields := strings.Split(line, "\t")
		if len(fields) != 2 || fields[0] != cases[i] {
			t.Fatalf("BusyBox numeric row %d = %q, want input %q", i, line, cases[i])
		}
		want, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			t.Fatalf("parse BusyBox value %q for %q: %v", fields[1], cases[i], err)
		}
		got := busyBoxAWKNumericValue(cases[i])
		if math.IsNaN(want) {
			if !math.IsNaN(got) {
				t.Errorf("busyBoxAWKNumericValue(%q) = %v, want NaN", cases[i], got)
			}
		} else if got != want {
			t.Errorf("busyBoxAWKNumericValue(%q) = %.17g, BusyBox awk = %.17g", cases[i], got, want)
		}
	}
}
