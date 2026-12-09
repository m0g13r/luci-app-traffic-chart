package traffic

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func originalAgg(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func runAWKLines(t *testing.T, bb, prog string, env []string, stdin string) []string {
	t.Helper()
	cmd := exec.Command(bb, "awk", prog)
	cmd.Env = append([]string{}, env...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("awk: %v: %s", err, out)
	}
	s := strings.TrimSuffix(string(out), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func TestDNSResolverTokensMatchShippedSplit(t *testing.T) {
	bb := requireBusyBox(t)
	for _, raw := range []string{"", "1.1.1.1", "1.1.1.1 8.8.8.8", "1.1.1.1,8.8.8.8", "1.1.1.1;8.8.8.8", "1.1.1.1\t8.8.8.8",
		"1.1.1.1\n8.8.8.8", " , 1.1.1.1 ,, 8.8.8.8 ", "fe80::1,2001:db8::1", "1.1.1.1\r", "x y"} {
		// BEGIN block: split on /[ ,\t]+/ and keep tokens matching ^[0-9A-Fa-f:.]+$
		got := runAWKLines(t, bb, `BEGIN { n = split(ENVIRON["R"], a, /[ ,\t]+/); for (i = 1; i <= n; i++) if (a[i] ~ /^[0-9A-Fa-f:.]+$/) print a[i] }`, []string{"R=" + raw}, "")
		var goTokens []string
		for _, tok := range dnsResolverTokens(raw) {
			if regexpResolverToken(tok) {
				goTokens = append(goTokens, tok)
			}
		}
		if !reflect.DeepEqual(got, goTokens) {
			t.Errorf("DNS_RESOLVERS %q: Go %q, shipped %q", raw, goTokens, got)
		}
	}
}

func regexpResolverToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.') {
			return false
		}
	}
	return true
}

func TestParsePortListMatchesShippedLoadPortSet(t *testing.T) {
	bb := requireBusyBox(t)
	src := originalAgg(t)
	fn, err := extractAWKFunction(src, "load_port_set")
	if err != nil {
		t.Fatal(err)
	}
	prog := fn + "\n" + `BEGIN { v = ENVIRON["V"]; load_port_set(v, d); n = 0; for (p = 1; p <= 65535; p++) if (p in d) print p }` + "\n"
	for _, raw := range []string{"", "22 53", "22,53;80", "22\t53\n80", "22\r53", "443\r", "0 1 65535 65536", "007 7", "+22 22x -5",
		"99999999999999999999 22", "22\u00a053", "22\u008553", "1e3 22", " 22 ,; 53 "} {
		want := runAWKLines(t, bb, prog, []string{"V=" + raw}, "")
		var got []string
		for _, p := range parsePortList(raw) {
			got = append(got, itoa(uint64(p)))
		}
		sort.Slice(got, func(i, j int) bool {
			if len(got[i]) != len(got[j]) {
				return len(got[i]) < len(got[j])
			}
			return got[i] < got[j]
		})
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ports %q: Go %q, shipped load_port_set %q", raw, got, want)
		}
	}
}

func TestDHCPResolverDiscoveryMatchesShippedUCIShowAWK(t *testing.T) {
	bb := requireBusyBox(t)
	src := originalAgg(t)
	start := strings.Index(src, "_auto=$(uci -q show dhcp 2>/dev/null | awk '")
	if start < 0 {
		t.Fatal("DHCP awk block not found")
	}
	body := src[start+len("_auto=$(uci -q show dhcp 2>/dev/null | awk '"):]
	end := strings.Index(body, "' | sort -u")
	if end < 0 {
		t.Fatal("end of DHCP awk block not found")
	}
	prog := body[:end]
	quote := func(vs []string) string {
		var q []string
		for _, v := range vs {
			q = append(q, "'"+v+"'")
		}
		return strings.Join(q, " ")
	}
	cases := []struct {
		name string
		opt  []string
		dns  []string
	}{
		{"option 6", []string{"6,1.1.1.1,8.8.8.8"}, nil},
		{"option:dns-server", []string{"option:dns-server,9.9.9.9"}, nil},
		{"upper case keyword is not a keyword", []string{"option:DNS-server,9.9.9.9", "DNS-SERVER,1.1.1.1"}, nil},
		{"keyword with blank", []string{"6 ,1.1.1.1"}, nil},
		{"later options do not leak", []string{"6,1.1.1.1 15,lan.example 42,192.0.2.1"}, nil},
		{"zero address", []string{"6,0.0.0.0,1.1.1.1"}, nil},
		{"tab inside value", []string{"6,1.1.1.1\t3,10.0.0.1"}, nil},
		{"dns list", nil, []string{"1.1.1.1", "2001:db8::1"}},
		{"dns comma token is not split", nil, []string{"1.1.1.1,8.8.8.8"}},
		{"dns spaces", nil, []string{"1.1.1.1 8.8.8.8"}},
		{"ipv6 upper", nil, []string{"2001:DB8::1"}},
		{"dns without colon or dot", nil, []string{"abcd"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdin strings.Builder
			section := UCIConfigSection{Type: "dnsmasq", Name: "x", Options: map[string][]string{}}
			if tc.opt != nil {
				stdin.WriteString("dhcp.x.dhcp_option=" + quote(tc.opt) + "\n")
				section.Options["dhcp_option"] = tc.opt
			}
			if tc.dns != nil {
				stdin.WriteString("dhcp.lan.dns=" + quote(tc.dns) + "\n")
				section.Options["dns"] = tc.dns
			}
			raw := runAWKLines(t, bb, prog, nil, stdin.String())
			wantSet := map[string]bool{}
			for _, tok := range raw {
				a, err := netip.ParseAddr(tok)
				if err != nil || a.IsUnspecified() {
					continue // not a usable address (unreachable lookup key); "::" is dropped by Go on purpose
				}
				v := a.String()
				if a.Is6() {
					v = expandIPv6(a)
				}
				wantSet[v] = true
			}
			var want []string
			for v := range wantSet {
				want = append(want, v)
			}
			sort.Strings(want)
			got := discoverDHCPResolversFromSections([]UCIConfigSection{section})
			sort.Strings(got)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Go %q, shipped %q (raw %q)", got, want, raw)
			}
		})
	}
}

func TestDHCPResolverAnnouncementMatchesShippedUCIShowAWK(t *testing.T) {
	bb := requireBusyBox(t)
	src := originalAgg(t)
	start := strings.Index(src, "_auto=$(uci -q show dhcp 2>/dev/null | awk '")
	if start < 0 {
		t.Fatal("DHCP awk block not found")
	}
	body := src[start+len("_auto=$(uci -q show dhcp 2>/dev/null | awk '"):]
	end := strings.Index(body, "' | sort -u")
	if end < 0 {
		t.Fatal("end of DHCP awk block not found")
	}
	prog := body[:end]
	quote := func(vs []string) string {
		var q []string
		for _, v := range vs {
			q = append(q, "'"+v+"'")
		}
		return strings.Join(q, " ")
	}
	cases := []struct {
		name string
		opt  []string
		dns  []string
	}{
		{"option 6 preserves raw IPv6 spelling", []string{"6,1.1.1.1,2001:DB8::1"}, nil},
		{"option keyword is case sensitive", []string{"option:DNS-server,9.9.9.9", "DNS-SERVER,1.1.1.1"}, nil},
		{"option 6 logs unspecified and regex-valid values", []string{"6,0.0.0.0,999.999.999.999,2001:db8::1"}, nil},
		{"later whitespace token resets option state", []string{"6,1.1.1.1 15,192.0.2.9 42,8.8.8.8"}, nil},
		{"invalid comma field does not reset option state", []string{"6,1.1.1.1,not-an-ip,8.8.8.8"}, nil},
		{"odhcpd dns list requires dot or colon", nil, []string{"192.0.2.1", "2001:DB8::1", "abcd", "0.0.0.0"}},
		{"values are deduplicated and sorted", []string{"6,9.9.9.9,1.1.1.1", "6,1.1.1.1"}, []string{"9.9.9.9", "1.1.1.1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdin strings.Builder
			section := UCIConfigSection{Type: "dhcp", Name: "lan", Options: map[string][]string{}}
			if tc.opt != nil {
				stdin.WriteString("dhcp.lan.dhcp_option=" + quote(tc.opt) + "\n")
				section.Options["dhcp_option"] = tc.opt
			}
			if tc.dns != nil {
				stdin.WriteString("dhcp.lan.dns=" + quote(tc.dns) + "\n")
				section.Options["dns"] = tc.dns
			}
			want := runAWKLines(t, bb, prog, nil, stdin.String())
			sort.Strings(want) // `sort -u` follows the AWK pipeline.
			want = compactStrings(want)
			got := discoverDHCPResolverAnnouncementValues([]UCIConfigSection{section})
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Go announcement values %q, shipped AWK/sort values %q", got, want)
			}
		})
	}
}

func compactStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}
