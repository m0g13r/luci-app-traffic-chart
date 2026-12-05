package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestMappedIPv6LocalAndNonHostClassificationMatchesBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	isLocalRaw, err := extractAWKFunction(string(source), "islocal_raw")
	if err != nil {
		t.Fatal(err)
	}
	nonHost, err := extractAWKFunction(string(source), "nonhost")
	if err != nil {
		t.Fatal(err)
	}

	inputs := []string{
		"0000:0000:0000:0000:0000:ffff:7f00:0001", // mapped loopback
		"0000:0000:0000:0000:0000:ffff:a9fe:0101", // mapped link-local
		"0000:0000:0000:0000:0000:ffff:e000:0001", // mapped multicast
		"0000:0000:0000:0000:0000:ffff:c0a8:0101", // mapped RFC1918
		"0000:0000:0000:0000:0000:ffff:0000:0000", // mapped 0.0.0.0
	}
	var awk strings.Builder
	awk.WriteString("BEGIN {\n")
	// Deliberately seed IPv4 entries: an IPv4-mapped IPv6 address must not
	// match hmac/amac/rtr entries belonging to the distinct IPv4 family.
	awk.WriteString("  hmac[\"127.0.0.1\"] = \"aa:bb:cc:dd:ee:01\"\n")
	awk.WriteString("  amac[\"192.168.1.1\"] = \"aa:bb:cc:dd:ee:02\"\n")
	awk.WriteString("  rtr[\"169.254.1.1\"] = 1\n")
	for i, input := range inputs {
		fmt.Fprintf(&awk, "  a = \"%s\"; print %d \"\\t\" islocal_raw(a) \"\\t\" nonhost(a) \"\\t\" (a in rtr)\n", input, i)
	}
	awk.WriteString("}\n")
	awk.WriteString(isLocalRaw)
	awk.WriteString(nonHost)
	want := runBusyBoxAWK(t, awk.String())
	if len(want) != len(inputs) {
		t.Fatalf("BusyBox classification rows=%d, want %d: %v", len(want), len(inputs), want)
	}

	ipv4Keys := map[string]string{
		"127.0.0.1":   "aa:bb:cc:dd:ee:01",
		"192.168.1.1": "aa:bb:cc:dd:ee:02",
	}
	ipv4Router := netip.MustParseAddr("169.254.1.1")
	a := &Aggregator{
		ipMAC:           ipv4Keys,
		helperRouterIPs: map[netip.Addr]bool{ipv4Router: true},
	}
	for i, raw := range inputs {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Is4In6() {
			t.Fatalf("test address %q is not IPv4-mapped IPv6: ip=%v err=%v", raw, ip, err)
		}
		fields := strings.Split(want[i], "\t")
		if len(fields) != 4 {
			t.Fatalf("bad BusyBox row %q", want[i])
		}
		wantLocal, wantNonHost, wantRouter := fields[1] == "1", fields[2] == "1", fields[3] == "1"
		if got := a.isLAN(ip); got != wantLocal {
			t.Errorf("isLAN(%s)=%v, BusyBox islocal_raw=%v (AWK row %q)", raw, got, wantLocal, want[i])
		}
		if got := isNonHost(ip); got != wantNonHost {
			t.Errorf("isNonHost(%s)=%v, BusyBox nonhost=%v (AWK row %q)", raw, got, wantNonHost, want[i])
		}
		if got := a.isRouter(ip); got != wantRouter {
			t.Errorf("isRouter(%s)=%v, exact BusyBox rtr lookup=%v (AWK row %q)", raw, got, wantRouter, want[i])
		}
	}

	// A mapped address is local/router only when the corresponding exact
	// family-qualified host key exists; an IPv4 key with the same low 32 bits
	// is not an alias in the original AWK arrays.
	mappedLAN := netip.MustParseAddr("::ffff:192.168.1.1")
	if (&Aggregator{ipMAC: map[string]string{"192.168.1.1": "aa:bb:cc:dd:ee:03"}}).isLAN(mappedLAN) {
		t.Fatal("mapped IPv6 incorrectly matched the embedded IPv4 hmac key")
	}
	if !(&Aggregator{ipMAC: map[string]string{hostIdentityAddrKey(mappedLAN): "aa:bb:cc:dd:ee:03"}}).isLAN(mappedLAN) {
		t.Fatal("mapped IPv6 did not match its exact expanded IPv6 hmac key")
	}
	if (&Aggregator{v6: &v6Identity{amac: map[string]string{"192.168.1.1": "aa:bb:cc:dd:ee:04"}}}).isLAN(mappedLAN) {
		t.Fatal("mapped IPv6 incorrectly matched the embedded IPv4 amac key")
	}
	if !(&Aggregator{v6: &v6Identity{amac: map[string]string{hostIdentityAddrKey(mappedLAN): "aa:bb:cc:dd:ee:04"}}}).isLAN(mappedLAN) {
		t.Fatal("mapped IPv6 did not match its exact expanded IPv6 amac key")
	}
	mappedRouter := netip.MustParseAddr("::ffff:169.254.1.1")
	if !(&Aggregator{helperRouterIPs: map[netip.Addr]bool{mappedRouter: true}}).isRouter(mappedRouter) {
		t.Fatal("mapped IPv6 did not match its exact router key")
	}
}

func TestUnresolvedIPv6DeviceKeyUsesExpandedProcfsAddressLikeBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	functionNames := []string{"islocal", "islocal_raw", "lcache_clear", "nonhost", "mac_ok", "iid_of", "mac_of", "dev_key", "router_key"}
	var functions strings.Builder
	for _, name := range functionNames {
		fn, err := extractAWKFunction(string(source), name)
		if err != nil {
			t.Fatalf("extract %s: %v", name, err)
		}
		functions.WriteString(fn)
	}

	inputs := []struct {
		ip   netip.Addr
		text string
		gua  string
	}{
		{
			ip:   netip.MustParseAddr("2001:db8::35"),
			text: "2001:0db8:0000:0000:0000:0000:0000:0035",
			gua:  "^2001:0db8:",
		},
		{
			ip:   netip.MustParseAddr("::ffff:192.168.1.53"),
			text: "0000:0000:0000:0000:0000:ffff:c0a8:0135",
			gua:  "^0000:0000:0000:0000:0000:ffff:",
		},
	}
	for _, tc := range inputs {
		t.Run(tc.text, func(t *testing.T) {
			awk := fmt.Sprintf(`BEGIN {
  gua = %q; LCACHE_MAX = 4096; ndev = 0; inb_noreply = 0
  print dev_key(1, %q, "")
}
`, tc.gua, tc.text) + functions.String()
			wantRows := runBusyBoxAWK(t, awk)
			if len(wantRows) != 1 || wantRows[0] != tc.text {
				t.Fatalf("BusyBox dev_key reference=%v, want exact expanded address %q", wantRows, tc.text)
			}

			a := NewAggregator(Config{OutputDir: t.TempDir()})
			if tc.gua != "" {
				a.guaRE = regexp.MustCompile(tc.gua)
			}
			key, name, displayIP := a.deviceIdentity(tc.ip)
			if key != tc.text || name != tc.text || displayIP != "" {
				t.Fatalf("Go device identity=(%q,%q,%q), BusyBox dev_key=%q", key, name, displayIP, tc.text)
			}
			if _, ok := a.v6id().seen[tc.text]; !ok {
				t.Fatalf("unresolved IPv6 key missing exact expanded address %q: %#v", tc.text, a.v6id().seen)
			}
		})
	}
}
