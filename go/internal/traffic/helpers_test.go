package traffic

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestCanonicalHostIPMatchesTrafficchartHostsV6Full(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1":           "192.0.2.1",
		"::ffff:198.51.100.8": "0000:0000:0000:0000:0000:ffff:c633:6408",
		"2001:db8::1":         "2001:0db8:0000:0000:0000:0000:0000:0001",
		"::ffff:192.0.2.1":    "0000:0000:0000:0000:0000:ffff:c000:0201",
		"64:ff9b::192.0.2.1":  "0064:ff9b:0000:0000:0000:0000:c000:0201",
		"2001:DB8::A:B":       "2001:0db8:0000:0000:0000:0000:000a:000b",
	}
	for raw, want := range cases {
		if got := canonicalHostIP(raw); got != want {
			t.Errorf("canonicalHostIP(%q)=%q, want %q", raw, got, want)
		}
	}
	for raw, want := range map[string]string{
		"not-an-address":    "not-an-address",                          // no colon: the AWK helper returns it verbatim
		"2001:DB8:::1":      "2001:db8:::1",                            // malformed triple-colon text is lowercased, not rejected
		"abc:def":           "0abc:0def",                               // the legacy split/pad routine does not validate hextets
		"2001:db8::1.2.3.4": "2001:0db8:0000:0000:0000:0000:0102:0304", // valid dotted tail conversion
	} {
		if got := canonicalHostIP(raw); got != want {
			t.Errorf("canonicalHostIP(%q)=%q, want %q", raw, got, want)
		}
	}
	// The generic SNI/proxy/helper-input canonicalizer deliberately remains distinct.
	if got := canonicalIP("::ffff:192.0.2.1"); got != "192.0.2.1" {
		t.Fatalf("canonicalIP mapped IPv6 behavior changed: %q", got)
	}
}

func TestCanonicalIPv6AndPrefixRegex(t *testing.T) {
	ip := canonicalIP("2001:db8:1234:1::abcd")
	want := "2001:0db8:1234:0001:0000:0000:0000:abcd"
	if ip != want {
		t.Fatalf("canonical IPv6=%q, want %q", ip, want)
	}

	cases := []struct {
		prefix  string
		inside  string
		outside string
	}{
		{"2001:db8:1234:1::/64", "2001:0db8:1234:0001:ffff:ffff:ffff:ffff", "2001:0db8:1234:0002:0000:0000:0000:0001"},
		{"2001:db8:1234:1::/65", "2001:0db8:1234:0001:7fff:ffff:ffff:ffff", "2001:0db8:1234:0001:8000:0000:0000:0001"},
		{"2001:db8:1234:1::/60", "2001:0db8:1234:0001:ffff:ffff:ffff:ffff", "2001:0db8:1234:0010:0000:0000:0000:0001"},
	}
	for _, tc := range cases {
		p := mustPrefix(t, tc.prefix)
		re, err := regexp.Compile(prefixRegex(p))
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(tc.inside) {
			t.Errorf("%s should match %s (regex %s)", tc.prefix, tc.inside, re)
		}
		if re.MatchString(tc.outside) {
			t.Errorf("%s must not match %s (regex %s)", tc.prefix, tc.outside, re)
		}
	}
}

func TestSanitizeDeviceNameMatchesLegacyCharacterClass(t *testing.T) {
	cases := map[string]string{
		"Office_Printer v2.0/Bedroom@A": "Office_Printer v2.0_Bedroom_A",
		"Living Room-TV":                "Living Room-TV",
		"München":                       "M__nchen",
		"":                              "",
	}
	for input, want := range cases {
		if got := sanitizeDeviceName(input); got != want {
			t.Errorf("sanitizeDeviceName(%q)=%q, want %q", input, got, want)
		}
	}
	if got := cleanHostName("Office_Printer"); got != "" {
		t.Fatalf("DNS hostname validator was unexpectedly relaxed: %q", got)
	}
}

func TestSanitizeDeviceNameMatchesBusyBoxAWKByteSemantics(t *testing.T) {
	for _, input := range []string{"München", "東京", "café", "router-😀"} {
		t.Run(input, func(t *testing.T) {
			source := fmt.Sprintf(`BEGIN { s = "%s"; gsub(/[^A-Za-z0-9._ -]/, "_", s); print s }`, input)
			rows := runBusyBoxAWK(t, source)
			if len(rows) != 1 {
				t.Fatalf("BusyBox awk returned %d rows for %q: %v", len(rows), input, rows)
			}
			if got := sanitizeDeviceName(input); got != rows[0] {
				t.Fatalf("sanitizeDeviceName(%q)=%q, BusyBox awk=%q", input, got, rows[0])
			}
		})
	}
}

func TestHostLeaseAndNeighbourPrecedence(t *testing.T) {
	inv := newHostInventory()
	parseLeaseRows("0 aa:bb:cc:dd:ee:01 192.168.1.20 tablet *\n99 aa:bb:cc:dd:ee:02 192.168.1.21 stale *\n0 aa:bb:cc:dd:ee:03 2001:db8::20 ipv6 *\n0 aa:bb:cc:dd:ee:04 192.168.1.24 My_Device/TV *\n", 100, inv)
	parseNeighbourRows("192.168.1.20 dev br-lan lladdr aa:bb:cc:dd:ee:09 REACHABLE\n2001:db8::20 dev br-lan lladdr aa:bb:cc:dd:ee:03 STALE\n", inv)
	if got := inv.ipMAC["192.168.1.20"]; got != "aa:bb:cc:dd:ee:09" {
		t.Fatalf("neighbour should override lease, got %s", got)
	}
	if got := inv.macName["aa:bb:cc:dd:ee:01"]; got != "tablet" {
		t.Fatalf("lease hostname missing: %q", got)
	}
	if got := inv.macName["aa:bb:cc:dd:ee:04"]; got != "My_Device_TV" {
		t.Fatalf("lease display hostname lost legacy character cleanup/case: %q", got)
	}
	if _, ok := inv.ipMAC["192.168.1.21"]; ok {
		t.Fatal("expired lease should be ignored")
	}
	if got := inv.ipMAC["2001:0db8:0000:0000:0000:0000:0000:0020"]; got != "aa:bb:cc:dd:ee:03" {
		t.Fatalf("IPv6 neighbour key=%q", got)
	}
}

func TestStaticUCIHostNameWithApostropheUsesNativeConfig(t *testing.T) {
	inv := newHostInventory()
	parseDHCPConfig("config host\n option name \"O'Brien #1\"\n option mac 'aa:bb:cc:dd:ee:01'\n", inv)
	if got, want := inv.macName["aa:bb:cc:dd:ee:01"], "O_Brien _1"; got != want {
		t.Fatalf("decoded static host display name=%q, want %q", got, want)
	}
}

func TestStaticUCIHostAmbiguityAndDomainAlias(t *testing.T) {
	uci := strings.Join([]string{
		"config host",
		" option name 'desktop'",
		" list mac 'aa:bb:cc:dd:ee:01'",
		" list ip '192.168.1.10 2001:db8::10'",
		"config host",
		" option name 'shared'",
		" list mac 'aa:bb:cc:dd:ee:02'",
		" list mac 'aa:bb:cc:dd:ee:03'",
		" option ip '192.168.1.99'",
		"config host",
		" option name 'Office Printer_2/West'",
		" option mac 'aa:bb:cc:dd:ee:04'",
		"config dnsmasq",
		" option domain 'lan'",
		"config domain",
		" option name 'desktop.lan'",
		" option ip '192.168.1.11'",
	}, "\n")
	inv := newHostInventory()
	parseDHCPConfig(uci, inv)
	if got := inv.ipMAC["192.168.1.10"]; got != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("static host mapping=%q", got)
	}
	if got := inv.ipMAC["2001:0db8:0000:0000:0000:0000:0000:0010"]; got != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("static IPv6 mapping=%q", got)
	}
	if _, ok := inv.ipMAC["192.168.1.99"]; ok {
		t.Fatal("multi-MAC static host must not guess address owner")
	}
	if got := inv.ipMAC["192.168.1.11"]; got != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("domain alias mapping=%q", got)
	}
	if got := inv.macName["aa:bb:cc:dd:ee:01"]; got != "desktop" {
		t.Fatalf("static hostname=%q", got)
	}
	if got := inv.macName["aa:bb:cc:dd:ee:04"]; got != "Office Printer_2_West" {
		t.Fatalf("static display hostname lost case/spacing/sanitization: %q", got)
	}
}

func TestStaticUCIHostNameSelectionFollowsBusyBoxAWKTraversal(t *testing.T) {
	mac := "aa:bb:cc:dd:ee:01"
	multicastMAC := "01:00:5e:00:00:01"
	inputs := []struct {
		name string
		raw  string
	}{
		{
			name: "alpha then zulu",
			raw: strings.Join([]string{
				"config host",
				" option name 'alpha'",
				" option mac '" + mac + "'",
				"config host",
				" option name 'zulu'",
				" option mac '" + mac + "'",
				"config host",
				" option name 'multicast noise'",
				" option mac '" + multicastMAC + "'",
			}, "\n"),
		},
		{
			name: "zulu then alpha",
			raw: strings.Join([]string{
				"config host",
				" option name 'zulu'",
				" option mac '" + mac + "'",
				"config host",
				" option name 'alpha'",
				" option mac '" + mac + "'",
				"config host",
				" option name 'multicast noise'",
				" option mac '" + multicastMAC + "'",
			}, "\n"),
		},
	}

	for _, input := range inputs {
		t.Run(input.name, func(t *testing.T) {
			parsed := parseUCIConfigSections(input.raw)
			if len(parsed) != 3 {
				t.Fatalf("parsed %d UCI sections, want 3", len(parsed))
			}
			// uci show assigns anonymous host sections @host[0..N]. The source
			// helper populates nmac[] from syntactic MAC matches, then the final
			// display label is whichever matching N row occurs last in AWK's
			// associative-array traversal.
			awkSource := fmt.Sprintf(`BEGIN {
  nmac["@host[0]"]=1; name["@host[0]"]="%s"; mac["@host[0]",1]="%s"
  nmac["@host[1]"]=1; name["@host[1]"]="%s"; mac["@host[1]",1]="%s"
  nmac["@host[2]"]=1; name["@host[2]"]="multicast noise"; mac["@host[2]",1]="%s"
  for (s in nmac) if (name[s] != "") print mac[s,1] "\t" name[s]
}`, parsed[0].Options["name"][0], mac, parsed[1].Options["name"][0], mac, multicastMAC)
			awkRows := runBusyBoxAWK(t, awkSource)
			want := ""
			for _, row := range awkRows {
				fields := strings.SplitN(row, "\t", 2)
				if len(fields) == 2 && fields[0] == mac {
					want = fields[1]
				}
			}
			if want == "" {
				t.Fatal("BusyBox awk reference emitted no target MAC name")
			}

			inv := newHostInventory()
			applyDHCPConfigSections(parsed, inv)
			if got := inv.macName[mac]; got != want {
				t.Fatalf("static name=%q, want BusyBox awk traversal winner %q (rows=%v)", got, want, awkRows)
			}
			// The original AWK display pass accepts syntactically valid
			// multicast/zero MACs even though Go's device-identity validator does
			// not. They still participate in the nmac hash walk and produce N rows.
			if got := inv.macName[multicastMAC]; got != "multicast noise" {
				t.Fatalf("syntactic-only display MAC name=%q, want %q", got, "multicast noise")
			}
		})
	}
}

func TestStaticUCISharedNameLabelsEveryMACButDoesNotGuessDomainOwner(t *testing.T) {
	inv := newHostInventory()
	parseDHCPConfig(strings.Join([]string{
		"config host",
		" option name 'Shared Device_1'",
		" option mac 'aa:bb:cc:dd:ee:01'",
		"config host",
		" option name 'Shared Device_1'",
		" option mac 'aa:bb:cc:dd:ee:02'",
		"config dnsmasq",
		" option domain 'lan'",
		"config domain",
		" option name 'shared device_1.lan'",
		" option ip '192.168.1.11'",
	}, "\n"), inv)
	for _, mac := range []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"} {
		if got := inv.macName[mac]; got != "Shared Device_1" {
			t.Fatalf("legacy static display label missing for %s: got %q", mac, got)
		}
	}
	if _, ok := inv.ipMAC["192.168.1.11"]; ok {
		t.Fatal("ambiguous hostname must not guess a static domain IP owner")
	}
}

func TestIPv6LANPrefixPatternAcceptsImplicitHostRoutes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("ROUTE4_FILE", write("routes4", ""))
	t.Setenv("ROUTE6_FILE", write("routes6", ""))
	t.Setenv("ROUTE6_GLOBAL_FILE", write("routes6-global", strings.Join([]string{
		// iproute2 omits /128 on host routes; the original AWK defaults it.
		"2001:db8:1234::1 dev br-lan proto static",
		// Explicit /128 must be equivalent to the implicit spelling.
		"2001:db8:1234::2/128 dev br-lan proto static",
		// trafficchart-v6prefixes clamps a too-large numeric mask to 128.
		"2001:db8:1234::3/129 dev br-lan proto static",
		// /0 is excluded by the original helper.
		"2001:db8:ffff::/0 dev br-lan proto static",
	}, "\n")+"\n"))
	t.Setenv("TC_CONF", write("trafficchart", ""))
	t.Setenv("NETWORK_CONF", write("network", ""))
	t.Setenv("UBUS_SOCKET", filepath.Join(dir, "missing-ubus.sock"))
	got, err := ipv6LANPrefixPattern()
	if err != nil {
		t.Fatalf("ipv6LANPrefixPattern: %v", err)
	}
	want := []string{
		"^2001:0db8:1234:0000:0000:0000:0000:0001",
		"^2001:0db8:1234:0000:0000:0000:0000:0002",
		"^2001:0db8:1234:0000:0000:0000:0000:0003",
	}
	for _, prefix := range want {
		if !strings.Contains(got, prefix) {
			t.Errorf("legacy host route prefix %q missing from %q", prefix, got)
		}
	}
	if strings.Contains(got, "ffff") {
		t.Fatalf("/0 route was included although the shell helper skips it: %q", got)
	}
}

func TestParseLegacyIPv6RoutePrefixMatchesAWKMaskRules(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"2001:db8::1", "2001:db8::1/128", true},
		{"2001:db8::1/64", "2001:db8::/64", true},
		{"2001:db8::1/129", "2001:db8::1/128", true},
		{"2001:db8::1/0", "", false},
		{"not-an-ip", "", false},
		{"192.0.2.1", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			got, ok := parseLegacyIPv6RoutePrefix(tc.raw)
			if ok != tc.ok {
				t.Fatalf("parseLegacyIPv6RoutePrefix(%q) ok=%v, want %v", tc.raw, ok, tc.ok)
			}
			if ok && got.String() != tc.want {
				t.Fatalf("parseLegacyIPv6RoutePrefix(%q)=%q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestDiscoverWANInterfacesFailsClosedWhenDefaultRouteProbeFails(t *testing.T) {
	dir := t.TempDir()
	missingIPv4 := filepath.Join(dir, "missing-routes4")
	routes6 := filepath.Join(dir, "routes6")
	if err := os.WriteFile(routes6, []byte("default dev pppoe-wan\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", missingIPv4)
	t.Setenv("ROUTE6_FILE", routes6)
	if _, err := discoverWANInterfaces(); err == nil || !strings.Contains(err.Error(), "IPv4 default routes") {
		t.Fatalf("discoverWANInterfaces error=%v, want failed IPv4 default-route snapshot", err)
	}
}

func TestDiscoverWANInterfacesDoesNotInferRuntimeDevicesFromStaticNetworkConfig(t *testing.T) {
	dir := t.TempDir()
	routes4 := filepath.Join(dir, "routes4")
	routes6 := filepath.Join(dir, "routes6")
	if err := os.WriteFile(routes4, []byte("default dev eth0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(routes6, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTE4_FILE", routes4)
	t.Setenv("ROUTE6_FILE", routes6)
	trafficConfig := filepath.Join(dir, "trafficchart")
	if err := os.WriteFile(trafficConfig, []byte("config trafficchart 'global'\n option wan_dev 'wan_custom wan_backup'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	networkConfig := filepath.Join(dir, "network")
	if err := os.WriteFile(networkConfig, []byte(`config interface 'wan_custom'
 option proto 'pppoe'
 option device 'eth9'
config interface 'wan_backup'
 option proto 'dhcp'
 option device 'eth10'
`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETWORK_CONF", networkConfig)
	t.Setenv("TC_CONF", trafficConfig)
	t.Setenv("UBUS_SOCKET", filepath.Join(dir, "missing-ubus.sock"))
	got, err := discoverWANInterfaces()
	if err != nil {
		t.Fatalf("discoverWANInterfaces: %v", err)
	}
	for _, name := range []string{"eth0", "wan_custom", "wan_backup"} {
		if !got[name] {
			t.Errorf("shell-defined WAN token/device %q missing from %#v", name, got)
		}
	}
	for _, stale := range []string{"eth9", "pppoe-wan_custom", "eth10"} {
		if got[stale] {
			t.Errorf("static UCI-only device %q must not be treated as runtime WAN: %#v", stale, got)
		}
	}
}

func TestIPv6LANPrefixPatternDoesNotExcludeStaticOnlyWANDevices(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("ROUTE4_FILE", write("routes4", "default dev eth0\n"))
	t.Setenv("ROUTE6_FILE", write("routes6", ""))
	t.Setenv("ROUTE6_GLOBAL_FILE", write("routes6-global", strings.Join([]string{
		"2001:db8:9::/64 dev eth9 proto static",        // explicit wan_dev's static UCI device only
		"2001:db8:10::/64 dev eth10 proto static",      // second override's static UCI device only
		"2001:db8:11::/64 dev eth8 proto static",       // automatic wan's static UCI device only
		"2001:db8:12::/64 dev pppoe-wan proto static",  // automatic wan's static PPPoE L3 name only
		"2001:db8:20::/64 dev br-lan proto ra",         // ordinary LAN route
		"2001:db8:30::/64 dev wan_custom proto static", // explicit override token itself is excluded
		"2001:db8:40::/64 dev eth0 proto static",       // default-route device is excluded
	}, "\n")+"\n"))
	t.Setenv("TC_CONF", write("trafficchart", "config trafficchart 'global'\n option wan_dev 'wan_custom wan_backup'\n"))
	t.Setenv("NETWORK_CONF", write("network", `config interface 'wan_custom'
 option proto 'pppoe'
 option device 'eth9'
config interface 'wan_backup'
 option proto 'dhcp'
 option device 'eth10'
config interface 'wan'
 option proto 'pppoe'
 option device 'eth8'
`))
	t.Setenv("UBUS_SOCKET", filepath.Join(dir, "missing-ubus.sock"))

	got, err := ipv6LANPrefixPattern()
	if err != nil {
		t.Fatalf("ipv6LANPrefixPattern: %v", err)
	}
	for _, included := range []string{"^2001:0db8:0009:0000", "^2001:0db8:0010:0000", "^2001:0db8:0011:0000", "^2001:0db8:0012:0000", "^2001:0db8:0020:0000"} {
		if !strings.Contains(got, included) {
			t.Errorf("route %q should remain a LAN candidate as in the shell helper; regex=%q", included, got)
		}
	}
	for _, excluded := range []string{"^2001:0db8:0030:0000", "^2001:0db8:0040:0000"} {
		if strings.Contains(got, excluded) {
			t.Errorf("route %q should be excluded as WAN; regex=%q", excluded, got)
		}
	}
}
func TestDiscoverWANInterfacesIncludesRuntimeUbusDeviceAndL3Device(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	longRuntimeDevice := "runtimewan" + strings.Repeat("x", 72)
	t.Setenv("ROUTE4_FILE", write("routes4", "default dev eth0\n"))
	t.Setenv("ROUTE6_FILE", write("routes6", ""))
	t.Setenv("ROUTE6_GLOBAL_FILE", write("routes6-global", strings.Join([]string{
		"2001:db8:9::/64 dev pppoe-wan-custom-runtime proto static",
		"2001:db8:10::/64 dev pppoe-wan-runtime proto static",
		"2001:db8:20::/64 dev br-lan proto ra",
		"2001:db8:30::/64 dev " + longRuntimeDevice + " proto static",
	}, "\n")+"\n"))
	t.Setenv("NETWORK_CONF", write("network", ""))
	t.Setenv("TC_CONF", write("trafficchart", "config trafficchart 'global'\n option wan_dev 'wan_custom wan_backup invalid/name'\n"))

	socketPath := filepath.Join(dir, "ubus.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("UBUS_SOCKET", socketPath)

	responses := map[string]map[string]any{
		"network.interface.wan_custom":   {"device": "eth9", "l3_device": "pppoe-wan-custom-runtime"},
		"network.interface.wan_backup":   {"device": "eth10", "l3_device": "eth10.200"},
		"network.interface.wan":          {"device": "eth0.2", "l3_device": "pppoe-wan-runtime"},
		"network.interface.wan6":         {"device": "eth0.2", "l3_device": "pppoe-wan6-runtime"},
		"network.interface.invalid/name": {"device": longRuntimeDevice, "l3_device": ""},
	}
	serverErr := make(chan error, 1)
	go func() {
		for range responses {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErr <- acceptErr
				return
			}
			serveErr := func() error {
				defer conn.Close()
				if err := writeUbusMessage(conn, ubusMsgHello, 0, 42, nil); err != nil {
					return err
				}
				lookup, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				lookupAttrs, err := parseBlobAttributeMap(lookup.body)
				if err != nil {
					return err
				}
				object := strings.TrimRight(string(lookupAttrs[ubusAttrObjPath]), "\x00")
				response, ok := responses[object]
				if !ok {
					return fmt.Errorf("unexpected ubus object %q", object)
				}
				if err := writeUbusMessage(conn, ubusMsgData, lookup.seq, 0, encodeUbusLookupReply(object, 99)); err != nil {
					return err
				}
				if err := writeUbusMessage(conn, ubusMsgStatus, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
					return err
				}
				invoke, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				if invoke.typ != ubusMsgInvoke || invoke.peer != 99 {
					return fmt.Errorf("unexpected ubus invoke type=%d peer=%d", invoke.typ, invoke.peer)
				}
				data := appendBlobAttribute(nil, ubusAttrData, encodeBlobMessageTable(response))
				if err := writeUbusMessage(conn, ubusMsgData, invoke.seq, 99, data); err != nil {
					return err
				}
				return writeUbusMessage(conn, ubusMsgStatus, invoke.seq, 99, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0)))
			}()
			if serveErr != nil {
				serverErr <- serveErr
				return
			}
		}
		serverErr <- nil
	}()

	got, err := ipv6LANPrefixPattern()
	if err != nil {
		t.Fatalf("ipv6LANPrefixPattern: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("fake ubus server: %v", err)
	}
	if !strings.Contains(got, "^2001:0db8:0020:0000") {
		t.Errorf("LAN prefix missing from regex %q", got)
	}
	for _, excluded := range []string{"^2001:0db8:0009:0000", "^2001:0db8:0010:0000", "^2001:0db8:0030:0000"} {
		if strings.Contains(got, excluded) {
			t.Errorf("runtime WAN prefix %q was incorrectly classified as LAN: %q", excluded, got)
		}
	}
}

func TestAddRuntimeNetworkDevicesIgnoresInvalidDeviceNames(t *testing.T) {
	set := map[string]bool{}
	addRuntimeNetworkDevicesFromStatus([]byte(`{"device":"eth0.2","l3_device":"pppoe-wan;touch-bad"}`), set)
	if !set["eth0.2"] {
		t.Fatal("valid runtime physical device was not added")
	}
	if set["pppoe-wan;touch-bad"] {
		t.Fatal("invalid runtime interface name was added")
	}
	if len(set) != 1 {
		t.Fatalf("unexpected runtime devices: %#v", set)
	}
}

func TestAddRuntimeNetworkDevicesUsesShellDefaultIFSWordSplitting(t *testing.T) {
	bb := requireBusyBox(t)
	l3Device := "pppoe0\npppoe1"
	device := "eth0 eth1\tbad/name bad\rname bad\u00a0name"
	cmd := exec.Command(bb, "sh", "-c", `
for d in $(printf '%s\n%s\n' "$L3_DEVICE" "$DEVICE"); do
    case "$d" in ''|*[!A-Za-z0-9._@-]*) continue ;; esac
    printf '%s\n' "$d"
done`)
	cmd.Env = []string{"L3_DEVICE=" + l3Device, "DEVICE=" + device}
	shellOutput, err := cmd.Output()
	if err != nil {
		t.Fatalf("run original shell word splitting under BusyBox: %v", err)
	}
	want := map[string]bool{}
	for _, token := range strings.Split(strings.TrimSpace(string(shellOutput)), "\n") {
		if token != "" {
			want[token] = true
		}
	}

	status := []byte(`{"l3_device":"pppoe0\npppoe1","device":"eth0 eth1\tbad/name bad\rname bad\u00a0name"}`)
	got := map[string]bool{}
	addRuntimeNetworkDevicesFromStatus(status, got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("runtime WAN devices=%#v, BusyBox shell yields %#v", got, want)
	}
}

func TestRDNSNameValidationMatchesLegacyFilter(t *testing.T) {
	for _, name := range []string{"example.com", "host-1.lan", "cdn.example.co.uk", "host-.lan", "123.example"} {
		if !validPTRName(name) {
			t.Errorf("legacy-valid PTR name rejected: %q", name)
		}
	}
	for _, name := range []string{"", "192.0.2.1", "999.999.999.999", "123.456", "bad..example", ".bad.example", "-bad.example", "x.ip6.arpa", "x.in-addr.arpa", "UPPER.example", "bad_name.example"} {
		if validPTRName(name) {
			t.Errorf("legacy-invalid PTR name accepted: %q", name)
		}
	}
}

func TestRDNSWorkerEnableMatchesShippedShellGuard(t *testing.T) {
	bb := requireBusyBox(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))
	script := `. "${TC_COMMON}"
tc_cfg RDNS_NAMES 1 int
if [ "$RDNS_NAMES" = "1" ]; then printf '1\n'; else printf '0\n'; fi
`
	cases := []struct {
		raw  string
		want bool
	}{
		{raw: "1", want: true},
		{raw: "01", want: true}, // tc_cfg canonicalizes valid integer strings
		{raw: "0001", want: true},
		{raw: "0", want: false},
		{raw: "2", want: false},
		{raw: "08", want: false},      // normalized to decimal "8", not octal zero
		{raw: "invalid", want: false}, // invalid explicit overrides remain untouched
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			cmd := exec.Command(bb, "sh", "-c", script)
			cmd.Env = append(os.Environ(), "TC_COMMON="+common, "RDNS_NAMES="+tc.raw)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("run trafficchart-common tc_cfg under BusyBox sh: %v", err)
			}
			want := "0\n"
			if tc.want {
				want = "1\n"
			}
			if got := string(out); got != want {
				t.Fatalf("shipped shell guard for RDNS_NAMES=%q => %q, want %q", tc.raw, got, want)
			}

			lookup := func(name string) (string, bool) {
				if name == "RDNS_NAMES" {
					return tc.raw, true
				}
				return "", false
			}
			canonical := typedSetting("RDNS_NAMES", "rdns_names", "1", "int", lookup, nil)
			if got := rdnsWorkerEnabled(canonical); got != tc.want {
				t.Fatalf("Go rdnsWorkerEnabled(%q, canonical from %q)=%v, want %v", canonical, tc.raw, got, tc.want)
			}
		})
	}
}

func TestRDNSServerTextSettingMatchesTCfgWithoutTrimming(t *testing.T) {
	bb := requireBusyBox(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))
	script := `. "${TC_COMMON}"
tc_cfg RDNS_SERVER "" text
printf '%s\n' "$RDNS_SERVER"
`
	cases := []string{"", "192.0.2.53", " 192.0.2.53", "192.0.2.53 ", "not-an-ip", ":"}
	for _, raw := range cases {
		t.Run(fmt.Sprintf("%q", raw), func(t *testing.T) {
			cmd := exec.Command(bb, "sh", "-c", script)
			cmd.Env = append(os.Environ(), "TC_COMMON="+common, "RDNS_SERVER="+raw)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("run trafficchart-common tc_cfg under BusyBox sh: %v", err)
			}
			want := strings.TrimSuffix(string(out), "\n")
			lookup := func(name string) (string, bool) {
				if name == "RDNS_SERVER" {
					return raw, true
				}
				return "", false
			}
			got := typedSetting("RDNS_SERVER", "rdns_server", "", "text", lookup, map[string]string{"rdns_server": "198.51.100.53"})
			if got != want {
				t.Fatalf("Go RDNS_SERVER=%q, shell tc_cfg=%q", got, want)
			}
		})
	}
	// A whitespace-only server value is non-empty to the shell and is rejected
	// by its character class; trimming it would incorrectly select the UCI
	// server or the system default.
	if rdnsServerToken(" 192.0.2.53") || rdnsServerToken("192.0.2.53 ") {
		t.Fatal("RDNS_SERVER whitespace was accepted by legacy token validation")
	}
}

func TestShellDefaultEnvMatchesDefaultExpansion(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"", "/var/run/trafficchart"},
		{"/tmp/custom", "/tmp/custom"},
		{" /tmp/custom", " /tmp/custom"},
		{"/tmp/custom ", "/tmp/custom "},
		{" ", " "},
	} {
		if got := shellDefaultEnv(tc.raw, "/var/run/trafficchart"); got != tc.want {
			t.Errorf("shellDefaultEnv(%q)=%q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestRDNSUsesOnlyFirstPTRAnswer(t *testing.T) {
	if got := firstLegacyPTRName([]string{"PTR.Example.Test.", "second.example.test."}); got != "ptr.example.test" {
		t.Fatalf("first valid PTR answer = %q, want normalized first answer", got)
	}
	if got := firstLegacyPTRName([]string{"invalid_name.example.test.", "valid.example.test."}); got != "" {
		t.Fatalf("later PTR answer was used after invalid first answer: %q", got)
	}
	if got := firstLegacyPTRName(nil); got != "" {
		t.Fatalf("empty PTR answer list = %q, want empty", got)
	}
}

func TestRDNSResolverHonorsLegacyServerValidation(t *testing.T) {
	if resolver := makeRDNSResolver(""); !resolver.PreferGo || resolver.Dial != nil {
		t.Fatalf("empty server should use the Go system DNS resolver: %#v", resolver)
	}
	if resolver := makeRDNSResolver("not-an-ip"); !resolver.PreferGo || resolver.Dial != nil {
		t.Fatalf("server with disallowed characters should fall back to system DNS: %#v", resolver)
	}
	for _, server := range []string{" 192.0.2.53", "192.0.2.53 ", "\t192.0.2.53", "192.0.2.53\n"} {
		if resolver := makeRDNSResolver(server); !resolver.PreferGo || resolver.Dial != nil {
			t.Errorf("server %q contains characters rejected by the shell case pattern; want system DNS fallback, got %#v", server, resolver)
		}
	}
	resolver := makeRDNSResolver("999.999.999.999")
	if !resolver.PreferGo || resolver.Dial == nil {
		t.Fatalf("allowed-character but invalid IP must fail configured lookup, not use system DNS: %#v", resolver)
	}
	if conn, err := resolver.Dial(context.Background(), "udp", "ignored"); err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("invalid configured RDNS_SERVER unexpectedly opened a resolver connection")
	}
}

func TestRDNSResolverRetriesTruncatedUDPOverTCP(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback UDP listener unavailable: %v", err)
	}
	defer udpConn.Close()
	addr := udpConn.LocalAddr().(*net.UDPAddr)
	tcpListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(addr.Port)))
	if err != nil {
		t.Skipf("loopback TCP listener unavailable: %v", err)
	}
	defer tcpListener.Close()

	serverErr := make(chan error, 2)
	udpDone := make(chan struct{})
	go func() {
		defer close(udpDone)
		buf := make([]byte, 4096)
		_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
		n, peer, readErr := udpConn.ReadFrom(buf)
		if readErr != nil {
			serverErr <- fmt.Errorf("read UDP DNS query: %w", readErr)
			return
		}
		question, err := dnsQuestionSection(buf[:n])
		if err != nil {
			serverErr <- err
			return
		}
		response := make([]byte, 12+len(question))
		copy(response[:2], buf[:2])
		binary.BigEndian.PutUint16(response[2:4], 0x8380) // QR, TC, RD, RA
		binary.BigEndian.PutUint16(response[4:6], 1)
		copy(response[12:], question)
		if _, err := udpConn.WriteTo(response, peer); err != nil {
			serverErr <- fmt.Errorf("write truncated UDP DNS response: %w", err)
		}
	}()
	go func() {
		conn, err := tcpListener.Accept()
		if err != nil {
			serverErr <- fmt.Errorf("accept TCP DNS retry: %w", err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var prefix [2]byte
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			serverErr <- fmt.Errorf("read TCP DNS frame length: %w", err)
			return
		}
		query := make([]byte, int(binary.BigEndian.Uint16(prefix[:])))
		if _, err := io.ReadFull(conn, query); err != nil {
			serverErr <- fmt.Errorf("read TCP DNS query: %w", err)
			return
		}
		question, err := dnsQuestionSection(query)
		if err != nil {
			serverErr <- err
			return
		}
		answer, err := makePTRDNSResponse(query, question, "ptr.example.test")
		if err != nil {
			serverErr <- err
			return
		}
		frame := make([]byte, 2+len(answer))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(answer)))
		copy(frame[2:], answer)
		if _, err := conn.Write(frame); err != nil {
			serverErr <- fmt.Errorf("write TCP DNS PTR response: %w", err)
		}
	}()

	resolver := makeRDNSResolverAtPort("127.0.0.1", fmt.Sprint(addr.Port))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if got := lookupPTR(ctx, resolver, "192.0.2.123"); got != "ptr.example.test" {
		t.Fatalf("lookupPTR did not recover over TCP after truncated UDP response: %q", got)
	}
	<-udpDone
	select {
	case err := <-serverErr:
		t.Fatal(err)
	default:
	}
}

func dnsQuestionSection(query []byte) ([]byte, error) {
	if len(query) < 17 {
		return nil, fmt.Errorf("DNS query too short: %d", len(query))
	}
	offset := 12
	for {
		if offset >= len(query) {
			return nil, fmt.Errorf("unterminated DNS question")
		}
		labelLen := int(query[offset])
		offset++
		if labelLen == 0 {
			break
		}
		if labelLen > 63 || offset+labelLen > len(query) {
			return nil, fmt.Errorf("invalid DNS question label")
		}
		offset += labelLen
	}
	if offset+4 > len(query) {
		return nil, fmt.Errorf("truncated DNS question type/class")
	}
	return append([]byte(nil), query[12:offset+4]...), nil
}

func makePTRDNSResponse(query, question []byte, ptrName string) ([]byte, error) {
	labels := strings.Split(ptrName, ".")
	var rdata []byte
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid PTR test label %q", label)
		}
		rdata = append(rdata, byte(len(label)))
		rdata = append(rdata, label...)
	}
	rdata = append(rdata, 0)
	answer := make([]byte, 12+len(question)+2+2+2+4+2+len(rdata))
	copy(answer[:2], query[:2])
	binary.BigEndian.PutUint16(answer[2:4], 0x8180) // QR, RD, RA, no error
	binary.BigEndian.PutUint16(answer[4:6], 1)
	binary.BigEndian.PutUint16(answer[6:8], 1)
	copy(answer[12:], question)
	offset := 12 + len(question)
	answer[offset], answer[offset+1] = 0xc0, 0x0c // owner points to the question name
	offset += 2
	binary.BigEndian.PutUint16(answer[offset:offset+2], 12)  // PTR
	binary.BigEndian.PutUint16(answer[offset+2:offset+4], 1) // IN
	binary.BigEndian.PutUint32(answer[offset+4:offset+8], 300)
	binary.BigEndian.PutUint16(answer[offset+8:offset+10], uint16(len(rdata)))
	copy(answer[offset+10:], rdata)
	return answer, nil
}

func mustPrefix(t *testing.T, raw string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p.Masked()
}

func TestWiFiTotalsReplaceConntrackDeviceTotalsButKeepAppTotals(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	mac := "aa:bb:cc:dd:ee:10"
	a.ipMAC["192.168.1.20"] = mac
	a.macName[mac] = "phone"
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.20 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.20 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	baseline := map[string]WiFiCounter{mac: {MAC: mac, RXBytes: 1000, TXBytes: 2000, RXPackets: 10, TXPackets: 20}}
	a.PollWithWiFi([]Flow{flow}, baseline, true, t0)
	flow.Bytes[0] += 500
	flow.Bytes[1] += 250
	flow.Packets[0] += 5
	flow.Packets[1] += 2
	next := map[string]WiFiCounter{mac: {MAC: mac, RXBytes: 1300, TXBytes: 2400, RXPackets: 13, TXPackets: 24}}
	a.PollWithWiFi([]Flow{flow}, next, true, t0.Add(time.Second))

	device := a.devices[mac]
	if device == nil {
		t.Fatal("MAC-keyed Wi-Fi device missing")
	}
	if device.Name != "phone" {
		t.Fatalf("device name=%q", device.Name)
	}
	if device.InBytes != 400 || device.OutBytes != 300 {
		t.Fatalf("Wi-Fi direction totals: in=%d out=%d", device.InBytes, device.OutBytes)
	}
	// The AWK reference keeps Wi-Fi peer totals out of the live WAN rate
	// series. Conntrack reports 250 B/s down and 500 B/s up here, while the
	// peer counters report 400/300 bytes of cumulative Wi-Fi activity.
	if device.InBPS != 250 || device.OutBPS != 500 {
		t.Fatalf("device rates must use WAN conntrack deltas, got in=%.2f out=%.2f", device.InBPS, device.OutBPS)
	}
	if got := a.apps["HTTPS"]; got == nil || got.InBytes != 250 || got.OutBytes != 500 {
		t.Fatalf("conntrack app totals should remain: %#v", got)
	}
}

func TestRefreshHelpersReconcilesNewNeighbourIdentity(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("DHCP_CONF", write("dhcp", ""))
	t.Setenv("DHCP_LEASE_FILE", write("dhcp.leases", "0 aa:bb:cc:dd:ee:21 2001:db8::21 bedroom-tablet *\n"))
	t.Setenv("NEIGH_FILE", write("neigh", "2001:db8::21 dev br-lan lladdr aa:bb:cc:dd:ee:21 REACHABLE\n"))
	t.Setenv("ADDR_FILE", write("addresses", ""))
	t.Setenv("ROUTE4_FILE", write("route4", ""))
	t.Setenv("ROUTE6_FILE", write("route6", ""))
	t.Setenv("ROUTE6_GLOBAL_FILE", write("route6-global", "2001:db8::/64 dev br-lan proto ra metric 256\n"))
	t.Setenv("NETWORK_CONF", write("network", ""))
	t.Setenv("TC_CONF", write("trafficchart", "config trafficchart 'global'\n"))

	oldKey := "2001:db8::21"
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), HostsRefresh: time.Hour, GUARefresh: time.Hour,
	})
	a.devices[oldKey] = &DeviceRow{Name: oldKey, Counts: Counts{InBytes: 1234}}

	now := time.Unix(1_800_000_000, 0)
	if hostsErr, guaErr := a.RefreshHelpers(now); hostsErr != nil || guaErr != nil {
		t.Fatalf("RefreshHelpers errors: hosts=%v gua=%v", hostsErr, guaErr)
	}
	mac := "aa:bb:cc:dd:ee:21"
	if row := a.devices[mac]; row == nil || row.InBytes != 1234 || row.Name != "bedroom-tablet" {
		t.Fatalf("new neighbour identity was not reconciled after native inventory refresh: %#v", row)
	}
	if _, exists := a.devices[oldKey]; exists {
		t.Fatal("temporary IPv6 row remained after RefreshHelpers")
	}
}

func TestODHCPDIPv4LeasesNormalizeMACAndAddress(t *testing.T) {
	inv := newHostInventory()
	raw := []byte(`{"device":{"br-lan":{"leases":[{"mac":"AABBCCDDEEFF","address":"192.168.1.44","hostname":"Living-Room_Printer"},{"mac":"aa:bb:cc:dd:ee:10","address":"192.168.1.45","hostname":"*"},{"mac":"001122334455","address":"2001:db8::45","hostname":"not-v4"},{"mac":"01005e000001","address":"192.168.1.46","hostname":"multicast"},{"mac":"not-a-mac","address":"192.168.1.47","hostname":"invalid"}]},"wlan0":{"leases":[{"mac":"123456789abc","address":"192.168.1.48","hostname":"wifi-client"}]}}}`)
	if err := parseODHCPDIPv4Leases(raw, inv); err != nil {
		t.Fatal(err)
	}
	if got := inv.ipMAC["192.168.1.44"]; got != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("compact odhcpd MAC mapping=%q", got)
	}
	if got := inv.macName["aa:bb:cc:dd:ee:ff"]; got != "Living-Room_Printer" {
		t.Fatalf("odhcpd hostname=%q", got)
	}
	if got := inv.ipMAC["192.168.1.45"]; got != "aa:bb:cc:dd:ee:10" {
		t.Fatalf("colon MAC mapping=%q", got)
	}
	for _, ip := range []string{"192.168.1.46", "192.168.1.47", "2001:0db8:0000:0000:0000:0000:0000:0045"} {
		if _, ok := inv.ipMAC[ip]; ok {
			t.Errorf("invalid/non-IPv4 odhcpd lease unexpectedly mapped %s", ip)
		}
	}
	if got := inv.macName["12:34:56:78:9a:bc"]; got != "wifi-client" {
		t.Fatalf("second interface lease hostname=%q", got)
	}
}

func TestODHCPDIPv6HostnameJoinsOnlyThroughKernelNeighbour(t *testing.T) {
	inv := newHostInventory()
	neighbours := parseNeighbourRows(strings.Join([]string{
		"2001:db8::10 dev br-lan lladdr aa:bb:cc:dd:ee:10 REACHABLE",
		"2001:db8::11 dev br-lan lladdr aa:bb:cc:dd:ee:11 STALE",
	}, "\n"), inv)
	raw := []byte(`{"device":{"br-lan":{"leases":[{"hostname":"tablet","ipv6-addr":[{"address":"2001:db8::10"},{"address":"2001:db8::12"}]},{"hostname":"duid-only","ipv6-addr":[{"address":"2001:db8::99"}]},{"hostname":"invalid-name/host","ipv6-addr":[{"address":"2001:db8::11"}]},{"hostname":"laptop","ipv6-addr":[{"address":"2001:db8::11"}]}]}}}`)
	if err := parseODHCPDIPv6Names(raw, neighbours, inv); err != nil {
		t.Fatal(err)
	}
	if got := inv.macName["aa:bb:cc:dd:ee:10"]; got != "tablet" {
		t.Fatalf("IPv6 hostname not joined through observed neighbour: %q", got)
	}
	if got := inv.macName["aa:bb:cc:dd:ee:11"]; got != "laptop" {
		t.Fatalf("valid hostname after invalid candidate=%q", got)
	}
	if _, ok := inv.macName["aa:bb:cc:dd:ee:12"]; ok {
		t.Fatal("IPv6 DHCP hostname must not invent a MAC for an unseen neighbour")
	}
}

func TestODHCPDLeaseArraysStopAtFirstNonObjectLikeJSHN(t *testing.T) {
	t.Run("ipv4 leases", func(t *testing.T) {
		inv := newHostInventory()
		raw := []byte(`{"device":{
			"ignored":false,
			"br-lan":{"leases":[
				{"mac":"aabbccddee01","address":"192.0.2.1","hostname":"before-break"},
				17,
				{"mac":"aabbccddee02","address":"192.0.2.2","hostname":"after-break"}
			]},
			"guest":{"leases":[
				{"mac":"aabbccddee03","address":"192.0.2.3","hostname":"other-interface"}
			]}
		}}`)
		if err := parseODHCPDIPv4Leases(raw, inv); err != nil {
			t.Fatalf("valid JSON with a non-object lease must retain the processed prefix: %v", err)
		}
		want := map[string]string{
			"192.0.2.1": "aa:bb:cc:dd:ee:01",
			"192.0.2.3": "aa:bb:cc:dd:ee:03",
		}
		if !reflect.DeepEqual(inv.ipMAC, want) {
			t.Fatalf("IPv4 leases after jshn-style break = %#v, want %#v", inv.ipMAC, want)
		}
		if got := inv.macName["aa:bb:cc:dd:ee:01"]; got != "before-break" {
			t.Fatalf("lease before break hostname = %q", got)
		}
		if _, exists := inv.macName["aa:bb:cc:dd:ee:02"]; exists {
			t.Fatal("lease after non-object entry must not be visited")
		}
	})

	t.Run("ipv6 lease and address arrays", func(t *testing.T) {
		inv := newHostInventory()
		neighbours := map[string]string{
			canonicalIP("2001:db8::1"): "aa:bb:cc:dd:ee:11",
			canonicalIP("2001:db8::2"): "aa:bb:cc:dd:ee:12",
			canonicalIP("2001:db8::3"): "aa:bb:cc:dd:ee:13",
			canonicalIP("2001:db8::4"): "aa:bb:cc:dd:ee:14",
		}
		raw := []byte(`{"device":{
			"ignored":false,
			"br-lan":{"leases":[
				{"hostname":"before-inner-break","ipv6-addr":[
					{"address":"2001:db8::1"}, false, {"address":"2001:db8::2"}
				]},
				null,
				{"hostname":"after-outer-break","ipv6-addr":[{"address":"2001:db8::3"}]}
			]},
			"guest":{"leases":[
				{"hostname":"other-interface","ipv6-addr":[{"address":"2001:db8::4"}]}
			]}
		}}`)
		if err := parseODHCPDIPv6Names(raw, neighbours, inv); err != nil {
			t.Fatalf("valid JSON with non-object array entries must retain the processed prefix: %v", err)
		}
		want := map[string]string{
			"aa:bb:cc:dd:ee:11": "before-inner-break",
			"aa:bb:cc:dd:ee:14": "other-interface",
		}
		if !reflect.DeepEqual(inv.macName, want) {
			t.Fatalf("IPv6 names after jshn-style breaks = %#v, want %#v", inv.macName, want)
		}
	})
}

func TestODHCPDLeaseParsersRejectMalformedJSON(t *testing.T) {
	if err := parseODHCPDIPv4Leases([]byte(`{"device":`), newHostInventory()); err == nil {
		t.Fatal("IPv4 parser accepted malformed JSON")
	}
	if err := parseODHCPDIPv6Names([]byte(`{"device":`), nil, newHostInventory()); err == nil {
		t.Fatal("IPv6 parser accepted malformed JSON")
	}
}

func TestCollectHostInventoryConsumesODHCPDUBUSSnapshots(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "ubus.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		responses := []struct {
			method string
			data   map[string]any
		}{
			{
				method: "ipv4leases",
				data: map[string]any{"device": map[string]any{"br-lan": map[string]any{"leases": []any{
					map[string]any{"mac": "AABBCCDDEE44", "address": "192.168.1.44", "hostname": "wired-client"},
				}}}},
			},
			{
				method: "ipv6leases",
				data: map[string]any{"device": map[string]any{"br-lan": map[string]any{"leases": []any{
					map[string]any{"hostname": "wireless-client", "ipv6-addr": []any{map[string]any{"address": "2001:db8::20"}}},
					map[string]any{"hostname": "orphan", "ipv6-addr": []any{map[string]any{"address": "2001:db8::99"}}},
				}}}},
			},
		}
		for _, response := range responses {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErr <- acceptErr
				return
			}
			serveErr := func() error {
				defer conn.Close()
				if err := writeUbusMessage(conn, ubusMsgHello, 0, 42, nil); err != nil {
					return err
				}
				lookup, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				if lookup.typ != ubusMsgLookup || lookup.peer != 0 {
					return fmt.Errorf("unexpected lookup: type=%d peer=%d", lookup.typ, lookup.peer)
				}
				lookupAttrs, err := parseBlobAttributeMap(lookup.body)
				if err != nil {
					return err
				}
				object := strings.TrimRight(string(lookupAttrs[ubusAttrObjPath]), "\x00")
				if err := writeUbusMessage(conn, ubusMsgData, lookup.seq, 0, encodeUbusLookupReply(object, 99)); err != nil {
					return err
				}
				if err := writeUbusMessage(conn, ubusMsgStatus, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
					return err
				}
				invoke, err := readUbusMessage(conn)
				if err != nil {
					return err
				}
				if invoke.typ != ubusMsgInvoke || invoke.peer != 99 {
					return fmt.Errorf("unexpected invoke: type=%d peer=%d", invoke.typ, invoke.peer)
				}
				invokeAttrs, err := parseBlobAttributeMap(invoke.body)
				if err != nil {
					return err
				}
				if got := strings.TrimRight(string(invokeAttrs[ubusAttrMethod]), "\x00"); got != response.method {
					return fmt.Errorf("invoke method=%q want %q", got, response.method)
				}
				data := appendBlobAttribute(nil, ubusAttrData, encodeBlobMessageTable(response.data))
				if err := writeUbusMessage(conn, ubusMsgData, invoke.seq, 99, data); err != nil {
					return err
				}
				return writeUbusMessage(conn, ubusMsgStatus, invoke.seq, 99, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0)))
			}()
			if serveErr != nil {
				serverErr <- serveErr
				return
			}
		}
		serverErr <- nil
	}()
	writeFixture := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("UBUS_SOCKET", socketPath)
	t.Setenv("DHCP_LEASE_FILE", writeFixture("leases", ""))
	t.Setenv("NEIGH_FILE", writeFixture("neigh", "2001:db8::20 dev br-lan lladdr aa:bb:cc:dd:ee:20 REACHABLE\n"))
	t.Setenv("ADDR_FILE", writeFixture("addr", "2: br-lan inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan\n"))
	dhcpConfig := writeFixture("uci", `config dnsmasq 'main'
 option leasefile '/tmp/unused-by-explicit-test-override.leases'

config host 'static-test'
 option name 'Static_Test_Device'
 option mac 'aa:bb:cc:dd:ee:60'
 option ip '192.168.1.60'
`)
	t.Setenv("DHCP_CONF", dhcpConfig)
	t.Setenv("OUT_DIR", filepath.Join(dir, "run"))
	t.Setenv("UNRESOLVED_FILE", filepath.Join(dir, "missing-unresolved-v6"))

	inv, runErr := collectHostInventory()
	if runErr != nil {
		t.Fatalf("collectHostInventory: %v", runErr)
	}
	got := string(hostInventorySnapshot(inv))
	if err := <-serverErr; err != nil {
		t.Fatalf("native ubus fixture: %v", err)
	}
	for _, expected := range []string{
		"I\t192.168.1.44\taa:bb:cc:dd:ee:44",
		"I\t2001:0db8:0000:0000:0000:0000:0000:0020\taa:bb:cc:dd:ee:20",
		"N\taa:bb:cc:dd:ee:44\twired-client",
		"N\taa:bb:cc:dd:ee:20\twireless-client",
		"I\t192.168.1.60\taa:bb:cc:dd:ee:60",
		"N\taa:bb:cc:dd:ee:60\tStatic_Test_Device",
		"R\t192.168.1.1",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("runHosts output missing %q:\n%s", expected, got)
		}
	}
	if strings.Contains(got, "orphan") {
		t.Errorf("IPv6 lease without a kernel neighbour was assigned: %s", got)
	}
}

func TestLegacyIPv6ShortMatchesAWKDisplayFormatting(t *testing.T) {
	cases := map[string]string{
		"2001:db8::1":         "2001:db8:0:0:0:0:0:1",
		"::1":                 "0:0:0:0:0:0:0:1",
		"::":                  "0:0:0:0:0:0:0:0",
		"2001:0db8:0001::10":  "2001:db8:1:0:0:0:0:10",
		"192.0.2.1":           "192.0.2.1",
		"::ffff:198.51.100.8": "0:0:0:0:0:ffff:c633:6408",
	}
	for input, want := range cases {
		t.Run(input, func(t *testing.T) {
			ip, err := netip.ParseAddr(input)
			if err != nil {
				t.Fatal(err)
			}
			if got := legacyIPv6Short(ip); got != want {
				t.Fatalf("legacyIPv6Short(%q)=%q, want %q", input, got, want)
			}
		})
	}
}

// jshn's json_get_keys walks the device object in document order, so for a
// repeated address the interface listed last supplies the final mapping.
func TestODHCPDInterfacesAreWalkedInDocumentOrder(t *testing.T) {
	v4 := func(first, second string) []byte {
		return []byte(`{"device":{"` + first + `":{"leases":[{"mac":"aabbccddee01","address":"192.168.1.60","hostname":"` + first + `-host"}]},"` + second + `":{"leases":[{"mac":"aabbccddee02","address":"192.168.1.60","hostname":"` + second + `-host"}]}}}`)
	}
	for _, order := range [][2]string{{"br-lan", "wlan0"}, {"wlan0", "br-lan"}, {"zz", "aa"}} {
		inv := newHostInventory()
		if err := parseODHCPDIPv4Leases(v4(order[0], order[1]), inv); err != nil {
			t.Fatal(err)
		}
		if got := inv.ipMAC["192.168.1.60"]; got != "aa:bb:cc:dd:ee:02" {
			t.Fatalf("order %v: the later interface must win, got %q", order, got)
		}
		if got := inv.macName["aa:bb:cc:dd:ee:02"]; got != order[1]+"-host" {
			t.Fatalf("order %v: name %q", order, got)
		}
	}
	neighbours := map[string]string{"2001:0db8:0000:0000:0000:0000:0000:0010": "aa:bb:cc:dd:ee:10"}
	for _, order := range [][2]string{{"lan", "guest"}, {"guest", "lan"}} {
		raw := []byte(`{"device":{"` + order[0] + `":{"leases":[{"hostname":"` + order[0] + `","ipv6-addr":[{"address":"2001:db8::10"}]}]},"` + order[1] + `":{"leases":[{"hostname":"` + order[1] + `","ipv6-addr":[{"address":"2001:db8::10"}]}]}}}`)
		inv := newHostInventory()
		if err := parseODHCPDIPv6Names(raw, neighbours, inv); err != nil {
			t.Fatal(err)
		}
		if got := inv.macName["aa:bb:cc:dd:ee:10"]; got != order[1] {
			t.Fatalf("order %v: IPv6 name %q, want %q", order, got, order[1])
		}
	}
}
