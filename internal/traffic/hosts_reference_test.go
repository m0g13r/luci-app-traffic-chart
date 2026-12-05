package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

type hostsFixture struct {
	leases     string // dnsmasq lease file; "" = no file
	neigh      string // `ip neigh show`
	addr       string // `ip -o addr show`
	dhcpConfig string // /etc/config/dhcp
	uciShow    string // `uci -q show dhcp` for the same configuration
	now        int64
}

func requireBusyBox(t *testing.T) string {
	t.Helper()
	bb, err := exec.LookPath("busybox")
	if err != nil {
		t.Skipf("busybox unavailable: %v", err)
	}
	return bb
}

func writeFixtureFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// hostsReferenceDump runs the shipped helper and applies the aggregator's
// acceptance/normalisation boundary so it can be compared with refreshHosts.
func hostsReferenceDump(t *testing.T, fx hostsFixture) []string {
	t.Helper()
	return filterUnmatchableHostKeys(hostsReferenceRawDump(t, fx))
}

// hostsReferenceRawDump runs the shipped trafficchart-hosts helper under
// BusyBox sh/awk with stubbed ip(8)/uci(1), applies only the aggregator's
// nonhost/MAC/name acceptance rules, and preserves the helper's exact IP keys.
func hostsReferenceRawDump(t *testing.T, fx hostsFixture) []string {
	t.Helper()
	bb := requireBusyBox(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	dir := t.TempDir()
	stubs := filepath.Join(dir, "bin")
	if err := os.MkdirAll(stubs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bb, filepath.Join(stubs, "awk")); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, dir, "neigh", fx.neigh)
	writeFixtureFile(t, dir, "addr", fx.addr)
	writeFixtureFile(t, dir, "uci_show", fx.uciShow)
	writeFixtureFile(t, stubs, "ip", "#!/bin/sh\ncase \"$*\" in\n\"neigh show\") cat \"$HF/neigh\" ;;\n\"-o addr show\") cat \"$HF/addr\" ;;\n*) exit 1 ;;\nesac\n")
	writeFixtureFile(t, stubs, "uci", "#!/bin/sh\ncase \"$*\" in\n\"-q show dhcp\") cat \"$HF/uci_show\" ;;\n*) exit 1 ;;\nesac\n")
	_ = os.Chmod(filepath.Join(stubs, "ip"), 0o755)
	_ = os.Chmod(filepath.Join(stubs, "uci"), 0o755)
	leasePath := ""
	if fx.leases != "" {
		leasePath = writeFixtureFile(t, dir, "dhcp.leases", fx.leases)
	}
	cmd := exec.Command("/bin/sh", filepath.Join(root, "traffic-chart_original", "trafficchart-hosts"))
	cmd.Env = []string{
		"PATH=" + stubs + ":/usr/bin:/bin",
		"HF=" + dir,
		"OUT_DIR=" + filepath.Join(dir, "out"),
		"UNRESOLVED_FILE=" + filepath.Join(dir, "none"),
		"DHCP_LEASE_FILE=" + leasePath,
		fmt.Sprintf("DHCP_NOW=%d", fx.now),
		"JSHN=" + filepath.Join(dir, "no-jshn.sh"),
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("reference trafficchart-hosts failed: %v\n%s", err, out)
	}
	rows := writeFixtureFile(t, dir, "helper.out", string(out))

	source, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	nonhost, err := extractAWKFunction(string(source), "nonhost")
	if err != nil {
		t.Fatal(err)
	}
	macOK, err := extractAWKFunction(string(source), "mac_ok")
	if err != nil {
		t.Fatal(err)
	}
	var awk strings.Builder
	fmt.Fprintf(&awk, `BEGIN {
  while ((getline l < "%s") > 0) {
    split(l, f, "\t")
    if (f[1] == "I") { if (!nonhost(f[2]) && mac_ok(f[3])) nhmac[f[2]] = f[3] }
    else if (f[1] == "N") nhname[f[2]] = f[3]
    else if (f[1] == "R") nrtr[f[2]] = 1
  }
  for (k in nhmac) print "I " k " " nhmac[k]
  for (k in nhname) { nm = nhname[k]; gsub(/[^A-Za-z0-9._ -]/, "_", nm); print "N " k " " nm }
  for (k in nrtr) print "R " k
}
`, rows)
	awk.WriteString(nonhost + macOK)
	helperRows := runBusyBoxAWK(t, awk.String())
	sort.Strings(helperRows)
	return helperRows
}

// The shipped helper forwards unvalidated address text (for example
// "01.2.3.4" or "foo"), which can never equal a conntrack address and is
// therefore not observable. Only keys that a flow could actually carry are
// compared.
func filterUnmatchableHostKeys(lines []string) []string {
	var out []string
	for _, line := range lines {
		parts := strings.SplitN(line, " ", 3)
		switch parts[0] {
		case "I", "R":
			ip, err := netip.ParseAddr(parts[1])
			if err != nil || (ip.Is4() && ip.String() != parts[1]) || (ip.Is6() && expandIPv6(ip) != parts[1]) {
				continue
			}
		case "N":
			// hname[] is only ever read with a MAC that passed mac_ok().
			if helperMAC(parts[1]) == "" {
				continue
			}
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

func setupHostFixtureEnv(t *testing.T, fx hostsFixture) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NEIGH_FILE", writeFixtureFile(t, dir, "neigh", fx.neigh))
	t.Setenv("ADDR_FILE", writeFixtureFile(t, dir, "addr", fx.addr))
	t.Setenv("DHCP_CONF", writeFixtureFile(t, dir, "dhcp", fx.dhcpConfig))
	leasePath := ""
	if fx.leases != "" {
		leasePath = writeFixtureFile(t, dir, "dhcp.leases", fx.leases)
	}
	t.Setenv("DHCP_LEASE_FILE", leasePath)
	t.Setenv("DHCP_NOW", fmt.Sprintf("%d", fx.now))
	t.Setenv("UBUS_SOCKET", filepath.Join(dir, "no-ubus.sock"))
	t.Setenv("OUT_DIR", dir)
	t.Setenv("UNRESOLVED_FILE", filepath.Join(dir, "missing-unresolved-v6"))
	return dir
}

// hostsGoHelperDump observes native host-helper rows before the aggregator
// converts keys to its packet/conntrack address representation.
func hostsGoHelperDump(t *testing.T, fx hostsFixture) []string {
	t.Helper()
	setupHostFixtureEnv(t, fx)
	inv, err := collectHostInventory()
	if err != nil {
		t.Fatalf("collectHostInventory: %v", err)
	}
	var out []string
	for _, row := range strings.Split(strings.TrimSpace(string(hostInventorySnapshot(inv))), "\n") {
		if row != "" {
			out = append(out, strings.ReplaceAll(row, "\t", " "))
		}
	}
	sort.Strings(out)
	return out
}

func hostsGoDump(t *testing.T, fx hostsFixture) []string {
	t.Helper()
	dir := setupHostFixtureEnv(t, fx)
	a := NewAggregator(Config{Interval: 4 * time.Second, OutputDir: dir})
	if err := a.refreshHosts(); err != nil {
		t.Fatalf("refreshHosts: %v", err)
	}
	var out []string
	for ip, mac := range a.ipMAC {
		out = append(out, "I "+ip+" "+mac)
	}
	for mac, name := range a.macName {
		out = append(out, "N "+mac+" "+name)
	}
	for ip := range a.helperRouterIPs {
		out = append(out, "R "+hostIdentityAddrKey(ip))
	}
	sort.Strings(out)
	return out
}

func compareHostsDumps(t *testing.T, fx hostsFixture) {
	t.Helper()
	want := hostsReferenceDump(t, fx)
	got := hostsGoDump(t, fx)
	if strings.Join(got, "\n") == strings.Join(want, "\n") {
		return
	}
	in := func(list []string) map[string]bool {
		m := map[string]bool{}
		for _, v := range list {
			m[v] = true
		}
		return m
	}
	gs, ws := in(got), in(want)
	var msg strings.Builder
	for _, v := range want {
		if !gs[v] {
			msg.WriteString("  only reference: " + v + "\n")
		}
	}
	for _, v := range got {
		if !ws[v] {
			msg.WriteString("  only Go:        " + v + "\n")
		}
	}
	t.Fatalf("host inventory differs from shipped trafficchart-hosts:\n%s", msg.String())
}

func TestHostsLeaseAndNeighbourRowsMatchShippedHelper(t *testing.T) {
	const now = 1700000000
	cases := map[string]hostsFixture{
		"leases": {now: now, leases: strings.Join([]string{
			"4102444800 aa:bb:cc:dd:ee:01 192.168.1.10 phone *",
			"1 aa:bb:cc:dd:ee:02 192.168.1.11 expired *",
			"0 AA:BB:CC:DD:EE:03 192.168.1.12 Upper-Case.Name *",
			"4102444800 aa:bb:cc:dd:ee:04 192.168.1.13 * *",
			"4102444800 aa:bb:cc:dd:ee:05 * nameonly *",
			"4102444800 * 192.168.1.15 nomac *",
			"4102444800 01:00:5e:00:00:01 192.168.1.16 groupmac *",
			"4102444800 00:00:00:00:00:00 192.168.1.17 zeromac *",
			"abc aa:bb:cc:dd:ee:06 192.168.1.18 badexpiry *",
			"4102444800 aa:bb:cc:dd:ee:07 192.168.1.19",
			"4102444800 aa:bb:cc:dd:ee:08 fd00::1:2 v6host *",
			"4102444800 aa:bb:cc:dd:ee:09 FD00:0:0:0:0:0:0:9 mixedcase *",
			"4102444800 00:03:00:01:aa:bb:cc:dd:ee:0b 192.168.1.21 duidmac *",
			"4102444800 aa:bb:cc:dd:ee:0c 192.168.1.22 caf\xc3\xa9/x$y *",
			"  4102444800\taa:bb:cc:dd:ee:0d\t192.168.1.23\ttabsep\t*",
			"4102444800 aa:bb:cc:dd:ee:0e 192.168.1.24 first *",
			"4102444800 aa:bb:cc:dd:ee:0f 192.168.1.24 second *",
			"4102444800 aa:bb:cc:dd:ee:10 01.2.3.4 zeropad *",
		}, "\n") + "\n"},
		"neighbours": {now: now, neigh: strings.Join([]string{
			"192.168.1.10 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE",
			"192.168.1.11 dev br-lan  FAILED",
			"192.168.1.12 dev br-lan lladdr AA:BB:CC:DD:EE:03 STALE",
			"192.168.1.13 dev br-lan lladdr 01:00:5e:00:00:01 NOARP",
			"192.168.1.14 dev br-lan lladdr 00:00:00:00:00:00 STALE",
			"fe80::1 dev br-lan lladdr aa:bb:cc:dd:ee:04 router STALE",
			"2001:db8::10 dev br-lan lladdr aa:bb:cc:dd:ee:05 STALE",
			"2001:DB8:0:0:0:0:0:11 dev br-lan lladdr aa:bb:cc:dd:ee:06 STALE",
			"64:ff9b::192.0.2.33 dev br-lan lladdr aa:bb:cc:dd:ee:08 STALE",
			"::1.2.3.4 dev br-lan lladdr aa:bb:cc:dd:ee:09 STALE",
			"2001:db8::1:0:0:1 dev br-lan lladdr aa:bb:cc:dd:ee:0a STALE",
			"2001:db8:1:2:3:4:5:6 dev br-lan lladdr aa:bb:cc:dd:ee:0b STALE",
			"2001:db8:0:0:1:0:0:1 dev br-lan lladdr aa:bb:cc:dd:ee:0c STALE",
			"1:2:3:4:5:6:7:: dev br-lan lladdr aa:bb:cc:dd:ee:0d STALE",
			"::2 dev br-lan lladdr aa:bb:cc:dd:ee:0e STALE",
			"2001:db8::10 dev br-lan lladdr aa:bb:cc:dd:ee:0f STALE",
			"192.168.1.40 dev br-lan lladdr",
			"192.168.1.41 lladdr aa:bb:cc:dd:ee:10",
			"192.168.1.42 dev br-lan lladdr aa:bb:cc:dd:ee:11 lladdr aa:bb:cc:dd:ee:12 STALE",
			"169.254.1.1 dev br-lan lladdr aa:bb:cc:dd:ee:13 STALE",
			"239.1.1.1 dev br-lan lladdr aa:bb:cc:dd:ee:14 STALE",
			"192.168.1.50 dev br-lan lladdr\u00a0aa:bb:cc:dd:ee:20 STALE",
			"192.168.1.51 dev br-lan lladdr aa:bb:cc:dd:ee:21\u0085lladdr aa:bb:cc:dd:ee:22 STALE",
			"",
		}, "\n")},
		"router addresses": {now: now, addr: strings.Join([]string{
			"1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever",
			"1: lo    inet6 ::1/128 scope host \\       valid_lft forever preferred_lft forever",
			"4: br-lan    inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan\\       valid_lft forever",
			"4: br-lan    inet6 fd00::1/64 scope global \\       valid_lft forever",
			"4: br-lan    inet6 FE80::A:B/64 scope link \\       valid_lft forever",
			"5: wan    inet6 2001:DB8:0:0:0:0:0:1/64 scope global dynamic \\       valid_lft 3600sec",
			"7: x    inet6 64:ff9b::1.2.3.4/96 scope global",
			"8: y    inet 10.1.1.1 peer 10.1.1.2/32 scope global y",
			"9: z    inet6 2001:db8::/64 scope global",
			"inet 192.0.2.5/24 inet6 2001:db8::5/64",
			"10: q    inet\u00a0192.0.2.9/24 inet 192.0.2.10/24 scope global",
		}, "\n") + "\n"},
	}
	for name, fx := range cases {
		fx := fx
		t.Run(name, func(t *testing.T) { compareHostsDumps(t, fx) })
	}
}

// trafficchart-hosts expands IPv4-mapped IPv6 text to a full IPv6 key, and
// trafficchart-agg joins that exact family-qualified key against conntrack's
// expanded IPv6 address. It must not be collapsed into an IPv4 host identity.
func TestHostsIPv4MappedAddressesMatchShippedHelper(t *testing.T) {
	const now = 1700000000
	fx := hostsFixture{
		now: now,
		leases: strings.Join([]string{
			"4102444800 aa:bb:cc:dd:ee:07 ::ffff:192.168.1.30 mapped-lease *",
			"4102444800 aa:bb:cc:dd:ee:0a not-an-address malformed-no-colon *",
			"4102444800 aa:bb:cc:dd:ee:0b 2001:DB8:::1 malformed-v6 *",
		}, "\n") + "\n",
		neigh: strings.Join([]string{
			"::ffff:192.168.1.31 dev br-lan lladdr aa:bb:cc:dd:ee:08 STALE",
			"::ffff:192.168.1.32 dev br-lan lladdr aa:bb:cc:dd:ee:09 STALE",
		}, "\n") + "\n",
		addr: "4: br-lan inet6 ::ffff:192.168.1.33/128 scope global\n",
	}
	want, got := hostsReferenceRawDump(t, fx), hostsGoHelperDump(t, fx)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("host helper differs from shipped trafficchart-hosts:\nwant: %v\n got: %v", want, got)
	}
	wantMapped := "I 0000:0000:0000:0000:0000:ffff:c0a8:011e aa:bb:cc:dd:ee:07"
	if !containsHostRow(got, wantMapped) {
		t.Fatalf("mapped IPv6 helper row missing: got %v, want %q", got, wantMapped)
	}
	// The daemon must retain the exact mapped-IPv6 family used by the
	// conntrack tuple instead of creating an IPv4 alias for the same bits.
	daemonRows := hostsGoDump(t, fx)
	if !containsHostRow(daemonRows, wantMapped) {
		t.Fatalf("daemon lost mapped IPv6 host identity: %v", daemonRows)
	}
	if containsHostRow(daemonRows, "I 192.168.1.30 aa:bb:cc:dd:ee:07") {
		t.Fatalf("daemon created an IPv4 alias for mapped IPv6: %v", daemonRows)
	}
}

func containsHostRow(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

// uciShowFromConfig renders the `uci show` output for a minimal UCI config
// (config/option/list lines, single-quoted values). Anonymous sections are
// addressed as @type[n]; a list is emitted either as one line with several
// quoted values or, with repeated=true, as one line per value.
func uciShowFromConfig(pkg, config string, repeated bool) string {
	var out strings.Builder
	counts := map[string]int{}
	section := ""
	type listState struct{ key string }
	lists := map[string][]string{}
	var listOrder []string
	flush := func() {
		for _, key := range listOrder {
			values := lists[key]
			if repeated {
				for _, v := range values {
					fmt.Fprintf(&out, "%s.%s='%s'\n", pkg, key, v)
				}
			} else {
				quoted := make([]string, len(values))
				for i, v := range values {
					quoted[i] = "'" + v + "'"
				}
				fmt.Fprintf(&out, "%s.%s=%s\n", pkg, key, strings.Join(quoted, " "))
			}
		}
		lists = map[string][]string{}
		listOrder = nil
	}
	unquote := func(v string) string { return strings.Trim(strings.TrimSpace(v), "'") }
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		fields := strings.SplitN(line, " ", 3)
		switch {
		case line == "":
		case fields[0] == "config":
			flush()
			kind := fields[1]
			if len(fields) == 3 {
				section = unquote(fields[2])
			} else {
				section = fmt.Sprintf("@%s[%d]", kind, counts[kind])
				counts[kind]++
			}
			fmt.Fprintf(&out, "%s.%s=%s\n", pkg, section, kind)
		case fields[0] == "option":
			fmt.Fprintf(&out, "%s.%s.%s='%s'\n", pkg, section, fields[1], unquote(fields[2]))
		case fields[0] == "list":
			key := section + "." + fields[1]
			if _, ok := lists[key]; !ok {
				listOrder = append(listOrder, key)
			}
			lists[key] = append(lists[key], unquote(fields[2]))
		}
	}
	flush()
	return out.String()
}

func TestHostsStaticUCIHostsAndDomainsMatchShippedHelper(t *testing.T) {
	const dnsmasq = "config dnsmasq\n\toption domain 'lan'\n"
	cases := map[string]string{
		"single mac host": dnsmasq + `
config host
	option name 'nas'
	option mac 'aa:bb:cc:dd:ee:01'
	option ip '192.168.1.50'`,
		"two macs one ip is ambiguous": dnsmasq + `
config host
	option name 'tv'
	list mac 'aa:bb:cc:dd:ee:02'
	list mac 'aa:bb:cc:dd:ee:03'
	option ip '192.168.1.51'`,
		"comma separated macs": dnsmasq + `
config host
	option name 'pair'
	option mac 'aa:bb:cc:dd:ee:04,aa:bb:cc:dd:ee:05'
	option ip '192.168.1.52'`,
		"same ip two hosts conflicts": dnsmasq + `
config host
	option name 'a'
	option mac 'aa:bb:cc:dd:ee:06'
	option ip '192.168.1.53'
config host
	option name 'b'
	option mac 'aa:bb:cc:dd:ee:07'
	option ip '192.168.1.53'`,
		"same ip same mac twice": dnsmasq + `
config host
	option name 'a'
	option mac 'aa:bb:cc:dd:ee:08'
	option ip '192.168.1.54'
config host
	option name 'a2'
	option mac 'aa:bb:cc:dd:ee:08'
	option ip '192.168.1.54'`,
		"list of addresses": dnsmasq + `
config host
	option name 'dual'
	option mac 'aa:bb:cc:dd:ee:09'
	list ip '192.168.1.55'
	list ip 'FD00:0:0:0:0:0:0:55'
	list ip 'fd00::56'`,
		"ipv6 spellings": dnsmasq + `
config host
	option name 'six'
	option mac 'aa:bb:cc:dd:ee:0a'
	list ip '2001:DB8::1'
	list ip '::ffff:0:1'
	list ip '64:ff9b::1.2.3.4'`,
		"domain alias with suffix": dnsmasq + `
config host
	option name 'nas'
	option mac 'aa:bb:cc:dd:ee:0b'
config domain
	option name 'files.nas.lan'
	option ip '192.168.1.60'
config domain
	option name 'nas.lan'
	option ip '192.168.1.61'`,
		"domain exact name and trailing dot": dnsmasq + `
config host
	option name 'Printer'
	option mac 'aa:bb:cc:dd:ee:0c'
config domain
	option name 'PRINTER.'
	option ip '192.168.1.62'`,
		"ambiguous host name": dnsmasq + `
config host
	option name 'dup'
	option mac 'aa:bb:cc:dd:ee:0d'
config host
	option name 'dup'
	option mac 'aa:bb:cc:dd:ee:0e'
config domain
	option name 'dup.lan'
	option ip '192.168.1.63'`,
		"two dnsmasq domains": "config dnsmasq\n\toption domain 'home.arpa'\nconfig dnsmasq\n\toption domain 'lan.'\n" + `
config host
	option name 'srv'
	option mac 'aa:bb:cc:dd:ee:0f'
config domain
	option name 'srv.home.arpa'
	option ip '192.168.1.64'
config domain
	option name 'srv.lan'
	option ip '192.168.1.65'`,
		"suffix conflict": "config dnsmasq\n\toption domain 'a'\nconfig dnsmasq\n\toption domain 'b'\n" + `
config host
	option name 'x'
	option mac 'aa:bb:cc:dd:ee:10'
config host
	option name 'x.a'
	option mac 'aa:bb:cc:dd:ee:11'
config domain
	option name 'x.a.b'
	option ip '192.168.1.66'`,
		"legacy lan alias": "config dnsmasq\n\toption domain 'home'\n" + `
config host
	option name 'old'
	option mac 'aa:bb:cc:dd:ee:12'
config domain
	option name 'old.lan'
	option ip '192.168.1.67'`,
		"static host owns address, domain alias loses": dnsmasq + `
config host
	option name 'owner'
	option mac 'aa:bb:cc:dd:ee:13'
	option ip '192.168.1.68'
config host
	option name 'other'
	option mac 'aa:bb:cc:dd:ee:14'
config domain
	option name 'other.lan'
	option ip '192.168.1.68'`,
		"domain addresses shared by different macs": dnsmasq + `
config host
	option name 'p'
	option mac 'aa:bb:cc:dd:ee:15'
config host
	option name 'q'
	option mac 'aa:bb:cc:dd:ee:16'
config domain
	option name 'p.lan'
	option ip '192.168.1.69'
config domain
	option name 'q.lan'
	option ip '192.168.1.69'`,
		"names are sanitised and case is kept": dnsmasq + `
config host
	option name 'My_PC!/Büro'
	option mac 'AA:BB:CC:DD:EE:17'
	option ip '192.168.1.70'`,
		"mac spellings": dnsmasq + `
config host
	option name 'dash'
	option mac 'aa-bb-cc-dd-ee-18'
	option ip '192.168.1.71'
config host
	option name 'group'
	option mac '01:00:5e:00:00:01'
	option ip '192.168.1.72'
config host
	option name 'zero'
	option mac '00:00:00:00:00:00'
	option ip '192.168.1.73'
config host
	option name 'short'
	option mac 'aa:bb:cc:dd:ee'
	option ip '192.168.1.74'`,
		"host without mac, ignore ip": dnsmasq + `
config host
	option name 'nomac'
	option ip '192.168.1.75'
config host
	option name 'ign'
	option mac 'aa:bb:cc:dd:ee:19'
	option ip 'ignore'`,
		"other section types with name and mac": dnsmasq + `
config boot
	option name 'bootrow'
	option mac 'aa:bb:cc:dd:ee:1a'
	option ip '192.168.1.76'
config tag 'tagged'
	option name 'tagrow'
	option mac 'aa:bb:cc:dd:ee:1b'`,
		"named sections": "config dnsmasq 'main'\n\toption domain 'lan'\n" + `
config host 'nas'
	option name 'NAS'
	option mac 'aa:bb:cc:dd:ee:1c'
	option ip '192.168.1.77'
config domain 'alias'
	option name 'media.lan'
	option ip '192.168.1.78'
config host 'media'
	option name 'media'
	option mac 'aa:bb:cc:dd:ee:1d'`,
		"comma inside an ip value": dnsmasq + `
config host
	option name 'comma'
	option mac 'aa:bb:cc:dd:ee:1f'
	option ip '192.168.1.80,192.168.1.81'`,
		"alias on an ambiguous static address": dnsmasq + `
config host
	option name 'c1'
	option mac 'aa:bb:cc:dd:ee:20'
	option ip '192.168.1.82'
config host
	option name 'c2'
	option mac 'aa:bb:cc:dd:ee:21'
	option ip '192.168.1.82'
config host
	option name 'c3'
	option mac 'aa:bb:cc:dd:ee:22'
config domain
	option name 'c3.lan'
	option ip '192.168.1.82'`,
		"static ip spacing": dnsmasq + `
config host
	option name 'sp'
	option mac 'aa:bb:cc:dd:ee:1e'
	option ip ' 192.168.1.79 '`,
	}
	for name, config := range cases {
		for _, repeated := range []bool{false, true} {
			config, repeated := config, repeated
			t.Run(fmt.Sprintf("%s/repeated=%v", name, repeated), func(t *testing.T) {
				compareHostsDumps(t, hostsFixture{now: 1700000000, dhcpConfig: config + "\n", uciShow: uciShowFromConfig("dhcp", config, repeated)})
			})
		}
	}
}

// trafficchart-hosts prints the static host and domain `I` rows last and the
// aggregator keeps the last row per address, so static configuration
// overrides neighbour and lease claims, and any later source overrides
// earlier ones for names.
func TestHostsSourcePrecedenceMatchesShippedHelper(t *testing.T) {
	const config = `config dnsmasq
	option domain 'lan'
config host
	option name 'static-name'
	option mac 'aa:bb:cc:dd:ee:b1'
	option ip '192.168.1.90'
config host
	option name 'alias-owner'
	option mac 'aa:bb:cc:dd:ee:b2'
config domain
	option name 'alias-owner.lan'
	option ip '192.168.1.91'
`
	cases := map[string]hostsFixture{
		"static host overrides neighbour": {
			neigh: "192.168.1.90 dev br-lan lladdr aa:bb:cc:dd:ee:c1 REACHABLE\n",
		},
		"static host overrides lease": {
			leases: "4102444800 aa:bb:cc:dd:ee:c2 192.168.1.90 leasename *\n",
		},
		"domain alias overrides neighbour": {
			neigh: "192.168.1.91 dev br-lan lladdr aa:bb:cc:dd:ee:c3 REACHABLE\n",
		},
		"neighbour overrides lease": {
			leases: "4102444800 aa:bb:cc:dd:ee:c4 192.168.1.92 leasename *\n",
			neigh:  "192.168.1.92 dev br-lan lladdr aa:bb:cc:dd:ee:c5 REACHABLE\n",
		},
		"static name overrides lease name": {
			leases: "4102444800 aa:bb:cc:dd:ee:b1 192.168.1.93 leasename *\n",
		},
		"later lease line wins": {
			leases: "4102444800 aa:bb:cc:dd:ee:c6 192.168.1.94 first *\n4102444800 aa:bb:cc:dd:ee:c7 192.168.1.94 second *\n4102444800 aa:bb:cc:dd:ee:c6 192.168.1.95 renamed *\n",
		},
	}
	for name, fx := range cases {
		fx := fx
		fx.now = 1700000000
		fx.dhcpConfig = config
		fx.uciShow = uciShowFromConfig("dhcp", config, false)
		t.Run(name, func(t *testing.T) { compareHostsDumps(t, fx) })
	}
}

func TestHostsStaticMACOwnershipUsesSyntaxOnlyLikeShippedHelper(t *testing.T) {
	const config = `config dnsmasq
	option domain 'lan'
config host
	option name 'mixed'
	list mac 'aa:bb:cc:dd:ee:d1'
	list mac '01:00:5e:00:00:05'
	option ip '192.168.1.96'
config host
	option name 'groupfirst'
	option mac '01:00:5e:00:00:06'
	option ip '192.168.1.97'
`
	compareHostsDumps(t, hostsFixture{now: 1700000000, dhcpConfig: config, uciShow: uciShowFromConfig("dhcp", config, false)})
}
