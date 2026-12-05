package traffic

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Randomized end-to-end differential for trafficchart-v6prefixes: the shipped
// helper runs unmodified under BusyBox sh/awk (the shell the original targets)
// on generated `ip -6 route` output, and ipv6LANPrefixPattern() reads the same
// route files. Compared: the exact regex text, including the nibble classes for
// prefix lengths that are not a multiple of 4 or 16.

func seedV6RouteAddress(rng *rand.Rand) string {
	groups := make([]string, 8)
	lead := []string{"2", "3"}[rng.Intn(2)]
	for i := range groups {
		groups[i] = fmt.Sprintf("%04x", rng.Intn(0x10000))
		if rng.Intn(3) == 0 {
			groups[i] = "0000"
		}
	}
	groups[0] = lead + groups[0][1:]
	// compress a run of zero groups, sometimes at the start/end
	best, bestLen := -1, 0
	for i := 0; i < 8; {
		if groups[i] != "0000" {
			i++
			continue
		}
		j := i
		for j < 8 && groups[j] == "0000" {
			j++
		}
		if j-i > bestLen {
			best, bestLen = i, j-i
		}
		i = j
	}
	strip := func(g string) string {
		if rng.Intn(2) == 0 {
			if t := strings.TrimLeft(g, "0"); t != "" {
				return t
			}
			return "0"
		}
		return g
	}
	var out []string
	if best >= 0 && bestLen >= 2 && rng.Intn(5) != 0 {
		var left, right []string
		for _, g := range groups[:best] {
			left = append(left, strip(g))
		}
		for _, g := range groups[best+bestLen:] {
			right = append(right, strip(g))
		}
		out = []string{strings.Join(left, ":") + "::" + strings.Join(right, ":")}
	} else {
		for _, g := range groups {
			out = append(out, strip(g))
		}
	}
	addr := strings.Join(out, ":")
	if rng.Intn(3) == 0 {
		addr = strings.ToUpper(addr)
	}
	return addr
}

func seedV6Routes(rng *rand.Rand, wanDevs, lanDevs []string) string {
	var lines []string
	masks := []int{64, 64, 64, 48, 56, 60, 65, 63, 61, 62, 66, 67, 68, 72, 80, 96, 112, 120, 127, 128, 32, 16, 8, 4, 3, 2, 1, 0, 129, 130, 255, 17, 31, 33, 100}
	for n := 20 + rng.Intn(30); n > 0; n-- {
		addr := seedV6RouteAddress(rng)
		dev := lanDevs[rng.Intn(len(lanDevs))]
		if rng.Intn(4) == 0 {
			dev = wanDevs[rng.Intn(len(wanDevs))]
		}
		prefix := addr
		if rng.Intn(8) != 0 {
			prefix += fmt.Sprintf("/%d", masks[rng.Intn(len(masks))])
		}
		attrs := []string{"proto kernel metric 256 pref medium", "proto ra metric 1024 expires 1800sec", "metric 512", "proto static", "", "via fe80::1 metric 1"}[rng.Intn(6)]
		switch rng.Intn(14) {
		case 0: // no device
			lines = append(lines, prefix+" proto static")
		case 1: // dev is the last token
			lines = append(lines, prefix+" "+attrs+" dev")
		case 2: // not a global-unicast first character
			lines = append(lines, []string{"fe80::/64", "fd12:3456::/48", "ff00::/8", "1234::/16", "default", "unreachable 2001:db8::/32", "local ::1", "::ffff:1.2.3.4/96"}[rng.Intn(8)]+" dev "+dev)
		case 3: // malformed addresses
			lines = append(lines, []string{"2001:db8::1::2/64", "2001:db8:1:2:3:4:5:6:7/64", "2001:0db8:12345::/48", "20x1:db8::/32", "2001:db8:::1/64", "2001:db8:1:2:3:4:5::/64"}[rng.Intn(6)]+" dev "+dev)
		default:
			lines = append(lines, strings.TrimSpace(prefix+" dev "+dev+" "+attrs))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestIPv6LANPrefixSeedPatternMatchesShippedHelperUnderBusyBox(t *testing.T) {
	bb := requireBusyBox(t)
	reference := filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-v6prefixes")
	if _, err := os.Stat(reference); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}
	list, err := exec.Command(bb, "--list").Output()
	if err != nil {
		t.Fatal(err)
	}
	wanDevs := []string{"eth0", "pppoe-wan", "wan"}
	lanDevs := []string{"br-lan", "br-guest", "lan1", "eth1.20", "wlan0-1"}

	for seed := int64(1); seed <= 120; seed++ {
		seed := seed
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.MkdirAll(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, applet := range strings.Fields(string(list)) {
				_ = os.Symlink(bb, filepath.Join(bin, applet))
			}
			write := func(name, value string) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}
			ip4 := write("routes4", "default via 192.0.2.1 dev eth0\n")
			ip6 := write("routes6", "default via fe80::1 dev pppoe-wan\n")
			global := write("routes6-global", seedV6Routes(rng, wanDevs, lanDevs))
			stub := "#!/bin/sh\ncase \"$*\" in\n  \"-4 route show default\") cat \"$REF_IP4\" ;;\n  \"-6 route show default\") cat \"$REF_IP6\" ;;\n  \"-6 route show scope global\") cat \"$REF_IP6_GLOBAL\" ;;\n  *) exit 64 ;;\nesac\n"
			// BusyBox ships an ip applet: drop its symlink first, or WriteFile would
			// follow it and overwrite the BusyBox binary itself.
			_ = os.Remove(filepath.Join(bin, "ip"))
			if err := os.WriteFile(filepath.Join(bin, "ip"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			// uci/ubus/jsonfilter are absent: the helper skips those branches.
			// BusyBox ash prefers its own ip applet over a PATH stub, so the helper
			// runs under /bin/sh; awk/tr/sed/... still resolve to BusyBox applets.
			cmd := exec.Command("/bin/sh", reference)
			cmd.Env = []string{"PATH=" + bin, "REF_IP4=" + ip4, "REF_IP6=" + ip6, "REF_IP6_GLOBAL=" + global}
			want, err := cmd.Output()
			if err != nil {
				t.Fatalf("shipped helper: %v", err)
			}

			t.Setenv("ROUTE4_FILE", ip4)
			t.Setenv("ROUTE6_FILE", ip6)
			t.Setenv("ROUTE6_GLOBAL_FILE", global)
			t.Setenv("TC_CONF", filepath.Join(dir, "no-trafficchart-conf"))
			t.Setenv("NETWORK_CONF", filepath.Join(dir, "no-network-conf"))
			t.Setenv("UBUS_SOCKET", filepath.Join(dir, "no-ubus.sock"))
			got, err := ipv6LANPrefixPattern()
			if err != nil {
				t.Fatalf("Go: %v", err)
			}
			if got != string(want) {
				routes, _ := os.ReadFile(global)
				t.Errorf("pattern differs\n go : %q\n awk: %q\nroutes:\n%s", got, string(want), routes)
			}
		})
	}
}
