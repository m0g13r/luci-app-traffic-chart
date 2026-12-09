package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestIPv6LANPrefixPatternMatchesShellWithInactiveStaticWANConfig(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("POSIX shell is unavailable")
	}
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference := filepath.Join(root, "traffic-chart_original", "trafficchart-v6prefixes")
	if _, err := os.Stat(reference); err != nil {
		t.Fatalf("read original v6-prefix helper: %v", err)
	}

	dir := t.TempDir()
	write := func(name, value string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}

	routes4 := "default dev eth0\n"
	routes6 := "default dev pppoe0\n"
	globalRoutes := strings.Join([]string{
		"2001:db8:9::/64 dev eth9 proto static",        // stale physical device for configured wan_custom
		"2001:db8:10::/64 dev eth10 proto static",      // stale physical device for configured wan_backup
		"2001:db8:11::/64 dev eth8 proto static",       // stale device for automatic wan
		"2001:db8:12::/64 dev pppoe-wan proto static",  // stale PPPoE L3 device for automatic wan
		"2001:db8:13::/64 dev pppoe-wan6 proto static", // stale PPPoE L3 device for automatic wan6
		"2001:db8:20::/64 dev br-lan proto ra",         // ordinary LAN route
		"2001:db8:30::/64 dev wan_custom proto static", // explicit wan_dev token is excluded
		"2001:db8:40::/64 dev eth0 proto static",       // IPv4 default-route device is excluded
		"2001:db8:41::/64 dev pppoe0 proto static",     // IPv6 default-route device is excluded
	}, "\n") + "\n"
	wanConfig := "config trafficchart 'global'\n option wan_dev 'wan_custom wan_backup'\n"
	networkConfig := `config interface 'wan_custom'
 option proto 'pppoe'
 option device 'eth9'
config interface 'wan_backup'
 option proto 'dhcp'
 option device 'eth10'
config interface 'wan'
 option proto 'pppoe'
 option device 'eth8'
config interface 'wan6'
 option proto 'pppoe'
 option device 'eth11'
`

	ip4File := write("routes4", routes4, 0600)
	ip6File := write("routes6", routes6, 0600)
	globalFile := write("routes6-global", globalRoutes, 0600)
	trafficFile := write("trafficchart", wanConfig, 0600)
	networkFile := write("network", networkConfig, 0600)

	// Supply deterministic command stubs to the original shell helper. The
	// ubus/jsonfilter stubs deliberately report no runtime status, matching an
	// inactive logical interface; static network UCI must not be substituted.
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	write("bin/ip", `#!/bin/sh
case "$*" in
  "-4 route show default") cat "$REF_IP4" ;;
  "-6 route show default") cat "$REF_IP6" ;;
  "-6 route show scope global") cat "$REF_IP6_GLOBAL" ;;
  *) exit 64 ;;
esac
`, 0700)
	write("bin/uci", `#!/bin/sh
[ "$*" = "-q get trafficchart.global.wan_dev" ] || exit 64
printf '%s\n' "$REF_WAN_DEV"
`, 0700)
	write("bin/ubus", "#!/bin/sh\nexit 1\n", 0700)
	write("bin/jsonfilter", "#!/bin/sh\ncat >/dev/null\nexit 0\n", 0700)

	oldPath := os.Getenv("PATH")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+oldPath)
	t.Setenv("REF_IP4", ip4File)
	t.Setenv("REF_IP6", ip6File)
	t.Setenv("REF_IP6_GLOBAL", globalFile)
	t.Setenv("REF_WAN_DEV", "wan_custom wan_backup")
	t.Setenv("ROUTE4_FILE", ip4File)
	t.Setenv("ROUTE6_FILE", ip6File)
	t.Setenv("ROUTE6_GLOBAL_FILE", globalFile)
	t.Setenv("TC_CONF", trafficFile)
	t.Setenv("NETWORK_CONF", networkFile)
	t.Setenv("UBUS_SOCKET", filepath.Join(dir, "missing-ubus.sock"))

	cmd := exec.Command("/bin/sh", reference)
	cmd.Env = os.Environ()
	shellOutput, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original trafficchart-v6prefixes: %v\n%s", err, shellOutput)
	}

	goOutput, err := ipv6LANPrefixPattern()
	if err != nil {
		t.Fatalf("run Go v6-prefix implementation: %v", err)
	}
	if string(shellOutput) != goOutput {
		t.Fatalf("v6-prefix mismatch with original shell helper:\nshell: %q\nGo:    %q", string(shellOutput), goOutput)
	}
}

// TestIPv6LANPrefixPatternWANDevSplittingMatchesShellWordSplitting feeds the
// same raw wan_dev value to the original helper (`for w in $(uci ...)`, i.e.
// default-IFS word splitting: only space, tab and newline) and to the Go port.
// Tokens containing CR/VT/FF/NBSP/NEL are one (invalid) token for the shell.
func TestIPv6LANPrefixPatternWANDevSplittingMatchesShellWordSplitting(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("POSIX shell is unavailable")
	}
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference := filepath.Join(root, "traffic-chart_original", "trafficchart-v6prefixes")
	values := map[string]string{
		"space":     "wan_custom wan_backup",
		"tab":       "wan_custom\twan_backup",
		"multi":     "  wan_custom \t wan_backup  ",
		"cr":        "wan_custom\rwan_backup",
		"vtab":      "wan_custom\vwan_backup",
		"formfeed":  "wan_custom\fwan_backup",
		"nbsp":      "wan_custom\u00a0wan_backup",
		"nel":       "wan_custom\u0085wan_backup",
		"trail-cr":  "wan_custom wan_backup\r",
		"only-junk": "\r\v\f",
		"long":      "wan_custom" + strings.Repeat("x", 72),
	}
	for name, value := range values {
		value := value
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(n, v string, mode os.FileMode) string {
				p := filepath.Join(dir, n)
				if err := os.WriteFile(p, []byte(v), mode); err != nil {
					t.Fatal(err)
				}
				return p
			}
			ip4 := write("routes4", "default dev eth0\n", 0600)
			ip6 := write("routes6", "default dev pppoe0\n", 0600)
			global := write("routes6-global", strings.Join([]string{
				"2001:db8:20::/64 dev br-lan proto ra",
				"2001:db8:30::/64 dev wan_custom proto static",
				"2001:db8:31::/64 dev wan_backup proto static",
				"2001:db8:32::/64 dev " + value + " proto static",
			}, "\n")+"\n", 0600)
			conf := write("trafficchart", "config trafficchart 'global'\n option wan_dev '"+value+"'\n", 0600)
			bin := filepath.Join(dir, "bin")
			if err := os.MkdirAll(bin, 0700); err != nil {
				t.Fatal(err)
			}
			write("bin/ip", `#!/bin/sh
case "$*" in
  "-4 route show default") cat "$REF_IP4" ;;
  "-6 route show default") cat "$REF_IP6" ;;
  "-6 route show scope global") cat "$REF_IP6_GLOBAL" ;;
  *) exit 64 ;;
esac
`, 0700)
			write("bin/uci", `#!/bin/sh
[ "$*" = "-q get trafficchart.global.wan_dev" ] || exit 64
printf '%s\n' "$REF_WAN_DEV"
`, 0700)
			write("bin/ubus", "#!/bin/sh\nexit 1\n", 0700)
			write("bin/jsonfilter", "#!/bin/sh\ncat >/dev/null\nexit 0\n", 0700)
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("REF_IP4", ip4)
			t.Setenv("REF_IP6", ip6)
			t.Setenv("REF_IP6_GLOBAL", global)
			t.Setenv("REF_WAN_DEV", value)
			t.Setenv("ROUTE4_FILE", ip4)
			t.Setenv("ROUTE6_FILE", ip6)
			t.Setenv("ROUTE6_GLOBAL_FILE", global)
			t.Setenv("TC_CONF", conf)
			t.Setenv("NETWORK_CONF", write("network", "", 0600))
			t.Setenv("UBUS_SOCKET", filepath.Join(dir, "missing-ubus.sock"))
			cmd := exec.Command("/bin/sh", reference)
			cmd.Env = os.Environ()
			shellOutput, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run original trafficchart-v6prefixes: %v\n%s", err, shellOutput)
			}
			goOutput, err := ipv6LANPrefixPattern()
			if err != nil {
				t.Fatalf("Go v6-prefix implementation: %v", err)
			}
			if string(shellOutput) != goOutput {
				t.Fatalf("wan_dev %q:\nshell: %q\nGo:    %q", value, shellOutput, goOutput)
			}
		})
	}
}
