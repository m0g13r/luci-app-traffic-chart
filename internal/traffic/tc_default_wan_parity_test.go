package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDefaultWANMatchesShippedTCDetectWANDev runs the real tc_detect_wan_dev()
// from trafficchart-common under BusyBox sh/awk (ip stubbed with fixture text,
// no wan_dev, no ubus) and compares the chosen device with Go's defaultWAN().
//
// The original takes only the first "dev <name>" pair printed by awk for each
// address family; when that single name is empty, has a forbidden character
// or does not exist, the whole family is skipped (later routes are not tried).
func TestDefaultWANMatchesShippedTCDetectWANDev(t *testing.T) {
	bb := requireBusyBox(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))

	cases := []struct {
		name   string
		v4, v6 string
	}{
		{"first existing", "default via 192.0.2.1 dev eth0 metric 10\n", ""},
		{"missing first device skips family", "default via 192.0.2.1 dev ghost0 metric 1\ndefault via 192.0.2.2 dev eth0 metric 2\n", ""},
		{"missing first device falls to v6", "default via 192.0.2.1 dev ghost0 metric 1\ndefault via 192.0.2.2 dev eth0 metric 2\n", "default via fe80::1 dev eth1 metric 1024\n"},
		{"forbidden character skips family", "default dev bad*x\ndefault dev eth0\n", "default dev eth1\n"},
		{"v4 empty uses v6", "", "default via fe80::1 dev eth1 metric 1024\n"},
		{"trailing dev without value continues next record", "default dev\ndefault via 192.0.2.2 dev eth0\n", ""},
		{"dev as last field only", "default via 192.0.2.1 dev", "default dev eth1\n"},
		{"NBSP is not a separator", "default\u00a0dev eth0\n", "default dev eth1\n"},
		{"NEL is not a separator", "default dev\u0085eth0\n", "default dev eth1\n"},
		{"tab separated", "default\tvia\t192.0.2.1\tdev\teth0\n", ""},
		{"first dev wins over later dev token", "default nexthop dev eth0 weight 1 nexthop dev eth1 weight 1\n", ""},
		{"pppoe name", "default dev pppoe-wan\n", ""},
		{"nothing", "", ""},
		{"dev token as value", "default via dev dev eth0\n", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			sysnet := filepath.Join(root, "sys")
			for _, dev := range []string{"eth0", "eth1", "pppoe-wan"} {
				if err := os.MkdirAll(filepath.Join(sysnet, dev), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			r4 := writeFixtureFile(t, root, "r4", tc.v4)
			r6 := writeFixtureFile(t, root, "r6", tc.v6)

			stubs := filepath.Join(root, "bin")
			if err := os.MkdirAll(stubs, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, applet := range []string{"awk", "head", "cat", "sed", "grep"} {
				if err := os.Symlink(bb, filepath.Join(stubs, applet)); err != nil {
					t.Fatal(err)
				}
			}
			script := `. "${TC_COMMON}"
uci() { :; }
ip() { case "$1" in -4) cat "$R4" ;; -6) cat "$R6" ;; esac; }
tc_detect_wan_dev
`
			cmd := exec.Command(bb, "sh", "-c", script)
			cmd.Env = []string{
				"PATH=" + stubs,
				"TC_COMMON=" + common,
				"TC_SYSNET=" + sysnet,
				"R4=" + r4,
				"R6=" + r6,
			}
			out, err := cmd.Output()
			if err != nil {
				if _, ok := err.(*exec.ExitError); !ok {
					t.Fatalf("run shipped tc_detect_wan_dev: %v", err)
				}
				// exit status 1 means "no device"; stdout is empty
			}
			want := strings.TrimSpace(string(out))

			t.Setenv("ROUTE4_FILE", r4)
			t.Setenv("ROUTE6_FILE", r6)
			c := &TCCollector{SysNet: sysnet}
			if got := c.defaultWAN(); got != want {
				t.Fatalf("defaultWAN()=%q, shipped tc_detect_wan_dev=%q", got, want)
			}
		})
	}
}

// TestDetectedWANDevicePassesConfiguredWANDevAsOneShellWord verifies the
// tc_detect_wan_dev() fallback contract. Unlike tc_resolve's `for w in $cfg`,
// tc_detect_wan_dev passes the complete UCI value as one quoted argument to
// tc_ppe_port_for_iface() and tc_dev_of(). Leading/trailing whitespace or a
// multi-token value must therefore be rejected and must not be trimmed/split.
func TestDetectedWANDevicePassesConfiguredWANDevAsOneShellWord(t *testing.T) {
	bb := requireBusyBox(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))

	for _, tc := range []struct {
		name, cfg, want string
	}{
		{name: "valid single token", cfg: "eth0", want: "eth0"},
		{name: "leading and trailing spaces are not trimmed", cfg: " eth0 ", want: "eth1"},
		{name: "multiple tokens are not split", cfg: "eth0 eth1", want: "eth1"},
		{name: "tab-containing value is not split", cfg: "eth0\teth1", want: "eth1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			sysnet := filepath.Join(root, "sys/class/net")
			for _, dev := range []string{"eth0", "eth1"} {
				if err := os.MkdirAll(filepath.Join(sysnet, dev), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			r4 := writeFixtureFile(t, root, "routes4", "default via 192.0.2.1 dev eth1 metric 10\n")
			r6 := writeFixtureFile(t, root, "routes6", "")
			uciFile := writeFixtureFile(t, root, "trafficchart", "config trafficchart 'global'\noption wan_dev '"+tc.cfg+"'\n")

			stubs := filepath.Join(root, "bin")
			if err := os.MkdirAll(stubs, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, applet := range []string{"awk", "head", "cat", "sed", "grep"} {
				if err := os.Symlink(bb, filepath.Join(stubs, applet)); err != nil {
					t.Fatal(err)
				}
			}
			script := `. "${TC_COMMON}"
uci() { printf '%s' "$WAN_CFG"; }
ip() { case "$1" in -4) cat "$R4" ;; -6) cat "$R6" ;; esac; }
tc_detect_wan_dev
`
			cmd := exec.Command(bb, "sh", "-c", script)
			cmd.Env = []string{
				"PATH=" + stubs,
				"TC_COMMON=" + common,
				"TC_SYSNET=" + sysnet,
				"WAN_CFG=" + tc.cfg,
				"R4=" + r4,
				"R6=" + r6,
			}
			out, err := cmd.Output()
			if err != nil {
				if _, ok := err.(*exec.ExitError); !ok {
					t.Fatalf("run shipped tc_detect_wan_dev: %v", err)
				}
			}
			want := strings.TrimSpace(string(out))
			if want != tc.want {
				t.Fatalf("test fixture error: shipped tc_detect_wan_dev()=%q, expected fixture result %q", want, tc.want)
			}

			t.Setenv("ROUTE4_FILE", r4)
			t.Setenv("ROUTE6_FILE", r6)
			t.Setenv("UBUS_SOCKET", filepath.Join(root, "missing-ubus.sock"))
			c := &TCCollector{SysNet: sysnet, UCIFile: uciFile}
			if got := c.detectedWANDevice(); got != want {
				t.Fatalf("detectedWANDevice()=%q, shipped tc_detect_wan_dev()=%q for wan_dev=%q", got, want, tc.cfg)
			}
		})
	}
}
