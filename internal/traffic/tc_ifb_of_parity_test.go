package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runShippedCommon sources the real trafficchart-common under BusyBox sh/awk
// and runs script (sh syntax). Extra env entries are KEY=VALUE.
func runShippedCommon(t *testing.T, sysnet, script string, env ...string) string {
	t.Helper()
	bb := requireBusyBox(t)
	stubs := t.TempDir()
	for _, a := range []string{"awk", "cat", "sed", "grep", "head", "cut", "sort"} {
		if err := os.Symlink(bb, filepath.Join(stubs, a)); err != nil {
			t.Fatal(err)
		}
	}
	common, err := filepath.Abs(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bb, "sh", "-c", `. "$TC_COMMON"`+"\n"+script)
	cmd.Env = append([]string{"PATH=" + stubs, "TC_COMMON=" + common, "TC_SYSNET=" + sysnet}, env...)
	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("run shipped script: %v", err)
		}
	}
	return strings.TrimSpace(string(out))
}

// TestFindRedirectMatchesShippedTCIfbOf compares findRedirect() with the real
// tc_ifb_of() for assorted `tc filter show ... ingress` texts. ifbA/ifbB carry
// a rate, ifbZ exists without one, "ghost" does not exist.
func TestFindRedirectMatchesShippedTCIfbOf(t *testing.T) {
	sysnet := t.TempDir()
	for _, d := range []string{"ifbA", "ifbB", "ifbZ", "eth1", "wan0"} {
		if err := os.MkdirAll(filepath.Join(sysnet, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	qdisc := writeFixtureFile(t, dir, "q", "qdisc cake 1: dev ifbA root bandwidth 100Mbit\nqdisc cake 2: dev ifbB root bandwidth 50Mbit\nqdisc fq_codel 3: dev ifbZ root\nqdisc cake 4: dev eth1 root bandwidth 10Mbit\n")
	classes := writeFixtureFile(t, dir, "c", "")
	cases := map[string]string{
		"single":            "filter protocol all pref 10 u32 chain 0\n  action order 1: mirred (Egress Redirect to device ifbA) stolen\n",
		"first has no rate": "action order 1: mirred (Egress Redirect to device ifbZ)\naction order 2: mirred (Egress Redirect to device ifbB)\n",
		"mirror then redir": "mirred (Egress Mirror to device ifbZ)\nmirred (Egress Redirect to device ifbA)\n",
		"ghost first":       "mirred (Egress Redirect to device ghost)\nmirred (Egress Redirect to device ifbB)\n",
		"duplicate":         "device ifbA\ndevice ifbA\n",
		"upper case token":  "Device ifbA\n",
		"bare device word":  "mirred to device ifbA)\n",
		"trailing junk":     "device ifbA,extra\n",
		"none":              "filter protocol all pref 1 matchall\n",
		"empty":             "",
	}
	for name, filter := range cases {
		t.Run(name, func(t *testing.T) {
			// normalized fixture shape read by readTCFilterSnapshot
			var norm strings.Builder
			for _, line := range strings.Split(filter, "\n") {
				if strings.TrimSpace(line) != "" {
					norm.WriteString("filter dev wan0 ingress " + strings.TrimSpace(line) + "\n")
				}
			}
			ff := writeFixtureFile(t, t.TempDir(), "f", norm.String())
			want := runShippedCommon(t, sysnet, `tc() {
  case "$1 $2" in
    "filter show") cat "$FF" ;;
    "qdisc show") awk -v d="$4" '$0 ~ ("dev " d " ") {print}' "$QF" ;;
    *) : ;;
  esac
}
tc_ifb_of wan0`, "FF="+ff, "QF="+qdisc)
			t.Setenv("TC_FILTER_FILE", ff)
			t.Setenv("TC_QDISC_FILE", qdisc)
			t.Setenv("TC_CLASS_FILE", classes)
			c := &TCCollector{SysNet: sysnet}
			if got := c.findRedirect("wan0"); got != want {
				t.Fatalf("findRedirect=%q, shipped tc_ifb_of=%q", got, want)
			}
		})
	}
}

// TestFindFallbackIFBMatchesShippedTCFindIfb compares findFallbackIFB() (single
// WAN) with tc_find_ifb(): conventional names first, then "the only ifb*".
func TestFindFallbackIFBMatchesShippedTCFindIfb(t *testing.T) {
	cases := []struct {
		name string
		wan  string
		devs []string
	}{
		{"sqm name", "eth0.2", []string{"eth0.2", "ifb4eth0.2"}},
		{"qosmate name", "eth0", []string{"eth0", "ifb-eth0"}},
		{"truncated sqm name", "pppoe-wan-long0", []string{"pppoe-wan-long0", "ifb4pppoe-wan-l"}},
		{"sqm wins over only", "eth0", []string{"eth0", "ifb4eth0", "ifb0"}},
		{"only ifb", "eth0", []string{"eth0", "ifb0"}},
		{"two ifbs", "eth0", []string{"eth0", "ifb0", "ifb1"}},
		{"no ifb", "eth0", []string{"eth0"}},
		{"nssifb counts", "eth0", []string{"eth0", "nssifb"}},
		{"ifb prefix only", "eth0", []string{"eth0", "ifbx"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sysnet := t.TempDir()
			for _, d := range tc.devs {
				if err := os.MkdirAll(filepath.Join(sysnet, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			want := runShippedCommon(t, sysnet, `tc_find_ifb "$WAN"`, "WAN="+tc.wan)
			c := &TCCollector{SysNet: sysnet}
			if got := c.findFallbackIFB(tc.wan, 1); got != want {
				t.Fatalf("findFallbackIFB=%q, shipped tc_find_ifb=%q", got, want)
			}
		})
	}
}
