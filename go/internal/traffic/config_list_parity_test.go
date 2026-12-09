package traffic

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// tc_cfg_valid() for the "list" and "groups" kinds walks `for t in $3`, i.e. the
// default shell IFS; tc_cfg() blanks a groups value only for a space-delimited
// "none" token and does so for explicit overrides without validating them.
func TestListAndGroupsConfigMatchShippedTCCfg(t *testing.T) {
	bb := requireBusyBox(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))
	stubs := busyBoxStubDir(t, bb, "sed", "awk")

	values := []string{
		"", "22 53", "22\t53", "22\n53", "22\r 53", "22\u00a053", "22\u008553", " 22 ", "22,53", "x", "0", "007",
		"category-porn", "category-a", "category-a-b", "category-", "category--a", "category-A",
		"category-porn none", "none", "none category-a", "category-a\tnone", "category-a\nnone", "xnone", "bad none",
		"category-a\rcategory-b", "category-a\u00a0category-b", "none\tnone", "  none  ",
	}
	run := func(script string, env ...string) string {
		cmd := exec.Command(bb, "sh", "-c", script)
		cmd.Env = append([]string{"PATH=" + stubs, "TC_COMMON=" + common}, env...)
		out, err := cmd.Output()
		if err != nil {
			if _, ok := err.(*exec.ExitError); !ok {
				t.Fatal(err)
			}
		}
		return string(out)
	}
	for _, kind := range []string{"list", "groups"} {
		for _, v := range values {
			shellValid := run(`. "$TC_COMMON"; if tc_cfg_valid X "$K" "$V"; then printf 1; else printf 0; fi`, "K="+kind, "V="+v) == "1"
			if got := validConfigValue(v, kind); got != shellValid {
				t.Errorf("validConfigValue(%q, %s)=%v, shipped tc_cfg_valid=%v", v, kind, got, shellValid)
			}
		}
	}
	for _, v := range values {
		// explicit environment override: tc_cfg ALERT_GROUPS default groups
		shell := run(`. "$TC_COMMON"; tc_cfg ALERT_GROUPS category-porn groups; printf '%s' "$ALERT_GROUPS"`, "ALERT_GROUPS="+v)
		lookup := func(name string) (string, bool) { return v, name == "ALERT_GROUPS" }
		if got := typedSetting("ALERT_GROUPS", "alert_groups", "category-porn", "groups", lookup, nil); got != shell {
			t.Errorf("typedSetting groups env %q=%q, shipped tc_cfg=%q", strings.ReplaceAll(v, "\n", `\n`), got, shell)
		}
	}
}
