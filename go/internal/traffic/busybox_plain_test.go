package traffic

import (
	"os/exec"
	"strings"
	"testing"
)

// requireStubFriendlyBusyBox returns a BusyBox binary whose shell resolves
// stubbed tc/ip/uci helpers through PATH. Some distribution builds (e.g.
// Debian/Ubuntu busybox-static) compile the tc and ip applets in and run
// applets before searching PATH (FEATURE_SH_STANDALONE), so a PATH-based stub
// is silently ignored and the "shell reference" would read the host's real
// network state. OpenWrt does not ship these applets. Tests that rely on such
// stubs call this helper and skip with an explanatory message instead of
// failing with a misleading mismatch.
func requireStubFriendlyBusyBox(t *testing.T) string {
	t.Helper()
	bb := requireBusyBox(t)
	out, err := exec.Command(bb, "--list").Output()
	if err != nil {
		return bb
	}
	for _, applet := range strings.Fields(string(out)) {
		if applet == "tc" || applet == "ip" {
			t.Skipf("%s has the %q applet compiled in; its shell would bypass PATH stubs. Use an OpenWrt-like BusyBox build (no tc/ip applets).", bb, applet)
		}
	}
	return bb
}
