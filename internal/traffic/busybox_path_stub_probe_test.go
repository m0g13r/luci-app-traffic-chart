package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// requireBusyBoxHonoringPathStubs returns the BusyBox binary like
// requireBusyBox, but skips with an explicit reason when its ash runs applets
// before PATH lookups (CONFIG_FEATURE_PREFER_APPLETS / SH_STANDALONE, as in
// Debian/Ubuntu busybox-static).
//
// Several differential tests replace tc, ip, devlink or grep with PATH stubs
// to drive the shipped OpenWrt scripts. On OpenWrt those are separate programs
// and a PATH stub is what the script executes. With an applet-preferring
// BusyBox the built-in applet runs instead of the stub, the shell side yields
// empty values ("- - - ...") and the comparison fails for a reason that has
// nothing to do with the port. Build a suitable binary with
// scripts/build-test-busybox.sh and put it first in PATH.
func requireBusyBoxHonoringPathStubs(t *testing.T) string {
	t.Helper()
	bb := requireBusyBox(t)
	dir := t.TempDir()
	stub := filepath.Join(dir, "tc")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\necho path-stub\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bb, "ash", "-c", "tc")
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "path-stub") {
		t.Skipf("%s runs applets before PATH stubs (applet preference); build one with scripts/build-test-busybox.sh and put it first in PATH", bb)
	}
	return bb
}
