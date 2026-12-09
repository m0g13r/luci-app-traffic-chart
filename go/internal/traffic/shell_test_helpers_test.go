package traffic

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// shippedShellFunction extracts a function body from an original shipped
// BusyBox-shell script for parity tests.
func shippedShellFunction(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "\n"+name+"() {\n")
	if start < 0 {
		t.Fatalf("function %s not found in shipped script", name)
	}
	start++
	end := strings.Index(src[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("function %s has no terminator", name)
	}
	return src[start : start+end+3]
}

// runBusyBoxScript runs a short parity snippet with the same BusyBox ash used
// by the OpenWrt shell implementation.
func runBusyBoxScript(t *testing.T, script string, env []string) string {
	t.Helper()
	bb := requireBusyBox(t)
	cmd := exec.Command(bb, "ash", "-c", script)
	cmd.Env = append([]string{"PATH=" + filepath.Dir(bb) + ":/usr/bin:/bin"}, env...)
	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("busybox: %v", err)
		}
	}
	return string(out)
}
