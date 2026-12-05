//go:build linux

package traffic

import (
	"strings"
	"testing"
)

func TestNSSQoSNativeApplyValidatesArgumentsBeforeNetlink(t *testing.T) {
	if err := RunNSSQoSNativeApply(nil); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("empty args error = %v, want usage error", err)
	}
	if err := RunNSSQoSNativeApply([]string{"eth0", "eth0"}); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("short args error = %v, want usage error", err)
	}
	if err := RunNSSQoSNativeApply([]string{"eth0", "eth0", "yes"}); err == nil || !strings.Contains(err.Error(), "replace-existing") {
		t.Fatalf("invalid replace flag error = %v, want parse error", err)
	}
}
