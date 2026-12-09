package traffic

import (
	"fmt"
	"os"
	"testing"
)

// TestMain also implements the daemon's fixed `persist` helper entry point.
// Persistence integration tests start os.Executable() in a separate process;
// under `go test`, that executable is the test binary rather than trafficchartd.
// Dispatch the same production helper here so those tests exercise the real
// process boundary and RunPersist implementation instead of recursively
// invoking the test suite until the persistence timeout expires.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "persist" {
		if err := RunHelper("persist", os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
