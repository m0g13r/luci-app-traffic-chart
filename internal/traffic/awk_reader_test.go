package traffic

import (
	"strings"
	"testing"
)

func TestForEachAWKLineHasNoScannerLimitAndPreservesRecordBoundaries(t *testing.T) {
	long := strings.Repeat("x", 70*1024)
	input := long + "\r\n\nlast-without-newline"
	var got []string
	if err := forEachAWKLine(strings.NewReader(input), func(line string) {
		got = append(got, line)
	}); err != nil {
		t.Fatalf("read AWK records: %v", err)
	}
	want := []string{long + "\r", "", "last-without-newline"}
	if len(got) != len(want) {
		t.Fatalf("records=%d want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("record %d mismatch: got length %d, want length %d", i, len(got[i]), len(want[i]))
		}
	}
}
