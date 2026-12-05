package traffic

import "testing"

func TestAdjustRoundedCounterDefersAWKJSONRounding(t *testing.T) {
	var value uint64
	var remainder float64
	for i, want := range []uint64{0, 1, 1, 2} {
		adjustRoundedCounter(&value, &remainder, 0.4)
		if value != want {
			t.Fatalf("after fractional delta %d: visible=%d want=%d remainder=%v", i+1, value, want, remainder)
		}
	}
}

func TestAdjustRoundedCounterUsesPrintfHalfToEven(t *testing.T) {
	var value uint64
	var remainder float64
	adjustRoundedCounter(&value, &remainder, 0.5)
	if value != 0 || remainder != 0.5 {
		t.Fatalf("0.5 rounded to %d with remainder %v; AWK printf(%%.0f) rounds tie to even 0", value, remainder)
	}
	adjustRoundedCounter(&value, &remainder, 1)
	if value != 2 || remainder != -0.5 {
		t.Fatalf("1.5 rounded to %d with remainder %v; AWK printf(%%.0f) rounds tie to even 2", value, remainder)
	}
}
