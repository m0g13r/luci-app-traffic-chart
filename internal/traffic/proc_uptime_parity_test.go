package traffic

import (
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestParseProcUptimeSecondsMatchesShippedBusyBoxAWK(t *testing.T) {
	inputs := []string{
		"123.45 456.78",
		" 7.1 0.2",
		"7.1\t0.2",
		"7.1\u00a00.2",
		"\u00a07.1 0.2",
		"not-a-number 0",
		"0x10 0",
		"1.25e2 0",
		"-2.5 0",
		"",
	}
	for _, input := range inputs {
		t.Run(strconv.Quote(input), func(t *testing.T) {
			cmd := referenceAWKCommand(t, `{ split($0, f, " "); printf "%.17g\n", f[1] + 0 }`)
			cmd.Stdin = strings.NewReader(input + "\n")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("reference awk: %v", err)
			}
			want, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
			if err != nil {
				t.Fatalf("parse reference result %q: %v", out, err)
			}
			got := parseProcUptimeSeconds(input)
			if math.IsNaN(want) {
				if !math.IsNaN(got) {
					t.Fatalf("got %v, want NaN", got)
				}
			} else if got != want {
				t.Fatalf("parseProcUptimeSeconds(%q)=%v, BusyBox awk wants %v", input, got, want)
			}
		})
	}
}

func TestParseProcUptimeCentisecondsUsesBusyBoxAWKFirstField(t *testing.T) {
	inputs := []struct {
		name  string
		input string
		want  int64
		valid bool
	}{
		{name: "ordinary", input: "123.45 456.78", want: 12345, valid: true},
		{name: "leading ASCII whitespace", input: " \t7.1 0.2", want: 710, valid: true},
		{name: "tab separator", input: "7.1\t0.2", want: 710, valid: true},
		{name: "NBSP inside first field", input: "7.1\u00a00.2", valid: false},
		{name: "leading NBSP belongs to first field", input: "\u00a07.1 0.2", valid: false},
		{name: "NEL inside first field", input: "7.1\u00850.2", valid: false},
		{name: "NBSP before ASCII separator", input: "7.1\u00a0 0.2", valid: false},
	}

	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			cmd := referenceAWKCommand(t, `{ split($0, f, " "); printf "%s", f[1] }`)
			cmd.Stdin = strings.NewReader(tc.input + "\n")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("reference BusyBox awk: %v", err)
			}
			awkFirst := string(out)
			gotFirst := awkFirstField(tc.input)
			if gotFirst != awkFirst {
				t.Fatalf("first field=%q, BusyBox awk split(..., \" \") gives %q", gotFirst, awkFirst)
			}

			got, valid := parseProcUptimeCentiseconds(tc.input)
			if valid != tc.valid || (valid && got != tc.want) {
				t.Fatalf("parseProcUptimeCentiseconds(%q)=(%d,%v), want (%d,%v); BusyBox first field=%q", tc.input, got, valid, tc.want, tc.valid, awkFirst)
			}
		})
	}
}
