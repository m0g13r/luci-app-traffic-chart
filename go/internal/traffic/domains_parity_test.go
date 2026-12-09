package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The golden files in testdata/ freeze the established domain-list output.
// They exercise the Go implementation only; no old shell backend is carried
// in the project. The converter must reproduce the fixtures byte for byte.
// The fixtures cover ties between
// lists of equal length, several category memberships per domain, attributes
// after the rule, mixed-case names, collection lists, invalid host names and
// regexp rules.
func TestCompileDomainListMatchesShellPipelineGolden(t *testing.T) {
	ymls, err := filepath.Glob(filepath.Join("testdata", "domains_parity_*.yml"))
	if err != nil || len(ymls) == 0 {
		t.Fatalf("no parity fixtures found: %v", err)
	}
	for _, yml := range ymls {
		base := strings.TrimSuffix(yml, ".yml")
		t.Run(filepath.Base(base), func(t *testing.T) {
			in, err := os.Open(yml)
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			rows, groups, err := compileDomainList(in)
			if err != nil {
				t.Fatal(err)
			}
			wantRows, err := os.ReadFile(base + ".tsv")
			if err != nil {
				t.Fatal(err)
			}
			wantGroups, err := os.ReadFile(base + ".groups")
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(rows, "\n") + "\n"; got != string(wantRows) {
				gl, wl := strings.Split(got, "\n"), strings.Split(string(wantRows), "\n")
				for i := 0; i < len(gl) && i < len(wl); i++ {
					if gl[i] != wl[i] {
						t.Fatalf("row %d differs from the shell output:\n got:  %q\n want: %q", i+1, gl[i], wl[i])
					}
				}
				t.Fatalf("row count differs: got %d want %d", len(gl)-1, len(wl)-1)
			}
			if got := strings.Join(groups, "\n") + "\n"; got != string(wantGroups) {
				t.Fatalf("groups differ:\n got:  %q\n want: %q", got, wantGroups)
			}
		})
	}
}

func TestCompileDomainListTieBreaksAlphabeticallyNotByFileOrder(t *testing.T) {
	for _, order := range [][]string{{"zeta", "alpha"}, {"alpha", "zeta"}} {
		var b strings.Builder
		b.WriteString("lists:\n")
		for _, n := range order {
			b.WriteString("  - name: " + n + "\n    length: 5\n    rules:\n      - \"domain:shared.example.com\"\n")
		}
		b.WriteString("  - name: category-x\n    length: 1\n    rules:\n      - \"domain:other.example.org\"\n")
		rows, _, err := compileDomainList(strings.NewReader(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(rows, "\n"), "shared.example.com\tAlpha\t") {
			t.Fatalf("order %v: equal-length tie must pick the alphabetically first list: %v", order, rows)
		}
	}
}

// normalizeDomainRegexp intentionally mirrors the historical re.awk loop,
// including its even-backslash behavior before shorthand classes. The original
// parser does not consume an unrecognized escaped byte, so the second slash in
// \\d is processed again and the d becomes [0-9].
func TestNormalizeDomainRegexpMatchesLegacyAWKEscaping(t *testing.T) {
	cases := map[string]string{
		`^a\\d$`:         `^a\[0-9]$`,
		`^b\d$`:          `^b[0-9]$`,
		`^c\\\d$`:        `^c\\[0-9]$`,
		`^e\\\\d$`:       `^e\\\[0-9]$`,
		`^q\\\\\d$`:      `^q\\\\[0-9]$`,
		`^x\w+\.com$`:    `^x[A-Za-z0-9_]+\.com$`,
		`^literal\.com$`: `^literal\.com$`,
	}
	for in, want := range cases {
		if got := normalizeDomainRegexp(in); got != want {
			t.Errorf("normalizeDomainRegexp(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCompileDomainListPreservesLegacyEvenBackslashRegexBehavior(t *testing.T) {
	input := `lists:
  - name: category-regex
    rules:
      - "regexp:^a\\\\d+$"
`
	rows, groups, err := compileDomainList(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(rows, "\n"), `r:^a\[0-9]+$		category-regex`; got != want {
		t.Fatalf("compiled regex rows = %q, want %q", got, want)
	}
	if len(groups) != 1 || groups[0] != "category-regex" {
		t.Fatalf("groups = %v, want [category-regex]", groups)
	}
}
