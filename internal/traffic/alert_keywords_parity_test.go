package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Compares the keyword splitting from config.go and legacyAlertMatch with the
// original legacy_alert_match()/glob_ere() running under BusyBox awk.
func TestAlertKeywordsMatchShippedLegacyAlertMatch(t *testing.T) {
	bb := requireBusyBox(t)
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	var funcs []string
	for _, name := range []string{"glob_ere", "legacy_alert_match"} {
		f, err := extractAWKFunction(string(src), name)
		if err != nil {
			t.Fatal(err)
		}
		funcs = append(funcs, f)
	}
	prog := strings.Join(funcs, "\n") + "\n" + `BEGIN { ALERT_KEYWORDS = ENVIRON["KW"]; print legacy_alert_match(ENVIRON["VAL"]) }` + "\n"

	keywords := []string{
		"porn", "porn,casino", "porn casino", "porn;casino", "porn\tcasino", "porn\ncasino", "porn\r\ncasino",
		"PoRn", "po?n", "p*n", "*", "?", "a.b", "a+b", "(x)", "x|y", "\\d", "[ab]", "a{2}", "^a", "a$",
		"caf\u00e9", "caf?", "caf??", "caf\u00c9", "caf?x", "a?b", "a*b", "**", "*a*b*", "a\u00a0b", "a\vb", "a\fb", " , porn", "\u00a0porn", "porn\u00a0", "\vporn",
	}
	values := []string{"porn", "PORN site", "pXrn", "casino", "xcasinox", "a;b", "porn;casino", "a.b", "axb",
		"a+b", "(x)", "x|y", "\\d", "a", "ab", "aa", "caf\u00e9", "cafe", "a\u00a0b", "a\vb", "porn\u00a0", "\vporn", "x", "CAF\u00c9", "caf\nx", "a\nb"}

	for _, kw := range keywords {
		for _, val := range values {
			cmd := exec.Command(bb, "awk", prog)
			cmd.Env = []string{"KW=" + kw, "VAL=" + val}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("awk: %v: %s", err, out)
			}
			want := strings.TrimSpace(string(out)) == "1"
			terms := alertKeywordTerms(kw)
			if got := legacyAlertMatch(val, terms); got != want {
				t.Errorf("keywords %q value %q: Go=%v (terms %q), shipped=%v", kw, val, got, terms, want)
			}
		}
	}
}
