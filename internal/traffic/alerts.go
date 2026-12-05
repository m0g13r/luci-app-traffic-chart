package traffic

import "strings"

const warningMarker = " ⚠"

func hasWarningMarker(value string) bool {
	return strings.HasSuffix(value, warningMarker)
}

func withWarningMarker(value string) string {
	if value == "" || hasWarningMarker(value) {
		return value
	}
	return value + warningMarker
}

// legacyAlertMatch mirrors ALERT_KEYWORDS from the original AWK aggregator:
// plain terms are case-insensitive substrings; * and ? enable anchored globs.
func legacyAlertMatch(value string, terms []string) bool {
	if value == "" {
		return false
	}
	lower := asciiLower(value)
	for _, raw := range terms {
		// The original does not trim terms: only [ ,\t\r\n]+ separates them
		// and tolower() is byte-wise (ASCII in the C locale).
		term := asciiLower(raw)
		if term == "" {
			continue
		}
		if !strings.ContainsAny(term, "*?") {
			if strings.Contains(lower, term) {
				return true
			}
			continue
		}
		if globMatchBytes(term, lower) {
			return true
		}
	}
	return false
}

// globMatchBytes is glob_ere() + `value ~ ere` of the original: an anchored
// match where '*' is any byte sequence and '?' exactly one byte (newline
// included); everything else is literal.
func globMatchBytes(glob, value string) bool {
	g, v := 0, 0
	star, mark := -1, 0
	for v < len(value) {
		switch {
		case g < len(glob) && glob[g] == '*':
			star, mark = g, v
			g++
		case g < len(glob) && (glob[g] == '?' || glob[g] == value[v]):
			g++
			v++
		case star >= 0:
			mark++
			g, v = star+1, mark
		default:
			return false
		}
	}
	for g < len(glob) && glob[g] == '*' {
		g++
	}
	return g == len(glob)
}
