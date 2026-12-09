package traffic

import (
	"testing"
)

func TestCommonConfigValueValidationMatchesShellTypes(t *testing.T) {
	tests := []struct {
		kind  string
		value string
		valid bool
	}{
		{"int", "0", true}, {"int", "08", true}, {"int", "-1", false}, {"int", "1.0", false},
		{"pint", "1", true}, {"pint", "0008", true}, {"pint", "0", false}, {"pint", "00", false},
		{"ratio", "0.25", true}, {"ratio", "0", false}, {"ratio", "1", false}, {"ratio", ".5", false},
		{"num", "0", true}, {"num", "1", true}, {"num", "0.6", true}, {"num", "1.1", false},
		{"list", "", true}, {"list", "53 443 8443", true}, {"list", "53 abc", false},
		{"groups", "category-porn category-games", true}, {"groups", "none", true}, {"groups", "category-", false}, {"groups", "other", false},
		{"l2", "auto", true}, {"l2", "0", true}, {"l2", "99", true}, {"l2", "100", false}, {"l2", "-1", false},
		{"text", "anything is accepted", true},
		{"iface", "br-lan", true}, {"iface", "eth0.10", true}, {"iface", "too-long-interface-name", false}, {"iface", "bad/name", false},
	}
	for _, tt := range tests {
		t.Run(tt.kind+"/"+tt.value, func(t *testing.T) {
			if got := validConfigValue(tt.value, tt.kind); got != tt.valid {
				t.Fatalf("validConfigValue(%q, %q)=%v want %v", tt.value, tt.kind, got, tt.valid)
			}
		})
	}
}

func TestTypedSettingRejectsInvalidUCIAndCanonicalizesValues(t *testing.T) {
	lookup := func(string) (string, bool) { return "", false }
	uci := map[string]string{
		"interval":     "0008",
		"attr_share":   "1",
		"attr_tol":     "1",
		"alert_groups": "category-porn none",
		"attr_ports":   "3128 bad",
	}
	cases := []struct{ env, key, def, kind, want string }{
		{"INTERVAL", "interval", "4", "pint", "8"},
		{"ATTR_SHARE", "attr_share", "0.25", "ratio", "0.25"},
		{"ATTR_TOL", "attr_tol", "0.6", "num", "1"},
		{"ALERT_GROUPS", "alert_groups", "category-porn", "groups", ""},
		{"ATTR_PORTS", "attr_ports", "", "list", ""},
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			if got := typedSetting(tc.env, tc.key, tc.def, tc.kind, lookup, uci); got != tc.want {
				t.Fatalf("typedSetting()=%q want %q", got, tc.want)
			}
		})
	}
}

func TestTypedSettingUsesDefaultsForFractionValuesWithWhitespace(t *testing.T) {
	lookup := func(string) (string, bool) { return "", false }
	uci := map[string]string{
		"attr_tol":   " 0.4 ",
		"attr_share": " 0.5 ",
	}
	if got := typedSetting("ATTR_TOL", "attr_tol", "0.6", "num", lookup, uci); got != "0.6" {
		t.Fatalf("ATTR_TOL with surrounding whitespace=%q, want backend fallback 0.6", got)
	}
	if got := typedSetting("ATTR_SHARE", "attr_share", "0.25", "ratio", lookup, uci); got != "0.25" {
		t.Fatalf("ATTR_SHARE with surrounding whitespace=%q, want backend fallback 0.25", got)
	}
}

func TestTypedSettingEnvironmentWinsAndKeepsInvalidOverride(t *testing.T) {
	lookup := func(name string) (string, bool) {
		if name == "ATTR_SHARE" {
			return "1", true
		}
		return "", false
	}
	uci := map[string]string{"attr_share": "0.3"}
	if got := typedSetting("ATTR_SHARE", "attr_share", "0.25", "ratio", lookup, uci); got != "1" {
		t.Fatalf("explicit environment override=%q want untouched invalid value", got)
	}
}

func TestNormalizeGroupNoneAndIntegerBaseTen(t *testing.T) {
	if got := normalizeConfigValue("category-a none category-b", "groups"); got != "" {
		t.Fatalf("groups with none should disable alert groups, got %q", got)
	}
	if got := normalizeConfigValue("000", "int"); got != "0" {
		t.Fatalf("integer zero normalized to %q", got)
	}
	if got := normalizeConfigValue("0009", "pint"); got != "9" {
		t.Fatalf("integer nine normalized to %q", got)
	}
}
