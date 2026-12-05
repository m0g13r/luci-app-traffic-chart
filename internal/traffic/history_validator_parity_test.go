package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryArchiveValidationMatchesShippedBusyBoxAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	var functions strings.Builder
	for _, name := range []string{"hist_map_valid", "rel_strip", "hist_t", "hist_valid"} {
		function, err := extractAWKFunction(string(reference), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(function)
		functions.WriteByte('\n')
	}
	awkPath := filepath.Join(t.TempDir(), "history-validator.awk")
	awkSource := functions.String() + "{ print hist_valid($0) ? 1 : 0 }\n"
	if err := os.WriteFile(awkPath, []byte(awkSource), 0600); err != nil {
		t.Fatal(err)
	}

	base := `{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	row := func(a, d, h, sh string) string {
		return fmt.Sprintf(`{"t":1800000000,"dt":300,"in":1,"out":2,"a":%s,"d":%s,"h":%s,"sh":%s}`, a, d, h, sh)
	}
	cases := []struct {
		name string
		line string
	}{
		{name: "empty maps", line: base},
		{name: "app relation", line: row(`{"app":[1,2,[["host",3,4]]]}`, `{}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "device label and relation", line: row(`{}`, `{"aa:bb":[1,2,"Phone",[["app",3,4]]]}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "empty app relation is invalid", line: row(`{"app":[1,2,[]]}`, `{}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "empty device relation is invalid", line: row(`{}`, `{"aa:bb":[1,2,[]]}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "app row with extra fourth field", line: row(`{"app":[1,2,[["host",3,4]],"unexpected"]}`, `{}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "host row with extra fourth field", line: row(`{}`, `{}`, `{"host":[1,2,[["dev",3,4]],"unexpected"]}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "empty map key", line: row(`{"":`+`[1,2]}`, `{}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "spaces inside map key remain valid", line: row(`{"app name":[1,2]}`, `{}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "DEL control byte", line: row(`{"host`+string([]byte{0x7f})+`":[1,2]}`, `{}`, `{}`, `{"rx":[0,0,0],"tx":[0,0,0]}`)},
		{name: "whitespace outside strings", line: strings.Replace(base, `,"dt":`, `, "dt":`, 1)},
		{name: "reordered top-level fields", line: strings.Replace(base, `{"t":1800000000,"dt":300`, `{"dt":300,"t":1800000000`, 1)},
		{name: "reordered shaper fields", line: strings.Replace(base, `{"rx":[0,0,0],"tx":[0,0,0]}`, `{"tx":[0,0,0],"rx":[0,0,0]}`, 1)},
	}

	var input strings.Builder
	for _, tc := range cases {
		input.WriteString(tc.line)
		input.WriteByte('\n')
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	cmd.Stdin = strings.NewReader(input.String())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("execute shipped hist_valid() under reference AWK: %v\n%s", err, output)
	}
	lines := strings.Fields(string(output))
	if len(lines) != len(cases) {
		t.Fatalf("shipped hist_valid() returned %d decisions for %d rows: %q", len(lines), len(cases), output)
	}
	now := time.Unix(1800000010, 0)
	for i, tc := range cases {
		want := lines[i] == "1"
		got := validHistoryRowShape([]byte(tc.line)) && validHistoryRow([]byte(tc.line), now)
		if got != want {
			t.Errorf("%s: Go accepts=%v, shipped BusyBox-AWK accepts=%v\nrow: %s", tc.name, got, want, tc.line)
		}
	}
}

func TestPersistedHistoryJSONLLineBoundariesMatchShippedBusyBoxAWK(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped trafficchart-agg: %v", err)
	}
	var functions strings.Builder
	for _, name := range []string{"hist_map_valid", "rel_strip", "hist_t", "hist_valid"} {
		function, err := extractAWKFunction(string(reference), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(function)
		functions.WriteByte('\n')
	}
	awkPath := filepath.Join(t.TempDir(), "history-line-boundaries.awk")
	if err := os.WriteFile(awkPath, []byte(functions.String()+"{ print hist_valid($0) ? 1 : 0 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	valid := `{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	// The final CR plus LF models a CRLF archive line. BusyBox getline()
	// removes LF only; Go must not silently normalize the retained CR.
	lines := []string{valid, " " + valid, valid + " ", "", valid + "\r"}
	var input strings.Builder
	for _, line := range lines {
		input.WriteString(line)
		input.WriteByte('\n')
	}
	cmd := referenceAWKCommand(t, "-f", awkPath)
	cmd.Stdin = strings.NewReader(input.String())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("execute shipped hist_valid() under reference AWK: %v\n%s", err, output)
	}
	decisions := strings.Fields(string(output))
	if len(decisions) != len(lines) {
		t.Fatalf("shipped hist_valid() returned %d decisions for %d lines: %q", len(decisions), len(lines), output)
	}

	archive := filepath.Join(t.TempDir(), "history.jsonl")
	if err := os.WriteFile(archive, []byte(input.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := readHistoryJSONLStatus(archive, time.Unix(1800000010, 0))
	if err != nil {
		t.Fatal(err)
	}
	var accepted int
	for _, decision := range decisions {
		if decision == "1" {
			accepted++
		}
	}
	if len(result.rows) != accepted {
		t.Fatalf("Go accepted %d rows, shipped hist_valid() accepted %d; state=%#v", len(result.rows), accepted, result)
	}
	if accepted != 1 || string(result.rows[0]) != valid {
		t.Fatalf("unexpected accepted rows: %#v", result.rows)
	}
	if !result.bad {
		t.Fatal("leading/trailing whitespace, CRLF residue and a blank line must mark the archive damaged like hist_valid()")
	}
}
