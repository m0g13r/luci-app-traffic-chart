package traffic

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestFallbackNamesMatchOriginalBusyBoxAWK reads both fbname() and the
// portname[] initialization from the shipped reference. This prevents the Go
// fallback table from silently becoming a hand-maintained approximation.
func TestFallbackNamesMatchOriginalBusyBoxAWK(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skipf("BusyBox unavailable; original aggregator AWK differential skipped: %v", err)
	}

	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	source := string(reference)
	function, err := extractAWKFunction(source, "fbname")
	if err != nil {
		t.Fatal(err)
	}

	// Reuse the original BEGIN port-name block verbatim, stopping before its
	// unrelated wall-clock initialization.
	start := strings.Index(source, "    pn = split(")
	if start < 0 {
		t.Fatal("original portname[] initialization not found")
	}
	endRel := strings.Index(source[start:], "\n    \"date +%s\"")
	if endRel < 0 {
		t.Fatal("end of original portname[] initialization not found")
	}
	portInit := source[start : start+endRel]

	// Parse all source-defined registrations to form input rows. A few
	// explicit boundary/unregistered cases exercise the 32768 cutoff.
	tableRE := regexp.MustCompile(`(?:tcp|udp)/[0-9]+=[A-Za-z0-9_]+`)
	matches := tableRE.FindAllString(portInit, -1)
	if len(matches) == 0 {
		t.Fatal("could not extract original registered-port table")
	}
	type candidate struct {
		proto string
		port  uint16
	}
	candidates := make([]candidate, 0, len(matches)+10)
	seen := map[string]bool{}
	add := func(proto string, port uint16) {
		key := fmt.Sprintf("%s/%d", proto, port)
		if !seen[key] {
			seen[key] = true
			candidates = append(candidates, candidate{proto: proto, port: port})
		}
	}
	for _, item := range matches {
		left, _, _ := strings.Cut(item, "=")
		proto, ptxt, _ := strings.Cut(left, "/")
		p, parseErr := strconv.ParseUint(ptxt, 10, 16)
		if parseErr != nil {
			t.Fatalf("invalid port in original registration %q: %v", item, parseErr)
		}
		add(proto, uint16(p))
	}
	for _, tc := range []candidate{
		{"tcp", 0}, {"tcp", 1}, {"tcp", 32767}, {"tcp", 32768}, {"tcp", 50000}, {"tcp", 65535},
		{"udp", 32767}, {"udp", 32768}, {"udp", 50000}, {"esp", 0}, {"ah", 0},
	} {
		add(tc.proto, tc.port)
	}

	var input strings.Builder
	for _, tc := range candidates {
		fmt.Fprintf(&input, "%s|%d %s\n", tc.proto, tc.port, tc.proto)
	}
	awkProgram := function + "\nBEGIN {\n" + portInit + `
    for (i = 1; i <= pn; i++) {
        # The reference's split() table is also the input corpus; each emitted
        # line corresponds to the matching proto|port key from stdin below.
    }
    while ((getline line) > 0) {
        split(line, fields, " ")
        print fbname(fields[1], fields[2])
    }
}
`
	awkFile := filepath.Join(t.TempDir(), "fbname-reference.awk")
	if err := os.WriteFile(awkFile, []byte(awkProgram), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(busybox, "awk", "-f", awkFile)
	cmd.Stdin = strings.NewReader(input.String())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run original fbname() with BusyBox awk: %v\n%s\nAWK program:\n%s", err, output, awkProgram)
	}
	rows := bytes.Split(bytes.TrimSpace(output), []byte{'\n'})
	if len(rows) != len(candidates) {
		t.Fatalf("AWK returned %d rows for %d candidates: %q", len(rows), len(candidates), output)
	}
	for i, tc := range candidates {
		legacy := string(rows[i])
		inputValue := fmt.Sprintf("%s|%d", tc.proto, tc.port)
		if got := fbname(inputValue, tc.proto); got != legacy {
			t.Errorf("fbname(%q, %q) = %q; original BusyBox AWK = %q", inputValue, tc.proto, got, legacy)
		}
		if got := fallbackApp(tc.proto, tc.port); got != legacy {
			t.Errorf("fallbackApp(%q, %d) = %q; original BusyBox AWK = %q", tc.proto, tc.port, got, legacy)
		}
	}
}
