//go:build linux

package traffic

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestTCDevRateKbitMatchesBusyBoxAWK(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox is required for the shell differential test")
	}

	const awk = `function kbit(v, n, u) {
    n = v + 0; u = tolower(v); sub(/^[0-9.]+/, "", u)
    if (u ~ /^g/) n *= 1000000
    else if (u ~ /^m/) n *= 1000
    else if (u ~ /^k/) n *= 1
    else n /= 1000
    return n
}
BEGIN {
    if (v !~ /^[0-9]/) { print 0; exit }
    print int(kbit(v))
}`

	cases := []string{
		"100Mbit", "9500kbit", "1Gbit", "800000bit", "25mbps",
		"0.5Mbit", "750bit", "0x1f", "0X1F", "1e3", "1.5e3",
		"1.5e3Mbit", "1e30", "9000000000000000Gbit", "64Kb",
		"nan", "NaN", "inf", "-inf", ".5Mbit", "1.5x",
	}

	for _, token := range cases {
		t.Run(token, func(t *testing.T) {
			cmd := exec.Command(busybox, "awk", "-v", "v="+token, awk)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox awk: %v", err)
			}
			// tc_num() accepts only an unsigned decimal result; awk's negative
			// overflow sentinel and all other spellings become zero.
			want := uint64(0)
			text := strings.TrimSpace(string(out))
			if text != "" {
				if n, parseErr := strconv.ParseUint(text, 10, 64); parseErr == nil {
					want = n
				}
			}

			line := "qdisc cake 1: root dev eth0 bandwidth " + token
			got := uint64(0)
			if match := firstTCConfiguredRateToken(line); match != "" {
				got = rateToKbit(match)
			}
			if got != want {
				t.Fatalf("rate conversion differs: token=%q awk=%q normalized=%d go=%d", token, text, want, got)
			}
		})
	}
}

func TestFirstTCConfiguredRateTokenMatchesBusyBoxAWK(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox is required for the shell differential test")
	}
	const awk = `{ for (i = 1; i < NF; i++) if (($i == "bandwidth" || $i == "rate") && $(i + 1) ~ /^[0-9]/) { print $(i + 1); exit } }`
	cases := []struct {
		name string
		text string
	}{
		{name: "lowercase bandwidth", text: "qdisc cake 1: root bandwidth 50Mbit\n"},
		{name: "lowercase rate", text: "class htb 1:1 root rate 90Mbit\n"},
		{name: "uppercase keyword is not recognized", text: "qdisc cake 1: root Bandwidth 50Mbit Rate 90Mbit\n"},
		{name: "keyword substring is not a field", text: "qdisc cake 1: root xbandwidth 50Mbit xrate 90Mbit\n"},
		{name: "first numeric match in record order", text: "qdisc cake 1: root bandwidth 50Mbit rate 90Mbit\n"},
		{name: "invalid operand is skipped before later valid keyword", text: "qdisc htb 1: root bandwidth invalid rate 90Mbit\n"},
		{name: "first bandwidth on one header wins", text: "qdisc cake 1: root bandwidth 50Mbit bandwidth 90Mbit\n"},
		{name: "first bandwidth across qdisc records wins", text: "qdisc cake 1: root bandwidth 50Mbit\nqdisc cake 2: root bandwidth 90Mbit\n"},
		{name: "tab separates AWK fields", text: "qdisc cake 1: root\tbandwidth\t50Mbit\n"},
		{name: "NBSP does not separate AWK fields", text: "qdisc cake 1: root bandwidth\u00a050Mbit\n"},
		{name: "non-digit operand is skipped", text: "qdisc cake 1: root bandwidth .5Mbit rate 90Mbit\n"},
	}
	// This project targets OpenWrt 24.10's BusyBox v1.36.1 awk, which treats
	// CR/VT/FF as default-FS separators. Debian's BusyBox v1.37.0 keeps those
	// bytes inside a field, so its output is not a valid reference for this
	// target-specific case. Other parity cases remain checked on either version.
	if busyBoxAWKDefaultFSSplitsCRVT(t, busybox) {
		cases = append(cases, struct {
			name string
			text string
		}{name: "CR separates keyword token on OpenWrt BusyBox 1.36.1", text: "qdisc cake 1: root bandwidth\r 50Mbit\n"})
	} else {
		t.Log("skip CR differential fixture: local BusyBox awk is v1.37-style; target OpenWrt 24.10 is v1.36.1-style")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(busybox, "awk", awk)
			cmd.Stdin = strings.NewReader(tc.text)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox awk: %v", err)
			}
			want := strings.TrimSuffix(string(out), "\n")
			if got := firstTCConfiguredRateToken(tc.text); got != want {
				t.Fatalf("firstTCConfiguredRateToken(%q)=%q, BusyBox AWK wants %q", tc.text, got, want)
			}
		})
	}
}

// OpenWrt 24.10 ships BusyBox v1.36.1, whose default-FS awk treats CR as a
// field separator. Keep the target behavior asserted even when CI runs on
// BusyBox v1.37.0, whose awk keeps CR inside the keyword field.
func TestFirstTCConfiguredRateTokenOpenWrtBusyBox1361CRSemantics(t *testing.T) {
	const input = "qdisc cake 1: root bandwidth\r 50Mbit\n"
	if got := firstTCConfiguredRateToken(input); got != "50Mbit" {
		t.Fatalf("firstTCConfiguredRateToken(%q)=%q, OpenWrt BusyBox v1.36.1 semantics want %q", input, got, "50Mbit")
	}
}
