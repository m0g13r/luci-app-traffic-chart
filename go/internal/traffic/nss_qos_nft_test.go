package traffic

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNSSQoSDNSRedirectExcludeSplittingMatchesShippedShellLoop(t *testing.T) {
	// The original nss-trafficchart.qos does `for x in $(uci ...)`, so only
	// default shell IFS bytes (space, tab, newline) split entries. NBSP and CR
	// stay in a token and must make that whole token fail the interface case.
	raw := "wg0\u00a0lan0 bad/name\rbad2 good0\tgood1\nwg0"
	sh := exec.Command("busybox", "sh", "-c", `
		for x in $(cat); do
			case "$x" in
				''|*[!A-Za-z0-9._-]*) printf 'bad:%s\n' "$x" ;;
				*) printf 'ok:%s\n' "$x" ;;
			esac
		done
	`)
	sh.Dir = t.TempDir() // Keep pathname expansion deterministic and empty.
	sh.Stdin = strings.NewReader(raw)
	output, err := sh.Output()
	if err != nil {
		t.Skipf("BusyBox sh unavailable: %v", err)
	}
	var shellValid, shellInvalid []string
	for _, line := range strings.Split(strings.TrimSuffix(string(output), "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "ok:"):
			shellValid = append(shellValid, strings.TrimPrefix(line, "ok:"))
		case strings.HasPrefix(line, "bad:"):
			shellInvalid = append(shellInvalid, strings.TrimPrefix(line, "bad:"))
		default:
			t.Fatalf("unexpected BusyBox shell record %q", line)
		}
	}

	cfg, warnings, err := nssQoSConfigFromOptions("eth0", "eth0", "", map[string]string{
		"dns_redirect_exclude": raw,
	}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := cfg.DNSRedirectExcl, appendUniqueStrings(nil, shellValid...); !equalStringSlices(got, want) {
		t.Fatalf("DNS exclusions=%q want shell IFS result %q", got, want)
	}
	var gotInvalid []string
	for _, warning := range warnings {
		const prefix, suffix = "ignoring invalid dns_redirect_exclude entry ", ""
		if !strings.HasPrefix(warning, prefix) || !strings.HasSuffix(warning, suffix) {
			t.Fatalf("unexpected warning %q", warning)
		}
		quoted := strings.TrimPrefix(warning, prefix)
		value, err := strconv.Unquote(quoted)
		if err != nil {
			t.Fatalf("unquote invalid exclusion warning %q: %v", warning, err)
		}
		gotInvalid = append(gotInvalid, value)
	}
	if !equalStringSlices(gotInvalid, shellInvalid) {
		t.Fatalf("invalid exclusions=%q want shell result %q", gotInvalid, shellInvalid)
	}
}

func TestNSSQoSDNSRedirectExcludePathnameExpansionMatchesBusyBoxAsh(t *testing.T) {
	busybox := requireBusyBox(t)
	dir := t.TempDir()
	for _, name := range []string{"wg0", "wg1", "wg-0", "wg_hidden", "wg x", ".wg-hidden", "awg0", "bwg1", ".zwg-hidden"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatalf("create glob fixture %q: %v", name, err)
		}
	}

	// The source shell uses an unquoted command substitution. Word splitting is
	// followed by pathname expansion before the case pattern runs. wg* expands
	// in sorted order without hidden names; .wg* explicitly opts into dotfiles;
	// POSIX [!...] and [^...] negation are both recognized; an unmatched
	// pattern remains a literal word. A negated bracket expression does not
	// implicitly opt into hidden names.
	const raw = "wg* .wg* [!a]wg* [^a]wg* no-match* bad["
	const shell = "for x in $(cat); do\n" +
		"case \"$x\" in ''|*[!A-Za-z0-9._-]*) printf 'invalid:%s\\n' \"$x\" ;; *) printf 'valid:%s\\n' \"$x\" ;; esac\n" +
		"done\n"
	cmd := exec.Command(busybox, "sh", "-c", shell)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(raw)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("run BusyBox ash pathname expansion: %v", err)
	}
	var shellValid, shellInvalid []string
	for _, line := range strings.Split(strings.TrimSuffix(string(output), "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "valid:"):
			shellValid = append(shellValid, strings.TrimPrefix(line, "valid:"))
		case strings.HasPrefix(line, "invalid:"):
			shellInvalid = append(shellInvalid, strings.TrimPrefix(line, "invalid:"))
		default:
			t.Fatalf("unexpected BusyBox ash record %q", line)
		}
	}

	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	cfg, warnings, err := nssQoSConfigFromOptions("eth0", "eth0", "", map[string]string{
		"dns_redirect":         "1",
		"dns_redirect_exclude": raw,
	}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := cfg.DNSRedirectExcl, appendUniqueStrings(nil, shellValid...); !equalStringSlices(got, want) {
		t.Fatalf("DNS exclusions after pathname expansion=%q, want BusyBox ash result %q", got, want)
	}
	var gotInvalid []string
	for _, warning := range warnings {
		const prefix = "ignoring invalid dns_redirect_exclude entry "
		if !strings.HasPrefix(warning, prefix) {
			t.Fatalf("unexpected warning %q", warning)
		}
		value, err := strconv.Unquote(strings.TrimPrefix(warning, prefix))
		if err != nil {
			t.Fatalf("unquote invalid exclusion warning %q: %v", warning, err)
		}
		gotInvalid = append(gotInvalid, value)
	}
	if !equalStringSlices(gotInvalid, shellInvalid) {
		t.Fatalf("invalid exclusions after pathname expansion=%q, want BusyBox ash result %q", gotInvalid, shellInvalid)
	}
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestNSSQoSDNSRedirectExcludeDoesNotAddAnInterfaceLengthLimit(t *testing.T) {
	busybox := requireBusyBox(t)
	// The shell's case expression checks only the allowed character class.
	// It does not apply the 15-byte Linux interface-name limit.
	const overlong = "abcdefghijklmnop"
	shell := `for x in $(cat); do
	case "$x" in ''|*[!A-Za-z0-9._-]*) printf 'invalid:%s\n' "$x" ;; *) printf 'valid:%s\n' "$x" ;; esac
done`
	cmd := exec.Command(busybox, "sh", "-c", shell)
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(overlong)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("run shipped DNS exclusion case expression: %v", err)
	}
	if got, want := string(output), "valid:"+overlong+"\n"; got != want {
		t.Fatalf("BusyBox shell accepted token = %q, want %q", got, want)
	}

	cfg, warnings, err := nssQoSConfigFromOptions("eth0", "eth0", "", map[string]string{
		"dns_redirect":         "1",
		"dns_redirect_exclude": overlong,
	}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("overlong but character-valid shell token produced warnings: %#v", warnings)
	}
	if !equalStringSlices(cfg.DNSRedirectExcl, []string{overlong}) {
		t.Fatalf("DNS redirect exclusions=%q, want the unmodified shell token %q", cfg.DNSRedirectExcl, overlong)
	}
	rules, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := `iifname != { "eth0", "` + overlong + `" } fib daddr type != local udp dport 53 redirect to 53`
	if !strings.Contains(rules, want) {
		t.Fatalf("generated nft rules silently dropped shell-accepted token %q:\n%s", overlong, rules)
	}
}

func TestNSSQoSOptionFlagsMatchShippedShellCase(t *testing.T) {
	busybox := requireBusyBox(t)
	cases := []string{
		"1", "on", "yes", "true", "enabled",
		"0", "off", "no", "false", "disabled",
		"ON", "YES", "True", " Enabled", "on ", "\ton", "false\r", "", "unknown",
	}
	const shell = `v=$1; case "$v" in 1|on|yes|true|enabled) printf 1;; 0|off|no|false|disabled) printf 0;; *) printf fallback;; esac`
	for _, value := range cases {
		cmd := exec.Command(busybox, "sh", "-c", shell, "nss-test", value)
		wantBytes, err := cmd.Output()
		if err != nil {
			t.Fatalf("BusyBox qos_opt_flag case for %q: %v", value, err)
		}
		fallback := true
		want := string(wantBytes)
		wantBool := fallback
		switch want {
		case "1":
			wantBool = true
		case "0":
			wantBool = false
		}
		if got := nssQoSOptionFlag(value, fallback); got != wantBool {
			t.Errorf("nssQoSOptionFlag(%q, %v)=%v, BusyBox shell=%q", value, fallback, got, want)
		}
	}
}

func TestNSSFTPHelperDetectionMatchesShippedGrepPrefix(t *testing.T) {
	busybox := requireBusyBox(t)
	fixtures := []string{
		"nf_conntrack_ftp 1 2 - Live 0x0\n",
		"nf_conntrack_ftp_future 1 2 - Live 0x0\n",
		"xnf_conntrack_ftp 1 2 - Live 0x0\n",
		" nf_conntrack_ftp 1 2 - Live 0x0\n",
		"nf_conntrack 1 2 - Live 0x0\n",
		"",
	}
	for _, input := range fixtures {
		cmd := exec.Command(busybox, "grep", "-q", `^nf_conntrack_ftp`)
		cmd.Stdin = strings.NewReader(input)
		err := cmd.Run()
		want := err == nil
		if err != nil {
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
				t.Fatalf("BusyBox grep: %v", err)
			}
		}
		if got := nssFTPHelperLoadedFromProcModules([]byte(input)); got != want {
			t.Errorf("nssFTPHelperLoadedFromProcModules(%q)=%v, BusyBox grep=%v", input, got, want)
		}
	}
}

func TestNSSQoSBulkBytesRequiresRawDecimalToken(t *testing.T) {
	cases := []struct {
		value string
		want  uint64
	}{
		{value: "123", want: 123},
		{value: "18446744073709551615", want: ^uint64(0)},
		{value: "18446744073709551616", want: nssQoSDefaultBulkBytes},
		{value: "", want: nssQoSDefaultBulkBytes},
		{value: " 123", want: nssQoSDefaultBulkBytes},
		{value: "123 ", want: nssQoSDefaultBulkBytes},
		{value: "123\r", want: nssQoSDefaultBulkBytes},
		{value: "+123", want: nssQoSDefaultBulkBytes},
		{value: "１２３", want: nssQoSDefaultBulkBytes},
	}
	for _, tc := range cases {
		cfg, _, err := nssQoSConfigFromOptions("eth0", "eth0", "", map[string]string{"bulk_bytes": tc.value}, false, false)
		if err != nil {
			t.Fatalf("bulk_bytes %q: %v", tc.value, err)
		}
		if cfg.BulkBytes != tc.want {
			t.Errorf("bulk_bytes %q -> %d, want %d", tc.value, cfg.BulkBytes, tc.want)
		}
	}
}

func TestNSSQoSConfigFromOptionsDefaultsAndInterfaceSet(t *testing.T) {
	cfg, warnings, err := nssQoSConfigFromOptions("eth0", "eth0.7", "pppoe-wan", map[string]string{
		"bulk_bytes":           "123456789",
		"dns_redirect":         "enabled",
		"dns_redirect_exclude": "wg0 bad/name lan0 wg0",
		"ttl_fix":              "yes",
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "bad/name") {
		t.Fatalf("warnings = %#v, want invalid exclude warning", warnings)
	}
	if cfg.BulkBytes != 123456789 || !cfg.DNSRedirect || !cfg.TTLFix || !cfg.FTPHelper || !cfg.ReplaceExisting {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if strings.Join(cfg.Interfaces, ",") != "eth0,eth0.7,pppoe-wan" {
		t.Fatalf("interfaces = %#v", cfg.Interfaces)
	}
	if strings.Join(cfg.DNSRedirectExcl, ",") != "wg0,lan0" {
		t.Fatalf("DNS exclusions = %#v", cfg.DNSRedirectExcl)
	}
}

func TestNSSQoSConfigDefaultsInvalidValues(t *testing.T) {
	cfg, warnings, err := nssQoSConfigFromOptions("eth0", "eth0", "", map[string]string{
		"bulk_bytes":   "not-a-number",
		"dns_redirect": "unknown",
		"ttl_fix":      "invalid",
	}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %#v", warnings)
	}
	if cfg.BulkBytes != nssQoSDefaultBulkBytes || cfg.DNSRedirect || cfg.TTLFix || cfg.FTPHelper || cfg.ReplaceExisting {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestNSSQoSNFTContainsAllClassPoliciesAndMarkPreservation(t *testing.T) {
	cfg := nssQoSRuleConfig{Interfaces: []string{"eth0"}, BulkBytes: nssQoSDefaultBulkBytes}
	got, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"add table inet qos_custom",
		"chain qos_dscp",
		"meta mark & 0xff == { 0x4, 0x5, 0xd, 0xe, 0x11 } meta nfproto ipv4 ip dscp set af21",
		"ct mark & 0xff == 0x1 meta mark set (meta mark & 0xffffff00) | 0x1",
		"ct bytes > 314572800 meta mark set (meta mark & 0xffffff00) | 0x6 ct mark set (ct mark & 0xffffff00) | 0x6",
		"tcp dport { 80, 443, 8080, 8443 }",
		"udp dport { 443, 8443 }",
		"meta mark & 0xff == 0x00 meta mark set (meta mark & 0xffffff00) | 0x8",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("generated nft rules missing %q", want)
		}
	}
	if strings.Contains(got, `\\"ftp_helper`) {
		t.Fatal("unexpected escaped FTP helper syntax")
	}
	if strings.Contains(got, "delete table inet qos_custom") {
		t.Fatal("ruleset deletes an existing table when ReplaceExisting is false")
	}
}

func TestNSSQoSNFTOptionalRules(t *testing.T) {
	cfg := nssQoSRuleConfig{
		Interfaces:      []string{"eth0", "eth0.7", "pppoe-wan"},
		PPPoEMSSDevice:  "pppoe-wan",
		BulkBytes:       42,
		FTPHelper:       true,
		DNSRedirect:     true,
		DNSRedirectExcl: []string{"wg0"},
		TTLFix:          true,
		ReplaceExisting: true,
	}
	got, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"delete table inet qos_custom",
		`ct helper ftp_helper {`,
		`tcp dport 21 ct helper set "ftp_helper"`,
		`ct helper "ftp_helper" meta mark set`,
		`iifname != { "eth0", "eth0.7", "pppoe-wan", "wg0" } fib daddr type != local udp dport 53 redirect to 53`,
		`oifname "pppoe-wan" tcp flags syn tcp option maxseg size set rt mtu`,
		`oifname { "eth0", "eth0.7", "pppoe-wan" } meta nfproto ipv4 ip ttl 63 ip ttl set 64`,
		"ct bytes > 42",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("generated optional nft rules missing %q", want)
		}
	}
}

func TestNSSQoSRejectsInvalidInterfaceNames(t *testing.T) {
	for _, iface := range []string{"eth0; delete table inet x", "eth0/1", "1234567890123456"} {
		if _, _, err := nssQoSConfigFromOptions(iface, iface, "", nil, false, false); err == nil {
			t.Errorf("interface %q accepted", iface)
		}
	}
}

func TestNSSQoSClassTableCoversAllMarks(t *testing.T) {
	if len(nssQoSClasses) != 17 {
		t.Fatalf("class count = %d, want 17", len(nssQoSClasses))
	}
	seen := make(map[string]bool)
	for _, class := range nssQoSClasses {
		if seen[class.Mark] {
			t.Errorf("duplicate class mark %q", class.Mark)
		}
		seen[class.Mark] = true
		if class.DSCP == "" {
			t.Errorf("class %s has empty DSCP", class.Mark)
		}
	}
}

func TestNSSQoSNFTRulePriorityPreservesFirstMatchOrder(t *testing.T) {
	got, err := buildNSSQoSNFT(nssQoSRuleConfig{Interfaces: []string{"eth0"}, BulkBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	positions := []int{
		strings.Index(got, "ip protocol icmp"),
		strings.Index(got, "udp dport { 3478, 3479, 5060, 5061, 8801-8810 }"),
		strings.Index(got, "udp dport { 3074, 3480, 27000-27050, 6112-6119 }"),
		strings.Index(got, "udp dport { 51820, 1194, 500, 4500, 1701 }"),
		strings.Index(got, "tcp dport { 80, 443, 8080, 8443 }"),
		strings.Index(got, "meta mark & 0xff == 0x00 meta mark set (meta mark & 0xffffff00) | 0x8"),
	}
	for i, pos := range positions {
		if pos < 0 {
			t.Fatalf("priority rule %d was not generated", i)
		}
		if i > 0 && positions[i-1] >= pos {
			t.Fatalf("classification priority out of order: positions=%v", positions)
		}
	}
}

func TestParseNSSQoSBoolArg(t *testing.T) {
	for raw, want := range map[string]bool{"0": false, "1": true} {
		got, err := parseNSSQoSBoolArg(raw)
		if err != nil || got != want {
			t.Errorf("parseNSSQoSBoolArg(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "yes", "2", "true"} {
		if _, err := parseNSSQoSBoolArg(raw); err == nil {
			t.Errorf("parseNSSQoSBoolArg(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestCalculateNSSQoSQueueLimit(t *testing.T) {
	cases := []struct {
		name                   string
		speed, mtu, delay, min uint64
		want                   uint64
		wantErr                bool
	}{
		{name: "calculated limit", speed: 100000, mtu: 1500, delay: 100, min: 200, want: 833},
		{name: "minimum floor", speed: 1000, mtu: 1500, delay: 10, min: 200, want: 200},
		{name: "zero speed uses minimum", speed: 0, mtu: 1500, delay: 100, min: 200, want: 200},
		{name: "zero mtu", speed: 100000, mtu: 0, delay: 100, min: 200, wantErr: true},
		{name: "overflow", speed: ^uint64(0), mtu: 1500, delay: 2, min: 200, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := calculateNSSQoSQueueLimit(tc.speed, tc.mtu, tc.delay, tc.min)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("calculateNSSQoSQueueLimit() = %d, want error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("calculateNSSQoSQueueLimit() = %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestNSSQoSPostApplyHonorsMwan3OptOut(t *testing.T) {
	var enableCalls, clearCalls int
	var output strings.Builder
	err := runNSSQoSPostApply(map[string]string{"reset_ct_marks": "0"}, func() error {
		enableCalls++
		return nil
	}, func() (int, int, error) {
		clearCalls++
		return 0, 0, nil
	}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if enableCalls != 1 || clearCalls != 0 {
		t.Fatalf("enable calls=%d clear calls=%d, want 1 and 0", enableCalls, clearCalls)
	}
	if !strings.Contains(output.String(), "disabled by reset_ct_marks") {
		t.Fatalf("missing opt-out diagnostic: %s", output.String())
	}
}

func TestNSSQoSPostApplyReportsPartialConntrackMarkResetCounts(t *testing.T) {
	var output strings.Builder
	err := runNSSQoSPostApply(nil, func() error { return nil }, func() (int, int, error) {
		return 12, 3, errors.New("skipped 2 ESP/AH conntrack entries")
	}, &output)
	if err != nil {
		t.Fatal(err)
	}
	got := output.String()
	if !strings.Contains(got, "12 updated, 3 expired") || !strings.Contains(got, "skipped 2 ESP/AH") {
		t.Fatalf("partial reset diagnostic lost counts or cause: %q", got)
	}
}

func TestNSSQoSPostApplyDefaultsToResetAndTreatsKernelErrorsAsWarnings(t *testing.T) {
	var clearCalls int
	var output strings.Builder
	err := runNSSQoSPostApply(nil, func() error {
		return nil
	}, func() (int, int, error) {
		clearCalls++
		return 0, 0, errors.New("permission denied")
	}, &output)
	if err != nil {
		t.Fatalf("post-apply should keep the old non-fatal reset behaviour: %v", err)
	}
	if clearCalls != 1 || !strings.Contains(output.String(), "reset partially (0 updated, 0 expired)") {
		t.Fatalf("clear calls=%d output=%q", clearCalls, output.String())
	}
}
