package traffic

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

const (
	nssQoSMarkMask                = "0xff"
	nssQoSMarkKeep                = "0xffffff00"
	nssQoSDefaultBulkBytes uint64 = 314572800
)

type nssQoSClass struct {
	Mark string
	DSCP string
}

type nssQoSRuleConfig struct {
	Interfaces      []string
	PPPoEMSSDevice  string
	BulkBytes       uint64
	FTPHelper       bool
	DNSRedirect     bool
	DNSRedirectExcl []string
	TTLFix          bool
	ReplaceExisting bool
}

var nssQoSClasses = []nssQoSClass{
	{"1", "ef"}, {"2", "af41"}, {"3", "cs4"}, {"4", "af21"},
	{"5", "af21"}, {"6", "cs1"}, {"7", "cs0"}, {"8", "cs0"},
	{"9", "af31"}, {"a", "af11"}, {"b", "cs2"}, {"c", "cs1"},
	{"d", "af21"}, {"e", "af21"}, {"f", "cs2"}, {"10", "cs0"},
	{"11", "af21"},
}

var nssQoSIfnameRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
var nssQoSExcludeRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
var nssQoSDigitsRE = regexp.MustCompile(`^[0-9]+$`)

// RunNSSQoSRules loads Traffic Chart's committed UCI options and emits the
// complete, transactional nftables batch used by the NSS SQM integration.
// The SQM shell file is intentionally only an ABI adapter; class policy and
// ruleset generation live here and are covered by Go tests.
func RunNSSQoSRules(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-rules <iface> <iface-raw> <replace-existing:0|1>")
	}
	iface, ifaceRaw, replaceRaw := args[0], args[1], args[2]
	replaceExisting, err := parseNSSQoSBoolArg(replaceRaw)
	if err != nil {
		return fmt.Errorf("replace-existing: %w", err)
	}

	options := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	pppoeMSS := resolveNSSPPPoEDevice(context.Background(), iface, ifaceRaw)
	cfg, warnings, err := nssQoSConfigFromOptions(iface, ifaceRaw, pppoeMSS, options, nssFTPHelperLoaded(), replaceExisting)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-rules: warning: %s\n", warning)
	}
	if err != nil {
		return err
	}
	rules, err := buildNSSQoSNFT(cfg)
	if err != nil {
		return err
	}
	_, err = os.Stdout.WriteString(rules)
	return err
}

func parseNSSQoSBoolArg(raw string) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("expected 0 or 1, got %q", raw)
	}
}

func nssQoSConfigFromOptions(iface, ifaceRaw, pppoeMSS string, options map[string]string, ftpHelper, replace bool) (nssQoSRuleConfig, []string, error) {
	cfg := nssQoSRuleConfig{
		BulkBytes:       nssQoSDefaultBulkBytes,
		FTPHelper:       ftpHelper,
		DNSRedirect:     nssQoSOptionFlag(options["dns_redirect"], false),
		TTLFix:          nssQoSOptionFlag(options["ttl_fix"], false),
		ReplaceExisting: replace,
	}

	if raw := options["bulk_bytes"]; raw != "" {
		if nssQoSDigitsRE.MatchString(raw) {
			if n, err := strconv.ParseUint(raw, 10, 64); err == nil {
				cfg.BulkBytes = n
			}
		}
	}

	addInterface := func(name string) error {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil
		}
		if !nssQoSIfnameRE.MatchString(name) {
			return fmt.Errorf("invalid network interface name %q", name)
		}
		for _, existing := range cfg.Interfaces {
			if existing == name {
				return nil
			}
		}
		cfg.Interfaces = append(cfg.Interfaces, name)
		return nil
	}
	if err := addInterface(iface); err != nil {
		return nssQoSRuleConfig{}, nil, err
	}
	if ifaceRaw != iface {
		if err := addInterface(ifaceRaw); err != nil {
			return nssQoSRuleConfig{}, nil, err
		}
	}
	if pppoeMSS != "" {
		if err := addInterface(pppoeMSS); err != nil {
			return nssQoSRuleConfig{}, nil, err
		}
		cfg.PPPoEMSSDevice = pppoeMSS
	}
	if len(cfg.Interfaces) == 0 {
		return nssQoSRuleConfig{}, nil, fmt.Errorf("at least one WAN interface is required")
	}

	entries, err := nssQoSDNSRedirectExcludeShellWords(options["dns_redirect_exclude"])
	if err != nil {
		return nssQoSRuleConfig{}, nil, fmt.Errorf("expand dns_redirect_exclude like the shell: %w", err)
	}
	var warnings []string
	for _, entry := range entries {
		if !nssQoSExcludeRE.MatchString(entry) {
			warnings = append(warnings, fmt.Sprintf("ignoring invalid dns_redirect_exclude entry %q", entry))
			continue
		}
		// The shipped shell validates only the character class. It does not
		// enforce IFNAMSIZ here: even an overlong token is inserted into the
		// generated nft set and any rejection is left to nft, just as in the
		// original script. Do not silently drop it at configuration time.
		cfg.DNSRedirectExcl = appendUniqueString(cfg.DNSRedirectExcl, entry)
	}
	return cfg, warnings, nil
}

// nssQoSDNSRedirectExcludeShellWords mirrors the actual `for x in $(uci -q
// get ...)` expansion in nss-trafficchart.qos. A command substitution which
// is unquoted undergoes both default-IFS word splitting and pathname
// expansion before the loop body validates each word. The latter is easy to
// miss: for example, `wg*` can become `wg0 wg1` and those names pass the
// subsequent case pattern. Use BusyBox ash only when a glob metacharacter is
// present; OpenWrt always supplies BusyBox. The raw option is sent on stdin,
// read through command substitution (which also strips trailing newlines as
// the original does), and is never interpolated into shell source or argv.
func nssQoSDNSRedirectExcludeShellWords(raw string) ([]string, error) {
	if !strings.ContainsAny(raw, "*?[") {
		return shellFields(raw), nil
	}
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		return nil, fmt.Errorf("locate BusyBox for shell pathname expansion: %w", err)
	}
	const script = "IFS=' \t\n'; raw=$(\"$1\" cat) || exit $?; for x in $raw; do printf '%s\\0' \"$x\"; done"
	cmd := exec.Command(busybox, "sh", "-c", script, "trafficchartd-dns-exclude", busybox)
	cmd.Stdin = strings.NewReader(raw)
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	if len(output) == 0 {
		return nil, nil
	}
	if output[len(output)-1] != 0 {
		return nil, fmt.Errorf("shell expansion output is not NUL terminated")
	}
	fields := strings.Split(string(output[:len(output)-1]), "\x00")
	return fields, nil
}

func nssQoSOptionFlag(raw string, fallback bool) bool {
	// qos_opt_flag() uses a case-sensitive shell case pattern without trimming.
	switch raw {
	case "1", "on", "yes", "true", "enabled":
		return true
	case "0", "off", "no", "false", "disabled":
		return false
	default:
		return fallback
	}
}

func nssFTPHelperLoaded() bool {
	if info, err := os.Stat("/sys/module/nf_conntrack_ftp"); err == nil && info.IsDir() {
		return true
	}
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return false
	}
	return nssFTPHelperLoadedFromProcModules(data)
}

func nssFTPHelperLoadedFromProcModules(data []byte) bool {
	// The shell fallback is `lsmod | grep -q '^nf_conntrack_ftp'`: it is a
	// literal prefix match, not a whitespace-token equality check.
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "nf_conntrack_ftp") {
			return true
		}
	}
	return false
}

// applyNSSQoSNFTText sends a Go-generated policy to nft(8) over stdin.
// This keeps policy generation in Go while using nft's version-matched
// userspace compiler for kernel expression encoding and atomic application.
func applyNSSQoSNFTText(policy string) error {
	if strings.TrimSpace(policy) == "" {
		return fmt.Errorf("refusing to apply an empty NSS QoS nftables policy")
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("find nft executable: %w", err)
	}
	cmd := exec.Command(nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(policy)
	output, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail != "" {
			return fmt.Errorf("nft -f -: %w: %s", err, detail)
		}
		return fmt.Errorf("nft -f -: %w", err)
	}
	return nil
}

// nssQoSNFTTableExists asks nft(8), rather than issuing a hand-built
// NETLINK_NETFILTER GETTABLE message. This follows the exact userspace/kernel
// compatibility path used by the original SQM script.
func nssQoSNFTTableExists(name string) (bool, error) {
	if !validNFTTableName(name) {
		return false, fmt.Errorf("invalid nftables table name %q", name)
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return false, fmt.Errorf("find nft executable: %w", err)
	}
	cmd := exec.Command(nftPath, "list", "table", "inet", name)
	output, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	message := strings.ToLower(string(output))
	if strings.Contains(message, "no such file or directory") || strings.Contains(message, "does not exist") || strings.Contains(message, "not found") {
		return false, nil
	}
	return false, fmt.Errorf("nft list table inet %s: %w: %s", name, err, strings.TrimSpace(string(output)))
}

func nssQoSNFTDeleteTable(name string) error {
	exists, err := nssQoSNFTTableExists(name)
	if err != nil || !exists {
		return err
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("find nft executable: %w", err)
	}
	cmd := exec.Command(nftPath, "delete", "table", "inet", name)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft delete table inet %s: %w: %s", name, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func buildNSSQoSNFT(cfg nssQoSRuleConfig) (string, error) {
	if len(cfg.Interfaces) == 0 {
		return "", fmt.Errorf("no WAN interface match set")
	}
	for _, name := range cfg.Interfaces {
		if !nssQoSIfnameRE.MatchString(name) {
			return "", fmt.Errorf("invalid network interface name %q", name)
		}
	}
	if cfg.PPPoEMSSDevice != "" && !nssQoSIfnameRE.MatchString(cfg.PPPoEMSSDevice) {
		return "", fmt.Errorf("invalid PPPoE MSS interface %q", cfg.PPPoEMSSDevice)
	}
	ifaces := nftStringSet(cfg.Interfaces)
	dnsIfaces := append([]string(nil), cfg.Interfaces...)
	for _, name := range cfg.DNSRedirectExcl {
		if !nssQoSExcludeRE.MatchString(name) {
			continue
		}
		dnsIfaces = appendUniqueString(dnsIfaces, name)
	}
	dnsSet := nftStringSet(dnsIfaces)

	var b strings.Builder
	if cfg.ReplaceExisting {
		b.WriteString("delete table inet qos_custom\n")
	}
	b.WriteString("add table inet qos_custom\n")
	b.WriteString("table inet qos_custom {\n")

	if cfg.FTPHelper {
		b.WriteString("    ct helper ftp_helper {\n        type \"ftp\" protocol tcp\n    }\n")
	}
	if cfg.DNSRedirect {
		fmt.Fprintf(&b, `    chain prerouting_nat {
        type nat hook prerouting priority dstnat; policy accept;
        iifname != { %s } fib daddr type != local udp dport 53 redirect to 53
        iifname != { %s } fib daddr type != local tcp dport 53 redirect to 53
    }
`, dnsSet, dnsSet)
	}
	if cfg.PPPoEMSSDevice != "" {
		fmt.Fprintf(&b, `    chain forward_mangle {
        type filter hook forward priority mangle; policy accept;
        oifname %s tcp flags syn tcp option maxseg size set rt mtu
    }
`, nftQuote(cfg.PPPoEMSSDevice))
	}

	b.WriteString("    chain qos_dscp {\n")
	for _, line := range nssQoSDscpRules() {
		fmt.Fprintf(&b, "        %s\n", line)
	}
	b.WriteString("    }\n\n")

	fmt.Fprintf(&b, `    chain prerouting_mangle {
        type filter hook prerouting priority mangle; policy accept;
        iifname { %s } meta mark & %s == 0x00 jump qos_classify
    }

`, ifaces, nssQoSMarkMask)
	fmt.Fprintf(&b, `    chain postrouting_mangle {
        type filter hook postrouting priority mangle; policy accept;
        oifname { %s } meta mark & %s == 0x00 jump qos_classify
`, ifaces, nssQoSMarkMask)
	if cfg.TTLFix {
		fmt.Fprintf(&b, `        oifname { %s } meta nfproto ipv4 ip ttl 63 ip ttl set 64
        oifname { %s } meta nfproto ipv4 ip ttl 127 ip ttl set 64
        oifname { %s } meta nfproto ipv6 ip6 hoplimit 63 ip6 hoplimit set 64
        oifname { %s } meta nfproto ipv6 ip6 hoplimit 127 ip6 hoplimit set 64
`, ifaces, ifaces, ifaces, ifaces)
	}
	b.WriteString("    }\n\n")

	fmt.Fprintf(&b, `    chain output_mangle {
        type route hook output priority mangle; policy accept;

        oifname { %s } udp dport { 53, 123 } meta nfproto ipv4 ip dscp set af42
        oifname { %s } udp dport { 53, 123 } meta nfproto ipv6 ip6 dscp set af42
        oifname { %s } udp dport { 53, 123 } %s

        oifname { %s } meta mark & %s == 0x00 meta nfproto ipv4 ip dscp set be
        oifname { %s } meta mark & %s == 0x00 meta nfproto ipv6 ip6 dscp set be
        oifname { %s } meta mark & %s == 0x00 %s
    }

`, ifaces, ifaces, ifaces, qosMetaMarkSet("0x40"), ifaces, nssQoSMarkMask, ifaces, nssQoSMarkMask, ifaces, nssQoSMarkMask, qosMetaMarkSet("0x40"))

	fmt.Fprintf(&b, "    chain qos_classify {\n")
	for _, line := range nssQoSCtRestoreRules() {
		fmt.Fprintf(&b, "        %s\n", line)
	}
	b.WriteString("        meta mark & 0xff == 0x40 return\n\n")
	fmt.Fprintf(&b, "        meta l4proto { tcp, udp } meta mark & 0xff == { 0x4, 0x7, 0x8 } ct bytes > %d %s %s\n\n", cfg.BulkBytes, qosMetaMarkSet("0x6"), qosCtMarkSet("0x6"))
	b.WriteString("        meta mark & 0xff == 0x1-0x11 jump qos_dscp\n")
	b.WriteString("        meta mark & 0xff == 0x1-0x11 return\n\n")

	b.WriteString("        ip protocol icmp " + qosSet("0x1") + "\n")
	b.WriteString("        meta l4proto ipv6-icmp " + qosSet("0x1") + "\n")
	b.WriteString("        udp dport { 53, 67, 68, 546, 547, 42, 5353, 5355 } " + qosSet("0x1") + "\n")
	b.WriteString("        udp sport { 67, 68, 546, 547, 42, 5353, 5355 } " + qosSet("0x1") + "\n")
	for _, group := range nssQoSPortRuleGroups {
		if cfg.FTPHelper && group.FTPSetBefore {
			b.WriteString("        tcp dport 21 ct helper set \"ftp_helper\"\n")
			b.WriteString("        tcp sport 21 ct helper set \"ftp_helper\"\n")
		}
		writeNSSQoSPorts(&b, group.Protocol, group.Ports, fmt.Sprintf("0x%x", group.Class))
		if cfg.FTPHelper && group.FTPClassAfter {
			b.WriteString("        ct helper \"ftp_helper\" " + qosSet("0xc") + "\n")
		}
	}

	b.WriteString("        meta mark & 0xff == 0x00 " + qosSet("0x8") + "\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func nssQoSDscpRules() []string {
	seen := make(map[string]bool)
	var out []string
	for _, class := range nssQoSClasses {
		if seen[class.DSCP] {
			continue
		}
		seen[class.DSCP] = true
		var marks []string
		for _, match := range nssQoSClasses {
			if match.DSCP == class.DSCP {
				marks = append(marks, "0x"+match.Mark)
			}
		}
		set := strings.Join(marks, ", ")
		out = append(out,
			fmt.Sprintf("meta mark & %s == { %s } meta nfproto ipv4 ip dscp set %s", nssQoSMarkMask, set, class.DSCP),
			fmt.Sprintf("meta mark & %s == { %s } meta nfproto ipv6 ip6 dscp set %s", nssQoSMarkMask, set, class.DSCP),
		)
	}
	return out
}

func nssQoSCtRestoreRules() []string {
	out := make([]string, 0, len(nssQoSClasses))
	for _, class := range nssQoSClasses {
		mark := "0x" + class.Mark
		out = append(out, fmt.Sprintf("ct mark & %s == %s %s", nssQoSMarkMask, mark, qosMetaMarkSet(mark)))
	}
	return out
}

// nssQoSPortRuleGroups is the single ordered source for simple TCP/UDP
// source- and destination-port classifications. The text compiler and native
// Netlink expression compiler consume the same plan to prevent policy drift.
type nssQoSPortRuleGroup struct {
	Protocol      string
	Ports         string
	Class         uint8
	FTPSetBefore  bool
	FTPClassAfter bool
}

var nssQoSPortRuleGroups = []nssQoSPortRuleGroup{
	{Protocol: "tcp", Ports: "{ 53, 853, 42 }", Class: 0x1},
	{Protocol: "udp", Ports: "{ 3478, 3479, 5060, 5061, 8801-8810 }", Class: 0x2},
	{Protocol: "tcp", Ports: "{ 5060, 5061, 8801-8810, 2000 }", Class: 0x2},
	{Protocol: "udp", Ports: "{ 3074, 3480, 27000-27050, 6112-6119 }", Class: 0x3},
	{Protocol: "tcp", Ports: "{ 3478-3480, 6112-6119 }", Class: 0x3},
	{Protocol: "udp", Ports: "{ 51820, 1194, 500, 4500, 1701 }", Class: 0x9},
	{Protocol: "tcp", Ports: "1194", Class: 0x9},
	{Protocol: "tcp", Ports: "{ 25, 465, 587, 110, 995, 143, 993, 691 }", Class: 0xa},
	{Protocol: "udp", Ports: "{ 123, 37 }", Class: 0xb},
	{Protocol: "tcp", Ports: "37", Class: 0xb},
	{Protocol: "tcp", Ports: "{ 20, 21, 111, 137, 139, 445, 989, 990, 873 }", Class: 0xc, FTPSetBefore: true, FTPClassAfter: true},
	{Protocol: "udp", Ports: "{ 69, 111, 137, 139 }", Class: 0xc},
	{Protocol: "tcp", Ports: "{ 22, 3389, 5900, 23, 49, 88, 389, 464, 636, 5500, 10000, 9090 }", Class: 0xd},
	{Protocol: "udp", Ports: "{ 49, 88, 389, 464, 636 }", Class: 0xd},
	{Protocol: "tcp", Ports: "{ 1433, 1521, 3306, 5432, 27017, 6379, 11211 }", Class: 0xe},
	{Protocol: "udp", Ports: "{ 1434, 11211 }", Class: 0xe},
	{Protocol: "tcp", Ports: "{ 161, 162, 902 }", Class: 0xf},
	{Protocol: "udp", Ports: "{ 161, 162, 514, 623, 902 }", Class: 0xf},
	{Protocol: "udp", Ports: "{ 443, 8443 }", Class: 0x5},
	{Protocol: "udp", Ports: "{ 6881-6999, 51413, 6969 }", Class: 0x7},
	{Protocol: "tcp", Ports: "{ 6881-6999, 51413, 6969 }", Class: 0x7},
	{Protocol: "tcp", Ports: "{ 80, 443, 8080, 8443 }", Class: 0x4},
	{Protocol: "tcp", Ports: "{ 2375, 2376, 6443, 9000 }", Class: 0x10},
	{Protocol: "tcp", Ports: "{ 1883, 8883, 8123 }", Class: 0x11},
	{Protocol: "udp", Ports: "{ 1900, 5683 }", Class: 0x11},
}

func writeNSSQoSPorts(b *strings.Builder, protocol, ports, class string) {
	set := qosSet(class)
	fmt.Fprintf(b, "        %s dport %s %s\n", protocol, ports, set)
	fmt.Fprintf(b, "        %s sport %s %s\n", protocol, ports, set)
}

func qosMetaMarkSet(mark string) string {
	return fmt.Sprintf("meta mark set (meta mark & %s) | %s", nssQoSMarkKeep, mark)
}

func qosCtMarkSet(mark string) string {
	return fmt.Sprintf("ct mark set (ct mark & %s) | %s", nssQoSMarkKeep, mark)
}

func qosSet(mark string) string {
	return qosMetaMarkSet(mark) + " " + qosCtMarkSet(mark) + " goto qos_dscp"
}

func nftStringSet(values []string) string {
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, nftQuote(value))
	}
	return strings.Join(quoted, ", ")
}

func nftQuote(value string) string {
	return `"` + value + `"`
}

// RunNSSQoSPostApply performs the kernel-side follow-up after nft has accepted
// the generated policy. Conntrack accounting is required by the BULK rule;
// optional mark reset preserves the existing mwan3 opt-out from the SQM UCI
// setting. Kernel failures are warnings, matching the old plugin's non-fatal
// treatment of a missing conntrack CLI tool or an empty table.
func RunNSSQoSPostApply(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-post-apply")
	}
	options := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	return runNSSQoSPostApply(options, EnableConntrackAccounting, ClearConntrackMarks, os.Stderr)
}

func runNSSQoSPostApply(options map[string]string, enableAccounting func() error, clearMarks func() (int, int, error), logOutput io.Writer) error {
	if err := enableAccounting(); err != nil {
		fmt.Fprintf(logOutput, "trafficchartd sqm-nss-post-apply: warning: %v\n", err)
	}
	if !nssQoSOptionFlag(options["reset_ct_marks"], true) {
		fmt.Fprintln(logOutput, "trafficchartd sqm-nss-post-apply: conntrack mark reset disabled by reset_ct_marks")
		return nil
	}
	updated, stale, err := clearMarks()
	if err != nil {
		fmt.Fprintf(logOutput, "trafficchartd sqm-nss-post-apply: warning: conntrack marks reset partially (%d updated, %d expired): %v\n", updated, stale, err)
		return nil
	}
	fmt.Fprintf(logOutput, "trafficchartd sqm-nss-post-apply: cleared conntrack marks on %d entries (%d expired during update)\n", updated, stale)
	return nil
}

// RunNSSQoSCalcLimit ports the SQM queue-length calculation from awk to Go.
// speed is kbit/s, MTU is bytes, delay is milliseconds, and minLimit is packets.
func RunNSSQoSCalcLimit(args []string) error {
	if len(args) != 4 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-calc-limit <speed-kbit> <mtu-bytes> <delay-ms> <min-limit>")
	}
	values := make([]uint64, len(args))
	for i, raw := range args {
		value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return fmt.Errorf("argument %d must be an unsigned integer: %w", i+1, err)
		}
		values[i] = value
	}
	limit, err := calculateNSSQoSQueueLimit(values[0], values[1], values[2], values[3])
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(os.Stdout, "%d\n", limit)
	return err
}

func calculateNSSQoSQueueLimit(speedKbit, mtuBytes, delayMS, minLimit uint64) (uint64, error) {
	if mtuBytes == 0 {
		return 0, fmt.Errorf("MTU must be greater than zero")
	}
	if delayMS != 0 && speedKbit > ^uint64(0)/delayMS {
		return 0, fmt.Errorf("speed/delay product overflows uint64")
	}
	if mtuBytes > ^uint64(0)/8 {
		return 0, fmt.Errorf("MTU denominator overflows uint64")
	}
	limit := (speedKbit * delayMS) / (8 * mtuBytes)
	if limit < minLimit {
		limit = minLimit
	}
	return limit, nil
}
