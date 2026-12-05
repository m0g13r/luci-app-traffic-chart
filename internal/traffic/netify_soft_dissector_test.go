package traffic

import (
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNetifySoftDissectorNetworkCategoryPresenceUsesEitherEndpoint(t *testing.T) {
	ctx := netifySoftDissectorContext{
		DestNetworkCategory: netifyCategoryMatch{ID: 12, Tag: "games"},
	}
	got, err := evaluateNetifySoftDissectorExpression("network_category", ctx)
	if err != nil || !got {
		t.Fatalf("destination-only network_category presence = %v, %v; want true, nil", got, err)
	}
	got, err = evaluateNetifySoftDissectorExpression("!network_category", ctx)
	if err != nil || got {
		t.Fatalf("negated destination-only network_category presence = %v, %v; want false, nil", got, err)
	}
}

func TestEvaluateNetifySoftDissectorExpression(t *testing.T) {
	ctx := netifySoftDissectorContext{
		ApplicationTag: "netify.signal",
		ApplicationID:  10039,
		ProtocolID:     0,
		ProtocolName:   "STUN",
		LocalPort:      50000,
		OtherPort:      5222,
		IPProtocol:     6,
		IPVersion:      4,
		Hostname:       "signal.example.test",
		DNSHostname:    "signal.example.test",
		Fwmark:         0x1234abcd,
		TLSJA4:         "t13d1516h2_8daaf6152771_02713d6af862",
	}
	cases := []struct {
		name string
		expr string
		want bool
	}{
		{"app tag and remote port", "app == 'netify.signal' && other_port == 5222", true},
		{"app short name", "application == 'signal' && (local_port == 5222 || other_port == 5222)", true},
		{"app numeric ID", "application == 10039", true},
		{"unknown protocol and app id", "protocol_id == 0 && application_id == 10039", true},
		{"protocol name", "protocol == 'STUN'", true},
		{"boolean words and numeric comparison", "ip_protocol == 6 and ip_version >= 4", true},
		{"leading zeroes stay decimal", "other_port == 005222", true},
		{"OR precedence", "app == 'netify.other' || other_port == 5222 && ip_protocol == 6", true},
		{"negation", "!(app != 'netify.signal')", true},
		{"mismatched app", "app == 'netify.whatsapp' && other_port == 5222", false},
		{"missing port", "other_port != 5222", false},
		{"quoted hostname", "detected_hostname == 'signal.example.test'", true},
		{"hostname regex", "detected_hostname == 'rx:^signal\\.'", true},
		{"hostname regex inequality follows Netify", "detected_hostname != 'rx:^signal\\.'", true},
		{"DNS hostname", "dns_hostname == 'signal.example.test'", true},
		{"DNS hostname mismatch", "dns_hostname != 'other.example.test'", true},
		{"DNS hostname regex", "dns_hostname == 'rx:^signal\\.'", true},
		{"fwmark presence", "fwmark", true},
		{"fwmark equality", "fwmark == 0x1234abcd", true},
		{"fwmark greater than", "fwmark > 0x1234", true},
		{"fwmark inequality", "fwmark != 0", true},
		{"JA4 presence", "tls_ja4", true},
		{"JA4 value", "tls_ja4 == 't13d1516h2_8daaf6152771_02713d6af862'", true},
		{"JA4 regex", "tls_ja4 == 'rx:^t13d15'", true},
		{"JA4 regex inequality", "tls_ja4 != 'rx:^t13d15'", false},
		{"trailing semicolon", "application_id == 10039;", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluateNetifySoftDissectorExpression(tc.expr, ctx)
			if err != nil {
				t.Fatalf("evaluate expression: %v", err)
			}
			if got != tc.want {
				t.Fatalf("evaluate %q = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
	numericProtocolCtx := ctx
	numericProtocolCtx.ProtocolID = 67
	for _, expression := range []string{"protocol == 67", "proto == 67", "protocol_id == 67", "protocol != 74"} {
		got, err := evaluateNetifySoftDissectorExpression(expression, numericProtocolCtx)
		if err != nil || !got {
			t.Fatalf("numeric protocol expression %q = %v, %v; want true, nil", expression, got, err)
		}
	}
	ipv6Ctx := ctx
	ipv6Ctx.DestIP = netip.MustParseAddr("2001:db8::1")
	ipv6Ctx.OtherIP = ipv6Ctx.DestIP
	if got, err := evaluateNetifySoftDissectorExpression("dst_ip == 2001:db8::1", ipv6Ctx); err != nil || !got {
		t.Fatalf("IPv6 literal comparison = %v, %v; want true, nil", got, err)
	}
	macCtx := ctx
	macCtx.LocalMAC = "00:11:22:33:44:55"
	macCtx.OtherMAC = "00:aa:bb:cc:dd:ee"
	for _, expression := range []string{"mac", "mac == 00:11:22:33:44:55", "mac == 00:aa:bb:cc:dd:ee"} {
		got, err := evaluateNetifySoftDissectorExpression(expression, macCtx)
		if err != nil || !got {
			t.Fatalf("MAC shortcut %q = %v, %v; want true, nil", expression, got, err)
		}
	}
}

func TestEvaluateNetifySoftDissectorRejectsUnsupportedFieldsAndSyntax(t *testing.T) {
	for _, expression := range []string{
		"unknown_field == 1",
		"risks",
		"ndpi_risk_score >= 1",
		"app == 'unterminated",
		"app == 'netify.test' && (other_port == 80",
		"app =~ 'netify.test'",
	} {
		if _, err := evaluateNetifySoftDissectorExpression(expression, netifySoftDissectorContext{}); err == nil {
			t.Fatalf("unsupported expression %q was accepted", expression)
		}
	}
}

func TestNetifySoftDissectorFirstMatchAndAppProtocolOverrides(t *testing.T) {
	const expression = "application_id == 0 && (other_port == 5222 || local_port == 5222);"
	encoded := base64.StdEncoding.EncodeToString([]byte(expression))
	input := "app:701:netify.soft-app\n" +
		"nsd:702:67:" + encoded + "\n" +
		"nsd:701:74:" + encoded + "\n"
	db, _, err := parseNetifyApplicationSignatures(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	store := &netifyApplicationSignatureStore{db: db}
	ctx := netifySoftDissectorContext{LocalPort: 50000, OtherPort: 5222}
	match, ok := store.matchSoftDissector(ctx)
	if !ok {
		t.Fatal("expected first soft-dissector rule to match")
	}
	if match.Rule.ApplicationID != 702 || match.Rule.ProtocolID != 67 {
		t.Fatalf("first-match rule = %#v; want app 702/protocol 67", match.Rule)
	}
	if match.Tag != "" {
		t.Fatalf("unknown positive app ID unexpectedly resolved to tag %q", match.Tag)
	}
}

func TestResolveLabelsExecutesNetifySoftDissector(t *testing.T) {
	dir := t.TempDir()
	signatures := filepath.Join(dir, "netify-apps.sig")
	expression := "application_id == 0 && other_port == 5222 && fwmark == 0x1234 && dns_hostname == 'dns.example.test' && tls_ja4 == 't13d1516h2_8daaf6152771_02713d6af862';"
	body := "app:701:netify.soft-app\n" +
		"nsd:701:67:" + base64.StdEncoding.EncodeToString([]byte(expression)) + "\n"
	if err := os.WriteFile(signatures, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{
		OutputDir: dir, Interval: time.Second, Apps: true,
		NetifyAppsFile: signatures,
		LANPrefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	f, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=5222 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=5222 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	f.Fwmark = 0x1234
	a.L().flows[f.Key()] = &flowState{host: "dns.example.test", hostSrc: "dns"}
	key := f.Key()
	now := time.Unix(1_800_000_000, 0)
	fingerprintKey := f.Src.String() + "|" + f.Dst.String() + "|" +
		strconv.Itoa(int(f.SrcPort)) + "|" + strconv.Itoa(int(f.DstPort))
	a.tlsFingerprintMap = map[string]tlsFingerprintMapEntry{
		fingerprintKey: {
			Fingerprint: tlsClientHelloFingerprint{
				JA4: "t13d1516h2_8daaf6152771_02713d6af862", Transport: 't',
			},
			ExpiryUnix: float64(now.Unix() + 60),
		},
	}
	state := a.resolveLabels(f, key, trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}, f.Src.String(), now)
	if state.app != "soft-app" || state.appSrc != "netify-soft-dissector" {
		t.Fatalf("soft-dissector app = %q (%s), want soft-app (netify-soft-dissector)", state.app, state.appSrc)
	}
	if !state.softDissectorProtocolSet || state.softDissectorProtocolID != 67 || state.softDissectorMasterID != 67 {
		t.Fatalf("soft-dissector protocol = set:%v id:%d master:%d", state.softDissectorProtocolSet, state.softDissectorProtocolID, state.softDissectorMasterID)
	}
	dpi := a.flowNativeDPIFieldsForFlow(key, f, now.Unix())
	if dpi.ProtocolID != 67 || dpi.Protocol != "XMPP" {
		t.Fatalf("soft-dissector protocol fields = %s/%d, want XMPP/67", dpi.Protocol, dpi.ProtocolID)
	}
}

func TestNetifySoftDissectorLocalOtherPortOrientation(t *testing.T) {
	a := &Aggregator{cfg: Config{LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}}
	wanToLan := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("203.0.113.8"), Dst: netip.MustParseAddr("192.168.1.10"),
		SrcPort: 443, DstPort: 50000,
	}
	ctx, ok := a.netifySoftDissectorContext(wanToLan, "", "", 0, 0)
	if !ok || ctx.LocalPort != 50000 || ctx.OtherPort != 443 {
		t.Fatalf("WAN->LAN orientation = %#v, %v", ctx, ok)
	}
}

func TestNetify52FlowExpressionAddressFieldsAndCIDR(t *testing.T) {
	ctx := netifySoftDissectorContext{
		SourceIP:   netip.MustParseAddr("192.0.2.44"),
		DestIP:     netip.MustParseAddr("198.51.100.9"),
		LocalIP:    netip.MustParseAddr("192.0.2.44"),
		OtherIP:    netip.MustParseAddr("198.51.100.9"),
		SourcePort: 54000,
		DestPort:   443,
		LocalPort:  54000,
		OtherPort:  443,
	}
	cases := []struct {
		name string
		expr string
		want bool
	}{
		{"source address alias", "src_ip == 192.0.2.44", true},
		{"destination address alias", "dst_ip == 198.51.100.9", true},
		{"source CIDR", "src_ip == 192.0.2.0/24", true},
		{"destination CIDR", "dst_ip == 198.51.100.0/24", true},
		{"local CIDR", "local_ip == 192.0.2.0/24", true},
		{"other CIDR mismatch", "other_ip == 192.0.2.0/24", false},
		{"source port alias", "src_port == 54000", true},
		{"destination port alias", "dst_port == 443", true},
		{"port shortcut presence", "port", true},
		{"ip shortcut presence", "ip", true},
		{"negated CIDR", "src_ip != 198.51.100.0/24", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluateNetifySoftDissectorExpression(tc.expr, ctx)
			if err != nil {
				t.Fatalf("evaluate expression: %v", err)
			}
			if got != tc.want {
				t.Fatalf("evaluate %q = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
}

func TestNetify52AddressGroupsMixIPv4IPv6AndMAC(t *testing.T) {
	groups := newNetifyAddressGroups()
	for _, address := range []string{
		"192.0.2.0/24",
		"2001:db8:1234::/48",
		"00:11:22:33:44:55",
	} {
		if err := groups.Add("@Staff", address); err != nil {
			t.Fatalf("add %q: %v", address, err)
		}
	}
	ctx := netifySoftDissectorContext{
		SourceIP:      netip.MustParseAddr("192.0.2.9"),
		DestIP:        netip.MustParseAddr("2001:db8:1234::99"),
		LocalIP:       netip.MustParseAddr("192.0.2.9"),
		OtherIP:       netip.MustParseAddr("2001:db8:1234::99"),
		SourceMAC:     "00:11:22:33:44:55",
		LocalMAC:      "00:11:22:33:44:55",
		AddressGroups: groups,
	}
	for _, expression := range []string{
		"src_ip == @staff",
		"dst_ip == @STAFF",
		"local_ip == @staff",
		"src_mac == @staff",
		"local_mac == @staff",
	} {
		got, err := evaluateNetifySoftDissectorExpression(expression, ctx)
		if err != nil {
			t.Fatalf("evaluate %q: %v", expression, err)
		}
		if !got {
			t.Fatalf("evaluate %q = false, want true", expression)
		}
	}
	got, err := evaluateNetifySoftDissectorExpression("dst_ip != @staff", ctx)
	if err != nil || got {
		t.Fatalf("non-member group comparison = %v, %v; want false, nil", got, err)
	}
}

func TestNetify52AddressGroupAndAddressOperandsValidate(t *testing.T) {
	groups := newNetifyAddressGroups()
	if err := groups.Add("staff", "not-an-address"); err == nil {
		t.Fatal("invalid address-group member accepted")
	}
	if err := groups.Add("", "192.0.2.1"); err == nil {
		t.Fatal("empty group tag accepted")
	}
	if got, err := evaluateNetifySoftDissectorExpression(
		"src_ip == @missing",
		netifySoftDissectorContext{SourceIP: netip.MustParseAddr("192.0.2.1"), AddressGroups: groups},
	); err != nil || got {
		t.Fatalf("unknown address-group comparison = %v, %v; want false, nil", got, err)
	}
	if _, err := evaluateNetifySoftDissectorExpression(
		"src_ip == not-an-address",
		netifySoftDissectorContext{SourceIP: netip.MustParseAddr("192.0.2.1")},
	); err == nil {
		t.Fatal("malformed IP operand unexpectedly succeeded")
	}
}

func TestNetify52SoftDissectorContextSourceAndLocalOrientation(t *testing.T) {
	a := &Aggregator{cfg: Config{LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}}
	if err := a.SetNetifyAddressGroups(map[string][]string{"servers": {"203.0.113.8", "2001:db8::/32"}}); err != nil {
		t.Fatalf("set address groups: %v", err)
	}
	f := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("203.0.113.8"), Dst: netip.MustParseAddr("192.168.1.10"),
		SrcPort: 443, DstPort: 50000, SrcMAC: "00:11:22:33:44:55", DstMAC: "00:aa:bb:cc:dd:ee",
	}
	ctx, ok := a.netifySoftDissectorContext(f, "", "", 0, 0)
	if !ok {
		t.Fatal("expected unambiguous local/remote flow orientation")
	}
	if ctx.SourceIP != f.Src || ctx.DestIP != f.Dst || ctx.SourcePort != 443 || ctx.DestPort != 50000 {
		t.Fatalf("source/destination fields = %#v", ctx)
	}
	if ctx.LocalIP != f.Dst || ctx.OtherIP != f.Src || ctx.LocalPort != 50000 || ctx.OtherPort != 443 {
		t.Fatalf("local/other fields = %#v", ctx)
	}
	if ctx.LocalMAC != f.DstMAC || ctx.OtherMAC != f.SrcMAC || ctx.SourceMAC != f.SrcMAC || ctx.DestMAC != f.DstMAC {
		t.Fatalf("local/other and source/destination MACs = %#v", ctx)
	}
	macMatch, err := evaluateNetifySoftDissectorExpression("src_mac == 00:11:22:33:44:55 && local_mac == 00:aa:bb:cc:dd:ee", ctx)
	if err != nil || !macMatch {
		t.Fatalf("MAC flow expressions = %v, %v; want true, nil", macMatch, err)
	}
	if ctx.AddressGroups == nil || !ctx.AddressGroups.ContainsIP("servers", f.Src) {
		t.Fatal("runtime address-group snapshot was not passed to the soft-dissector context")
	}
	matched, err := evaluateNetifySoftDissectorExpression("src_ip == @servers && local_ip == 192.168.1.10", ctx)
	if err != nil || !matched {
		t.Fatalf("flow expression using runtime address group = %v, %v; want true, nil", matched, err)
	}
	if err := a.SetNetifyAddressGroups(map[string][]string{"invalid": {"not-an-address"}}); err == nil {
		t.Fatal("invalid address-group replacement unexpectedly succeeded")
	}
	// A failed replacement must preserve the previous complete generation.
	ctx, ok = a.netifySoftDissectorContext(f, "", "", 0, 0)
	if !ok || ctx.AddressGroups == nil || !ctx.AddressGroups.ContainsIP("servers", f.Src) {
		t.Fatal("failed address-group replacement displaced the previous generation")
	}
	if err := a.SetNetifyAddressGroups(nil); err != nil {
		t.Fatalf("clear address groups: %v", err)
	}
	ctx, ok = a.netifySoftDissectorContext(f, "", "", 0, 0)
	if !ok || ctx.AddressGroups == nil || ctx.AddressGroups.ContainsIP("servers", f.Src) {
		t.Fatal("empty address-group generation did not clear the previous table")
	}
}

func TestNetify52SoftDissectorContextUsesNeighbourMACFallback(t *testing.T) {
	a := &Aggregator{
		cfg:   Config{LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}},
		ipMAC: map[string]string{"203.0.113.8": "00:11:22:33:44:55", "192.168.1.10": "00:aa:bb:cc:dd:ee"},
	}
	if err := a.SetNetifyAddressGroups(map[string][]string{
		"servers": {"00:11:22:33:44:55"},
		"clients": {"00:aa:bb:cc:dd:ee"},
	}); err != nil {
		t.Fatalf("set MAC groups: %v", err)
	}
	flow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("203.0.113.8"), Dst: netip.MustParseAddr("192.168.1.10"),
		SrcPort: 443, DstPort: 50000,
	}
	ctx, ok := a.netifySoftDissectorContext(flow, "", "", 0, 0)
	if !ok {
		t.Fatal("expected soft-dissector context")
	}
	if ctx.SourceMAC != a.ipMAC[flow.Src.String()] || ctx.DestMAC != a.ipMAC[flow.Dst.String()] ||
		ctx.LocalMAC != ctx.DestMAC || ctx.OtherMAC != ctx.SourceMAC {
		t.Fatalf("neighbour MAC fallback was not mapped to flow endpoints: %#v", ctx)
	}
	matched, err := evaluateNetifySoftDissectorExpression("src_mac == @servers && local_mac == @clients", ctx)
	if err != nil || !matched {
		t.Fatalf("MAC address-group expression = %v, %v; want true, nil", matched, err)
	}
}

func TestNetify52SourceDestinationExpressionsSurviveAmbiguousLocalMap(t *testing.T) {
	a := &Aggregator{cfg: Config{LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}}
	f := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("198.51.100.10"), Dst: netip.MustParseAddr("203.0.113.20"),
		SrcPort: 51000, DstPort: 443,
	}
	ctx, ok := a.netifySoftDissectorContext(f, "", "", 0, 0)
	if !ok {
		t.Fatal("source/destination expression context should exist without local/other orientation")
	}
	for _, expression := range []string{"src_ip == 198.51.100.10", "dst_ip == 203.0.113.0/24", "src_port == 51000", "dst_port == 443", "ip", "port"} {
		got, err := evaluateNetifySoftDissectorExpression(expression, ctx)
		if err != nil || !got {
			t.Fatalf("ambiguous-flow expression %q = %v, %v; want true, nil", expression, got, err)
		}
	}
	for _, expression := range []string{"local_ip", "other_ip == 203.0.113.20", "local_port == 51000", "other_port == 443"} {
		got, err := evaluateNetifySoftDissectorExpression(expression, ctx)
		if err != nil || got {
			t.Fatalf("unresolved local/other expression %q = %v, %v; want false, nil", expression, got, err)
		}
	}
}

func TestNetifySoftIPMappedAddressPreservesIPv6PrefixSemantics(t *testing.T) {
	ctx := netifySoftDissectorContext{SourceIP: netip.MustParseAddr("::ffff:192.0.2.1")}
	for _, expression := range []string{"src_ip == 192.0.2.0/24", "src_ip == ::/0", "src_ip == ::ffff:192.0.2.1"} {
		got, err := evaluateNetifySoftDissectorExpression(expression, ctx)
		if err != nil || !got {
			t.Fatalf("mapped IPv6 expression %q = %v, %v; want true, nil", expression, got, err)
		}
	}
}

func TestNetify52TLSVersionCipherECHAndMetadataExpressions(t *testing.T) {
	ctx := netifySoftDissectorContext{
		TLSVersion:     0x0304,
		TLSCipher:      0x1301,
		TLSCipherKnown: true,
		ECHVersion:     0xfe0d,
		TLSSNI:         "ech.example.test",
		TLSALPN:        "h2",
	}
	cases := []struct {
		expr string
		want bool
	}{
		{"tls_version", true},
		{"tls_version == 0x0304", true},
		{"tls_version >= 0x0303", true},
		{"tls_version == 'TLSv1.3'", true},
		{"tls_version == '1.3'", true},
		{"tls_version != 'TLSv1.2'", true},
		{"tls_version == 'rx:^TLSv1\\.3$'", true},
		{"tls_cipher", true},
		{"tls_cipher == 0x1301", true},
		{"tls_cipher == 'TLS_AES_128_GCM_SHA256'", true},
		{"tls_cipher != 'TLS_AES_256_GCM_SHA384'", true},
		{"tls_cipher == 'rx:AES_128_GCM'", true},
		{"ech_version", true},
		{"ech_version == 0xfe0d", true},
		{"ech_version == 'draft-13'", true},
		{"ech_version != 0x0001", true},
		{"tls_sni == 'ech.example.test'", true},
		{"tls_alpn == 'h2'", true},
	}
	for _, tc := range cases {
		got, err := evaluateNetifySoftDissectorExpression(tc.expr, ctx)
		if err != nil || got != tc.want {
			t.Fatalf("TLS expression %q = %v, %v; want %v, nil", tc.expr, got, err, tc.want)
		}
	}

	empty := netifySoftDissectorContext{}
	for _, expr := range []string{"!tls_version && !tls_cipher && !ech_version && !tls_sni && !tls_alpn", "tls_version != 0x0304", "tls_cipher != 0x1301", "ech_version != 0xfe0d"} {
		got, err := evaluateNetifySoftDissectorExpression(expr, empty)
		if err != nil || !got {
			t.Fatalf("empty TLS expression %q = %v, %v; want true, nil", expr, got, err)
		}
	}
	for _, expr := range []string{"tls_version < 0x0304", "tls_cipher < 0x1301", "ech_version < 0xfe0d"} {
		got, err := evaluateNetifySoftDissectorExpression(expr, empty)
		if err != nil || got {
			t.Fatalf("unset TLS ordering expression %q = %v, %v; want false, nil", expr, got, err)
		}
	}
}

func TestResolveLabelsWiresTLSVersionCipherAndECHFromFingerprintMap(t *testing.T) {
	dir := t.TempDir()
	signatures := filepath.Join(dir, "netify-apps.sig")
	expression := "tls_version == 'TLSv1.3' && tls_cipher == 'TLS_AES_128_GCM_SHA256' && ech_version == 0xfe0d && tls_alpn == 'h2' && tls_sni == 'ech.example.test';"
	body := "app:705:netify.ech-app\n" +
		"nsd:705:196:" + base64.StdEncoding.EncodeToString([]byte(expression)) + "\n"
	if err := os.WriteFile(signatures, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{
		OutputDir: dir, Interval: time.Second, Apps: true,
		NetifyAppsFile: signatures,
		LANPrefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	f := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("192.168.1.22"), Dst: netip.MustParseAddr("203.0.113.9"),
		SrcPort: 50000, DstPort: 443,
	}
	now := time.Unix(1_800_000_000, 0)
	a.L().flows[f.Key()] = &flowState{host: "ech.example.test", hostSrc: "sni"}
	fpKey := f.Src.String() + "|" + f.Dst.String() + "|50000|443"
	a.tlsFingerprintMap = map[string]tlsFingerprintMapEntry{
		fpKey: {
			Fingerprint: tlsClientHelloFingerprint{
				JA4:  "t13d1516h2_8daaf6152771_02713d6af862",
				ALPN: "h2", Transport: 't',
				NegotiatedVersion: 0x0304, Cipher: 0x1301, ServerHelloSeen: true, ECHVersion: 0xfe0d,
			},
			ExpiryUnix: float64(now.Unix() + 60),
		},
	}
	state := a.resolveLabels(f, f.Key(), trafficClass{remote: f.Dst.String(), remoteKey: f.Dst.String()}, f.Src.String(), now)
	if state.app != "ech-app" || state.appSrc != "netify-soft-dissector" {
		t.Fatalf("TLS metadata soft-dissector app = %q (%s), want ech-app", state.app, state.appSrc)
	}
	if got := netifySoftProtocolDisplayName(225); got != "" {
		t.Fatalf("unlisted Netify protocol ID 225 has display name %q; want unknown", got)
	}
}
