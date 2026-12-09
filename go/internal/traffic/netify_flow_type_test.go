package traffic

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestNetifyFlowAddressTypeAndOtherTypePort(t *testing.T) {
	a := &Aggregator{cfg: Config{
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("198.51.100.2"): true},
	}}
	cases := []struct {
		name string
		src  string
		dst  string
		want string
	}{
		{"local-to-remote", "192.168.1.20", "203.0.113.9", netifyOtherRemote},
		{"remote-to-router", "203.0.113.9", "198.51.100.2", netifyOtherRemote},
		{"two-local-endpoints", "192.168.1.20", "192.168.1.21", netifyOtherLocal},
		{"reserved-ipv4-pair", "10.1.2.3", "172.16.1.2", netifyOtherLocal},
		{"reserved-ipv6-pair", "fd00::10", "fe80::20", netifyOtherUnknown},
		{"multicast", "224.0.0.251", "192.168.1.20", netifyOtherMulticast},
		{"broadcast", "255.255.255.255", "192.168.1.20", netifyOtherBroadcast},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := a.netifyOtherType(netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst))
			if got != tc.want {
				t.Fatalf("other_type(%s,%s)=%q, want %q", tc.src, tc.dst, got, tc.want)
			}
		})
	}
}

func TestNetifyFlowOriginPort(t *testing.T) {
	a := &Aggregator{cfg: Config{
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}}
	cases := []struct {
		name string
		src  string
		dst  string
		want string
	}{
		{"local-initiates", "192.168.1.20", "203.0.113.9", "local"},
		{"remote-initiates", "203.0.113.9", "192.168.1.20", "other"},
		{"reserved-initiates", "10.2.3.4", "203.0.113.9", "local"},
		{"remote-to-reserved", "203.0.113.9", "10.2.3.4", "other"},
		{"no-local-or-reserved-side", "203.0.113.9", "198.51.100.8", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := a.netifyFlowOrigin(netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst))
			if got != tc.want {
				t.Fatalf("origin(%s,%s)=%q, want %q", tc.src, tc.dst, got, tc.want)
			}
		})
	}
}

func TestNetifyFlowIPNATPortAndAddressTranslation(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.1.0/24")
	wan := netip.MustParseAddr("198.51.100.2")
	a := &Aggregator{cfg: Config{LANPrefixes: []netip.Prefix{lan}, RouterIPs: map[netip.Addr]bool{wan: true}}}
	remote := netip.MustParseAddr("203.0.113.9")
	client := netip.MustParseAddr("192.168.1.20")
	cases := []struct {
		name string
		flow Flow
		want bool
	}{
		{
			name: "untranslated",
			flow: Flow{Src: client, Dst: remote, SrcPort: 51000, DstPort: 443,
				ReplySrc: remote, ReplyDst: client, ReplySPort: 443, ReplyDPort: 51000},
			want: false,
		},
		{
			name: "source-address-and-port-translated",
			flow: Flow{Src: client, Dst: remote, SrcPort: 51000, DstPort: 443,
				ReplySrc: remote, ReplyDst: wan, ReplySPort: 443, ReplyDPort: 61000},
			want: true,
		},
		{
			name: "port-only-translation",
			flow: Flow{Src: client, Dst: remote, SrcPort: 51000, DstPort: 443,
				ReplySrc: remote, ReplyDst: client, ReplySPort: 443, ReplyDPort: 62000},
			want: true,
		},
		{
			name: "missing-reply-tuple",
			flow: Flow{Src: client, Dst: remote, SrcPort: 51000, DstPort: 443},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := a.netifyFlowIPNAT(tc.flow); got != tc.want {
				t.Fatalf("ip_nat=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestNetifySoftDissectorAgentFlowFields(t *testing.T) {
	a := &Aggregator{cfg: Config{
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("198.51.100.2"): true},
	}}
	flow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("192.168.1.20"), Dst: netip.MustParseAddr("203.0.113.9"),
		SrcPort: 51000, DstPort: 443,
		ReplySrc: netip.MustParseAddr("203.0.113.9"), ReplyDst: netip.MustParseAddr("198.51.100.2"),
		ReplySPort: 443, ReplyDPort: 61000,
	}
	ctx, ok := a.netifySoftDissectorContext(flow, "", "", 0, 0)
	if !ok {
		t.Fatal("flow context not built")
	}
	if !ctx.IPNAT || ctx.OtherType != netifyOtherRemote || ctx.Origin != "local" {
		t.Fatalf("Netify flow fields = ip_nat:%t other_type:%q origin:%q", ctx.IPNAT, ctx.OtherType, ctx.Origin)
	}
	for _, expr := range []string{
		"ip_nat", "ip_nat == true", "ip_nat != false",
		"other_type == other_remote", "other_type != other_local",
		"origin", "origin == origin_local", "origin != origin_other",
	} {
		got, err := evaluateNetifySoftDissectorExpression(expr, ctx)
		if err != nil || !got {
			t.Fatalf("%q = %t, %v; want true", expr, got, err)
		}
	}
	for _, expr := range []string{"! ip_nat", "ip_nat == false", "other_type == other_local", "origin == origin_other"} {
		got, err := evaluateNetifySoftDissectorExpression(expr, ctx)
		if err != nil || got {
			t.Fatalf("%q = %t, %v; want false", expr, got, err)
		}
	}
}

func TestNetifyFlowEventIncludesAgentNATAndOtherTypeFields(t *testing.T) {
	a := &Aggregator{cfg: Config{
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("198.51.100.2"): true},
	}}
	flow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("192.168.1.20"), Dst: netip.MustParseAddr("203.0.113.9"),
		SrcPort: 51000, DstPort: 443,
		ReplySrc: netip.MustParseAddr("203.0.113.9"), ReplyDst: netip.MustParseAddr("198.51.100.2"),
		ReplySPort: 443, ReplyDPort: 61000,
	}
	event := a.buildNetifyFlowEvent(flow, flow.Key(), trafficClass{}, nil, time.Unix(100, 0), time.Unix(90, 0))
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got["ip_nat"] != true || got["other_type"] != netifyOtherRemote {
		t.Fatalf("serialized Agent fields missing or wrong: %s", payload)
	}
}
