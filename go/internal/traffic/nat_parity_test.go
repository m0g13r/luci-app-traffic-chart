package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInboundDNATDNSLookupUsesOriginalTupleDestination(t *testing.T) {
	cases := []struct {
		name      string
		remote    string
		public    string
		backend   string
		lanPrefix string
	}{
		{
			name:   "IPv4 DNAT",
			remote: "203.0.113.9", public: "198.51.100.2", backend: "192.168.1.22",
			lanPrefix: "192.168.1.0/24",
		},
		{
			name:   "IPv6 DNAT",
			remote: "2001:db8:100:0:0:0:0:9", public: "2001:db8:ffff::2", backend: "fd00:1::22",
			lanPrefix: "fd00:1::/64",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dnsMap := filepath.Join(dir, "dns.map")
			dnsVer := dnsMap + ".ver"
			t0 := time.Unix(1800000000, 0)
			expiry := t0.Add(time.Hour).Unix()
			// The AWK app_account() path uses (clientip,dst) and
			// (rawrem,src) for an inbound flow. The conntrack reply.src
			// is deliberately a different, translated LAN backend.
			line := fmt.Sprintf("%s\t%s\tportforward.example.net\tPort Forward Service\t%d\t\t%d\n",
				tc.public, tc.remote, expiry, expiry)
			if err := os.WriteFile(dnsMap, []byte(line), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dnsVer, []byte("dnat-v1\n"), 0600); err != nil {
				t.Fatal(err)
			}

			prefix := netip.MustParsePrefix(tc.lanPrefix)
			remote := netip.MustParseAddr(tc.remote)
			public := netip.MustParseAddr(tc.public)
			backend := netip.MustParseAddr(tc.backend)
			f := Flow{
				Protocol: "tcp", State: "ESTABLISHED",
				Src: remote, Dst: public, SrcPort: 51000, DstPort: 443,
				ReplySrc: backend, ReplyDst: remote, ReplySPort: 8443, ReplyDPort: 51000,
				Bytes: [2]uint64{1000, 800}, Packets: [2]uint64{10, 8},
			}

			cfg := Config{
				OutputDir: dir, DNSMap: dnsMap, DNSOldMap: filepath.Join(dir, "dns.old"),
				Interval: time.Second, LANPrefixes: []netip.Prefix{prefix},
			}
			a := NewAggregator(cfg)
			class, ok := a.classify(f)
			wantDeviceKey := tc.backend
			if backend.Is6() {
				wantDeviceKey = hostIdentityAddrKey(backend)
			}
			if !ok || !class.inOriginal || class.deviceKey != wantDeviceKey {
				t.Fatalf("DNAT flow classification = %#v, ok=%t", class, ok)
			}

			a.Poll([]Flow{f}, t0) // warm baseline
			f.Bytes[0] += 200
			f.Bytes[1] += 100
			f.Packets[0]++
			f.Packets[1]++
			a.Poll([]Flow{f}, t0.Add(time.Second))

			app := a.apps["Port Forward Service"]
			if app == nil || app.InBytes != 200 || app.OutBytes != 100 {
				t.Fatalf("DNS app did not use original tuple dst %s (reply.src is %s): %#v; all=%v",
					tc.public, tc.backend, app, keysOf(a.apps))
			}
			host := a.hosts["example.net"]
			if host == nil || host.InBytes != 200 || host.OutBytes != 100 {
				t.Fatalf("DNS host attribution missing for DNAT flow: %#v; all=%v", host, keysOf(a.hosts))
			}
		})
	}
}

func TestInboundDNATSNIAndTranslatedServicePortUseWireTuples(t *testing.T) {
	cases := []struct {
		name, remote, public, backend, lanPrefix string
	}{
		{name: "IPv4 multi-stage DNAT final backend", remote: "203.0.113.9", public: "198.51.100.2", backend: "192.168.1.22", lanPrefix: "192.168.1.0/24"},
		{name: "IPv6 DNAT translated port", remote: "2001:db8:100:0:0:0:0:9", public: "2001:db8:ffff::2", backend: "fd00:1::22", lanPrefix: "fd00:1::/64"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			sniMap := filepath.Join(dir, "sni.map")
			now := time.Unix(1800000100, 0)
			expiry := now.Add(time.Hour).Unix()
			// The configured br-lan capture sees the forward packet after all
			// destination translations: remote:51000 -> final backend:9443.
			row := fmt.Sprintf("%s\t%s\t51000\t9443\tservice.example.net\t%d\n", tc.remote, tc.backend, expiry)
			if err := os.WriteFile(sniMap, []byte(row), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sniMap+".ver", []byte("nat-sni-v1\n"), 0600); err != nil {
				t.Fatal(err)
			}
			f := Flow{
				Protocol: "tcp", State: "ESTABLISHED",
				Src: netip.MustParseAddr(tc.remote), Dst: netip.MustParseAddr(tc.public), SrcPort: 51000, DstPort: 443,
				ReplySrc: netip.MustParseAddr(tc.backend), ReplyDst: netip.MustParseAddr(tc.remote), ReplySPort: 9443, ReplyDPort: 51000,
				Bytes: [2]uint64{1000, 800}, Packets: [2]uint64{10, 8},
			}
			a := NewAggregator(Config{
				OutputDir: dir, AppsMap: filepath.Join(dir, "apps.map"), SNIMap: sniMap,
				DNSMap: filepath.Join(dir, "dns.map"), DNSOldMap: filepath.Join(dir, "dns.old"),
				Interval: time.Second, LANPrefixes: []netip.Prefix{netip.MustParsePrefix(tc.lanPrefix)},
			})
			a.loadSNIMap(now)
			class, ok := a.classify(f)
			wantDeviceKey := tc.backend
			if backend := f.ReplySrc; backend.Is6() {
				wantDeviceKey = hostIdentityAddrKey(backend)
			}
			if !ok || !class.inOriginal || class.deviceKey != wantDeviceKey || class.remote != tc.remote {
				t.Fatalf("NAT flow classification = %#v, ok=%t", class, ok)
			}
			st := a.resolveLabels(f, f.Key(), class, tc.public, now)
			if st.host != "service.example.net" || st.hostSrc != "sni" {
				t.Fatalf("SNI host = %q from %q; wanted translated-flow SNI", st.host, st.hostSrc)
			}
			if st.sv != "tcp|443" {
				t.Fatalf("fallback port key = %q; want original public dport 443 (not translated 9443)", st.sv)
			}
		})
	}
}

func TestInboundIPv6FallbackUsesOriginalTupleDestinationPort(t *testing.T) {
	dir := t.TempDir()
	prefix := netip.MustParsePrefix("fd00:1::/64")
	f := Flow{
		Protocol: "tcp", State: "ESTABLISHED",
		Src:     netip.MustParseAddr("2001:db8:100::9"),
		Dst:     netip.MustParseAddr("fd00:1::22"),
		SrcPort: 443, DstPort: 50000,
		ReplySrc:   netip.MustParseAddr("fd00:1::22"),
		ReplyDst:   netip.MustParseAddr("2001:db8:100::9"),
		ReplySPort: 50000, ReplyDPort: 443,
		Bytes: [2]uint64{1000, 800}, Packets: [2]uint64{10, 8},
	}
	a := NewAggregator(Config{OutputDir: dir, Interval: time.Second, LANPrefixes: []netip.Prefix{prefix}})
	class, ok := a.classify(f)
	if !ok || class.port != 443 || !class.inOriginal {
		t.Fatalf("IPv6 inbound service classification = %#v, ok=%t", class, ok)
	}

	t0 := time.Unix(1800000000, 0)
	a.Poll([]Flow{f}, t0)
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if got := a.apps["[tcp]"]; got == nil || got.InBytes != 200 || got.OutBytes != 100 {
		t.Fatalf("IPv6 inbound fallback app = %#v; all=%v", got, keysOf(a.apps))
	}
	if len(a.flows) == 0 || a.flows[0].Port != "50000" {
		t.Fatalf("IPv6 inbound top-flow port = %#v; want original dport 50000", a.flows)
	}
}
