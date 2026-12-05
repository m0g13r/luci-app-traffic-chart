package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// attrParityFlow emits one ordinary conntrack record with cumulative counters.
// The fixture intentionally contains both router-WAN flows and LAN-to-router
// proxy service flows so ATTR_* can be compared end-to-end after every poll.
type attrParityFlow struct {
	proto, src, dst string
	sport, dport    int
	origPackets     uint64
	origBytes       uint64
	replyPackets    uint64
	replyBytes      uint64
}

func (f attrParityFlow) line() string {
	pnum := "6"
	if f.proto == "udp" {
		pnum = "17"
	}
	return fmt.Sprintf("ipv4 2 %s %s 300 ESTABLISHED src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d src=%s dst=%s sport=%d dport=%d packets=%d bytes=%d [ASSURED] mark=0 use=2\n",
		f.proto, pnum, f.src, f.dst, f.sport, f.dport, f.origPackets, f.origBytes,
		f.dst, f.src, f.dport, f.sport, f.replyPackets, f.replyBytes)
}

func attrParitySnapshots() ([]string, string) {
	flows := []attrParityFlow{
		// Router-originated WAN traffic, separately labelled as two apps.
		{proto: "tcp", src: "192.168.1.1", dst: "203.0.113.9", sport: 51000, dport: 443, origPackets: 10, origBytes: 1000, replyPackets: 10, replyBytes: 2000},
		{proto: "tcp", src: "192.168.1.1", dst: "203.0.113.10", sport: 51001, dport: 80, origPackets: 10, origBytes: 1000, replyPackets: 10, replyBytes: 2000},
		// Eligible direct proxy services for two LAN devices.
		{proto: "tcp", src: "192.168.1.10", dst: "192.168.1.1", sport: 52000, dport: 3128, origPackets: 10, origBytes: 1000, replyPackets: 10, replyBytes: 2000},
		{proto: "tcp", src: "192.168.1.11", dst: "192.168.1.1", sport: 52001, dport: 3128, origPackets: 10, origBytes: 1000, replyPackets: 10, replyBytes: 2000},
	}
	increments := [][][4]uint64{
		// First post-warm-up poll: exact 1:1 matches in both directions.
		{{4, 400, 8, 800}, {6, 600, 12, 1200}, {4, 400, 8, 800}, {6, 600, 12, 1200}},
		// Second poll: mismatched volumes exercise tolerance and residual pools.
		{{2, 200, 3, 300}, {3, 300, 5, 700}, {1, 100, 2, 300}, {4, 400, 6, 900}},
	}
	var snapshots []string
	for poll := 0; poll <= len(increments); poll++ {
		var b string
		for i := range flows {
			b += flows[i].line()
			if poll < len(increments) {
				d := increments[poll][i]
				flows[i].origPackets += d[0]
				flows[i].origBytes += d[1]
				flows[i].replyPackets += d[2]
				flows[i].replyBytes += d[3]
			}
		}
		snapshots = append(snapshots, b)
	}
	apps := "tcp|192.168.1.1|203.0.113.9|51000|443\tYouTube\tvideo.example\tflow\n" +
		"tcp|192.168.1.1|203.0.113.10|51001|80\tNetflix\tstream.example\tflow\n"
	return snapshots, apps
}

func TestAggregatorSeedATTRVariantsMatchShippedTrafficchartAggUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end ATTR differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}

	variants := []struct {
		name string
		env  []string
	}{
		{name: "default_selection", env: []string{"ATTR_TOTALS=1", "ATTR_MIN=1", "ATTR_SHARE=0", "ATTR_TOL=0.6", "ATTR_TOPAPPS=0"}},
		{name: "explicit_ports_and_topapps", env: []string{"ATTR_TOTALS=1", "ATTR_PORTS=3128", "ATTR_MIN=1", "ATTR_SHARE=1", "ATTR_TOL=0.6", "ATTR_TOPAPPS=1"}},
		{name: "excluded_port_no_pool", env: []string{"ATTR_TOTALS=1", "ATTR_SKIP_PORTS=3128", "ATTR_MIN=1", "ATTR_SHARE=0", "ATTR_TOL=1"}},
		{name: "allow_other_port_no_pool", env: []string{"ATTR_TOTALS=1", "ATTR_PORTS=8080", "ATTR_MIN=1", "ATTR_SHARE=0", "ATTR_TOL=1"}},
		{name: "max_one_app_and_device", env: []string{"ATTR_TOTALS=1", "ATTR_MIN=1", "ATTR_SHARE=0", "ATTR_TOL=1", "ATTR_MAX_APPS=1", "ATTR_MAX_DEVICES=1"}},
		{name: "exact_volume_only", env: []string{"ATTR_TOTALS=1", "ATTR_MIN=1", "ATTR_SHARE=0", "ATTR_TOL=0"}},
		{name: "totals_disabled", env: []string{"ATTR_TOTALS=0", "ATTR_MIN=1", "ATTR_SHARE=0", "ATTR_TOL=1"}},
	}
	for _, variant := range variants {
		variant := variant
		t.Run(variant.name, func(t *testing.T) {
			for _, key := range []string{"ATTR_TOTALS", "ATTR_PORTS", "ATTR_SKIP_PORTS", "ATTR_MIN", "ATTR_SHARE", "ATTR_TOL", "ATTR_TOPAPPS", "ATTR_MAX_APPS", "ATTR_MAX_DEVICES"} {
				t.Setenv(key, "")
			}
			var extra []string
			for _, item := range variant.env {
				var key, value string
				for i := 0; i < len(item); i++ {
					if item[i] == '=' {
						key, value = item[:i], item[i+1:]
						break
					}
				}
				t.Setenv(key, value)
				extra = append(extra, item)
			}
			snapshots, apps := attrParitySnapshots()
			dir := t.TempDir()
			appsPath := filepath.Join(dir, "apps.map")
			if err := os.WriteFile(appsPath, []byte(apps), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(appsPath+".ver", []byte("1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			want := runShippedAggSequence(t, bb, origDir, snapshots, seedHostsOut, dir, extra...)
			compareGoWithShipped(t, snapshots, want, appsPath, "")
		})
	}
}

func TestAggregatorSeedATTRUsesOriginalDNSAnyClientScopeUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-second BusyBox end-to-end ATTR/DNS differential")
	}
	bb := requireBusyBox(t)
	origDir := filepath.Join("..", "..", "..", "traffic-chart_original")
	if _, err := os.Stat(filepath.Join(origDir, "trafficchart-agg")); err != nil {
		t.Skipf("shipped original unavailable: %v", err)
	}

	const clientIP = "192.168.1.41"
	const mac = "aa:bb:cc:dd:ee:41"
	const remoteIP = "203.0.113.41"
	variants := []struct {
		name      string
		anyClient bool
		ambiguous bool
	}{
		{name: "disabled", anyClient: false},
		{name: "unique_cross_client", anyClient: true},
		{name: "ambiguous_cross_client", anyClient: true, ambiguous: true},
	}
	for _, variant := range variants {
		variant := variant
		t.Run(variant.name, func(t *testing.T) {
			dir := t.TempDir()
			expiry := time.Now().Add(time.Hour).Unix()
			var dns strings.Builder
			fmt.Fprintf(&dns, "%s\t%s\tstream.cdn.example.net\t\t%d\tcategory-video\t%d\n", clientIP, remoteIP, expiry, expiry)
			if variant.ambiguous {
				fmt.Fprintf(&dns, "%s\t%s\tmedia.other.example.org\t\t%d\tcategory-video\t%d\n", "192.168.1.42", remoteIP, expiry, expiry)
			}
			dnsMap := filepath.Join(dir, "dns.map")
			if err := os.WriteFile(dnsMap, []byte(dns.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dnsMap+".ver", []byte("1\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			flows := []attrParityFlow{
				{proto: "tcp", src: "192.168.1.1", dst: remoteIP, sport: 50000, dport: 443},
				{proto: "tcp", src: clientIP, dst: "192.168.1.1", sport: 51000, dport: 3128},
			}
			increments := [][][4]uint64{
				{{0, 0, 0, 0}, {0, 0, 0, 0}},
				{{10, 1000, 0, 0}, {0, 0, 0, 0}},
				{{0, 0, 0, 0}, {10, 950, 0, 0}},
				{{2, 200, 0, 0}, {2, 190, 0, 0}},
			}
			var snapshots []string
			for poll := 0; poll <= len(increments); poll++ {
				var b strings.Builder
				for i := range flows {
					b.WriteString(flows[i].line())
					if poll < len(increments) {
						d := increments[poll][i]
						flows[i].origPackets += d[0]
						flows[i].origBytes += d[1]
						flows[i].replyPackets += d[2]
						flows[i].replyBytes += d[3]
					}
				}
				snapshots = append(snapshots, b.String())
			}

			any := "0"
			if variant.anyClient {
				any = "1"
			}
			extra := []string{
				"DNS_ANY_CLIENT=" + any, "ALERT_GROUPS=category-video",
				"ATTR_TOTALS=1", "ATTR_PORTS=3128", "ATTR_MIN=100",
				"ATTR_SHARE=0", "ATTR_TOL=0.6", "ATTR_TOPAPPS=0",
			}
			hosts := "I\t" + clientIP + "\t" + mac + "\n" +
				"N\t" + mac + "\tstream-client\nR\t192.168.1.1\n"
			want := runShippedAggSequence(t, bb, origDir, snapshots, hosts, dir, extra...)
			t.Setenv("DNS_ANY_CLIENT", any)
			t.Setenv("ALERT_GROUPS", "category-video")
			t.Setenv("ATTR_TOTALS", "1")
			t.Setenv("ATTR_PORTS", "3128")
			t.Setenv("ATTR_MIN", "100")
			t.Setenv("ATTR_SHARE", "0")
			t.Setenv("ATTR_TOL", "0.6")
			t.Setenv("ATTR_TOPAPPS", "0")
			compareGoWithShipped(t, snapshots, want, "", "", func(a *Aggregator, _ time.Time) {
				a.cfg.DNSMap = dnsMap
				a.cfg.DNSOldMap = filepath.Join(dir, "dns.old")
				a.cfg.DNSAnyClient = variant.anyClient
				a.cfg.AlertGroups = []string{"category-video"}
				a.ipMAC[clientIP] = mac
				a.macName[mac] = "stream-client"
				a.macIPv4[mac] = clientIP
			})
		})
	}
}
