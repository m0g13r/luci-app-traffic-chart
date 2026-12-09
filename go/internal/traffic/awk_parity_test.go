package traffic

// Paritaetstest gegen das awk-Original (trafficchart-agg): gleiches Szenario,
// gleiche dns.map/apps.map; die Soll-Werte stammen aus einem echten Lauf des
// Originals (mawk) mit denselben Eingaben.

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAwkParityLabelsAndTotals(t *testing.T) {
	dir := t.TempDir()
	exp := int64(1800000000 + 3000)
	dns := fmt.Sprintf("192.168.1.10\t93.184.216.34\tcdn.example.co.uk\tExample\t%d\tcategory-porn\t%d\n"+
		"192.168.1.11\t1.1.1.1\tone.one.one.one\t\t%d\t\t%d\n", exp, exp, exp, exp)
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "dns.map"), []byte(dns), 0600))
	must(os.WriteFile(filepath.Join(dir, "dns.map.ver"), []byte("v1\n"), 0600))
	must(os.WriteFile(filepath.Join(dir, "apps.map"), []byte("udp|192.168.1.10|151.101.1.1|41000|443\tfastly-app\tfastly.net\ta\n"), 0600))
	must(os.WriteFile(filepath.Join(dir, "apps.map.ver"), []byte("v1\n"), 0600))
	cfg := Config{
		OutputDir: dir, DNSMap: filepath.Join(dir, "dns.map"), DNSOldMap: filepath.Join(dir, "dns.old"),
		AppsMap: filepath.Join(dir, "apps.map"), SNIMap: filepath.Join(dir, "sni.map"),
		Interval: 2 * time.Second, AlertGroups: []string{"category-porn"}, AppMax: 400, HostMax: 512, RowKeep: 40,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	mk := func(m uint64) []Flow {
		line := func(s string, args ...any) Flow {
			f, err := parseConntrackFixture(fmt.Sprintf(s, args...))
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
		return []Flow{
			line("ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.10 dst=93.184.216.34 sport=50000 dport=443 packets=%d bytes=%d src=93.184.216.34 dst=203.0.113.5 sport=443 dport=50000 packets=%d bytes=%d", 10*m, 5000*m, 12*m, 90000*m),
			line("ipv4 2 udp 17 20 src=192.168.1.11 dst=1.1.1.1 sport=40000 dport=53 packets=%d bytes=%d src=1.1.1.1 dst=192.168.1.11 sport=53 dport=40000 packets=%d bytes=%d", 2*m, 140*m, 2*m, 300*m),
			line("ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.12 dst=198.51.100.7 sport=51000 dport=22 packets=%d bytes=%d src=198.51.100.7 dst=203.0.113.5 sport=22 dport=51000 packets=%d bytes=%d", 30*m, 20000*m, 40*m, 900000*m),
			line("ipv4 2 udp 17 20 src=192.168.1.10 dst=151.101.1.1 sport=41000 dport=443 packets=%d bytes=%d src=151.101.1.1 dst=192.168.1.10 sport=443 dport=41000 packets=%d bytes=%d", 50*m, 70000*m, 60*m, 800000*m),
		}
	}
	t0 := time.Unix(1800000000, 0)
	a.Poll(mk(1), t0)
	a.Poll(mk(3), t0.Add(2*time.Second))
	// Flows ohne Netify-Label werden (wie im Original) APP_HOLD-1 Intervalle
	// gehalten und danach unter dem Rueckfallnamen gebucht.
	for i := 2; i <= 5; i++ {
		a.Poll(mk(3), t0.Add(time.Duration(2*i)*time.Second))
	}

	// Soll aus dem awk-Lauf: in_bytes/out_bytes je Anwendung und Ziel.
	apps := map[string][2]uint64{
		"DNS": {600, 280}, "Example ⚠": {180000, 10000}, "Fastly App": {1600000, 140000}, "SSH": {1800000, 40000},
	}
	for name, want := range apps {
		got := a.apps[name]
		if got == nil || got.InBytes != want[0] || got.OutBytes != want[1] {
			t.Errorf("app %q = %#v, awk = %v (apps: %v)", name, got, want, keysOf(a.apps))
		}
	}
	hosts := map[string][2]uint64{
		"198.51.100.7": {1800000, 40000}, "example.co.uk ⚠": {180000, 10000}, "fastly.net": {1600000, 140000}, "one.one": {600, 280},
	}
	for name, want := range hosts {
		got := a.hosts[name]
		if got == nil || got.InBytes != want[0] || got.OutBytes != want[1] {
			t.Errorf("host %q = %#v, awk = %v (hosts: %v)", name, got, want, keysOf(a.hosts))
		}
	}
}

func keysOf[V any](m map[string]V) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}
