package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLegacyAlertMatchSubstringAndGlob(t *testing.T) {
	cases := []struct {
		value string
		terms []string
		want  bool
	}{
		{"TikTok Live", []string{"tiktok"}, true},
		{"AdultVideo", []string{"*adult*"}, true},
		{"cdn1.example", []string{"cdn?.example"}, true},
		{"safe.example", []string{"adult", "*malware*"}, false},
		{"anything", nil, false},
	}
	for _, tc := range cases {
		if got := legacyAlertMatch(tc.value, tc.terms); got != tc.want {
			t.Errorf("legacyAlertMatch(%q, %v)=%v want %v", tc.value, tc.terms, got, tc.want)
		}
	}
}

func TestHistoryTopKKeepsSmallWarnedEntries(t *testing.T) {
	h := newHistoryAccumulator(time.Unix(1_800_000_000, 0))
	for i := 0; i < 18; i++ {
		key := fmt.Sprintf("regular-%02d", i)
		h.apps[key] = &Counts{InBytes: uint64(10_000 - i*100)}
		h.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: uint64(10_000 - i*100)}}
		deviceKey := fmt.Sprintf("02:00:00:00:00:%02x", i)
		h.devices[deviceKey] = &DeviceRow{Name: key, Counts: Counts{InBytes: uint64(10_000 - i*100)}}
	}
	h.apps["tiny-app ⚠"] = &Counts{InBytes: 1, Warn: true}
	h.hosts["tiny.example ⚠"] = &HostRow{Name: "tiny.example ⚠", Counts: Counts{InBytes: 1}, Warn: true}
	h.devices["02:00:00:00:00:fe"] = &DeviceRow{Name: "tiny-device", Counts: Counts{InBytes: 1}, Warn: true}

	bucket := h.bucket(time.Unix(1_800_000_300, 0), false)
	if _, ok := bucket.A["tiny-app ⚠"]; !ok {
		t.Fatal("warned application was folded into (other)")
	}
	if _, ok := bucket.H["tiny.example ⚠"]; !ok {
		t.Fatal("warned host was folded into (other)")
	}
	device, ok := bucket.D["02:00:00:00:00:fe"]
	if !ok {
		t.Fatal("warned device was folded into (other)")
	}
	if len(device) < 3 || !strings.HasSuffix(device[2].(string), warningMarker) {
		t.Fatalf("warned device label missing marker: %#v", device)
	}
}

func TestHistoryRelatedTopFivePrioritizesWarnedEntry(t *testing.T) {
	items := map[string]*historyRelated{}
	for i := 0; i < 8; i++ {
		key := fmt.Sprintf("host-%d", i)
		items[key] = &historyRelated{Name: key, InBytes: uint64(1000 - i*10)}
	}
	items["small-warning"] = &historyRelated{Name: "small-warning ⚠", InBytes: 1, Warn: true}
	rows := historyRelatedRows(items, false)
	if len(rows) != historyRelatedLimit {
		t.Fatalf("related row count=%d want=%d", len(rows), historyRelatedLimit)
	}
	if got := rows[0].([]any)[0]; got != "small-warning ⚠" {
		t.Fatalf("warned relation not prioritized: first=%v", got)
	}
}

func TestWarningMarkerIsPreservedInHistoryKeys(t *testing.T) {
	if got := historyKey("blocked.example ⚠"); got != "blocked.example ⚠" {
		t.Fatalf("warning marker was lost in history key: %q", got)
	}
}

func TestPollMarksLegacyAlertAppAndHistoryHost(t *testing.T) {
	dir := t.TempDir()
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	appsMap := dir + "/apps.map"
	appKey := fmt.Sprintf("%s|%s|%s|%d|%d", flow.Protocol, addrKey(flow.Src), addrKey(flow.Dst), flow.SrcPort, flow.DstPort)
	if err := os.WriteFile(appsMap, []byte(appKey+"\tAdultVideo\twatch.example\tflow\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		OutputDir: dir, Interval: time.Second, LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:     map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
		AlertKeywords: []string{"*adult*"}, Tooltips: true, HistoryDetail: true,
		AppsMap: appsMap, DNSMap: dir + "/missing-dns.map", DNSOldMap: dir + "/missing-dns.old", SNIMap: dir + "/missing-sni.map",
	}
	a := NewAggregator(cfg)
	t0 := time.Unix(1_800_000_000, 0)
	a.Poll([]Flow{flow}, t0) // warm baseline
	flow.Bytes[0] += 200
	flow.Bytes[1] += 100
	a.Poll([]Flow{flow}, t0.Add(time.Second))
	if len(a.flows) != 1 || a.flows[0].App != "AdultVideo ⚠" {
		t.Fatalf("flow alert label missing: %#v", a.flows)
	}
	if row := a.hosts["watch.example ⚠"]; row == nil || row.Name != "watch.example ⚠" || !row.Warn {
		t.Fatalf("live host alert not retained: %#v", row)
	}
	if _, ok := a.histApps["AdultVideo ⚠"]; !ok {
		t.Fatalf("history app alert key missing: %#v", a.histApps)
	}
	if row := a.histHosts["watch.example ⚠"]; row == nil || !row.Warn {
		t.Fatalf("history host alert missing: %#v", row)
	}
	if related := historyRelatedRows(a.histRelations.deviceApps["192.168.1.22"], false); len(related) == 0 || related[0].([]any)[0] != "AdultVideo ⚠" {
		t.Fatalf("warned application missing from history device tooltip: %#v", related)
	}
}

func TestApplicationLimitFoldsOverflowIntoOther(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), AppMax: 1, AppMaxSet: true})
	if got := a.limitApplicationName("App One"); got != "App One" {
		t.Fatalf("first application unexpectedly folded: %q", got)
	}
	a.apps["App One"] = &Counts{}
	if got := a.limitApplicationName("App Two"); got != "(other)" {
		t.Fatalf("overflow app was not folded: %q", got)
	}
	if got := a.limitApplicationName("App One"); got != "App One" {
		t.Fatalf("known app should remain individually named: %q", got)
	}
}

func TestApplicationLimitZeroFoldsAllApps(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), AppMax: 0, AppMaxSet: true})
	if got := a.limitApplicationName("App One"); got != "(other)" {
		t.Fatalf("app_max=0 should fold every app, got %q", got)
	}
}
