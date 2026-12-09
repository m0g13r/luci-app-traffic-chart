package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func newOrderTestAggregator(t *testing.T) *Aggregator {
	t.Helper()
	return NewAggregator(Config{Interval: 4 * time.Second, OutputDir: t.TempDir(), RowKeep: 2})
}

// The original dev_key() books a new device on "(other)" once 256 keys exist,
// and records the key in dseen. The Go table and its BusyBox hash walk must
// match BusyBox awk for the cap, the (other) insertion and the walk order.
func TestDeviceTableCapAndWalkOrderMatchBusyBoxAWK(t *testing.T) {
	const total = 300
	var src strings.Builder
	src.WriteString("BEGIN {\n")
	fmt.Fprintf(&src, "  for (i = 1; i <= %d; i++) {\n", total)
	src.WriteString("    key = sprintf(\"02:00:00:00:%02x:%02x\", int(i / 256), i % 256)\n")
	src.WriteString("    if (!(key in dseen) && ndev >= 256) key = \"(other)\"\n")
	src.WriteString("    if (!(key in dseen)) { dseen[key] = 1; ndev++ }\n")
	src.WriteString("    print \"K \" key\n  }\n")
	src.WriteString("  print \"N \" ndev\n  for (k in dseen) print \"W \" k\n}\n")
	want := runBusyBoxAWK(t, src.String())

	a := newOrderTestAggregator(t)
	var got []string
	for i := 1; i <= total; i++ {
		key := fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256)
		got = append(got, "K "+a.capDeviceKey(key))
	}
	got = append(got, fmt.Sprintf("N %d", a.deviceAWKOrder.Len()))
	for _, key := range a.deviceAWKOrder.Keys() {
		got = append(got, "W "+key)
	}
	if len(got) != len(want) {
		t.Fatalf("line count Go=%d BusyBox=%d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("line %d: Go=%q BusyBox=%q", i, got[i], want[i])
		}
	}
}

func TestDeviceCapNeverRedirectsRouterOrKnownDevices(t *testing.T) {
	a := newOrderTestAggregator(t)
	for i := 0; i < deviceTableMax; i++ {
		a.capDeviceKey(fmt.Sprintf("dev-%03d", i))
	}
	if got := a.capDeviceKey("dev-007"); got != "dev-007" {
		t.Fatalf("known device redirected to %q", got)
	}
	if got := a.capDeviceKey("router"); got != "router" {
		t.Fatalf("router_key() must not be capped, got %q", got)
	}
	if got := a.capDeviceKey("brand-new"); got != "(other)" {
		t.Fatalf("new device beyond the cap = %q, want (other)", got)
	}
}

// Runs the shipped row_keep()/kt_ins() with BusyBox awk over equal scores and
// compares the retained device set with foldLiveDevices().
func TestFoldLiveDevicesMatchesShippedRowKeepOnTies(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped aggregator: %v", err)
	}
	rowKeep, err := extractAWKFunction(string(reference), "row_keep")
	if err != nil {
		t.Fatal(err)
	}
	ktIns, err := extractAWKFunction(string(reference), "kt_ins")
	if err != nil {
		t.Fatal(err)
	}
	// Insertion order is deliberately neither sorted nor reversed.
	keys := []string{"02:aa:00:00:00:05", "02:aa:00:00:00:01", "02:aa:00:00:00:09", "02:aa:00:00:00:03",
		"02:aa:00:00:00:07", "02:aa:00:00:00:02", "02:aa:00:00:00:08", "02:aa:00:00:00:04",
		"02:aa:00:00:00:06", "02:aa:00:00:00:0a", "02:aa:00:00:00:0b", "02:aa:00:00:00:0c"}
	for _, limit := range []int{2, 3, 5} {
		var src strings.Builder
		fmt.Fprintf(&src, "BEGIN {\n  ROW_KEEP = %d\n", limit)
		for _, k := range keys {
			fmt.Fprintf(&src, "  dseen[\"%s\"] = 1; dib[\"%s\"] = 100; dob[\"%s\"] = 0; rt_in[\"d\" SUBSEP \"%s\"] = 10; rt_out[\"d\" SUBSEP \"%s\"] = 0\n", k, k, k, k, k)
		}
		src.WriteString("  row_keep(\"d\", dseen, dib, dob, keep)\n")
		src.WriteString("  for (k in keep) print k\n}\n")
		src.WriteString(ktIns + "\n" + rowKeep + "\n")
		wantLines := runBusyBoxAWK(t, src.String())
		sort.Strings(wantLines)

		a := newOrderTestAggregator(t)
		for _, k := range keys {
			a.devices[k] = &DeviceRow{Name: k, Counts: Counts{InBytes: 100, InBPS: 10}}
			a.noteDevice(k)
		}
		folded := foldLiveDevices(a.devices, limit, a.awkOrders().devices)
		var got []string
		for k := range folded {
			if k != "(other)" {
				got = append(got, k)
			}
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(wantLines, ",") {
			t.Fatalf("ROW_KEEP=%d retained devices differ:\n Go     =%v\n BusyBox=%v", limit, got, wantLines)
		}
	}
}

func TestHistoryDevicesUseAWKHashWalkOrderForEqualScores(t *testing.T) {
	h := &historyAccumulator{devices: make(map[string]*DeviceRow)}
	var order []string
	for i := 11; i >= 0; i-- { // deliberately reverse-lexical walk order
		key := fmt.Sprintf("02:bb:00:00:00:%02x", i)
		h.devices[key] = &DeviceRow{Name: key, Counts: Counts{InBytes: 100}}
		order = append(order, key)
	}
	rows := compactHistoryDevices(h, false, order)
	for _, key := range order[:8] {
		if _, ok := rows[historyKey(key)]; !ok {
			t.Fatalf("AWK-earlier equal-score device %q was folded: %#v", key, rows)
		}
	}
	if _, ok := rows[historyKey(order[8])]; ok {
		t.Fatalf("device %q beyond the first eight AWK candidates must fold into (other)", order[8])
	}
	if other := rows["(other)"]; len(other) < 2 || other[0] != uint64(400) {
		t.Fatalf("other=%#v, want 400 bytes in", other)
	}
}

func TestHistoryAppsUseAWKHashWalkOrderForEqualScores(t *testing.T) {
	h := &historyAccumulator{apps: make(map[string]*Counts)}
	var order []string
	for i := 14; i >= 0; i-- {
		key := fmt.Sprintf("app-%02d", i)
		h.apps[key] = &Counts{InBytes: 50}
		order = append(order, key)
	}
	rows := compactHistoryApps(h, false, order)
	for _, key := range order[:12] {
		if _, ok := rows[historyKey(key)]; !ok {
			t.Fatalf("AWK-earlier equal-score app %q was folded: %#v", key, rows)
		}
	}
	if _, ok := rows[historyKey(order[12])]; ok {
		t.Fatalf("app %q must fold into (other)", order[12])
	}
}

func TestDeviceMergeMaintainsDseenOrderAndResetClearsIt(t *testing.T) {
	a := newOrderTestAggregator(t)
	a.devices["192.0.2.7"] = &DeviceRow{Name: "192.0.2.7", Counts: Counts{InBytes: 10}}
	a.noteDevice("192.0.2.7")
	a.mergeDeviceIdentity("192.0.2.7", "02:cc:00:00:00:01", "host", "192.0.2.7")
	if a.deviceAWKOrder.Contains("192.0.2.7") || !a.deviceAWKOrder.Contains("02:cc:00:00:00:01") {
		t.Fatalf("dev_merge order not maintained: %v", a.deviceAWKOrder.Keys())
	}
	if a.deviceAWKOrder.Len() != 1 {
		t.Fatalf("ndev=%d, want 1", a.deviceAWKOrder.Len())
	}
	a.noteApp("youtube")
	a.Reset(time.Now())
	if a.deviceAWKOrder.Len() != 0 || a.appAWKOrder.Len() != 0 {
		t.Fatalf("history reset must empty aseen/dseen walks: dev=%d app=%d", a.deviceAWKOrder.Len(), a.appAWKOrder.Len())
	}
}

func TestWiFiSampleBeyondDeviceCapIsBookedOnOther(t *testing.T) {
	a := newOrderTestAggregator(t)
	for i := 0; i < deviceTableMax; i++ {
		a.capDeviceKey(fmt.Sprintf("dev-%03d", i))
	}
	mac := "aa:bb:cc:dd:ee:01"
	a.applyWiFiSample(map[string]WiFiCounter{mac: {TXBytes: 100, RXBytes: 50, TXPackets: 10, RXPackets: 5}})
	a.applyWiFiSample(map[string]WiFiCounter{mac: {TXBytes: 400, RXBytes: 250, TXPackets: 30, RXPackets: 15}})
	if a.devices[mac] != nil {
		t.Fatalf("station beyond the 256-device cap got its own row")
	}
	other := a.devices["(other)"]
	if other == nil || other.InBytes != 300 || other.OutBytes != 200 {
		t.Fatalf("(other) row = %#v, want in=300 out=200", other)
	}
	if !a.wifiActive[mac] || !a.wifiActive["(other)"] {
		t.Fatalf("wifi_cur must mark both the station and (other): %#v", a.wifiActive)
	}
}

func TestWiFiPassOnlySetsHostnameAndPreservesExistingIPv4Display(t *testing.T) {
	a := newOrderTestAggregator(t)
	macWithoutName := "aa:bb:cc:dd:ee:11"
	ipWithoutName := "192.168.1.11"
	a.macIPv4[macWithoutName] = ipWithoutName

	macWithName := "aa:bb:cc:dd:ee:12"
	ipWithName := "192.168.1.12"
	a.macIPv4[macWithName] = ipWithName
	a.macName[macWithName] = "Living Room/TV"

	macWithPriorIdentity := "aa:bb:cc:dd:ee:13"
	ipWithPriorIdentity := "192.168.1.13"
	a.macIPv4[macWithPriorIdentity] = ipWithPriorIdentity
	a.deviceDisplay[macWithPriorIdentity] = deviceDisplay{name: ipWithPriorIdentity, ip: ipWithPriorIdentity}
	a.devices[macWithPriorIdentity] = &DeviceRow{Name: ipWithPriorIdentity, IP: ipWithPriorIdentity}
	a.histDevices[macWithPriorIdentity] = &DeviceRow{Name: ipWithPriorIdentity, IP: ipWithPriorIdentity}

	a.applyWiFiSample(map[string]WiFiCounter{
		macWithoutName:       {TXBytes: 100, RXBytes: 50},
		macWithName:          {TXBytes: 200, RXBytes: 80},
		macWithPriorIdentity: {TXBytes: 300, RXBytes: 90},
	})

	if got := a.devices[macWithoutName]; got == nil || got.Name != macWithoutName || got.IP != "" {
		t.Fatalf("Wi-Fi-only client invented an IPv4 display label: %#v", got)
	}
	if got := a.histDevices[macWithoutName]; got == nil || got.Name != macWithoutName || got.IP != "" {
		t.Fatalf("Wi-Fi-only history row invented an IPv4 display label: %#v", got)
	}
	if got := a.devices[macWithName]; got == nil || got.Name != "Living Room_TV" || got.IP != "" {
		t.Fatalf("Wi-Fi hname did not set only dname: %#v", got)
	}
	if got := a.devices[macWithPriorIdentity]; got == nil || got.Name != ipWithPriorIdentity || got.IP != ipWithPriorIdentity {
		t.Fatalf("Wi-Fi pass erased an IPv4 label already learned by dev_key: %#v", got)
	}
}

// skip_json() picks the first strictly largest unused skip_ip entry in
// `for (k in skip_ip)` order; equal totals must keep BusyBox's walk order.
func TestSkipTopTiesFollowBusyBoxWalkLikeShippedSkipJSON(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped aggregator: %v", err)
	}
	skipJSON, err := extractAWKFunction(string(reference), "skip_json")
	if err != nil {
		t.Fatal(err)
	}
	type src struct {
		addr  string
		bytes uint64
	}
	sources := []src{
		{"203.0.113.9", 700}, {"203.0.113.2", 700}, {"198.51.100.40", 700}, {"198.51.100.7", 700},
		{"192.0.2.77", 700}, {"192.0.2.5", 700}, {"203.0.113.200", 900}, {"198.51.100.1", 300},
		{"192.0.2.250", 700}, {"203.0.113.31", 700}, {"198.51.100.99", 50},
	}
	var awk strings.Builder
	awk.WriteString("function v6short(a) { return a }\nBEGIN {\n  skip_cum = 123\n")
	for _, s := range sources {
		fmt.Fprintf(&awk, "  skip_ip[\"%s\"] = %d\n", s.addr, s.bytes)
	}
	awk.WriteString("  print skip_json()\n}\n")
	awk.WriteString(skipJSON + "\n")
	lines := runBusyBoxAWK(t, awk.String())
	if len(lines) != 1 {
		t.Fatalf("unexpected BusyBox output: %v", lines)
	}

	a := newOrderTestAggregator(t)
	for _, s := range sources {
		a.skipByIP[s.addr] = s.bytes
		a.skipIPOrder.Insert(s.addr)
	}
	var parts []string
	for _, row := range a.skipTopRows() {
		parts = append(parts, fmt.Sprintf("[\"%s\",%d]", row[0], row[1]))
	}
	got := fmt.Sprintf(",\"skip_bytes\":123,\"skip_top\":[%s]", strings.Join(parts, ","))
	if got != lines[0] {
		t.Fatalf("skip_top differs:\n Go     =%s\n BusyBox=%s", got, lines[0])
	}
}

func TestCappedOtherDeviceDisplayMatchesOriginalDevKey(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	devKey, err := extractAWKFunction(string(reference), "dev_key")
	if err != nil {
		t.Fatal(err)
	}
	devLabel, err := extractAWKFunction(string(reference), "dev_label")
	if err != nil {
		t.Fatal(err)
	}
	program := `function nonhost(a) { return 0 }
function islocal(a) { return 1 }
function mac_of(a) { return ipmac[a] }
function mac_ok(m) { return 1 }
function router_key() { return "router" }
` + devKey + "\n" + devLabel + `
BEGIN {
  for (i = 1; i <= 256; i++) dseen["seed" i] = 1
  ndev = 256
  ipmac["192.0.2.31"] = "aa:bb:cc:dd:ee:31"
  ipmac["2001:db8::32"] = "aa:bb:cc:dd:ee:32"
  ipmac["192.0.2.33"] = "aa:bb:cc:dd:ee:33"
  hname["aa:bb:cc:dd:ee:31"] = "Host One"
  hname["aa:bb:cc:dd:ee:32"] = "Host Two"
  k = dev_key(1, "192.0.2.31", "")
  print k "|" dev_label(k) "|" ((k in dvip) ? dvip[k] : "")
  k = dev_key(1, "2001:db8::32", "")
  print k "|" dev_label(k) "|" ((k in dvip) ? dvip[k] : "")
  k = dev_key(1, "192.0.2.33", "")
  print k "|" dev_label(k) "|" ((k in dvip) ? dvip[k] : "")
}
`
	want := runBusyBoxAWK(t, program)

	a := newOrderTestAggregator(t)
	for i := 0; i < deviceTableMax; i++ {
		a.capDeviceKey(fmt.Sprintf("seed%d", i+1))
	}
	// The visible (other) aggregate row is deliberately not relabelled; the
	// source uses the changing dname/dvip only for dev_label() consumers.
	a.devices["(other)"] = &DeviceRow{Name: "(other)", IP: "", Top: []any{}}
	a.histDevices["(other)"] = &DeviceRow{Name: "(other)", IP: "", Top: []any{}}
	a.flows = []FlowRow{{Dev: "(other)"}}
	a.flowKeys = []string{"(other)"}

	addresses := []string{"192.0.2.31", "2001:db8::32", "192.0.2.33"}
	macs := []string{"aa:bb:cc:dd:ee:31", "aa:bb:cc:dd:ee:32", "aa:bb:cc:dd:ee:33"}
	names := []string{"Host One", "Host Two", ""}
	var got []string
	for i, raw := range addresses {
		ip := netip.MustParseAddr(raw)
		a.ipMAC[addrKey(ip)] = macs[i]
		if names[i] != "" {
			a.macName[macs[i]] = names[i]
		}
		key, name, displayIP := a.deviceIdentity(ip)
		got = append(got, fmt.Sprintf("%s|%s|%s", key, name, displayIP))
		if a.flows[0].Dev != name || a.flows[0].IP != displayIP {
			t.Fatalf("open top-flow display not refreshed after %s: %#v", raw, a.flows[0])
		}
	}
	if len(got) != len(want) {
		t.Fatalf("Go emitted %d dev_key labels, BusyBox %d: Go=%v AWK=%v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dev_key row %d: Go=%q BusyBox=%q", i, got[i], want[i])
		}
	}
	if row := a.devices["(other)"]; row == nil || row.Name != "(other)" || row.IP != "" {
		t.Fatalf("aggregate output row must remain the literal (other): %#v", row)
	}
}

func TestWiFiCumulativeCountersUseBusyBoxAWKDoubleAccumulation(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:21"
	const exactEven = uint64(1 << 53)

	want := runBusyBoxAWK(t, `BEGIN {
  # wifi_pass() keeps cumulative device counters as awk doubles until emit().
  inb = 9007199254740992; inb += 1
  outb = 9007199254740992; outb += 1
  inp = 9007199254740992; inp += 1
  outp = 9007199254740992; outp += 1
  printf "%.0f %.0f %.0f %.0f\n", inb, outb, inp, outp
}`)
	if len(want) != 1 {
		t.Fatalf("BusyBox AWK emitted %v, want one counter row", want)
	}

	a := newOrderTestAggregator(t)
	a.wifiPrev[mac] = WiFiCounter{MAC: mac}
	a.devices[mac] = &DeviceRow{Name: mac, Counts: Counts{InBytes: exactEven, OutBytes: exactEven, InPackets: exactEven, OutPackets: exactEven}}
	a.histDevices[mac] = &DeviceRow{Name: mac, Counts: Counts{InBytes: exactEven, OutBytes: exactEven, InPackets: exactEven, OutPackets: exactEven}}
	a.histHour.devices[mac] = &DeviceRow{Name: mac, Counts: Counts{InBytes: exactEven, OutBytes: exactEven, InPackets: exactEven, OutPackets: exactEven}}
	a.histDay.devices[mac] = &DeviceRow{Name: mac, Counts: Counts{InBytes: exactEven, OutBytes: exactEven, InPackets: exactEven, OutPackets: exactEven}}
	a.applyWiFiSample(map[string]WiFiCounter{mac: {MAC: mac, TXBytes: 1, RXBytes: 1, TXPackets: 1, RXPackets: 1}})

	for _, row := range []*DeviceRow{a.devices[mac], a.histDevices[mac], a.histHour.devices[mac], a.histDay.devices[mac]} {
		got := fmt.Sprintf("%d %d %d %d", row.InBytes, row.OutBytes, row.InPackets, row.OutPackets)
		if got != want[0] {
			t.Fatalf("Wi-Fi cumulative counters differ from BusyBox AWK: Go=%s AWK=%s", got, want[0])
		}
	}
}
