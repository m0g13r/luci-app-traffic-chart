package traffic

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryResetClearsDeviceDisplayButRetainsInventoryAndWiFiBaseline(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	histReset, err := extractAWKFunction(string(reference), "hist_reset")
	if err != nil {
		t.Fatal(err)
	}
	pendClear, err := extractAWKFunction(string(reference), "pend_clear")
	if err != nil {
		t.Fatal(err)
	}
	awk := `
function hist_write(t) {}
function uptime() { return 123.0 }
function glog_msg(s) {}
function dev_label(k) { return (k in dname) ? dname[k] : ((k in dvip) ? dvip[k] : k) }
` + pendClear + "\n" + histReset + `
BEGIN {
  mac = "aa:bb:cc:dd:ee:41"
  hname[mac] = "Kitchen TV"
  dname[mac] = "Kitchen TV"; dvip[mac] = "192.168.1.41"
  dname["(other)"] = "Other peer"; dvip["(other)"] = "192.168.1.99"
  wifi_prev_tx[mac] = 900; wifi_cur[mac] = 1
  lab[mac] = "HTTPS"; lab_src[mac] = "netify"
  lhost[mac] = "video.example"; lhost_src[mac] = "dns"
  giveup[mac] = 1
  pdage[mac] = 2; pdb1[mac] = 123; pdev[mac] = "router"
  nflows = 3; nocount = 7
  fact["tcp|192.168.1.41|93.184.216.34|dport=443"] = 8
  fei["tcp|192.168.1.41|93.184.216.34|dport=443"] = 1200
  feo["tcp|192.168.1.41|93.184.216.34|dport=443"] = 300
  ftot["tcp|192.168.1.41|93.184.216.34|dport=443"] = 123456
  fdev["tcp|192.168.1.41|93.184.216.34|dport=443"] = mac
  hist_reset()
  print ((mac in hname) ? 1 : 0), ((mac in dname) ? 1 : 0), ((mac in dvip) ? 1 : 0), \
        (("(other)" in dname) ? 1 : 0), ((mac in wifi_prev_tx) ? 1 : 0), ((mac in wifi_cur) ? 1 : 0), \
        nflows, nocount, ((mac in lab) ? 1 : 0), ((mac in lhost) ? 1 : 0), ((mac in giveup) ? 1 : 0), \
        ((mac in pdage) ? 1 : 0), ((mac in pdb1) ? 1 : 0), \
        (("tcp|192.168.1.41|93.184.216.34|dport=443" in fact) ? 1 : 0), \
        fei["tcp|192.168.1.41|93.184.216.34|dport=443"], \
        feo["tcp|192.168.1.41|93.184.216.34|dport=443"], \
        ftot["tcp|192.168.1.41|93.184.216.34|dport=443"], \
        fdev["tcp|192.168.1.41|93.184.216.34|dport=443"], \
        dev_label(fdev["tcp|192.168.1.41|93.184.216.34|dport=443"])
}
`
	want := runBusyBoxAWK(t, awk)
	if len(want) != 1 || want[0] != "1 0 0 0 1 1 3 7 1 1 1 0 0 1 1200 300 123456 aa:bb:cc:dd:ee:41 aa:bb:cc:dd:ee:41" {
		t.Fatalf("original hist_reset state = %v, want hname/labels/giveup/Wi-Fi/flow diagnostics retained; dname/dvip and pending deltas cleared", want)
	}

	mac := "aa:bb:cc:dd:ee:41"
	a := NewAggregator(Config{OutputDir: t.TempDir()})
	a.macName[mac] = "Kitchen TV" // host inventory hname[] survives history reset.
	a.macIPv4[mac] = "192.168.1.41"
	a.deviceDisplay[mac] = deviceDisplay{name: "Kitchen TV", ip: "192.168.1.41"}
	a.deviceDisplay["(other)"] = deviceDisplay{name: "Other peer", ip: "192.168.1.99"}
	a.wifiPrev[mac] = WiFiCounter{MAC: mac, TXBytes: 900}
	a.wifiActive[mac] = true
	a.active = 3
	a.flows = []FlowRow{{Dev: "Kitchen TV", IP: "192.168.1.41", App: "HTTPS", Host: "video.example", Dst: "93.184.216.34", InBPS: 1200, OutBPS: 300, Bytes: 123456}}
	a.flowKeys = []string{mac}
	a.flowIDs = []string{"tcp|192.168.1.41|93.184.216.34|dport=443"}
	a.flowAWKOrder = newBusyBoxAWKArray()
	a.flowAWKOrder.Insert(a.flowIDs[0])
	a.noCount = 7
	a.lbl = &labelEngine{
		flows:   map[string]*flowState{mac: {app: "HTTPS", appSrc: "netify", host: "video.example", hostSrc: "dns", giveUp: true}},
		pending: map[string]*pendingFlow{mac: {class: trafficClass{deviceKey: mac}, inB: 123}},
		acanon:  map[string]string{"https": "HTTPS"}, idx: newNetifyIndex(),
		sniIP: map[string]sniMapEntry{}, sniIPAmb: map[string]bool{},
		rmap: map[string]string{}, rwCur: map[string]bool{}, rwPrev: map[string]bool{}, rwLast: map[string]bool{},
	}

	a.Reset(time.Unix(1_800_000_000, 0))
	if len(a.deviceDisplay) != 0 {
		t.Fatalf("history reset retained dname/dvip equivalents: %#v", a.deviceDisplay)
	}
	if a.macName[mac] != "Kitchen TV" || a.macIPv4[mac] != "192.168.1.41" {
		t.Fatalf("history reset cleared host inventory (AWK hname/hmac): name=%q ip=%q", a.macName[mac], a.macIPv4[mac])
	}
	if got, ok := a.wifiPrev[mac]; !ok || got.TXBytes != 900 {
		t.Fatalf("history reset changed Wi-Fi counter baseline (AWK wifi_prev): %#v, exists=%t", got, ok)
	}
	if !a.wifiActive[mac] {
		t.Fatal("history reset cleared the active Wi-Fi set (AWK wifi_cur)")
	}
	if a.active != 3 || a.noCount != 7 {
		t.Fatalf("history reset changed active conntrack diagnostics: flows=%d nocount=%d, want 3/7", a.active, a.noCount)
	}
	if len(a.flows) != 1 || a.flows[0].Dev != mac || a.flows[0].IP != "" || a.flows[0].App != "HTTPS" || a.flows[0].Host != "video.example" || a.flows[0].InBPS != 1200 || a.flows[0].OutBPS != 300 || a.flows[0].Bytes != 123456 {
		t.Fatalf("history reset did not retain top-flow state with dev_label fallback: %#v", a.flows)
	}
	if len(a.flowKeys) != 1 || a.flowKeys[0] != mac || len(a.flowIDs) != 1 || a.flowIDs[0] != "tcp|192.168.1.41|93.184.216.34|dport=443" || a.flowAWKOrder == nil || len(a.flowAWKOrder.Keys()) != 1 {
		t.Fatalf("history reset discarded persistent fact/fdev ordering: keys=%v ids=%v order=%v", a.flowKeys, a.flowIDs, a.flowAWKOrder)
	}
	snapshot := a.BuildSnapshot(time.Unix(1_800_000_001, 0), 0)
	if len(snapshot.TopFlows) != 1 || snapshot.TopFlows[0].Dev != mac || snapshot.TopFlows[0].IP != "" {
		t.Fatalf("immediate post-reset top_flows snapshot differs from AWK dev_label fallback: %#v", snapshot.TopFlows)
	}
	if a.lbl == nil || len(a.lbl.pending) != 0 {
		t.Fatalf("history reset must clear only pending deltas: %#v", a.lbl)
	}
	if state := a.lbl.flows[mac]; state == nil || state.app != "HTTPS" || state.host != "video.example" || !state.giveUp {
		t.Fatalf("history reset discarded flow labels/source state retained by AWK: %#v", state)
	}
	if a.lbl.acanon["https"] != "HTTPS" {
		t.Fatalf("history reset discarded the live label canonicalization cache: %#v", a.lbl.acanon)
	}
}
