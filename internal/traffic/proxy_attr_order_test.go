package traffic

import (
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type attrEntry struct {
	name            string
	in, out         int
	inPkts, outPkts int
	wifi            bool
}

type attrScenario struct {
	base          uint64
	polls         [][2][]attrEntry // per poll: [0] router apps (rti/rto), [1] devices (vdl/vul)
	attrPolls     int
	minBytes      int
	share         string
	maxApps       int
	maxDevices    int
	maxAppsNaN    bool
	maxDevicesNaN bool
	minBytesNaN   bool
	shareNaN      bool
	toleranceNaN  bool
	explicit      bool // nallow > 0
}

func newAttrScenario(seed int64) attrScenario {
	r := rand.New(rand.NewSource(seed))
	apps := []string{"Netflix", "YouTube", "Spotify", "HTTPS", "[tcp/50000]", "(other)", "Twitch ⚠",
		"Disney+", "Zoom", "Steam", "iCloud", "Plex", "Teams", "WhatsApp"}
	devices := []string{"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:0a", "aa:bb:cc:00:00:0b",
		"192.168.1.20", "192.168.1.21", "fd00::1234", "Laptop", "Phone", "TV", "Büro-PC"}
	// Few distinct volumes on purpose: equal sums and equal scores are the point.
	volumes := []int{0, 600000, 600000, 900000, 900000, 1200000, 1800000}
	s := attrScenario{
		base:       uint64(990 + r.Intn(12)), // n crosses 999 -> 1000 in many seeds
		attrPolls:  2 + r.Intn(4),
		minBytes:   []int{1000, 262144, 0}[r.Intn(3)],
		share:      []string{"0", "0.1", "0.25"}[r.Intn(3)],
		maxApps:    []int{0, 2, 3, 64}[r.Intn(4)],
		maxDevices: []int{0, 2, 3, 64}[r.Intn(4)],
		explicit:   r.Intn(4) == 0,
	}
	for p := 0; p < 9; p++ {
		var routers, devs []attrEntry
		for _, i := range r.Perm(len(apps))[:2+r.Intn(6)] {
			routers = append(routers, attrEntry{
				name:    apps[i],
				in:      volumes[r.Intn(len(volumes))],
				out:     volumes[r.Intn(len(volumes))],
				inPkts:  1 + r.Intn(100),
				outPkts: 1 + r.Intn(100),
			})
		}
		for _, i := range r.Perm(len(devices))[:1+r.Intn(6)] {
			devs = append(devs, attrEntry{
				name:    devices[i],
				in:      volumes[r.Intn(len(volumes))],
				out:     volumes[r.Intn(len(volumes))],
				inPkts:  1 + r.Intn(100),
				outPkts: 1 + r.Intn(100),
				wifi:    r.Intn(2) == 0,
			})
		}
		s.polls = append(s.polls, [2][]attrEntry{routers, devs})
	}
	return s
}

func awkQuote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

func (s attrScenario) awkProgram(functions string) string {
	var b strings.Builder
	b.WriteString(`function pair_xfer(d, a, i, o, l) { printf "P %d %d %s %s %.17g\n", n, (i > 0 ? 0 : 1), a, d, (i > 0 ? i : o) }
function router_key() {}
function rate_reassign_device(dir, from, to, poll, amount) {}
`)
	b.WriteString(functions)
	nallow := 0
	if s.explicit {
		nallow = 1
	}
	minBytes := fmt.Sprint(s.minBytes)
	if s.minBytesNaN {
		minBytes = `("nan"+0)`
	}
	share := s.share
	if s.shareNaN {
		share = `("nan"+0)`
	}
	tolerance := "0.6"
	if s.toleranceNaN {
		tolerance = `("nan"+0)`
	}
	fmt.Fprintf(&b, "BEGIN {\n ATTR_TOTALS=1; ATTR_POLLS=%d; ATTR_MIN=%s; ATTR_SHARE=%s; ATTR_TOL=%s\n", s.attrPolls, minBytes, share, tolerance)
	appsLimit, devicesLimit := fmt.Sprint(s.maxApps), fmt.Sprint(s.maxDevices)
	if s.maxAppsNaN {
		appsLimit = `("nan"+0)`
	}
	if s.maxDevicesNaN {
		devicesLimit = `("nan"+0)`
	}
	fmt.Fprintf(&b, " ATTR_MAX_APPS=%s; ATTR_MAX_DEVICES=%s; ATTR_MAX_APPS+=0; ATTR_MAX_DEVICES+=0; ATTR_TOPAPPS=0; nallow=%d; n=%d\n", appsLimit, devicesLimit, nallow, s.base)
	for _, poll := range s.polls {
		b.WriteString(" n++\n split(\"\", rti); split(\"\", rto); split(\"\", rtip); split(\"\", rtop); split(\"\", vdl); split(\"\", vul); split(\"\", wifi_cur)\n")
		for _, e := range poll[0] {
			fmt.Fprintf(&b, " rti[%s] += %d; rto[%s] += %d; rtip[%s] += %d; rtop[%s] += %d\n", awkQuote(e.name), e.in, awkQuote(e.name), e.out, awkQuote(e.name), e.inPkts, awkQuote(e.name), e.outPkts)
		}
		for _, e := range poll[1] {
			fmt.Fprintf(&b, " vdl[%s] += %d; vul[%s] += %d\n", awkQuote(e.name), e.in, awkQuote(e.name), e.out)
			if e.wifi {
				fmt.Fprintf(&b, " wifi_cur[%s] = 1\n", awkQuote(e.name))
			}
		}
		b.WriteString(` router_attribute()
 for (k in qr) { split(k, p, SUBSEP); printf "QR %d %d %s %.17g\n", p[1], p[2], p[3], qr[k]; printf "QRP %d %d %s %.17g\n", p[1], p[2], p[3], qrp[k] }
 for (k in qv) { split(k, p, SUBSEP); printf "QV %d %d %s %.17g\n", p[1], p[2], p[3], qv[k]; printf "QVW %d %d %s %d\n", p[1], p[2], p[3], (qvwifi[k] ? 1 : 0) }
`)
	}
	b.WriteString("}\n")
	return b.String()
}

func (s attrScenario) runGo(t *testing.T) []string {
	t.Helper()
	cfg := Config{OutputDir: t.TempDir(), Interval: time.Second, AttrTotals: true,
		AttrMinBytes: float64(s.minBytes), AttrMinBytesSet: true, AttrTolerance: 0.6,
		AttrMaxApps: s.maxApps, AttrMaxDevices: s.maxDevices, AttrPolls: s.attrPolls}
	if s.minBytesNaN {
		cfg.AttrMinBytes = math.NaN()
	}
	if s.shareNaN {
		cfg.AttrMinShare = math.NaN()
	} else {
		fmt.Sscanf(s.share, "%g", &cfg.AttrMinShare)
	}
	if s.toleranceNaN {
		cfg.AttrTolerance = math.NaN()
	}
	if s.maxAppsNaN {
		cfg.AttrMaxApps = awkInt("nan")
	}
	if s.maxDevicesNaN {
		cfg.AttrMaxDevices = awkInt("nan")
	}
	if s.explicit {
		cfg.AttrPorts = []uint16{3128}
	}
	a := NewAggregator(cfg)
	a.devices["router"] = &DeviceRow{Name: "Router", Top: []any{}}
	a.awkPoll = s.base
	var out []string
	a.proxyPairTrace = func(dir int, app, device string, credit float64) {
		out = append(out, fmt.Sprintf("P %d %d %s %s %.17g", a.awkPoll, dir, app, device, credit))
	}
	now := time.Unix(1_800_000_000, 0)
	for _, poll := range s.polls {
		a.awkPoll++
		a.beginAttrPoll()
		a.proxyPoll++
		a.awkPollOffset = a.awkPoll - a.proxyPoll
		a.wifiActive = make(map[string]bool)
		for _, e := range poll[0] {
			a.noteRouterApp(e.name)
			a.addProxyRouterSample(0, e.name, "203.0.113.1", uint64(e.in), uint64(e.inPkts), 0, now)
			a.addProxyRouterSample(1, e.name, "203.0.113.1", uint64(e.out), uint64(e.outPkts), 0, now)
		}
		for _, e := range poll[1] {
			class := trafficClass{deviceKey: e.name, deviceName: e.name}
			if e.wifi {
				a.wifiActive[e.name] = true
			}
			a.noteProxyDevice(e.name)
			a.addProxyDeviceSample(0, class, uint64(e.in), uint64(e.inPkts), now)
			a.addProxyDeviceSample(1, class, uint64(e.out), uint64(e.outPkts), now)
		}
		a.matchProxyAttribution(now, 1)
		st := a.attrOrderState()
		for _, spec := range []struct {
			tag    string
			table  *busyboxAWKArray
			router bool
		}{{"QR", st.qr, true}, {"QV", st.qv, false}} {
			values := st.qrVal
			if !spec.router {
				values = st.qvVal
			}
			sampleSums := map[string]float64{}
			samplePktSums := map[string]float64{}
			for dir := 0; dir < 2; dir++ {
				for k, g := range a.proxyGroups(dir, spec.router) {
					sampleSums[k] = g.bytes
					samplePktSums[k] = g.packets
				}
			}
			for _, key := range spec.table.Keys() {
				parts := strings.Split(key, awkSubsep)
				out = append(out, fmt.Sprintf("%s %s %s %s %.17g", spec.tag, parts[0], parts[1], parts[2], values[key]))
				if spec.router {
					out = append(out, fmt.Sprintf("QRP %s %s %s %.17g", parts[0], parts[1], parts[2], st.qrpVal[key]))
				} else {
					w := 0
					if st.qvWifi[key] {
						w = 1
					}
					out = append(out, fmt.Sprintf("QVW %s %s %s %d", parts[0], parts[1], parts[2], w))
				}
				// The Go samples must carry the same total as the AWK pool.
				if d := sampleSums[key] - values[key]; d > 1e-6*values[key]+1e-9 || -d > 1e-6*values[key]+1e-9 {
					t.Fatalf("%s %q: samples hold %v, pool %v", spec.tag, key, sampleSums[key], values[key])
				}
				if spec.router {
					if d := samplePktSums[key] - st.qrpVal[key]; d > 1e-6*st.qrpVal[key]+1e-9 || -d > 1e-6*st.qrpVal[key]+1e-9 {
						t.Fatalf("QRP %q: samples hold %v, pool %v", key, samplePktSums[key], st.qrpVal[key])
					}
				}
			}
		}
	}
	return out
}

func TestAttrNaNLoopLimitsMatchBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	var functions strings.Builder
	for _, name := range []string{"router_attribute", "attr_expire", "attr_match"} {
		body, err := extractAWKFunction(string(reference), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(body)
	}
	scenarios := []attrScenario{
		{
			base: 1000, attrPolls: 4, minBytes: 0, share: "0", maxApps: 64, maxDevices: 64, maxAppsNaN: true,
			polls: [][2][]attrEntry{{
				{{name: "HTTPS", in: 900000, out: 800000, inPkts: 100, outPkts: 90}, {name: "DNS", in: 600000, out: 500000, inPkts: 80, outPkts: 70}},
				{{name: "aa:bb:cc:00:00:01", in: 900000, out: 800000}, {name: "aa:bb:cc:00:00:02", in: 600000, out: 500000}},
			}},
		},
		{
			base: 1000, attrPolls: 4, minBytes: 0, share: "0", maxApps: 64, maxDevices: 64, maxDevicesNaN: true,
			polls: [][2][]attrEntry{{
				{{name: "HTTPS", in: 900000, out: 800000, inPkts: 100, outPkts: 90}, {name: "DNS", in: 600000, out: 500000, inPkts: 80, outPkts: 70}},
				{{name: "aa:bb:cc:00:00:01", in: 900000, out: 800000}, {name: "aa:bb:cc:00:00:02", in: 600000, out: 500000}},
			}},
		},
		{
			base: 1000, attrPolls: 4, minBytes: 0, share: "0", maxApps: 64, maxDevices: 64, minBytesNaN: true,
			polls: [][2][]attrEntry{{
				{{name: "HTTPS", in: 900000, out: 800000, inPkts: 100, outPkts: 90}, {name: "DNS", in: 600000, out: 500000, inPkts: 80, outPkts: 70}},
				{{name: "aa:bb:cc:00:00:01", in: 900000, out: 800000}, {name: "aa:bb:cc:00:00:02", in: 600000, out: 500000}},
			}},
		},
		{
			base: 1000, attrPolls: 4, minBytes: 0, share: "0.25", maxApps: 64, maxDevices: 64, shareNaN: true,
			polls: [][2][]attrEntry{{
				{{name: "HTTPS", in: 900000, out: 800000, inPkts: 100, outPkts: 90}, {name: "DNS", in: 600000, out: 500000, inPkts: 80, outPkts: 70}},
				{{name: "aa:bb:cc:00:00:01", in: 900000, out: 800000}, {name: "aa:bb:cc:00:00:02", in: 600000, out: 500000}},
			}},
		},
		{
			base: 1000, attrPolls: 4, minBytes: 0, share: "0", maxApps: 64, maxDevices: 64, toleranceNaN: true,
			polls: [][2][]attrEntry{{
				{{name: "HTTPS", in: 900000, out: 800000, inPkts: 100, outPkts: 90}, {name: "DNS", in: 600000, out: 500000, inPkts: 80, outPkts: 70}},
				{{name: "aa:bb:cc:00:00:01", in: 900000, out: 800000}, {name: "aa:bb:cc:00:00:02", in: 600000, out: 500000}},
			}},
		},
	}
	for i, scenario := range scenarios {
		want := runBusyBoxAWK(t, scenario.awkProgram(functions.String()))
		got := scenario.runGo(t)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("scenario %d: Go/AWK attribution differs\nGo:\n%s\nAWK:\n%s", i, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func TestAttrMatchTiesAndPoolOrderMatchBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	var functions strings.Builder
	for _, name := range []string{"router_attribute", "attr_expire", "attr_match"} {
		body, err := extractAWKFunction(string(reference), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(body)
	}
	pairs := 0
	for seed := int64(1); seed <= 400; seed++ {
		s := newAttrScenario(seed)
		want := runBusyBoxAWK(t, s.awkProgram(functions.String()))
		got := s.runGo(t)
		for _, line := range want {
			if strings.HasPrefix(line, "P ") {
				pairs++
			}
		}
		for i := 0; i < len(want) && i < len(got); i++ {
			if got[i] != want[i] {
				t.Fatalf("seed %d line %d: Go=%q AWK=%q\nGo:\n%s\nAWK:\n%s", seed, i, got[i], want[i], strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
		if len(got) != len(want) {
			t.Fatalf("seed %d: Go emitted %d lines, BusyBox %d (common prefix equal)\nGo tail: %q\nAWK tail: %q", seed, len(got), len(want), got[min(len(got), len(want))-3:], want[min(len(got), len(want))-3:])
		}
	}
	if pairs < 300 {
		t.Fatalf("scenarios exercised only %d pairings; the test would not prove tie-breaking", pairs)
	}
}

func TestLatePendingReleaseAfterRouterAttributeMatchesBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	var functions strings.Builder
	for _, name := range []string{"router_attribute", "attr_expire", "attr_match"} {
		body, err := extractAWKFunction(string(reference), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(body)
	}

	// The shipped GONE_SWEEP calls pend_release() after router_attribute().
	// acct() still writes rti/rtip, but parse_pass() clears those per-poll arrays
	// before the next router_attribute(), so these late bytes never enter qr.
	program := `function pair_xfer(d, a, i, o, l) {}
function router_key() {}
function rate_reassign_device(dir, from, to, poll, amount) {}
function late_pend_release() { rti["HTTPS"] += 950; rtip["HTTPS"] += 10 }
` + functions.String() + `
BEGIN {
 ATTR_TOTALS=1; ATTR_POLLS=5; ATTR_MIN=0; ATTR_SHARE=0; ATTR_TOL=0.6
 ATTR_MAX_APPS=0; ATTR_MAX_DEVICES=0; ATTR_TOPAPPS=0; nallow=0
 n=11
 split("", rti); split("", rto); split("", rtip); split("", rtop); split("", vdl); split("", vul)
 router_attribute()
 late_pend_release()
 n++
 split("", rti); split("", rto); split("", rtip); split("", rtop); split("", vdl); split("", vul)
 router_attribute()
 count=0; for (k in qr) count++
 print count
}
`
	if got := runBusyBoxAWK(t, program); len(got) != 1 || got[0] != "0" {
		t.Fatalf("late pending release changed the AWK router pool: %q, want [0]", got)
	}
}

func TestAttrPoolHashRebuildAndLargeTieSetsMatchBusyBoxAWK(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatal(err)
	}
	var functions strings.Builder
	for _, name := range []string{"router_attribute", "attr_expire", "attr_match"} {
		body, err := extractAWKFunction(string(reference), name)
		if err != nil {
			t.Fatal(err)
		}
		functions.WriteString(body)
	}

	// 520 names in each direction force qr/qv, rti/rto, vdl/vul and the
	// function-local ra/vd arrays through multiple BusyBox bucket rebuilds.
	// Equal volumes make every candidate and greedy pair depend on the exact
	// hash-walk order; packet pools and Wi-Fi flags are checked as well.
	const n = 520
	s := attrScenario{
		base: 4090, attrPolls: 3, minBytes: 1000, share: "0",
		maxApps: 5, maxDevices: 5,
	}
	var apps, devices []attrEntry
	for i := 0; i < n; i++ {
		app := fmt.Sprintf("App-Rebuild-%04d", i)
		device := fmt.Sprintf("02:00:01:%02x:%02x:%02x", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		apps = append(apps, attrEntry{
			name: app, in: 600000, out: 600000,
			inPkts: 100 + i%7, outPkts: 200 + i%11,
		})
		devices = append(devices, attrEntry{
			name: device, in: 600000, out: 600000,
			inPkts: 300 + i%13, outPkts: 400 + i%17,
			wifi: i%3 == 0,
		})
	}
	s.polls = [][2][]attrEntry{{apps, devices}}
	want := runBusyBoxAWK(t, s.awkProgram(functions.String()))
	got := s.runGo(t)
	if len(got) != len(want) {
		t.Fatalf("large scenario emitted %d lines, BusyBox %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("large scenario line %d: Go=%q BusyBox=%q", i, got[i], want[i])
		}
	}
}
