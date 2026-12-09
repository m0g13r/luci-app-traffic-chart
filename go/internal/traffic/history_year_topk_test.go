package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryBucketsKeepShortRangeCapsAndAllDailyCandidates(t *testing.T) {
	started := time.Unix(1_800_000_000, 0)
	h := newHistoryAccumulator(started)
	for i := 0; i < 194; i++ {
		key := fmt.Sprintf("entry-%03d", i)
		bytes := uint64(1000 - i)
		h.apps[key] = &Counts{InBytes: bytes}
		h.devices[key] = &DeviceRow{Name: key, Counts: Counts{InBytes: bytes}}
		h.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: bytes}}
	}
	now := started.Add(24 * time.Hour)

	tests := []struct {
		name         string
		tier         int
		apps         int
		devices      int
		destinations int
	}{
		{name: "24h/5m", tier: 0, apps: history5mAppTopK, devices: history5mDeviceTopK, destinations: history5mHostTopK},
		{name: "week-month/1h", tier: 1, apps: history1hAppTopK, devices: history1hDeviceTopK, destinations: history1hHostTopK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bucket := h.bucketOrderedForTier(now, false, awkKeyOrders{}, tt.tier)
			if len(bucket.A) != tt.apps+1 || len(bucket.D) != tt.devices+1 || len(bucket.H) != tt.destinations+1 {
				t.Fatalf("candidate rows = apps:%d devices:%d destinations:%d, want %d/%d/%d plus Other",
					len(bucket.A), len(bucket.D), len(bucket.H), tt.apps, tt.devices, tt.destinations)
			}
			if _, ok := bucket.A["entry-000"]; !ok {
				t.Fatal("largest app missing from candidate set")
			}
			if _, ok := bucket.A["entry-079"]; ok {
				t.Fatal("smallest app should be folded into the short-range per-bucket Other row")
			}
			if _, ok := bucket.A["(other)"]; !ok {
				t.Fatal("short-range bucket did not include the expected Other row")
			}
		})
	}

	t.Run("year/1d", func(t *testing.T) {
		bucket := h.bucketOrderedForTier(now, false, awkKeyOrders{}, 2)
		if len(bucket.A) != 194 || len(bucket.D) != 194 || len(bucket.H) != 194 {
			t.Fatalf("daily bucket truncated available identities: apps=%d devices=%d destinations=%d; want 194 each",
				len(bucket.A), len(bucket.D), len(bucket.H))
		}
		for _, dimension := range []struct {
			name string
			rows map[string][]any
		}{{"apps", bucket.A}, {"devices", bucket.D}, {"destinations", bucket.H}} {
			if _, ok := dimension.rows["entry-000"]; !ok {
				t.Fatalf("daily %s missing largest identity", dimension.name)
			}
			if _, ok := dimension.rows["entry-193"]; !ok {
				t.Fatalf("daily %s folded an available identity into Other", dimension.name)
			}
			if _, ok := dimension.rows["(other)"]; ok {
				t.Fatalf("daily %s created Other even though all 80 identities fit the daily accumulator", dimension.name)
			}
		}
	})
}

func TestDailyHistoryPreservesIdentitiesBeforeLiveCaps(t *testing.T) {
	now := time.Now()
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second, AppMax: 1, AppMaxSet: true, HostMax: 20})
	for i := 0; i < 80; i++ {
		app := fmt.Sprintf("app-%03d", i)
		host := fmt.Sprintf("host-%03d.example", i)
		device := fmt.Sprintf("device-%03d", i)
		liveApp := a.limitApplicationName(app)
		class := trafficClass{
			deviceKey: "(other)", deviceName: "(other)",
			historyDeviceKey: device, historyDeviceName: device,
			remote: host,
		}
		a.addTotalsWithHistoryKeys(liveApp, app, class, 100, 0, 1, 0, true, host)
	}
	if len(a.apps) != 2 || a.apps["(other)"] == nil {
		t.Fatalf("live APP_MAX cap changed: apps=%d keys=%v", len(a.apps), a.apps)
	}
	if len(a.histDay.apps) != 80 {
		t.Fatalf("daily app history reused live APP_MAX cap: got %d keys, want 80", len(a.histDay.apps))
	}
	if len(a.histDay.devices) != 80 {
		t.Fatalf("daily device history reused live device cap: got %d keys, want 80", len(a.histDay.devices))
	}
	if len(a.histDay.hosts) != 80 {
		t.Fatalf("daily destination history reused live HOST_MAX cap: got %d keys, want 80", len(a.histDay.hosts))
	}
	if len(a.hosts) >= 80 {
		t.Fatalf("live HOST_MAX cap was bypassed: got %d live hosts", len(a.hosts))
	}
	for _, key := range []string{"app-000", "app-079"} {
		if a.histDay.apps[key] == nil {
			t.Fatalf("daily app identity %q missing", key)
		}
	}
	for _, key := range []string{"device-000", "device-079"} {
		if a.histDay.devices[key] == nil {
			t.Fatalf("daily device identity %q missing", key)
		}
	}
	for _, key := range []string{"host-000.example", "host-079.example"} {
		if a.histDay.hosts[key] == nil {
			t.Fatalf("daily destination identity %q missing", key)
		}
	}
	bucket := a.histDay.bucketOrderedForTier(now, false, awkKeyOrders{}, 2)
	if len(bucket.A) != 80 || len(bucket.D) != 80 || len(bucket.H) != 80 {
		t.Fatalf("serialized daily bucket lost identities: apps=%d devices=%d destinations=%d",
			len(bucket.A), len(bucket.D), len(bucket.H))
	}
	if _, ok := bucket.H["host-079.example"]; !ok {
		t.Fatal("serialized daily history folded a host before the year-wide ranking")
	}
}

func TestYearDailySnapshotSerializesAllAvailableDestinations(t *testing.T) {
	dir := t.TempDir()
	a := NewAggregator(Config{OutputDir: dir, Interval: time.Second})
	now := a.histDay.started.Add(time.Minute)
	for i := 0; i < 194; i++ {
		key := fmt.Sprintf("destination-%03d.example", i)
		a.histDay.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: uint64(i + 1)}}
	}
	if err := a.writeHistoryDaySnapshot(now, now.Unix()); err != nil {
		t.Fatalf("write daily snapshot: %v", err)
	}
	data, err := os.ReadFile(historyCurrentSnapshotPath(dir, 2))
	if err != nil {
		t.Fatalf("read daily snapshot: %v", err)
	}
	var got struct {
		H map[string][]json.RawMessage `json:"h"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode daily snapshot: %v", err)
	}
	if len(got.H) != 194 {
		t.Fatalf("serialized daily snapshot has %d destination rows, want 194", len(got.H))
	}
	if _, ok := got.H["destination-193.example"]; !ok {
		t.Fatal("last available destination was not serialized in the daily snapshot")
	}
	if _, ok := got.H["(other)"]; ok {
		t.Fatal("daily snapshot created Other even though all destinations fit under the 1,024-key safety limit")
	}
}

func TestDailyHistoryUsesOtherOnlyAfterBoundedIdentityLimit(t *testing.T) {
	started := time.Unix(1_800_000_000, 0)
	h := newHistoryAccumulator(started)
	for i := 0; i < historyDailyMaxKeys+20; i++ {
		key := fmt.Sprintf("host-%04d.example", i)
		bounded := boundedDailyHistoryKey(h.hosts, key)
		row := h.hosts[bounded]
		if row == nil {
			row = &HostRow{Name: bounded}
			h.hosts[bounded] = row
		}
		row.InBytes++
	}
	bucket := h.bucketOrderedForTier(started.Add(time.Hour), false, awkKeyOrders{}, 2)
	if _, ok := bucket.H["host-1023.example"]; !ok {
		t.Fatal("the last identity within the daily safety limit was not retained")
	}
	if _, ok := bucket.H["host-1024.example"]; ok {
		t.Fatal("identity beyond the daily safety limit was not folded")
	}
	if got := bucket.H["(other)"]; got == nil || got[0].(uint64) != 20 {
		t.Fatalf("daily hard-cap remainder = %#v, want 20 bytes in Other", got)
	}
}

func TestDailyHistoryIdentityBudgetBoundaryAppliesToAllDimensions(t *testing.T) {
	started := time.Unix(1_800_000_000, 0)
	h := newHistoryAccumulator(started)
	for i := 0; i < historyDailyMaxKeys+1; i++ {
		app := fmt.Sprintf("app-%04d", i)
		appKey := boundedDailyHistoryKey(h.apps, app)
		if h.apps[appKey] == nil {
			h.apps[appKey] = &Counts{}
		}
		h.apps[appKey].InBytes++

		device := fmt.Sprintf("device-%04d", i)
		deviceKey := boundedDailyHistoryKey(h.devices, device)
		if h.devices[deviceKey] == nil {
			h.devices[deviceKey] = &DeviceRow{Name: device}
		}
		h.devices[deviceKey].InBytes++

		host := fmt.Sprintf("host-%04d.example", i)
		hostKey := boundedDailyHistoryKey(h.hosts, host)
		if h.hosts[hostKey] == nil {
			h.hosts[hostKey] = &HostRow{Name: host, IP: host}
		}
		h.hosts[hostKey].InBytes++
	}

	bucket := h.bucketOrderedForTier(started.Add(time.Hour), false, awkKeyOrders{}, 2)
	for _, dimension := range []struct {
		name string
		rows map[string][]any
	}{{"apps", bucket.A}, {"devices", bucket.D}, {"destinations", bucket.H}} {
		named := 0
		for key := range dimension.rows {
			if key != "(other)" {
				named++
			}
		}
		if named != historyDailyMaxKeys {
			t.Errorf("%s retained %d named identities, want exactly %d", dimension.name, named, historyDailyMaxKeys)
		}
		if len(dimension.rows) != historyDailyMaxKeys+1 {
			t.Errorf("%s serialized %d rows, want %d named identities plus Other", dimension.name, len(dimension.rows), historyDailyMaxKeys+1)
		}
		other := dimension.rows["(other)"]
		if len(other) < 2 || other[0].(uint64) != 1 {
			t.Errorf("%s overflow row = %#v, want exactly one byte in Other", dimension.name, other)
		}
	}
	if _, ok := bucket.A["app-1023"]; !ok {
		t.Error("app identity at the 1,024 boundary was lost")
	}
	if _, ok := bucket.D["device-1023"]; !ok {
		t.Error("device identity at the 1,024 boundary was lost")
	}
	if _, ok := bucket.H["host-1023.example"]; !ok {
		t.Error("destination identity at the 1,024 boundary was lost")
	}
	if _, ok := bucket.A["app-1024"]; ok {
		t.Error("app identity beyond the 1,024 boundary was not folded")
	}
	if _, ok := bucket.D["device-1024"]; ok {
		t.Error("device identity beyond the 1,024 boundary was not folded")
	}
	if _, ok := bucket.H["host-1024.example"]; ok {
		t.Error("destination identity beyond the 1,024 boundary was not folded")
	}
}

func TestYearHistoryRPCPaginatesClosedBucketsAndOpenSnapshot(t *testing.T) {
	dir := t.TempDir()
	closed := `{"t":1799999000,"dt":86400,"in":100,"out":0,"a":{"old-app":[100,0]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	current := `{"t":1800000000,"dt":600,"in":50,"out":0,"a":{"current-app":[50,0]},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	if err := os.WriteFile(filepath.Join(dir, "history_1d.json"), []byte("[\n"+closed+"\n]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(historyCurrentSnapshotPath(dir, 2), []byte(current+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	readPage := func(n, skip int) []int64 {
		t.Helper()
		var reply bytes.Buffer
		request := rpcHistoryRequest{History: 1, Tier: "1d", Dim: "a", N: json.RawMessage(fmt.Sprint(n)), Skip: json.RawMessage(fmt.Sprint(skip))}
		if err := rpcHistory(&reply, dir, request); err != nil {
			t.Fatalf("rpcHistory page n=%d skip=%d: %v", n, skip, err)
		}
		var got struct {
			Buckets []struct {
				T int64                        `json:"t"`
				A map[string][]json.RawMessage `json:"a"`
			} `json:"buckets"`
		}
		if err := json.Unmarshal(reply.Bytes(), &got); err != nil {
			t.Fatalf("decode page n=%d skip=%d: %v: %s", n, skip, err, reply.String())
		}
		out := make([]int64, 0, len(got.Buckets))
		for _, bucket := range got.Buckets {
			out = append(out, bucket.T)
		}
		return out
	}
	if got := readPage(1, 0); len(got) != 1 || got[0] != 1800000000 {
		t.Fatalf("latest Year page did not return open snapshot: %v", got)
	}
	if got := readPage(1, 1); len(got) != 1 || got[0] != 1799999000 {
		t.Fatalf("previous Year page did not return closed bucket: %v", got)
	}
}

func TestYearHistoryRPCIncludesOpenDailySnapshot(t *testing.T) {
	dir := t.TempDir()
	a := NewAggregator(Config{OutputDir: dir, Interval: time.Second, AppMax: 1, AppMaxSet: true, HostMax: 20})
	now := time.Unix(1_800_000_000, 0)
	a.histDay.started = now.Add(-10 * time.Minute)
	a.histDay.apps["video-app"] = &Counts{InBytes: 12345}
	a.histDay.devices["aa:bb:cc:dd:ee:ff"] = &DeviceRow{Name: "phone", Counts: Counts{InBytes: 12345}}
	a.histDay.hosts["video.example"] = &HostRow{Name: "video.example", Counts: Counts{InBytes: 12345}}
	if err := a.writeHistoryDaySnapshot(now, now.Unix()); err != nil {
		t.Fatal(err)
	}

	var reply bytes.Buffer
	request := rpcHistoryRequest{History: 1, Tier: "1d", Dim: "a", N: json.RawMessage(`10`), Skip: json.RawMessage(`0`)}
	if err := rpcHistory(&reply, dir, request); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Buckets []struct {
			A map[string][]json.RawMessage `json:"a"`
		} `json:"buckets"`
	}
	if err := json.Unmarshal(reply.Bytes(), &got); err != nil {
		t.Fatalf("decode current daily snapshot response: %v: %s", err, reply.String())
	}
	if len(got.Buckets) != 1 || got.Buckets[0].A["video-app"] == nil {
		t.Fatalf("open daily identities were not exposed to the Year history RPC: %s", reply.String())
	}
}
