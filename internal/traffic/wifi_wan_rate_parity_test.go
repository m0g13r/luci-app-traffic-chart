package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWiFiWANRateCountersMatchBusyBoxAWKDevAdd(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	devAdd, err := extractAWKFunction(string(reference), "dev_add")
	if err != nil {
		t.Fatal(err)
	}
	program := devAdd + `BEGIN {
  key = "aa:bb:cc:dd:ee:10"
  wifi_cur[key] = 1
  # LAN flow: d1 is upload, d2 is download.
  dev_add(key, 1, 500, 250, 5, 2)
  printf "%.0f %.0f %.0f %.0f\n", dib_rt[key], dob_rt[key], dib[key] + 0, dob[key] + 0
}`
	want := runBusyBoxAWK(t, program)
	if len(want) != 1 || want[0] != "250 500 0 0" {
		t.Fatalf("reference dev_add() returned %v, want WAN rates 250/500 and no conntrack addition to Wi-Fi totals", want)
	}
}
