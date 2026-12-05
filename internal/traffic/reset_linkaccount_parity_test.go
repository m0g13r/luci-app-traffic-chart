package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHistoryResetPreservesAWKLinkFieldsUntilNextUnUpdate(t *testing.T) {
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
` + pendClear + "\n" + histReset + `
BEGIN {
  un_cum_rx = 12345; un_cum_tx = 67890
  un_rx_rate = 11; un_tx_rate = 22
  un_rx_conf = 0; un_tx_conf = 0
  tcpk_ok = 1; dtp = 4.5; un_init = 1
  hist_reset()
  print un_cum_rx, un_cum_tx, un_rx_rate, un_tx_rate, un_rx_conf, un_tx_conf, tcpk_ok, dtp, un_init
}
`
	got := runBusyBoxAWK(t, awk)
	if len(got) != 1 || got[0] != "12345 67890 0 0 0 0 1 4.5 0" {
		t.Fatalf("AWK hist_reset link state = %v, want retained un_cum/conf/tcpk/dtp, cleared rates, un_init=0", got)
	}
}
