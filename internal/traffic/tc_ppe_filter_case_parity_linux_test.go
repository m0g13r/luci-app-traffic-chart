//go:build linux

package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The shipped tc_ppe_find_wan() uses case-sensitive grep -Fq / grep -Eq.
// Go must not silently broaden this textual contract with case folding.
func TestPPEWANFilterMatchingIsCaseSensitiveLikeBusyBoxGrep(t *testing.T) {
	bb := requireBusyBoxHonoringPathStubs(t)
	common := filepath.Clean(filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-common"))

	cases := []struct {
		name    string
		mac     string
		filter  string
		wantDev string
	}{
		{
			name:    "canonical lowercase filter",
			mac:     "aa:bb:cc:dd:ee:ff",
			filter:  "filter protocol all pref 10 dev eth0 ingress u32 match dst_mac aa:bb:cc:dd:ee:ff action skbedit priority 8\n",
			wantDev: "eth0",
		},
		{
			name:    "uppercase dst_mac token is not accepted",
			mac:     "aa:bb:cc:dd:ee:ff",
			filter:  "filter protocol all pref 10 dev eth0 ingress u32 match DST_MAC aa:bb:cc:dd:ee:ff action skbedit priority 8\n",
			wantDev: "",
		},
		{
			name:    "uppercase skbedit token is not accepted",
			mac:     "aa:bb:cc:dd:ee:ff",
			filter:  "filter protocol all pref 10 dev eth0 ingress u32 match dst_mac aa:bb:cc:dd:ee:ff action SKBEDIT PRIORITY 8\n",
			wantDev: "",
		},
		{
			name:    "uppercase sysfs MAC matches only identical filter spelling",
			mac:     "AA:BB:CC:DD:EE:FF",
			filter:  "filter protocol all pref 10 dev eth0 ingress u32 match dst_mac AA:BB:CC:DD:EE:FF action skbedit priority 8\n",
			wantDev: "eth0",
		},
		{
			name:    "MAC address comparison is byte-case-sensitive",
			mac:     "AA:BB:CC:DD:EE:FF",
			filter:  "filter protocol all pref 10 dev eth0 ingress u32 match dst_mac aa:bb:cc:dd:ee:ff action skbedit priority 8\n",
			wantDev: "",
		},
		{
			name:    "hex priority spelling is accepted",
			mac:     "aa:bb:cc:dd:ee:ff",
			filter:  "filter protocol all pref 10 dev eth0 ingress u32 match dst_mac aa:bb:cc:dd:ee:ff action skbedit priority 0x08\n",
			wantDev: "eth0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			sysnet := filepath.Join(root, "sys/class/net")
			portDir := filepath.Join(sysnet, "eth0")
			if err := os.MkdirAll(portDir, 0o755); err != nil {
				t.Fatal(err)
			}
			for name, value := range map[string]string{
				"phys_switch_id": "0000:01:00.0\n",
				"address":        tc.mac + "\n",
			} {
				if err := os.WriteFile(filepath.Join(portDir, name), []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			filters := filepath.Join(root, "filters")
			if err := os.WriteFile(filters, []byte(tc.filter), 0o600); err != nil {
				t.Fatal(err)
			}

			// Run the exact shipped helper with command stubs. The devlink output
			// exposes the same live cpu_port_rate that the Go test injects below.
			bin := filepath.Join(root, "bin")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, applet := range []string{"awk", "cat", "grep", "sed"} {
				if err := os.Symlink(bb, filepath.Join(bin, applet)); err != nil {
					t.Fatal(err)
				}
			}
			devlink := "#!/bin/sh\ncase \"$1 $2\" in\n" +
				"  'port show') echo 'pci/0000:01:00.0/0: eth0: flavour physical' ;;\n" +
				"  'dev param') echo 'name cpu_port_rate value 100000' ;;\n" +
				"  *) exit 1 ;;\n" +
				"esac\n"
			if err := os.WriteFile(filepath.Join(bin, "devlink"), []byte(devlink), 0o755); err != nil {
				t.Fatal(err)
			}
			tcStub := "#!/bin/sh\n[ \"$1 $2 $3 $4 $5\" = 'filter show dev eth0 ingress' ] || exit 1\ncat \"$TC_FILTER_FILE\"\n"
			if err := os.WriteFile(filepath.Join(bin, "tc"), []byte(tcStub), 0o755); err != nil {
				t.Fatal(err)
			}
			script := `. "$TC_COMMON"
` + `tc_ppe_find_wan
`
			cmd := exec.Command(bb, "sh", "-c", script)
			cmd.Env = []string{
				"PATH=" + bin,
				"TC_COMMON=" + common,
				"TC_SYSNET=" + sysnet,
				"TC_FILTER_FILE=" + filters,
			}
			out, err := cmd.Output()
			gotAWK := strings.TrimSpace(string(out))
			if err != nil {
				if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
					t.Fatalf("run shipped tc_ppe_find_wan: %v", err)
				}
				gotAWK = ""
			}
			if gotAWK != tc.wantDev {
				t.Fatalf("fixture expectation disagrees with shipped BusyBox helper: got %q want %q", gotAWK, tc.wantDev)
			}

			t.Setenv("TC_FILTER_FILE", filters)
			collector := &TCCollector{
				SysNet: sysnet,
				devlinkPortsReader: func() ([]devlinkPort, error) {
					return []devlinkPort{{DeviceID: "pci/0000:01:00.0", Netdev: "eth0"}}, nil
				},
				devlinkParamsReader: func() ([]devlinkDeviceParams, error) {
					return []devlinkDeviceParams{{ID: "pci/0000:01:00.0", Values: map[string]string{"cpu_port_rate": "100000"}}}, nil
				},
			}
			gotGo, _ := collector.findPPEWAN()
			if gotGo != gotAWK {
				t.Fatalf("Go findPPEWAN()=%q, shipped BusyBox tc_ppe_find_wan()=%q", gotGo, gotAWK)
			}
		})
	}
}
