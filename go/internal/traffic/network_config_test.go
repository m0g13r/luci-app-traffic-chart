package traffic

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadNetworkConfigResolvesPPPoEAndNamedDeviceReferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network")
	data := `config device 'wan_phy'
 option name 'eth0.2'
config interface 'wan'
 option proto 'pppoe'
 option device '@wan_phy'
config interface 'wan_backup'
 option proto 'dhcp'
 list ifname 'eth1'
 list ifname 'eth2'
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadNetworkConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	physical, l3 := cfg.interfaceDevices("wan")
	if physical != "eth0.2" || l3 != "pppoe-wan" {
		t.Fatalf("wan devices = (%q, %q), want (eth0.2, pppoe-wan)", physical, l3)
	}
	if got := cfg.interfaceDeviceCandidates("wan"); !reflect.DeepEqual(got, []string{"pppoe-wan", "eth0.2"}) {
		t.Fatalf("wan candidate order = %#v", got)
	}
	physical, l3 = cfg.interfaceDevices("wan_backup")
	if physical != "eth1" || l3 != "eth1" {
		t.Fatalf("wan_backup devices = (%q, %q), want (eth1, eth1)", physical, l3)
	}
}

func TestNetworkConfigFingerprintTracksInterfaceDeviceChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network")
	write := func(device string) {
		t.Helper()
		data := "config interface 'wan'\noption proto 'dhcp'\noption device '" + device + "'\n"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("eth0")
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write("eth1")
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(first, second) {
		t.Fatal("network interface device change was not represented in the source snapshot")
	}
}

func TestDevlinkUplinkDoesNotInferPPPoEWANFromStaticUCI(t *testing.T) {
	root := t.TempDir()
	networkFile := filepath.Join(root, "network")
	data := "config interface 'wan'\noption proto 'pppoe'\noption device 'eth0.2'\n"
	if err := os.WriteFile(networkFile, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	collector := &TCCollector{NetworkFile: networkFile, SysNet: filepath.Join(root, "sys/class/net")}
	if collector.devlinkUplinkMatchesWAN("eth0.2", "pppoe-wan", 2, 1) {
		t.Fatal("static UCI physical parent must not be mapped to a runtime PPPoE WAN")
	}
	if !collector.devlinkUplinkMatchesWAN("eth0.2", "eth0.2", 2, 1) {
		t.Fatal("identical active uplink and WAN device should match")
	}
	if collector.devlinkUplinkMatchesWAN("eth1", "pppoe-wan", 2, 1) {
		t.Fatal("unrelated physical uplink matched PPPoE WAN")
	}
}

func TestNetworkConfigLANDeviceCandidatesForModernAndLegacyLayouts(t *testing.T) {
	t.Run("modern device reference", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "network")
		data := `config device 'lan_bridge'
 option name 'lo'
config interface 'lan'
 option proto 'static'
 option device '@lan_bridge'
config interface 'wan'
 option device 'eth0.2'
`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		got := configuredLANInterfaceDevices(path)
		if !reflect.DeepEqual(got, []string{"lo"}) {
			t.Fatalf("configured LAN devices = %#v, want [lo]", got)
		}
	})

	t.Run("legacy swconfig bridge", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "network")
		data := `config interface 'lan'
 option type 'bridge'
 option ifname 'eth0.1'
 option proto 'static'
`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		got := configuredLANInterfaceDevices(path)
		if !reflect.DeepEqual(got, []string{"br-lan"}) {
			t.Fatalf("configured legacy LAN bridge = %#v, want [br-lan]", got)
		}
	})

	t.Run("unbridged legacy interface", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "network")
		data := `config interface 'lan'
 option ifname 'eth1.10'
 option proto 'static'
`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		got := configuredLANInterfaceDevices(path)
		if !reflect.DeepEqual(got, []string{"eth1.10"}) {
			t.Fatalf("configured legacy LAN interface = %#v, want [eth1.10]", got)
		}
	})
}

func TestNetworkConfigLANResolvesAnonymousDeviceReference(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network")
	data := `config device 'named_before'
 option name 'eth0'
config device
 option name 'br-custom'
config device
 option name 'br-guest'
config interface 'lan'
 option proto 'static'
 option device '@device[0]'
config interface 'guest'
 option proto 'static'
 option device '@device[1]'
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadNetworkConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.lanInterfaceDeviceCandidates("lan"); !reflect.DeepEqual(got, []string{"br-custom"}) {
		t.Fatalf("anonymous @device[0] resolved to %#v, want [br-custom]", got)
	}
	if got := cfg.interfaceDeviceCandidates("guest"); !reflect.DeepEqual(got, []string{"br-guest"}) {
		t.Fatalf("anonymous @device[1] resolved to %#v, want [br-guest]", got)
	}
}
