package traffic

import (
	"os"
	"path/filepath"
	"strings"
)

// networkInterfaceConfig is the committed OpenWrt network-interface
// configuration needed to map a logical UCI interface to Linux netdevices.
// Runtime state is obtained from rtnetlink and sysfs, not from ubus subprocesses.
type networkInterfaceConfig struct {
	Name   string
	Proto  string
	Device []string
	Ifname []string
}

type networkConfig struct {
	Interfaces map[string]networkInterfaceConfig
	Devices    map[string][]string
}

func networkConfigPath() string {
	if path := strings.TrimSpace(os.Getenv("NETWORK_CONF")); path != "" {
		return path
	}
	return filepath.Join(env("UCI_CONFIG_DIR", "/etc/config"), "network")
}

func loadNetworkConfig(path string) (networkConfig, error) {
	sections, err := loadUCIConfigSections(path)
	if err != nil {
		return networkConfig{}, err
	}
	cfg := networkConfig{
		Interfaces: make(map[string]networkInterfaceConfig),
		Devices:    make(map[string][]string),
	}
	for _, section := range sections {
		if section.Type != "device" || section.Name == "" {
			continue
		}
		name := firstUCIValue(section.Options, "name")
		if name == "" {
			name = section.Name
		}
		cfg.Devices[section.Name] = splitNetworkDeviceValues(name)
	}
	for _, section := range sections {
		if section.Type != "interface" || section.Name == "" {
			continue
		}
		cfg.Interfaces[section.Name] = networkInterfaceConfig{
			Name:   section.Name,
			Proto:  strings.ToLower(strings.TrimSpace(firstUCIValue(section.Options, "proto"))),
			Device: append([]string(nil), section.Options["device"]...),
			Ifname: append([]string(nil), section.Options["ifname"]...),
		}
	}
	return cfg, nil
}

func firstUCIValue(options map[string][]string, key string) string {
	if values := options[key]; len(values) > 0 {
		return strings.TrimSpace(values[0])
	}
	return ""
}

func splitNetworkDeviceValues(values ...string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, value := range values {
		for _, item := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ',' || r == ';'
		}) {
			item = strings.TrimSpace(item)
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func (c networkConfig) resolveDeviceReference(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if !strings.HasPrefix(value, "@") {
		return splitNetworkDeviceValues(value)
	}
	ref := strings.TrimPrefix(value, "@")
	if bracket := strings.IndexByte(ref, '['); bracket >= 0 {
		ref = ref[:bracket]
	}
	return append([]string(nil), c.Devices[ref]...)
}

// interfaceDevices returns the configured physical device and expected L3
// device. For PPPoE, netifd's Linux interface name is deterministic
// (pppoe-<logical-name>); whether it currently exists is checked by the caller.
func (c networkConfig) interfaceDevices(name string) (physical, l3 string) {
	iface, ok := c.Interfaces[name]
	if !ok {
		return "", ""
	}
	for _, value := range append(append([]string(nil), iface.Device...), iface.Ifname...) {
		for _, candidate := range c.resolveDeviceReference(value) {
			if physical == "" {
				physical = candidate
			}
		}
	}
	l3 = physical
	if iface.Proto == "pppoe" {
		l3 = "pppoe-" + name
	}
	return physical, l3
}

func (c networkConfig) interfaceDeviceCandidates(name string) []string {
	physical, l3 := c.interfaceDevices(name)
	return splitNetworkDeviceValues(l3, physical)
}
