//go:build linux

package traffic

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// nssQoSIPPath follows the original SQM plugin's IP=${IP:-/sbin/ip} setting.
// The production Go lifecycle deliberately uses ip(8) for NSS IFB device
// changes so OpenWrt's own iproute2 performs the rtnetlink encoding.
func nssQoSIPPath() (string, error) {
	configured := strings.TrimSpace(os.Getenv("IP"))
	if configured == "" {
		configured = "/sbin/ip"
	}
	if strings.ContainsRune(configured, os.PathSeparator) {
		if info, err := os.Stat(configured); err == nil && !info.IsDir() {
			return configured, nil
		}
	}
	path, err := exec.LookPath(configured)
	if err != nil {
		return "", fmt.Errorf("find ip executable (tried %q): %w", configured, err)
	}
	return path, nil
}

func runNSSQoSIP(ipPath string, args ...string) error {
	cmd := exec.Command(ipPath, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail != "" {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("ip %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func nssQoSLinkExists(name string) bool {
	// The original plugin checks this exact sysfs directory before running
	// `ip link add dev nssifb type nss_ifb`.
	info, err := os.Stat(filepath.Join("/sys/devices/virtual/net", name))
	return err == nil && info.IsDir()
}

func nssQoSLinkAdd(name, kind string) error {
	if !validNetlinkInterfaceName(name) || !validLinkKind(kind) {
		return fmt.Errorf("invalid link name or kind %q/%q", name, kind)
	}
	ipPath, err := nssQoSIPPath()
	if err != nil {
		return err
	}
	return runNSSQoSIP(ipPath, "link", "add", "dev", name, "type", kind)
}

func nssQoSLinkSet(name string, up bool) error {
	if !validNetlinkInterfaceName(name) {
		return fmt.Errorf("invalid link name %q", name)
	}
	ipPath, err := nssQoSIPPath()
	if err != nil {
		return err
	}
	if up {
		return runNSSQoSIP(ipPath, "link", "set", "up", name)
	}
	return runNSSQoSIP(ipPath, "link", "set", "dev", name, "down")
}

func nssQoSLinkDelete(name, kind string) error {
	if !validNetlinkInterfaceName(name) || !validLinkKind(kind) {
		return fmt.Errorf("invalid link name or kind %q/%q", name, kind)
	}
	ipPath, err := nssQoSIPPath()
	if err != nil {
		return err
	}
	return runNSSQoSIP(ipPath, "link", "delete", "dev", name, "type", kind)
}
