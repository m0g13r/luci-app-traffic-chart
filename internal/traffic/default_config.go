package traffic

import (
	"fmt"
	"os"
	"path/filepath"
)

const defaultTrafficChartConfig = `config trafficchart 'global'
	option enabled '1'
	option apps '1'
	# Optional full-port DPI. Disabled by default to avoid processing every TCP/UDP packet on busy routers.
	option dpi_capture_all_ports '0'
	option dns_names '1'
	option rdns_names '1'
	# Multiple DNS capture interfaces can be comma-separated, e.g. br-lan,br-guest.
	option dns_iface 'br-lan'
	option dns_keep_hours '48'
	option backend 'auto'
	option fastpath '1'
	option attr_totals '1'
	option attr_topapps '0'
	option attr_ports ''
	option attr_skip_ports '22 53 67 68 80 123 443 853 5353 5355'
	option attr_win '60'
	option attr_tol '0.6'
	option attr_min '262144'
	option attr_share '0.25'
	option attr_max_apps '64'
	option attr_max_devices '64'
	option bulk_bytes '314572800'
	option reset_ct_marks '1'
	option dns_redirect '0'
	option ttl_fix '0'
	option mem_guard '1'
	option mem_limit_mb '48'
	option domain_auto_update '1'
	option domain_update_days '7'
	option tls_fingerprint_rules_file '/etc/trafficchart/tls-fingerprints'
	# Optional local static app-signature import in Netify-compatible format; no Netify daemon required.
	option netify_apps_file '/etc/netifyd/netify-apps.dat'
	option alert_groups 'category-porn'
	option alert_keywords ''
`

// EnsureTrafficChartConfig preserves an existing non-empty UCI configuration.
// A missing or empty config is replaced atomically with the package defaults.
func EnsureTrafficChartConfig(path string) error {
	if path == "" {
		return fmt.Errorf("empty trafficchart config path")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular trafficchart config: %s", path)
		}
		if info.Size() > 0 {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect trafficchart config: %w", err)
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	tmp, err := os.CreateTemp(parent, ".trafficchart.config.*")
	if err != nil {
		return fmt.Errorf("create default config temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set default config mode: %w", err)
	}
	if _, err := tmp.WriteString(defaultTrafficChartConfig); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write default config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync default config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close default config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish default config: %w", err)
	}
	return nil
}
