package traffic

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
)

type servicePrepareOptions struct {
	Enabled   bool
	Apps      bool
	DNSNames  bool
	RDNSNames bool
}

type servicePrepareDeps struct {
	runtimeDir string
	lstat      func(string) (os.FileInfo, error)
	remove     func(string) error
	mkdirAll   func(string, os.FileMode) error
	chmod      func(string, os.FileMode) error
	logf       func(string, ...any)
}

func defaultServicePrepareDeps() servicePrepareDeps {
	return servicePrepareDeps{
		runtimeDir: env("TC_RUNTIME_DIR", "/var/run/trafficchart"),
		lstat:      os.Lstat,
		remove:     os.Remove,
		mkdirAll:   os.MkdirAll,
		chmod:      os.Chmod,
		logf:       log.Printf,
	}
}

// prepareService performs Traffic Chart's own startup preparation before procd
// registers its instances. Packet capture and DPI are native Go services; this
// path deliberately neither discovers nor starts an external Netify daemon.
func prepareService(opts servicePrepareOptions, deps servicePrepareDeps) (bool, error) {
	if deps.runtimeDir == "" {
		return false, fmt.Errorf("service-startup: empty runtime directory")
	}
	if deps.remove == nil || deps.lstat == nil {
		return false, fmt.Errorf("service-startup: incomplete filesystem operations")
	}
	if (opts.DNSNames || opts.Apps) && (deps.mkdirAll == nil || deps.chmod == nil) {
		return false, fmt.Errorf("service-startup: incomplete domain-runtime-directory operations")
	}
	if deps.logf == nil {
		deps.logf = func(string, ...any) {}
	}

	if !opts.Enabled {
		// Disabled service: runtime maps are cache only and must not survive a
		// later re-enable. Match the old init path's best-effort cleanup.
		_ = removeRuntimeMaps(deps, runtimeMapFiles("all"), false)
		return false, nil
	}

	// Clear stale app-map snapshots from older Netify-backed releases. New app
	// identity comes from Traffic Chart's own native DPI/DNS/SNI observers;
	// no external process will repopulate these legacy compatibility maps.
	if err := removeRuntimeMaps(deps, runtimeMapFiles("apps"), true); err != nil {
		return false, fmt.Errorf("service-startup: cannot clear stale legacy application labels: %w", err)
	}
	if !opts.DNSNames {
		_ = removeRuntimeMaps(deps, runtimeMapFiles("dns"), false)
	}
	if !opts.RDNSNames {
		_ = removeRuntimeMaps(deps, runtimeMapFiles("rdns"), false)
	}

	// The V2Fly domain database feeds both DNS names and native Go app names,
	// so its updater/runtime directory is required when either feature is on.
	if opts.DNSNames || opts.Apps {
		if err := deps.mkdirAll(deps.runtimeDir, 0700); err != nil {
			return false, fmt.Errorf("service-startup: create runtime directory: %w", err)
		}
		if err := deps.chmod(deps.runtimeDir, 0700); err != nil {
			return false, fmt.Errorf("service-startup: secure runtime directory: %w", err)
		}
	}
	return opts.Apps, nil
}

func runtimeMapFiles(group string) []string {
	all := []string{
		"apps.map", "apps.map.ver",
		"dns.map", "dns.map.ver", "dns.old", "dns.old.ver",
		"sni.map", "sni.map.ver",
		"gtp.map", "gtp.map.ver",
		"vlan.map", "capture_mac.map",
		"rdns.map", "rdns.map.ver", "rdns.req",
	}
	switch group {
	case "all":
		return all
	case "apps":
		return []string{"apps.map", "apps.map.ver"}
	case "dns":
		return []string{"dns.map", "dns.map.ver", "dns.old", "dns.old.ver", "sni.map", "sni.map.ver"}
	case "rdns":
		return []string{"rdns.map", "rdns.map.ver", "rdns.req"}
	case "capture":
		// Flow-metadata sidecars written by the capture process (GTP tunnel,
		// VLAN identity, observed source MAC). They are independent of the
		// Apps/DNS/RDNS switches and are only dropped when the service is
		// disabled.
		return []string{"gtp.map", "gtp.map.ver", "vlan.map", "capture_mac.map"}
	default:
		return nil
	}
}

func removeRuntimeMaps(deps servicePrepareDeps, names []string, failOnError bool) error {
	for _, name := range names {
		path := filepath.Join(deps.runtimeDir, name)
		// os.Remove removes an empty directory, while `rm -f` refuses every
		// directory (empty or not). Lstat is intentional: a symlink to a directory
		// is a file entry and `rm -f` removes the symlink itself.
		info, statErr := deps.lstat(path)
		var err error
		if statErr == nil && info.IsDir() {
			err = fmt.Errorf("is a directory")
		} else {
			err = deps.remove(path)
		}
		if err == nil || os.IsNotExist(err) {
			continue
		}
		if failOnError {
			return fmt.Errorf("remove %s: %w", name, err)
		}
	}
	return nil
}

type serviceStartupPlan struct {
	Enabled          bool
	Apps             bool
	DNSNames         bool
	RDNSNames        bool
	DomainAutoUpdate bool
	DomainUpdateDays int
}

// buildServiceStartupPlan reads the existing UCI global section, applies the
// same defaults as rc.common's config_get_bool/config_get calls, and delegates
// side effects to the native Go startup preparation path.
func buildServiceStartupPlan(values map[string]string, deps servicePrepareDeps) (serviceStartupPlan, error) {
	plan := serviceStartupPlan{
		Enabled:          uciBool(values, "enabled", true),
		Apps:             uciBool(values, "apps", true),
		DNSNames:         uciBool(values, "dns_names", true),
		RDNSNames:        uciBool(values, "rdns_names", true),
		DomainAutoUpdate: uciBool(values, "domain_auto_update", true),
		DomainUpdateDays: boundedDomainDays(values["domain_update_days"]),
	}
	if _, err := prepareService(servicePrepareOptions{
		Enabled:   plan.Enabled,
		Apps:      plan.Apps,
		DNSNames:  plan.DNSNames,
		RDNSNames: plan.RDNSNames,
	}, deps); err != nil {
		return serviceStartupPlan{}, err
	}
	if !plan.Enabled {
		plan.Apps = false
		plan.DNSNames = false
		plan.RDNSNames = false
	}
	return plan, nil
}

func uciBool(values map[string]string, key string, fallback bool) bool {
	raw, ok := values[key]
	if !ok {
		return fallback
	}
	// OpenWrt lib/functions.sh get_bool() uses a literal, case-sensitive
	// shell case statement. It does not trim whitespace or lowercase values.
	switch raw {
	case "1", "on", "true", "yes", "enabled":
		return true
	case "0", "off", "false", "no", "disabled":
		return false
	default:
		return fallback
	}
}

func RunServiceStartup(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: trafficchartd service-startup")
	}
	configPath := env("TC_CONF", "/etc/config/trafficchart")
	if err := EnsureTrafficChartConfig(configPath); err != nil {
		return fmt.Errorf("initialize trafficchart configuration: %w", err)
	}
	values := loadGlobalUCI(configPath)
	plan, err := buildServiceStartupPlan(values, defaultServicePrepareDeps())
	if err != nil {
		return err
	}
	// Six fields: enabled, native apps, DNS names, reverse DNS, domain auto
	// update, update interval. There is intentionally no Netify daemon flag.
	fmt.Printf("%d %d %d %d %d %d\n",
		boolDigit(plan.Enabled), boolDigit(plan.Apps), boolDigit(plan.DNSNames),
		boolDigit(plan.RDNSNames), boolDigit(plan.DomainAutoUpdate), plan.DomainUpdateDays)
	return nil
}

func boolDigit(value bool) int {
	if value {
		return 1
	}
	return 0
}
