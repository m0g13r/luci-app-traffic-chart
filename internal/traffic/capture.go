package traffic

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	captureDefaultIface = "br-lan"
	captureDefaultRetry = 5 * time.Second
	// Interface, address and route snapshots are comparatively expensive on
	// small OpenWrt routers: each check performs several NETLINK_ROUTE dumps.
	// The original shell capture loop only re-created tcpdump after it exited;
	// it did not rebuild these snapshots once per second.  Keep the Go
	// supervisor's topology recovery, but bound its polling frequency.
	captureFingerprintCheckInterval = 10 * time.Second
)

var (
	captureIfaceRE  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)
	captureDeviceRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`)
)

type captureConfig struct {
	Apps                bool
	DNSNames            bool
	OutDir              string
	SysNet              string
	RulesFile           string
	NativeDPIMap        string
	NativeDPIProtocols  string
	NativeDPIMaxPackets int
	DPIAllPorts         bool
	DNSKeepHours        string
	AlertGroups         string
	DNSIfaces           []string
	Retry               time.Duration
	AttrPorts           string
	WANDevice           string
}

func loadCaptureConfig() captureConfig {
	uci := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	setting := func(envName, key, fallback string) string {
		if v, ok := os.LookupEnv(envName); ok {
			return strings.TrimSpace(v)
		}
		if v := strings.TrimSpace(uci[key]); v != "" {
			return v
		}
		return fallback
	}
	// Interface names are validated without accepting tabs or newline bytes.
	settingRaw := func(envName, key, fallback string) string {
		if v, ok := os.LookupEnv(envName); ok {
			return v
		}
		if v, ok := uci[key]; ok {
			return v
		}
		return fallback
	}

	rawIfaces := settingRaw("DNS_IFACE", "dns_iface", captureDefaultIface)
	ifaces, invalid := parseCaptureInterfaces(rawIfaces)
	if invalid {
		log.Printf("trafficchartd capture: invalid dns_iface %q (shared DNS/SNI capture); using %s", rawIfaces, captureDefaultIface)
		ifaces = []string{captureDefaultIface}
	}
	retrySec := int(captureDefaultRetry / time.Second)
	if raw := setting("CAPTURE_RETRY_SEC", "capture_retry_sec", "5"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 60 {
			retrySec = n
		}
	}
	outDir := shellDefaultEnv(os.Getenv("OUT_DIR"), "/var/run/trafficchart")
	nativeDPIMap := strings.TrimSpace(os.Getenv("NATIVE_DPI_MAP"))
	if nativeDPIMap == "" {
		nativeDPIMap = strings.TrimSpace(uci["native_dpi_map"])
	}
	if nativeDPIMap == "" {
		nativeDPIMap = filepath.Join(outDir, nativeDPIMapFile)
	}
	// Match the native DPI-map setting above: an empty exported environment
	// variable is treated as unset, while a non-empty invalid override remains
	// authoritative (and therefore evaluates false), like tc_cfg().
	nativeDPIAllPortsRaw := strings.TrimSpace(os.Getenv("NATIVE_DPI_ALL_PORTS"))
	if nativeDPIAllPortsRaw == "" {
		if raw, ok := uci["dpi_capture_all_ports"]; ok && validConfigValue(raw, "int") {
			nativeDPIAllPortsRaw = normalizeConfigValue(raw, "int")
		}
	}
	if nativeDPIAllPortsRaw == "" {
		nativeDPIAllPortsRaw = "0"
	}
	nativeDPIAllPorts := configIntFlag(nativeDPIAllPortsRaw)
	nativeDPIProtocols := strings.TrimSpace(os.Getenv("NATIVE_DPI_PROTOCOLS"))
	if nativeDPIProtocols == "" {
		nativeDPIProtocols = strings.TrimSpace(uci["native_dpi_protocols"])
	}
	nativeDPIMaxPackets := defaultNativeDPIMaxDetectionPackets
	maxPacketsRaw := strings.TrimSpace(os.Getenv("NATIVE_DPI_MAX_PACKETS"))
	if maxPacketsRaw == "" {
		maxPacketsRaw = strings.TrimSpace(uci["max_detection_pkts"])
	}
	if maxPacketsRaw != "" {
		if n, err := strconv.Atoi(maxPacketsRaw); err == nil && n >= 1 && n <= maxNativeDPIMaxDetectionPackets {
			nativeDPIMaxPackets = n
		} else {
			nativeDPIMaxPackets = -1
		}
	}
	return captureConfig{
		Apps:     configIntFlag(typedSetting("APPS", "apps", "1", "int", osEnvLookup, uci)),
		DNSNames: configIntFlag(typedSetting("DNS_NAMES", "dns_names", "1", "int", osEnvLookup, uci)),
		// trafficchart-capture uses ${OUT_DIR:-...}; it does not read a UCI out_dir option.
		OutDir:              outDir,
		NativeDPIMap:        nativeDPIMap,
		NativeDPIProtocols:  nativeDPIProtocols,
		NativeDPIMaxPackets: nativeDPIMaxPackets,
		DPIAllPorts:         nativeDPIAllPorts,
		SysNet:              setting("TC_SYSNET", "", "/sys/class/net"),
		// trafficchart-dns uses shell-only ${RULES_FILE:-...}; it does not read UCI rules_file.
		RulesFile: shellDefaultEnv(os.Getenv("RULES_FILE"), "/tmp/trafficchart-db/domains"),
		// DNS_KEEP_HOURS is tc_cfg(..., int): preserve invalid explicit env values
		// so dnsKeepSeconds applies the same post-tc_cfg fallback as the shell.
		DNSKeepHours: typedSetting("DNS_KEEP_HOURS", "dns_keep_hours", "48", "int", osEnvLookup, uci),
		// Match tc_cfg(..., groups): reject an invalid UCI value as a whole and
		// fall back to category-porn, while preserving the historical behavior
		// that an explicitly-present environment override wins even if invalid.
		AlertGroups: typedSetting("ALERT_GROUPS", "alert_groups", "category-porn", "groups", osEnvLookup, uci),
		DNSIfaces:   ifaces,
		Retry:       time.Duration(retrySec) * time.Second,
		AttrPorts:   setting("ATTR_PORTS", "attr_ports", ""),
		WANDevice:   setting("TC_WAN_DEV", "wan_dev", ""),
	}
}

// parseCaptureInterfaces validates and de-duplicates configured interfaces.
func parseCaptureInterfaces(raw string) ([]string, bool) {
	// Only ordinary spaces around commas are normalized. Other whitespace is invalid.
	normalized := strings.Trim(raw, " ")
	commaSpace := regexp.MustCompile(` *, *`)
	normalized = commaSpace.ReplaceAllString(normalized, ",")
	if len(normalized) > 255 || normalized == "" {
		return nil, true
	}
	seen := make(map[string]bool)
	var ifaces []string
	for _, name := range strings.Split(normalized, ",") {
		if !captureIfaceRE.MatchString(name) {
			return nil, true
		}
		if !seen[name] {
			seen[name] = true
			ifaces = append(ifaces, name)
		}
	}
	if len(ifaces) == 0 {
		return nil, true
	}
	return ifaces, false
}

func captureRetryDelay(ctx context.Context, delay time.Duration) bool {
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// RunCaptureSupervisor runs the native capture component inside the caller's
// process. The main daemon owns the process-wide memory guard and shutdown
// lifecycle, so this entry point deliberately does not install a second signal
// handler or a capture-only RSS guard.
//
// Capture can publish versioned compatibility maps for legacy external
// readers. In the integrated daemon the aggregator receives immutable typed
// snapshots directly from CaptureMetadataStore and does not reread those files.
func RunCaptureSupervisor(ctx context.Context) error {
	return RunCaptureSupervisorWithStore(ctx, nil)
}

// RunCaptureSupervisorWithStore runs capture as a supervised worker and
// publishes typed snapshots directly to the co-hosted aggregator. Passing nil
// preserves the standalone/file-reader compatibility mode.
func RunCaptureSupervisorWithStore(ctx context.Context, store *CaptureMetadataStore) error {
	if ctx == nil {
		return fmt.Errorf("capture supervisor requires a context")
	}
	for ctx.Err() == nil {
		err := runCaptureSupervisorSafely(func() error {
			return runCaptureSupervisorContextWithStore(ctx, nil, store)
		})
		if err != nil {
			log.Printf("trafficchartd capture: supervisor setup failed: %v; retrying", err)
			if !captureRetryDelay(ctx, captureDefaultRetry) {
				return nil
			}
			continue
		}
		return nil
	}
	return nil
}

// runCaptureSupervisorSafely contains a panic in the co-hosted capture worker.
// A capture bug should be logged and restarted by its supervisor rather than
// taking down conntrack aggregation. Fatal runtime failures (for example OOM)
// remain process-wide and are handled by the daemon/runtime.
func runCaptureSupervisorSafely(run func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("capture worker panic: %v\n%s", recovered, debug.Stack())
		}
	}()
	return run()
}

func runCaptureSupervisor() error {
	ctx, stop := signalContext()
	defer stop()
	return runCaptureSupervisorContext(ctx, NewMemoryGuardFromUCI(time.Now()))
}

func runCaptureSupervisorContext(ctx context.Context, memoryGuard *MemoryGuard) error {
	return runCaptureSupervisorContextWithStore(ctx, memoryGuard, nil)
}

func runCaptureSupervisorContextWithStore(ctx context.Context, memoryGuard *MemoryGuard, store *CaptureMetadataStore) error {
	if ctx == nil {
		return fmt.Errorf("capture supervisor requires a context")
	}
	cfg := loadCaptureConfig()
	if !cfg.Apps && !cfg.DNSNames {
		return nil
	}
	if err := os.MkdirAll(cfg.OutDir, 0700); err != nil {
		return fmt.Errorf("prepare capture runtime directory: %w", err)
	}
	if err := os.Chmod(cfg.OutDir, 0700); err != nil {
		return fmt.Errorf("secure capture runtime directory: %w", err)
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		missing := missingCaptureInterfaces(cfg.DNSIfaces, cfg.SysNet)
		if len(missing) != 0 {
			log.Printf("trafficchartd capture: configured DNS/SNI interface(s) %q do not exist (%s); waiting", strings.Join(cfg.DNSIfaces, ","), strings.Join(missing, ","))
			if !captureRetryDelay(ctx, cfg.Retry) {
				return nil
			}
			continue
		}
		if len(captureProxyPorts(cfg.AttrPorts)) > 0 && len(captureInterfaceAddresses(cfg, cfg.DNSIfaces)) == 0 {
			log.Printf("trafficchartd capture: SNI proxy-port exclusion unavailable: could not read local addresses on capture interfaces")
		}
		fingerprint := captureStateFingerprint(cfg)
		generation, err := nextCaptureGeneration(cfg.OutDir)
		if err != nil {
			log.Printf("trafficchartd capture: publish generation: %v; retrying", err)
			if !captureRetryDelay(ctx, cfg.Retry) {
				return nil
			}
			continue
		}
		log.Printf("trafficchartd capture: starting native Go generation %d on %s", generation, strings.Join(cfg.DNSIfaces, ","))
		reason, status := runNativeCaptureGeneration(ctx, cfg, fingerprint, memoryGuard, generation, store)
		if ctx.Err() != nil {
			return nil
		}
		if reason == "memory-limit" {
			return fmt.Errorf("%w (capture status %d)", ErrMemoryGuardRestart, status)
		}
		log.Printf("trafficchartd capture: native component %q stopped (status %d); restarting capture", reason, status)
		if !captureRetryDelay(ctx, cfg.Retry) {
			return nil
		}
	}
}

func missingCaptureInterfaces(ifaces []string, sysnet string) []string {
	if captureUsesAllInterfaces(ifaces) && len(ifaces) == 1 {
		return nil // The synthetic "any" device is always available to AF_PACKET.
	}
	var missing []string
	available := false
	for _, iface := range ifaces {
		if st, err := os.Stat(filepath.Join(sysnet, iface)); err != nil || !st.IsDir() {
			missing = append(missing, iface)
		} else {
			available = true
		}
	}
	// trafficchart-capture waits only when none of the configured interfaces
	// exists. For a multi-interface list it then captures on the global "any"
	// device, rather than waiting for every listed interface.
	if available {
		return nil
	}
	return missing
}

// captureUsesAllInterfaces mirrors trafficchart-capture's CAPTURE_DEVICE
// selection: a single "any" entry or any multi-interface list uses the
// synthetic all-interface device. A single named interface remains scoped.
func captureUsesAllInterfaces(ifaces []string) bool {
	return (len(ifaces) == 1 && ifaces[0] == "any") || len(ifaces) > 1
}

func captureAcceptsAllInterfaces(ifaces []string) bool {
	return len(ifaces) == 1 && ifaces[0] == "any"
}

var captureSNIList = []string{"443", "8443", "9443", "4443", "7443", "2053", "2083", "2087", "2096", "465", "587", "993", "995", "143", "6697", "8883"}

func captureProxyPorts(raw string) []string {
	valid := make(map[string]bool)
	for _, token := range shellFields(raw) {
		// The shell case pattern accepts ASCII decimal digits only. Atoi also
		// accepts a leading '+', which would enable a proxy exclusion that the
		// reference helper deliberately skips.
		decimal := token != ""
		for i := 0; i < len(token); i++ {
			if token[i] < '0' || token[i] > '9' {
				decimal = false
				break
			}
		}
		if !decimal {
			continue
		}
		n, err := strconv.Atoi(token)
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		value := strconv.Itoa(n)
		for _, allowed := range captureSNIList {
			if value == allowed {
				valid[value] = true
			}
		}
	}
	var ports []string
	for _, p := range captureSNIList {
		if valid[p] {
			ports = append(ports, p)
		}
	}
	return ports
}

func captureInterfaceAddresses(cfg captureConfig, ifaces []string) []string {
	if len(ifaces) == 1 && ifaces[0] == "any" {
		// Match trafficchart-capture: the shell asks `ip addr show dev any`,
		// which has no address list for tcpdump's synthetic any device. As a
		// result the legacy SNI proxy exclusion is unavailable in this mode.
		// Enumerating every interface here would silently change which TLS
		// records are sent to the SNI reader.
		return nil
	}
	wanted := make(map[string]struct{}, len(ifaces))
	for _, iface := range ifaces {
		wanted[iface] = struct{}{}
	}
	b, err := readInterfaceAddressSnapshot(os.Getenv("ADDR_FILE"))
	if err != nil {
		return nil
	}
	return captureAddressesFromSnapshot(b, wanted)
}

func captureAddressesFromSnapshot(snapshot []byte, devices map[string]struct{}) []string {
	byDevice := captureAddressesByDeviceFromSnapshot(snapshot, devices)
	set := make(map[string]struct{})
	for _, addresses := range byDevice {
		for _, address := range addresses {
			set[address] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for addr := range set {
		out = append(out, addr)
	}
	sort.Strings(out)
	return out
}

// captureAddressesByDeviceFromSnapshot parses one complete kernel address
// snapshot and retains addresses grouped by interface. Fingerprinting several
// devices must not dump and parse the kernel's full address table once per
// device.
func captureAddressesByDeviceFromSnapshot(snapshot []byte, devices map[string]struct{}) map[string][]string {
	sets := make(map[string]map[string]struct{})
	s := bufio.NewScanner(bytes.NewReader(snapshot))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		// The native NETLINK_ROUTE adapter emits a stable line contract:
		// index, interface, family, address/prefix.
		if len(fields) < 4 || fields[2] != "inet" && fields[2] != "inet6" {
			continue
		}
		iface := strings.SplitN(strings.SplitN(fields[1], "@", 2)[0], ":", 2)[0]
		if devices != nil {
			if _, ok := devices[iface]; !ok {
				continue
			}
		}
		addr := strings.SplitN(fields[3], "/", 2)[0]
		if net.ParseIP(addr) != nil {
			if sets[iface] == nil {
				sets[iface] = make(map[string]struct{})
			}
			sets[iface][addr] = struct{}{}
		}
	}
	out := make(map[string][]string, len(sets))
	for iface, set := range sets {
		addresses := make([]string, 0, len(set))
		for addr := range set {
			addresses = append(addresses, addr)
		}
		sort.Strings(addresses)
		out[iface] = addresses
	}
	return out
}

func captureStateFingerprint(cfg captureConfig) string {
	route4, route4Err := readDefaultRouteSnapshot(4)
	route6, route6Err := readDefaultRouteSnapshot(6)
	if route4Err != nil {
		route4 = []byte("!" + route4Err.Error())
	}
	if route6Err != nil {
		route6 = []byte("!" + route6Err.Error())
	}
	var networkDevices []string
	if network, err := loadNetworkConfig(networkConfigPath()); err == nil {
		for _, logical := range []string{"wan", "wan6"} {
			physical, l3 := network.interfaceDevices(logical)
			networkDevices = append(networkDevices, physical, l3)
		}
	}
	return captureFingerprintFromState(cfg, string(route4), string(route6), networkDevices)
}

func captureFingerprintFromState(cfg captureConfig, route4, route6 string, networkDevices []string) string {
	if captureUsesAllInterfaces(cfg.DNSIfaces) {
		entries, err := os.ReadDir(cfg.SysNet)
		if err == nil {
			for _, entry := range entries {
				if info, statErr := os.Stat(filepath.Join(cfg.SysNet, entry.Name())); statErr == nil && info.IsDir() {
					networkDevices = append(networkDevices, entry.Name())
				}
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CAPTURE-IFACES\n%s\nWAN-ROUTE4\n%s\nWAN-ROUTE6\n%s\nWAN-CONFIG\n%s\n", strings.Join(cfg.DNSIfaces, ","), route4, route6, cfg.WANDevice)
	devices := make(map[string]bool)
	for _, route := range []string{route4, route6} {
		for _, line := range strings.Split(route, "\n") {
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "dev" && captureDeviceRE.MatchString(fields[i+1]) {
					devices[fields[i+1]] = true
				}
			}
		}
	}
	if captureDeviceRE.MatchString(cfg.WANDevice) {
		devices[cfg.WANDevice] = true
	}
	for _, device := range networkDevices {
		if captureDeviceRE.MatchString(device) {
			devices[device] = true
		}
	}
	for _, iface := range cfg.DNSIfaces {
		devices[iface] = true
	}
	ordered := make([]string, 0, len(devices))
	for d := range devices {
		ordered = append(ordered, d)
	}
	sort.Strings(ordered)
	wantedDevices := make(map[string]struct{}, len(ordered))
	for _, device := range ordered {
		wantedDevices[device] = struct{}{}
	}
	// One NETLINK_ROUTE address dump is enough for every device in this
	// fingerprint. The previous loop fetched and reparsed the full address
	// table once per device.
	var addressSnapshot []byte
	if snapshot, err := readInterfaceAddressSnapshot(os.Getenv("ADDR_FILE")); err == nil {
		addressSnapshot = snapshot
	}
	addressesByDevice := captureAddressesByDeviceFromSnapshot(addressSnapshot, wantedDevices)
	for _, device := range ordered {
		base := filepath.Join(cfg.SysNet, device)
		if _, err := os.Stat(base); err != nil {
			fmt.Fprintf(&b, "DEVICE|%s|missing\n", device)
			continue
		}
		values := make([]string, 4)
		for i, name := range []string{"ifindex", "operstate", "flags", "address"} {
			data, _ := os.ReadFile(filepath.Join(base, name))
			values[i] = strings.TrimSpace(string(data))
		}
		addresses := addressesByDevice[device]
		fmt.Fprintf(&b, "DEVICE|%s|%s|%s|%s|%s|%s\n", device, values[0], values[1], values[2], values[3], strings.Join(addresses, ","))
	}
	return b.String()
}

func nextCaptureGeneration(outDir string) (int64, error) {
	path := filepath.Join(outDir, "capture.generation")
	var previous int64
	if b, err := os.ReadFile(path); err == nil {
		if n, parseErr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); parseErr == nil && n >= 0 && n < 2147483647 {
			previous = n
		}
	}
	generation := previous + 1
	tmp, err := os.CreateTemp(outDir, ".capture.generation.*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return 0, err
	}
	if _, err := fmt.Fprintf(tmp, "%d\n", generation); err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return 0, err
	}
	ok = true
	return generation, nil
}
