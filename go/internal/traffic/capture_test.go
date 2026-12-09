package traffic

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCaptureSupervisorSafelyRecoversWorkerPanics(t *testing.T) {
	err := runCaptureSupervisorSafely(func() error {
		panic("synthetic capture panic")
	})
	if err == nil || !strings.Contains(err.Error(), "synthetic capture panic") {
		t.Fatalf("recovered worker panic = %v, want panic detail", err)
	}
	if !strings.Contains(err.Error(), "goroutine") {
		t.Fatalf("recovered worker panic omitted stack trace: %v", err)
	}
}

func TestParseCaptureInterfaces(t *testing.T) {
	got, invalid := parseCaptureInterfaces(" br-lan , br-guest,br-lan ")
	if invalid {
		t.Fatal("valid interface list rejected")
	}
	if strings.Join(got, ",") != "br-lan,br-guest" {
		t.Fatalf("interfaces = %v", got)
	}
	all, invalid := parseCaptureInterfaces("any")
	if invalid || len(all) != 1 || all[0] != "any" {
		t.Fatalf("any capture interface = %v invalid=%v", all, invalid)
	}
	mixed, invalid := parseCaptureInterfaces("any,br-lan")
	if invalid || strings.Join(mixed, ",") != "any,br-lan" {
		t.Fatalf("shell-valid mixed any interface list = %v invalid=%v", mixed, invalid)
	}
	for _, raw := range []string{"", ",br-lan", "br-lan,", "br-lan,,br-guest", "br/l", "interface-name-too-long", strings.Repeat("a", 256), "\tbr-lan", "br-lan\t", "br-lan,\tbr-guest", "br-lan\nbr-guest"} {
		if _, invalid := parseCaptureInterfaces(raw); !invalid {
			t.Errorf("parseCaptureInterfaces(%q) should reject input", raw)
		}
	}
}

func TestLoadCaptureConfigDoesNotTrimInvalidDNSInterfaceWhitespace(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-trafficchart-config"))
	t.Setenv("DNS_IFACE", "br-guest\t")
	cfg := loadCaptureConfig()
	if strings.Join(cfg.DNSIfaces, ",") != captureDefaultIface {
		t.Fatalf("DNS_IFACE with trailing tab was silently normalized: %#v", cfg.DNSIfaces)
	}
}

func TestLoadCaptureConfigPreservesQuotedUCIWhitespaceForDNSIface(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\noption dns_iface 'br-guest\t'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous, existed := os.LookupEnv("DNS_IFACE")
	if err := os.Unsetenv("DNS_IFACE"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("DNS_IFACE", previous)
		} else {
			_ = os.Unsetenv("DNS_IFACE")
		}
	})
	t.Setenv("TC_CONF", configPath)
	cfg := loadCaptureConfig()
	if strings.Join(cfg.DNSIfaces, ",") != captureDefaultIface {
		t.Fatalf("quoted UCI DNS_IFACE tab was silently normalized: %#v", cfg.DNSIfaces)
	}
}

func TestLoadCaptureConfigUsesNativeDPIMapOverride(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "trafficchart")
	uciMap := filepath.Join(dir, "uci", "dpi.map")
	envMap := filepath.Join(dir, "env", "dpi.map")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\noption native_dpi_map '"+uciMap+"'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("OUT_DIR", filepath.Join(dir, "out"))
	t.Setenv("NATIVE_DPI_MAP", "")
	cfg := loadCaptureConfig()
	if cfg.NativeDPIMap != uciMap {
		t.Fatalf("empty environment override should fall back to UCI: got %q want %q", cfg.NativeDPIMap, uciMap)
	}
	t.Setenv("NATIVE_DPI_MAP", envMap)
	cfg = loadCaptureConfig()
	if cfg.NativeDPIMap != envMap {
		t.Fatalf("environment native DPI map=%q, want %q", cfg.NativeDPIMap, envMap)
	}
	t.Setenv("NATIVE_DPI_MAP", "")
	cfg = loadCaptureConfig()
	if cfg.NativeDPIMap != uciMap {
		t.Fatalf("cleared environment should fall back to UCI path: got %q want %q", cfg.NativeDPIMap, uciMap)
	}
}

func TestLoadCaptureConfigEnablesSNIOnlyModeForNativeApps(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\noption apps '1'\noption dns_names '0'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	unset := func(name string) {
		t.Helper()
		previous, existed := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(name, previous)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
	unset("APPS")
	unset("DNS_NAMES")
	t.Setenv("TC_CONF", configPath)
	cfg := loadCaptureConfig()
	if !cfg.Apps || cfg.DNSNames {
		t.Fatalf("capture feature flags = apps:%v dns_names:%v, want apps enabled with DNS recording disabled", cfg.Apps, cfg.DNSNames)
	}
}

func TestLoadCaptureConfigDefaultsToKnownPortsAndHonorsOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\noption dpi_capture_all_ports '0'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous, existed := os.LookupEnv("NATIVE_DPI_ALL_PORTS")
	if err := os.Unsetenv("NATIVE_DPI_ALL_PORTS"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("NATIVE_DPI_ALL_PORTS", previous)
		} else {
			_ = os.Unsetenv("NATIVE_DPI_ALL_PORTS")
		}
	})
	t.Setenv("TC_CONF", configPath)
	if cfg := loadCaptureConfig(); cfg.DPIAllPorts {
		t.Fatal("UCI dpi_capture_all_ports=0 was ignored")
	}
	t.Setenv("NATIVE_DPI_ALL_PORTS", "1")
	if cfg := loadCaptureConfig(); !cfg.DPIAllPorts {
		t.Fatal("environment override NATIVE_DPI_ALL_PORTS=1 was ignored")
	}
	t.Setenv("NATIVE_DPI_ALL_PORTS", "invalid")
	if cfg := loadCaptureConfig(); cfg.DPIAllPorts {
		t.Fatal("non-empty invalid environment override must remain authoritative")
	}
	t.Setenv("NATIVE_DPI_ALL_PORTS", "")
	if cfg := loadCaptureConfig(); cfg.DPIAllPorts {
		t.Fatal("empty environment override should fall back to UCI false")
	}

	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg := loadCaptureConfig(); cfg.DPIAllPorts {
		t.Fatal("missing dpi_capture_all_ports must default to known-port mode")
	}
}

func TestCaptureProxyPorts(t *testing.T) {
	got := captureProxyPorts("0443 443 8443 22 53 65536 bad 8883")
	if strings.Join(got, ",") != "443,8443,8883" {
		t.Fatalf("proxy ports = %v", got)
	}
	if got := captureProxyPorts("+443 -443"); len(got) != 0 {
		t.Fatalf("signed proxy ports must be rejected like the shell helper, got %v", got)
	}
}

func TestCaptureProxyPortValidationMatchesBusyBoxShell(t *testing.T) {
	busybox := requireBusyBox(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	script, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-capture"))
	if err != nil {
		t.Fatal(err)
	}
	marker := `if [ "$ONCE" = "1" ]; then`
	injected := "printf '%s\\n' \"$SNI_PROXY_FILTER\" > \"$FILTER_OUTPUT\"\n" + marker
	instrumented := strings.Replace(string(script), marker, injected, 1)
	if instrumented == string(script) {
		t.Fatal("capture reference ONCE marker not found")
	}
	dir := t.TempDir()
	common := filepath.Join(dir, "common.sh")
	if err := os.WriteFile(common, []byte("tc_cfg() { return 0; }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"ip":     "#!/bin/sh\nprintf '%s\\n' '    inet 192.0.2.1/24 scope global'\n",
		"logger": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	refPath := filepath.Join(dir, "trafficchart-capture")
	if err := os.WriteFile(refPath, []byte(instrumented), 0600); err != nil {
		t.Fatal(err)
	}
	filterPath := filepath.Join(dir, "filter")
	cmd := exec.Command(busybox, "ash", refPath)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"DNS_IFACE=br-lan",
		"ATTR_PORTS=+443",
		"ONCE=1",
		"OUT_DIR="+filepath.Join(dir, "out"),
		"FILTER_OUTPUT="+filterPath,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run original capture filter builder under BusyBox ash: %v\n%s", err, out)
	}
	want, err := os.ReadFile(filterPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != "\n" {
		t.Fatalf("BusyBox shell SNI proxy filter for ATTR_PORTS=+443 = %q, want empty", want)
	}
	if got := captureProxyPorts("+443"); len(got) != 0 {
		t.Fatalf("Go SNI proxy ports for ATTR_PORTS=+443 = %v, want none", got)
	}
}

func TestMixedAnyCaptureInterfacesMatchBusyBoxShellAndAvailability(t *testing.T) {
	busybox := requireBusyBox(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	script, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-capture"))
	if err != nil {
		t.Fatal(err)
	}
	common := filepath.Join(t.TempDir(), "common.sh")
	if err := os.WriteFile(common, []byte("tc_cfg() { return 0; }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Dir(common)
	for name, body := range map[string]string{
		"logger":  "#!/bin/sh\nexit 0\n",
		"tcpdump": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}

	// The shell computes CAPTURE_DEVICE before its ONCE exit. Multiple
	// configured interfaces must select the same global any device in Go.
	deviceMarker := `if [ "$ONCE" = "1" ]; then`
	deviceScript := strings.Replace(string(script), deviceMarker,
		"printf '%s\\n' \"$CAPTURE_DEVICE\" > \"$DEVICE_OUTPUT\"\n"+deviceMarker, 1)
	if deviceScript == string(script) {
		t.Fatal("capture ONCE marker not found")
	}
	devicePath := filepath.Join(t.TempDir(), "capture-device")
	deviceScriptPath := filepath.Join(t.TempDir(), "capture-device.sh")
	if err := os.WriteFile(deviceScriptPath, []byte(deviceScript), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(busybox, "ash", deviceScriptPath)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"DNS_IFACE=any,br-lan",
		"ONCE=1",
		"DEVICE_OUTPUT="+devicePath,
		"OUT_DIR="+filepath.Join(t.TempDir(), "out"),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run BusyBox capture device probe: %v\n%s", err, out)
	}
	device, err := os.ReadFile(devicePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(device) != "any\n" {
		t.Fatalf("BusyBox CAPTURE_DEVICE for multiple interfaces = %q, want any", device)
	}
	// The shell's selected FILTER_* expressions are generic packet filters;
	// none carries a configured-interface allow-list for the tcpdump -i any socket.
	filterMarker := `if [ "$ONCE" = "1" ]; then`
	filterProbe := strings.Replace(string(script), filterMarker,
		"printf '%s\\n%s\\n' \"$CAPTURE_DEVICE\" \"$FILTER_FULL\" > \"$CAPTURE_OUTPUT\"\n"+filterMarker, 1)
	if filterProbe == string(script) {
		t.Fatal("capture FILTER marker not found")
	}
	filterScriptPath := filepath.Join(t.TempDir(), "capture-filter.sh")
	if err := os.WriteFile(filterScriptPath, []byte(filterProbe), 0600); err != nil {
		t.Fatal(err)
	}
	filterOutput := filepath.Join(t.TempDir(), "capture-filter")
	filterCmd := exec.Command(busybox, "ash", filterScriptPath)
	filterCmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"DNS_IFACE=br-lan,br-guest",
		"ONCE=1",
		"CAPTURE_OUTPUT="+filterOutput,
		"OUT_DIR="+filepath.Join(t.TempDir(), "out"),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	if out, err := filterCmd.CombinedOutput(); err != nil {
		t.Fatalf("run BusyBox capture filter probe: %v\n%s", err, out)
	}
	filterResult, err := os.ReadFile(filterOutput)
	if err != nil {
		t.Fatal(err)
	}
	filterLines := strings.SplitN(string(filterResult), "\n", 3)
	if len(filterLines) < 2 || filterLines[0] != "any" || !strings.Contains(filterLines[1], "udp port 53") || strings.Contains(filterLines[1], "br-lan") || strings.Contains(filterLines[1], "br-guest") {
		t.Fatalf("BusyBox multi-interface capture device/filter = %q; want any plus interface-independent DNS/TLS BPF", filterResult)
	}
	if !captureUsesAllInterfaces([]string{"any", "br-lan"}) {
		t.Fatal("mixed any capture must retain the shell's global any-device behavior")
	}
	if !captureUsesAllInterfaces([]string{"any"}) {
		t.Fatal("single any capture must accept packets from every interface")
	}
	if !captureUsesAllInterfaces([]string{"br-lan", "br-guest"}) {
		t.Fatal("multi-entry interface list must select global any capture like the shell")
	}

	// The shell waits only if every configured interface is missing. This
	// probe exits as soon as IFACE_AVAILABLE is computed, before tcpdump runs.
	sysnet := filepath.Join(t.TempDir(), "sysnet")
	if err := os.MkdirAll(filepath.Join(sysnet, "br-lan"), 0700); err != nil {
		t.Fatal(err)
	}
	availableMarker := `if [ "$IFACE_AVAILABLE" -ne 1 ]; then`
	availableScript := strings.Replace(string(script), availableMarker,
		"printf '%s\\n' \"$IFACE_AVAILABLE\" > \"$AVAILABLE_OUTPUT\"\nexit 0\n"+availableMarker, 1)
	if availableScript == string(script) {
		t.Fatal("capture IFACE_AVAILABLE marker not found")
	}
	availablePath := filepath.Join(t.TempDir(), "capture-available.sh")
	if err := os.WriteFile(availablePath, []byte(availableScript), 0600); err != nil {
		t.Fatal(err)
	}
	availableOutput := filepath.Join(t.TempDir(), "available")
	cmd = exec.Command(busybox, "ash", availablePath)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"DNS_IFACE=any,br-lan",
		"TC_SYSNET="+sysnet,
		"AVAILABLE_OUTPUT="+availableOutput,
		"TCPDUMP=tcpdump",
		"OUT_DIR="+filepath.Join(t.TempDir(), "out"),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run BusyBox capture availability probe: %v\n%s", err, out)
	}
	available, err := os.ReadFile(availableOutput)
	if err != nil {
		t.Fatal(err)
	}
	if string(available) != "1\n" {
		t.Fatalf("BusyBox IFACE_AVAILABLE with one of two interfaces present = %q, want 1", available)
	}
	if got := missingCaptureInterfaces([]string{"any", "br-lan"}, sysnet); len(got) != 0 {
		t.Fatalf("Go should start when any configured interface exists, missing=%v", got)
	}
	emptySysnet := filepath.Join(t.TempDir(), "empty-sysnet")
	if got := missingCaptureInterfaces([]string{"any", "br-lan"}, emptySysnet); len(got) != 2 {
		t.Fatalf("Go should wait only when all configured interfaces are absent, missing=%v", got)
	}
}

func TestSNIProxyExclusionRequiresLocalAddressAndConfiguredTLSPort(t *testing.T) {
	local := map[string]struct{}{"192.0.2.1": {}}
	ports := map[uint16]struct{}{443: {}}
	if !shouldSkipSNIProxy("192.0.2.1", 443, local, ports) {
		t.Fatal("configured local proxy endpoint was not excluded")
	}
	if shouldSkipSNIProxy("192.0.2.2", 443, local, ports) {
		t.Fatal("remote server endpoint was excluded")
	}
	if shouldSkipSNIProxy("192.0.2.1", 8443, local, ports) {
		t.Fatal("unconfigured proxy port was excluded")
	}
}

func TestCaptureFingerprintTracksWANAndInterfaceChanges(t *testing.T) {
	dir := t.TempDir()
	sysnet := filepath.Join(dir, "sysnet")
	for _, name := range []string{"br-lan", "pppoe-wan"} {
		base := filepath.Join(sysnet, name)
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		for file, value := range map[string]string{"ifindex": "4\n", "operstate": "up\n", "flags": "0x1003\n", "address": "02:00:00:00:00:01\n"} {
			if err := os.WriteFile(filepath.Join(base, file), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	ip := filepath.Join(dir, "ip")
	if err := os.WriteFile(ip, []byte("#!/bin/sh\ncase \"$1\" in addr) echo '    inet 192.0.2.5/24 scope global';; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := captureConfig{DNSIfaces: []string{"br-lan"}, WANDevice: "pppoe-wan", SysNet: sysnet}
	base := captureFingerprintFromState(cfg, "default via 192.0.2.1 dev pppoe-wan", "", []string{"pppoe-wan"})
	changedRoute := captureFingerprintFromState(cfg, "default via 192.0.2.2 dev pppoe-wan", "", []string{"pppoe-wan"})
	if base == changedRoute {
		t.Fatal("IPv4 default route change was not reflected in fingerprint")
	}
	if err := os.WriteFile(filepath.Join(sysnet, "br-lan", "ifindex"), []byte("9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	changedIface := captureFingerprintFromState(cfg, "default via 192.0.2.1 dev pppoe-wan", "", []string{"pppoe-wan"})
	if base == changedIface {
		t.Fatal("interface ifindex change was not reflected in fingerprint")
	}
}

func TestNextCaptureGenerationAtomicallyAdvances(t *testing.T) {
	dir := t.TempDir()
	first, err := nextCaptureGeneration(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := nextCaptureGeneration(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first != 1 || second != 2 {
		t.Fatalf("generations = %d, %d", first, second)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "capture.generation")); err != nil || strings.TrimSpace(string(b)) != "2" {
		t.Fatalf("generation marker = %q, err=%v", b, err)
	}
}

func TestNativeCaptureGenerationStopsOnShutdown(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cfg := captureConfig{
		Apps: true, DNSNames: true,
		OutDir: outDir, RulesFile: filepath.Join(dir, "rules"), DNSKeepHours: "48",
		AlertGroups: "category-porn", DNSIfaces: []string{"lo"}, SysNet: "/sys/class/net",
	}
	guard := NewMemoryGuard(false, 48, time.Now())
	finished := make(chan struct {
		reason string
		status int
	}, 1)
	go func() {
		reason, status := runNativeCaptureGeneration(ctx, cfg, "", guard, 1, nil)
		finished <- struct {
			reason string
			status int
		}{reason, status}
	}()
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case result := <-finished:
		if result.reason == "packet-open" {
			t.Skip("raw packet sockets unavailable in this test environment")
		}
		if result.reason != "shutdown" || result.status != 0 {
			t.Fatalf("native capture ended as %q status %d, want clean shutdown", result.reason, result.status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("native capture sockets did not stop after cancellation")
	}
}

func TestLoadCaptureConfigValidatesAlertGroupsLikeLegacyConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	writeConfig := func(value string) {
		t.Helper()
		content := "config trafficchart 'global'\n option alert_groups " + value + "\n"
		if err := os.WriteFile(configPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	readWithoutEnvironmentOverride := func() captureConfig {
		t.Helper()
		previous, existed := os.LookupEnv("ALERT_GROUPS")
		if err := os.Unsetenv("ALERT_GROUPS"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv("ALERT_GROUPS", previous)
			} else {
				_ = os.Unsetenv("ALERT_GROUPS")
			}
		})
		return loadCaptureConfig()
	}

	t.Setenv("TC_CONF", configPath)
	writeConfig("'not-a-category'")
	if got := readWithoutEnvironmentOverride().AlertGroups; got != "category-porn" {
		t.Fatalf("invalid UCI alert_groups=%q, want legacy fallback category-porn", got)
	}

	writeConfig("'category-games category-porn'")
	if got := readWithoutEnvironmentOverride().AlertGroups; got != "category-games category-porn" {
		t.Fatalf("valid UCI alert_groups=%q", got)
	}

	listConfig := "config trafficchart 'global'\n" +
		" list alert_groups 'category-ads-and-telemetry'\n" +
		" list alert_groups 'category-proxy-tunnels'\n" +
		" list alert_groups 'category-public-tracker'\n" +
		" list alert_groups 'category-telemetry'\n"
	if err := os.WriteFile(configPath, []byte(listConfig), 0600); err != nil {
		t.Fatal(err)
	}
	wantGroups := "category-ads-and-telemetry category-proxy-tunnels category-public-tracker category-telemetry"
	if got := readWithoutEnvironmentOverride().AlertGroups; got != wantGroups {
		t.Fatalf("list-form UCI alert_groups=%q, want %q", got, wantGroups)
	}

	writeConfig("''")
	if got := readWithoutEnvironmentOverride().AlertGroups; got != "" {
		t.Fatalf("empty UCI alert_groups=%q, want explicitly disabled", got)
	}

	writeConfig("'category-porn none'")
	if got := readWithoutEnvironmentOverride().AlertGroups; got != "" {
		t.Fatalf("UCI alert_groups containing none=%q, want disabled", got)
	}

	writeConfig("'not-a-category'")
	t.Setenv("ALERT_GROUPS", "operator-override")
	if got := loadCaptureConfig().AlertGroups; got != "operator-override" {
		t.Fatalf("explicit environment override=%q, want untouched override", got)
	}
}

func TestMixedAnyCaptureKeepsNamedInterfaceProxyAddresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addresses")
	if err := os.WriteFile(path, []byte("2 br-lan inet 192.0.2.10/24\n3 eth0 inet 198.51.100.4/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADDR_FILE", path)
	got := captureInterfaceAddresses(captureConfig{}, []string{"any", "br-lan"})
	if strings.Join(got, ",") != "192.0.2.10" {
		t.Fatalf("mixed any/named capture proxy addresses = %v, want only br-lan address", got)
	}
}

func TestCaptureInterfaceAddressesAnyMatchesLegacyProxyExclusion(t *testing.T) {
	// trafficchart-capture iterates IFACE_LIST and runs `ip addr show dev
	// "$iface"`. For the synthetic tcpdump interface "any", ip returns no
	// addresses, so the legacy SNI proxy-host filter stays empty.
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	script, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-capture"))
	if err != nil {
		t.Fatal(err)
	}
	marker := `if [ "$ONCE" = "1" ]; then`
	injected := "printf '%s\\n' \"$SNI_PROXY_FILTER\" > \"$FILTER_OUTPUT\"\n" + marker
	instrumented := strings.Replace(string(script), marker, injected, 1)
	if instrumented == string(script) {
		t.Fatal("capture reference ONCE marker not found")
	}
	dir := t.TempDir()
	common := filepath.Join(dir, "common.sh")
	// The actual common helper only needs to preserve the explicit values used
	// by this reference run; the capture script supplies its own defaults.
	if err := os.WriteFile(common, []byte("tc_cfg() { return 0; }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	ip := "#!/bin/sh\n[ \"$4\" = any ] && exit 1\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "ip"), []byte(ip), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "logger"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	refPath := filepath.Join(dir, "trafficchart-capture")
	if err := os.WriteFile(refPath, []byte(instrumented), 0600); err != nil {
		t.Fatal(err)
	}
	filterPath := filepath.Join(dir, "filter")
	cmd := exec.Command("/bin/sh", refPath)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"DNS_IFACE=any",
		"ATTR_PORTS=443",
		"ONCE=1",
		"OUT_DIR="+filepath.Join(dir, "out"),
		"FILTER_OUTPUT="+filterPath,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run original capture filter builder: %v\n%s", err, out)
	}
	want, err := os.ReadFile(filterPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != "\n" {
		t.Fatalf("BusyBox shell proxy filter for DNS_IFACE=any = %q, want empty", want)
	}
	got := captureInterfaceAddresses(captureConfig{}, []string{"any"})
	if len(got) != 0 {
		t.Fatalf("Go proxy-exclusion addresses for DNS_IFACE=any = %#v, want none like shell", got)
	}
}

func TestAnyCaptureFingerprintIncludesAllInterfaceState(t *testing.T) {
	dir := t.TempDir()
	sysnet := filepath.Join(dir, "sysnet")
	for name, address := range map[string]string{"br-lan": "02:00:00:00:00:01", "eth0": "02:00:00:00:00:02"} {
		base := filepath.Join(sysnet, name)
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		for file, value := range map[string]string{"ifindex": "4\n", "operstate": "up\n", "flags": "0x1003\n", "address": address + "\n"} {
			if err := os.WriteFile(filepath.Join(base, file), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := captureConfig{DNSIfaces: []string{"any"}, SysNet: sysnet}
	base := captureFingerprintFromState(cfg, "", "", nil)
	if err := os.WriteFile(filepath.Join(sysnet, "eth0", "address"), []byte("02:00:00:00:00:09\n"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := captureFingerprintFromState(cfg, "", "", nil)
	if base == changed {
		t.Fatal("any capture fingerprint did not change with another interface")
	}
	if missing := missingCaptureInterfaces([]string{"any"}, sysnet); len(missing) != 0 {
		t.Fatalf("any capture should not require a literal sysfs device: %v", missing)
	}
}

func TestMultiInterfaceCaptureFingerprintIncludesAllInterfaceState(t *testing.T) {
	dir := t.TempDir()
	sysnet := filepath.Join(dir, "sysnet")
	for name, address := range map[string]string{
		"br-lan":   "02:00:00:00:00:01",
		"br-guest": "02:00:00:00:00:02",
		"eth0":     "02:00:00:00:00:03",
	} {
		base := filepath.Join(sysnet, name)
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		for file, value := range map[string]string{
			"ifindex": "4\n", "operstate": "up\n", "flags": "0x1003\n", "address": address + "\n",
		} {
			if err := os.WriteFile(filepath.Join(base, file), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := captureConfig{DNSIfaces: []string{"br-lan", "br-guest"}, SysNet: sysnet}
	base := captureFingerprintFromState(cfg, "", "", nil)
	if err := os.WriteFile(filepath.Join(sysnet, "eth0", "address"), []byte("02:00:00:00:00:09\n"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := captureFingerprintFromState(cfg, "", "", nil)
	if base == changed {
		t.Fatal("multi-interface any capture fingerprint did not change with another interface")
	}
}

func TestLoadCaptureConfigUsesNativeDPIProtocolPolicy(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\noption native_dpi_protocols 'ALL=exclude,HTTPS=include'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	previous, existed := os.LookupEnv("NATIVE_DPI_PROTOCOLS")
	if err := os.Unsetenv("NATIVE_DPI_PROTOCOLS"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("NATIVE_DPI_PROTOCOLS", previous)
		} else {
			_ = os.Unsetenv("NATIVE_DPI_PROTOCOLS")
		}
	})
	cfg := loadCaptureConfig()
	if cfg.NativeDPIProtocols != "ALL=exclude,HTTPS=include" {
		t.Fatalf("UCI nDPI protocol policy=%q", cfg.NativeDPIProtocols)
	}
	t.Setenv("NATIVE_DPI_PROTOCOLS", "ALL=include,Redis=exclude")
	cfg = loadCaptureConfig()
	if cfg.NativeDPIProtocols != "ALL=include,Redis=exclude" {
		t.Fatalf("environment nDPI protocol policy=%q", cfg.NativeDPIProtocols)
	}
}

func TestLoadCaptureConfigUsesNetifyDetectionPacketBudget(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	if err := os.WriteFile(configPath, []byte("config trafficchart 'global'\noption max_detection_pkts '7'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_CONF", configPath)
	t.Setenv("NATIVE_DPI_MAX_PACKETS", "")
	if got := loadCaptureConfig().NativeDPIMaxPackets; got != 7 {
		t.Fatalf("UCI max_detection_pkts=%d, want 7", got)
	}
	t.Setenv("NATIVE_DPI_MAX_PACKETS", "19")
	if got := loadCaptureConfig().NativeDPIMaxPackets; got != 19 {
		t.Fatalf("environment packet budget=%d, want 19", got)
	}
	t.Setenv("NATIVE_DPI_MAX_PACKETS", "1025")
	if got := loadCaptureConfig().NativeDPIMaxPackets; got != -1 {
		t.Fatalf("out-of-range packet budget=%d, want fail-closed sentinel -1", got)
	}
}

func TestCaptureAddressesByDeviceFromSingleSnapshot(t *testing.T) {
	snapshot := []byte("" +
		"2 br-lan inet 192.0.2.10/24 global\n" +
		"2 br-lan inet6 2001:db8::10/64 global\n" +
		"3 pppoe-wan inet 198.51.100.10/32 global\n" +
		"3 pppoe-wan inet 198.51.100.10/32 global\n" +
		"4 eth0 inet 203.0.113.10/24 global\n")
	wanted := map[string]struct{}{"br-lan": {}, "pppoe-wan": {}}
	got := captureAddressesByDeviceFromSnapshot(snapshot, wanted)
	if want := []string{"192.0.2.10", "2001:db8::10"}; !reflect.DeepEqual(got["br-lan"], want) {
		t.Fatalf("br-lan addresses = %#v, want %#v", got["br-lan"], want)
	}
	if want := []string{"198.51.100.10"}; !reflect.DeepEqual(got["pppoe-wan"], want) {
		t.Fatalf("pppoe-wan addresses = %#v, want %#v", got["pppoe-wan"], want)
	}
	if _, ok := got["eth0"]; ok {
		t.Fatalf("unrequested eth0 address leaked into fingerprint snapshot: %#v", got["eth0"])
	}
	if got := captureAddressesFromSnapshot(snapshot, wanted); !reflect.DeepEqual(got, []string{"192.0.2.10", "198.51.100.10", "2001:db8::10"}) {
		t.Fatalf("union of filtered addresses = %#v", got)
	}
}
