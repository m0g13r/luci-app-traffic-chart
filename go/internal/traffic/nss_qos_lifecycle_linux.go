//go:build linux

package traffic

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	nssQoSIFBName       = "nssifb"
	nssQoSMaxQLimitMS   = uint64(100)
	nssQoSDefaultMinLim = uint64(200)
)

var nssQoSVLANSuffixRE = regexp.MustCompile(`\.[0-9]*`)

// nssQoSSQMConfig is the state supplied by SQM's defaults.sh ABI. Keeping the
// parsing here means the shell plugin no longer implements shaping policy or
// lifecycle decisions; it only forwards the values SQM computed.
type nssQoSSQMConfig struct {
	IFaceRaw string
	IFace    string
	Uplink   uint64
	Downlink uint64
	Overhead int64

	ETarget string
	EBurst  uint64
	ELimit  string
	EOpts   string

	ITarget string
	IBurst  uint64
	ILimit  string
	IOpts   string

	MinLimit uint64

	Action        string
	HotplugIf     string
	HotplugDevice string
}

// nssQoSStartStatusError preserves sqm_start()'s bare `return` when IFACE is
// empty. In the shipped shell function that returns the status of the failed
// `[ -n "$IFACE" ]` test (1), without printing a diagnostic. The trafficchartd
// helper dispatcher recognizes ExitStatus and therefore exits silently too.
type nssQoSStartStatusError struct{}

func (nssQoSStartStatusError) Error() string   { return "sqm_start: IFACE is empty" }
func (nssQoSStartStatusError) ExitStatus() int { return 1 }

func parseNSSQoSSQMStartArgs(args []string) (nssQoSSQMConfig, error) {
	if len(args) != 16 {
		return nssQoSSQMConfig{}, fmt.Errorf("usage: trafficchartd sqm-nss-start <iface-raw> <uplink> <downlink> <overhead> <etarget> <eshaper-burst-us> <elimit> <eqdisc-opts> <itarget> <ishaper-burst-us> <ilimit> <iqdisc-opts> <minlimit> <action> <hotplug-interface> <hotplug-device>")
	}
	cfg := nssQoSSQMConfig{
		IFaceRaw:      strings.TrimSpace(args[0]),
		ETarget:       strings.TrimSpace(args[4]),
		ELimit:        strings.TrimSpace(args[6]),
		EOpts:         strings.TrimSpace(args[7]),
		ITarget:       strings.TrimSpace(args[8]),
		ILimit:        strings.TrimSpace(args[10]),
		IOpts:         strings.TrimSpace(args[11]),
		Action:        strings.TrimSpace(args[13]),
		HotplugIf:     strings.TrimSpace(args[14]),
		HotplugDevice: strings.TrimSpace(args[15]),
		MinLimit:      nssQoSDefaultMinLim,
	}
	var err error
	if cfg.Uplink, err = parseNSSOptionalUint(args[1], "uplink"); err != nil {
		return nssQoSSQMConfig{}, err
	}
	if cfg.Downlink, err = parseNSSOptionalUint(args[2], "downlink"); err != nil {
		return nssQoSSQMConfig{}, err
	}
	if strings.TrimSpace(args[3]) != "" {
		cfg.Overhead, err = strconv.ParseInt(strings.TrimSpace(args[3]), 10, 32)
		if err != nil {
			return nssQoSSQMConfig{}, fmt.Errorf("invalid SQM overhead %q", args[3])
		}
	}
	if cfg.EBurst, err = parseNSSOptionalUint(args[5], "egress shaper burst duration"); err != nil {
		return nssQoSSQMConfig{}, err
	}
	if cfg.IBurst, err = parseNSSOptionalUint(args[9], "ingress shaper burst duration"); err != nil {
		return nssQoSSQMConfig{}, err
	}
	if strings.TrimSpace(args[12]) != "" {
		cfg.MinLimit, err = parseNSSUint(args[12], "minimum queue limit")
		if err != nil {
			return nssQoSSQMConfig{}, fmt.Errorf("invalid minimum queue limit %q", args[12])
		}
	}
	cfg.IFace = stripNSSVLANDevice(cfg.IFaceRaw)
	if cfg.IFaceRaw != "" && !validNetlinkInterfaceName(cfg.IFace) {
		return nssQoSSQMConfig{}, fmt.Errorf("invalid SQM hardware interface %q", cfg.IFaceRaw)
	}
	if cfg.IFaceRaw != "" && !validNetlinkInterfaceName(cfg.IFaceRaw) {
		return nssQoSSQMConfig{}, fmt.Errorf("invalid SQM interface %q", cfg.IFaceRaw)
	}
	return cfg, nil
}

func parseNSSOptionalUint(raw, name string) (uint64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", name, raw, err)
	}
	return value, nil
}

func stripNSSVLANDevice(raw string) string {
	return nssQoSVLANSuffixRE.ReplaceAllString(strings.TrimSpace(raw), "")
}

type nssQoSLifecycleOps struct {
	waitWAN        func(iface, ifaceRaw string) error
	ensureModule   func(iface string) error
	linkExists     func(name string) bool
	showQdisc      func(name string) error
	linkAdd        func(name, kind string) error
	checkInstances func()
	applyPolicy    func(iface, ifaceRaw string) error
	postApply      func()
	getMTU         func(name string) (uint64, error)
	installQdisc   func(device string, speedKbit, burstUS, mtu uint64, target, limit, options string) error
	deleteRoot     func(name string) error
	linkUp         func(name string) error
	sleep          func(time.Duration)
	deleteTable    func() error
	linkDown       func(name string) error
	linkDelete     func(name string) error
	kernelRelease  func() string
}

func runNSSQoSStart(cfg nssQoSSQMConfig, ops nssQoSLifecycleOps) error {
	if cfg.IFace == "" {
		return nssQoSStartStatusError{}
	}
	if cfg.Action != "" && cfg.HotplugIf != "" && cfg.HotplugDevice != "" && ops.showQdisc != nil {
		// The original hotplug guard tests the exit status of `tc qdisc show`,
		// not whether the netdevice exists and not whether a root qdisc was
		// specifically found. A successful dump (including the default
		// noqueue qdisc) means the existing SQM state must be left untouched.
		if err := ops.showQdisc(nssQoSIFBName); err == nil {
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-start: hotplug %s for %s (%s): qdisc query succeeded on %s; leaving NSS state unchanged\n", cfg.Action, cfg.HotplugIf, cfg.HotplugDevice, nssQoSIFBName)
			return nil
		}
	}
	if ops.waitWAN != nil {
		if err := ops.waitWAN(cfg.IFace, cfg.IFaceRaw); err != nil {
			// The legacy plugin logs a timeout and continues, because NSS can
			// become ready before the network manager publishes an address.
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-start: WAN readiness wait: %v; continuing\n", err)
		}
	}
	if err := ops.ensureModule(cfg.IFace); err != nil {
		return fmt.Errorf("prepare nss_ifb module for %s: %w", cfg.IFace, err)
	}
	if !ops.linkExists(nssQoSIFBName) {
		if err := ops.linkAdd(nssQoSIFBName, "nss_ifb"); err != nil {
			return fmt.Errorf("create %s interface: %w", nssQoSIFBName, err)
		}
	}
	if ops.checkInstances != nil {
		ops.checkInstances()
	}
	if err := ops.applyPolicy(cfg.IFace, cfg.IFaceRaw); err != nil {
		return fmt.Errorf("install NSS classification policy: %w", err)
	}
	if ops.postApply != nil {
		ops.postApply() // Conntrack mark reset is deliberately best-effort.
	}

	var startErrors []error
	if cfg.Uplink != 0 {
		if err := installNSSQoSDirection(cfg, cfg.IFace, cfg.Uplink, cfg.EBurst, cfg.ETarget, cfg.ELimit, cfg.EOpts, ops); err != nil {
			startErrors = append(startErrors, fmt.Errorf("egress shaping: %w", err))
		} else {
			fmt.Fprintln(os.Stderr, "trafficchartd sqm-nss-start: egress shaping activated")
		}
	} else if err := ops.deleteRoot(cfg.IFace); err != nil {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-start: remove disabled egress qdisc on %s: %v\n", cfg.IFace, err)
	}

	if cfg.Downlink != 0 {
		if err := installNSSQoSDirection(cfg, nssQoSIFBName, cfg.Downlink, cfg.IBurst, cfg.ITarget, cfg.ILimit, cfg.IOpts, ops); err != nil {
			startErrors = append(startErrors, fmt.Errorf("ingress shaping: %w", err))
		} else {
			// The NSS driver is crash-prone if nssifb is brought up immediately
			// after qdisc creation. Preserve the original one-second settle time.
			ops.sleep(time.Second)
			if err := ops.linkUp(nssQoSIFBName); err != nil {
				startErrors = append(startErrors, fmt.Errorf("bring %s up: %w", nssQoSIFBName, err))
			} else {
				fmt.Fprintln(os.Stderr, "trafficchartd sqm-nss-start: ingress shaping activated")
			}
		}
	} else if err := ops.deleteRoot(nssQoSIFBName); err != nil {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-start: remove disabled ingress qdisc on %s: %v\n", nssQoSIFBName, err)
	}
	return errors.Join(startErrors...)
}

func installNSSQoSDirection(cfg nssQoSSQMConfig, device string, speed, burstUS uint64, target, limit, options string, ops nssQoSLifecycleOps) error {
	mtu, err := ops.getMTU(device)
	if err != nil {
		return fmt.Errorf("read MTU for %s: %w", device, err)
	}
	overhead := cfg.Overhead
	if overhead == 0 {
		overhead = 18 // NSS adds an L2 header when SQM OVERHEAD is unset/zero.
	}
	adjustedMTU := int64(mtu) + overhead
	if adjustedMTU <= 0 || adjustedMTU > int64(^uint32(0)) {
		return fmt.Errorf("effective MTU %d for %s is outside the supported range", adjustedMTU, device)
	}
	mtu = uint64(adjustedMTU)
	if strings.TrimSpace(limit) == "" {
		computed, err := calculateNSSQoSQueueLimit(speed, mtu, nssQoSMaxQLimitMS, cfg.MinLimit)
		if err != nil {
			return fmt.Errorf("calculate queue limit for %s: %w", device, err)
		}
		limit = strconv.FormatUint(computed, 10)
	}
	if strings.TrimSpace(target) == "" {
		target = "5ms"
	}
	return ops.installQdisc(device, speed, burstUS, mtu, target, limit, options)
}

func runNSSQoSStop(cfg nssQoSSQMConfig, ops nssQoSLifecycleOps) error {
	if cfg.IFace != "" {
		if err := ops.deleteRoot(cfg.IFace); err != nil {
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-stop: delete egress qdisc on %s: %v\n", cfg.IFace, err)
		}
	}
	if cfg.Downlink != 0 {
		if err := ops.deleteRoot(nssQoSIFBName); err != nil {
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-stop: delete ingress qdisc on %s: %v\n", nssQoSIFBName, err)
		}
	}
	// The shipped shell runs `nft delete table inet qos_custom 2>/dev/null`
	// and intentionally ignores its status. A missing table is the ordinary
	// stop case, so neither the error nor its stderr belongs in the observable
	// lifecycle output.
	_ = ops.deleteTable()
	// The original NSS driver can crash when nssifb is removed on 5.10.
	// Match the plugin's historical kernel-version exception exactly.
	if !strings.Contains(ops.kernelRelease(), "5.10") {
		if err := ops.linkDown(nssQoSIFBName); err != nil {
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-stop: lower %s: %v\n", nssQoSIFBName, err)
		}
		if err := ops.linkDelete(nssQoSIFBName); err != nil {
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-stop: delete %s: %v\n", nssQoSIFBName, err)
		}
	} else {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-stop: leaving %s in place for kernel 5.10 safety workaround\n", nssQoSIFBName)
	}
	// sqm_stop historically returns success even when cleanup operations fail.
	return nil
}

func nssQoSSystemOps() nssQoSLifecycleOps {
	return nssQoSLifecycleOps{
		waitWAN: func(iface, ifaceRaw string) error {
			return RunNSSQoSWANWait([]string{iface, ifaceRaw})
		},
		ensureModule: func(iface string) error {
			return RunNSSQoSModule([]string{"ensure", iface})
		},
		linkExists: nssQoSLinkExists,
		showQdisc:  showNSSQdisc,
		linkAdd:    nssQoSLinkAdd,
		checkInstances: func() {
			if err := RunNSSQoSCheckInstances(nil); err != nil {
				fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-start: check enabled SQM instances: %v\n", err)
			}
		},
		applyPolicy:  applyNSSQoSPolicy,
		postApply:    func() { _ = RunNSSQoSPostApply(nil) },
		getMTU:       nssInterfaceMTU,
		installQdisc: installNSSQoSQdisc,
		deleteRoot:   deleteNSSQoSRootQdisc,
		linkUp:       func(name string) error { return nssQoSLinkSet(name, true) },
		sleep:        time.Sleep,
		deleteTable:  func() error { return RunNSSQoSNFT([]string{"delete"}) },
		linkDown:     func(name string) error { return nssQoSLinkSet(name, false) },
		linkDelete:   func(name string) error { return nssQoSLinkDelete(name, "nss_ifb") },
		kernelRelease: func() string {
			data, err := os.ReadFile("/proc/sys/kernel/osrelease")
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(data))
		},
	}
}

// showNSSQdisc mirrors the success/failure boundary of `tc qdisc show dev N`.
// The shell guard does not inspect the output or require a particular root
// qdisc; any successful qdisc dump suppresses a hotplug restart. Using tc here
// preserves the same command/parser boundary as the original SQM plugin.
func deleteNSSQoSRootQdisc(name string) error {
	if !validNetlinkInterfaceName(name) {
		return fmt.Errorf("invalid network interface name %q", name)
	}
	tcPath, err := nssQoSTCPath()
	if err != nil {
		return err
	}
	return runNSSQoSTC(tcPath, "qdisc", "del", "dev", name, "root")
}

func showNSSQdisc(name string) error {
	if !validNetlinkInterfaceName(name) {
		return fmt.Errorf("invalid network interface name %q", name)
	}
	tcPath, err := nssQoSTCPath()
	if err != nil {
		return err
	}
	if err := runNSSQoSTC(tcPath, "qdisc", "show", "dev", name); err != nil {
		return fmt.Errorf("show qdiscs on %s: %w", name, err)
	}
	return nil
}

func nssInterfaceMTU(name string) (uint64, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	if iface.MTU <= 0 {
		return 0, fmt.Errorf("interface %s has invalid MTU %d", name, iface.MTU)
	}
	return uint64(iface.MTU), nil
}

func installNSSQoSQdisc(device string, speedKbit, burstUS, mtu uint64, target, limit, options string) error {
	args := []string{"install", device, strconv.FormatUint(speedKbit, 10), strconv.FormatUint(burstUS, 10), strconv.FormatUint(mtu, 10), target, limit, options}
	return RunNSSQoSQdiscInstall(args)
}

// applyNSSQoSPolicy builds the policy in Go and submits it as one nft(8)
// transaction. nft is the same userspace compiler used by the original SQM
// script; it translates expressions for the exact kernel/nftables version on
// the router. The former hand-written NETLINK_NETFILTER expression encoder is
// deliberately not used in the production path.
func applyNSSQoSPolicy(iface, ifaceRaw string) error {
	options := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	pppoeMSS := resolveNSSPPPoEDevice(nil, iface, ifaceRaw)
	cfg, warnings, err := nssQoSConfigFromOptions(iface, ifaceRaw, pppoeMSS, options, nssFTPHelperLoaded(), false)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-start: warning: %s\n", warning)
	}
	if err != nil {
		return err
	}
	exists, err := nssQoSNFTTableExists("qos_custom")
	if err != nil {
		return fmt.Errorf("check current qos_custom table: %w", err)
	}
	cfg.ReplaceExisting = exists
	rules, err := buildNSSQoSNFT(cfg)
	if err != nil {
		return fmt.Errorf("build Go NSS QoS nftables policy: %w", err)
	}
	if err := applyNSSQoSNFTText(rules); err != nil {
		return fmt.Errorf("apply Go-generated nftables policy: %w", err)
	}
	return nil
}

func RunNSSQoSStart(args []string) error {
	cfg, err := parseNSSQoSSQMStartArgs(args)
	if err != nil {
		return err
	}
	return runNSSQoSStart(cfg, nssQoSSystemOps())
}

func RunNSSQoSStop(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-stop <iface-raw> <downlink>")
	}
	cfg := nssQoSSQMConfig{IFaceRaw: strings.TrimSpace(args[0]), IFace: stripNSSVLANDevice(args[0])}
	var err error
	if cfg.Downlink, err = parseNSSOptionalUint(args[1], "downlink"); err != nil {
		return err
	}
	if cfg.IFace != "" && !validNetlinkInterfaceName(cfg.IFace) {
		return fmt.Errorf("invalid SQM hardware interface %q", cfg.IFaceRaw)
	}
	return runNSSQoSStop(cfg, nssQoSSystemOps())
}
