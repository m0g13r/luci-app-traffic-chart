//go:build linux

package traffic

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	tcaNSSNSSTBLParms   = 1
	tcaNSSNSSCODELParms = 1

	tcNSSAccelModeNSSFW = 0
	tcNSSAccelModePPE   = 1

	tcNSSNSSTBLQoptSize   = 20
	tcNSSNSSCODELQoptSize = 24

	tcNSSRootHandle = uint32(1 << 16)
	tcNSSLeafHandle = uint32(10 << 16)
)

var (
	nssSizeValueRE      = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)([A-Za-z]*)$`)
	nssQMTargetPrefixRE = regexp.MustCompile(`^[0-9]+`)
	nssQMTargetSuffixRE = regexp.MustCompile(`[A-Za-z]+$`)
)

type nssFQCoDelOptions struct {
	targetUS   uint32
	limit      uint32
	interval   uint32
	flows      uint32
	quantum    uint32
	setDefault uint8
	accelMode  uint8
}

// RunNSSQoSQdiscInstall creates the NSS token-bucket root and nssfq_codel
// child using OpenWrt's tc binary. Go still owns SQM lifecycle, burst/queue
// calculations and option validation; tc performs the vendor-qdisc UAPI
// encoding exactly as it does in traffic-chart_original/nss-trafficchart.qos.
// The argument contract is device, speed-kbit, burst-duration-us, mtu-bytes,
// target, limit, options.
func RunNSSQoSQdiscInstall(args []string) error {
	if len(args) != 8 || args[0] != "install" {
		return fmt.Errorf("usage: trafficchartd sqm-nss-qdisc install <device> <speed-kbit> <burst-us> <mtu-bytes> <target> <limit> <options>")
	}
	device := args[1]
	if !validNetlinkInterfaceName(device) {
		return fmt.Errorf("invalid network interface name %q", device)
	}
	speedKbit, err := parseNSSUint(args[2], "speed-kbit")
	if err != nil || speedKbit == 0 {
		return fmt.Errorf("invalid speed-kbit %q", args[2])
	}
	burstUS, err := parseNSSUint(args[3], "burst-us")
	if err != nil {
		return err
	}
	if burstUS == 0 {
		burstUS = 1000
	}
	mtu, err := parseNSSUint(args[4], "mtu-bytes")
	if err != nil || mtu == 0 {
		return fmt.Errorf("invalid mtu-bytes %q", args[4])
	}
	if speedKbit > (uint64(math.MaxUint32)*8)/1000 || mtu > math.MaxUint32 {
		return fmt.Errorf("speed or MTU exceeds NSS tc qdisc limits")
	}

	burst, err := calculateNSSQoSBurst(speedKbit, burstUS, mtu)
	if err != nil {
		return err
	}
	if burst > math.MaxUint32 {
		return fmt.Errorf("calculated burst exceeds NSS tc qdisc limit")
	}
	codel, err := buildNSSFQCoDelOptions(speedKbit, mtu, args[5], args[6], args[7])
	if err != nil {
		return err
	}
	if _, found, err := lookupNetlinkInterface(device); err != nil {
		return err
	} else if !found {
		return fmt.Errorf("interface %s does not exist", device)
	}

	tcPath, err := nssQoSTCPath()
	if err != nil {
		return err
	}
	// Match add_nsstbl() in the original script. In particular, do not set
	// accel_mode here: the original invokes tc without overriding the
	// vendor qdisc's own default.
	rootArgs := []string{"qdisc", "add", "dev", device, "root", "handle", "1:", "nsstbl",
		"rate", strconv.FormatUint(speedKbit, 10) + "kbit",
		"burst", strconv.FormatUint(burst, 10),
		"mtu", strconv.FormatUint(mtu, 10) + "b"}
	if err := runNSSQoSTC(tcPath, rootArgs...); err != nil {
		return fmt.Errorf("create nsstbl root qdisc on %s: %w", device, err)
	}

	// Match add_nssfq_codel(): get_limit(), get_target(), QDISC_OPTS, then
	// set_default. The values were normalized by the Go parser above.
	leafArgs := []string{"qdisc", "add", "dev", device, "parent", "1:", "handle", "10:", "nssfq_codel",
		"limit", strconv.FormatUint(uint64(codel.limit), 10)}
	if codel.targetUS != 0 {
		leafArgs = append(leafArgs, "target", strconv.FormatUint(uint64(codel.targetUS), 10)+"us")
	}
	leafArgs = append(leafArgs,
		"interval", strconv.FormatUint(uint64(codel.interval), 10)+"us",
		"flows", strconv.FormatUint(uint64(codel.flows), 10),
		"quantum", strconv.FormatUint(uint64(codel.quantum), 10))
	if hasNSSQdiscOption(args[7], "accel_mode") {
		leafArgs = append(leafArgs, "accel_mode", strconv.FormatUint(uint64(codel.accelMode), 10))
	}
	leafArgs = append(leafArgs, "set_default")
	if err := runNSSQoSTC(tcPath, leafArgs...); err != nil {
		// Like the original script, leave the root shaper in place if adding
		// the child qdisc fails; sqm_start reports the direction as failed.
		return fmt.Errorf("create nssfq_codel child qdisc on %s: %w", device, err)
	}
	return nil
}

func hasNSSQdiscOption(raw, option string) bool {
	for _, field := range shellFields(raw) {
		if field == option {
			return true
		}
	}
	return false
}

func nssQoSTCPath() (string, error) {
	configured := strings.TrimSpace(os.Getenv("TC"))
	if configured == "" {
		configured = "/sbin/tc"
	}
	if strings.ContainsRune(configured, os.PathSeparator) {
		if info, err := os.Stat(configured); err == nil && !info.IsDir() {
			return configured, nil
		}
	}
	path, err := exec.LookPath(configured)
	if err != nil {
		return "", fmt.Errorf("find tc executable (tried %q): %w", configured, err)
	}
	return path, nil
}

func runNSSQoSTC(tcPath string, args ...string) error {
	cmd := exec.Command(tcPath, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail != "" {
			return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("%s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// installNSSQdiscPair follows add_nsstbl() followed by add_nssfq_codel() in
// the original plugin. It intentionally does not roll back the root qdisc if
// the child installation fails; the shell leaves the root in place too.
func installNSSQdiscPair(device string, addRoot, addLeaf func() error) error {
	if err := addRoot(); err != nil {
		return fmt.Errorf("create nsstbl root qdisc on %s: %w", device, err)
	}
	if err := addLeaf(); err != nil {
		return fmt.Errorf("create nssfq_codel child qdisc on %s: %w", device, err)
	}
	return nil
}

func parseNSSUint(raw, name string) (uint64, error) {
	value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an unsigned decimal integer: %w", name, err)
	}
	return value, nil
}

// calculateNSSQoSBurst follows sqm-scripts get_burst(): minimum ATM/AAL5
// expansion, duration-based byte burst, then rounding to the nearest MTU.
func calculateNSSQoSBurst(speedKbit, durationUS, mtu uint64) (uint64, error) {
	if speedKbit == 0 || mtu == 0 {
		return 0, fmt.Errorf("speed and MTU must be greater than zero")
	}
	if durationUS != 0 && speedKbit > math.MaxUint64/durationUS {
		return 0, fmt.Errorf("burst duration/rate product overflows uint64")
	}
	if mtu > math.MaxUint64-95 {
		return 0, fmt.Errorf("MTU overflows minimum burst calculation")
	}
	minimumPackets := (mtu + 95) / 48
	if minimumPackets > math.MaxUint64/53 {
		return 0, fmt.Errorf("minimum burst overflows uint64")
	}
	minBurst := minimumPackets * 53
	burst := (durationUS * speedKbit) / 8000
	if burst < minBurst {
		burst = minBurst
	}
	// The SQM adapter historically used awk sprintf("%.0f"), whose
	// default IEEE rounding mode is nearest-even. Keep that tie behavior.
	roundedMTUs := math.RoundToEven(float64(burst) / float64(mtu))
	if roundedMTUs < 1 || roundedMTUs > float64(math.MaxUint64/mtu) {
		return 0, fmt.Errorf("rounded burst overflows uint64")
	}
	return uint64(roundedMTUs) * mtu, nil
}

func buildNSSFQCoDelOptions(speedKbit, mtu uint64, targetRaw, limitRaw, optionRaw string) (nssFQCoDelOptions, error) {
	if speedKbit == 0 || mtu == 0 || speedKbit > math.MaxUint32 || mtu > math.MaxUint32 {
		return nssFQCoDelOptions{}, fmt.Errorf("invalid NSS FQ-CoDel speed or MTU")
	}
	quantum := mtu
	if speedKbit < 100000 {
		quantum = mtu/5 + 1
	}
	if quantum > math.MaxUint32 {
		return nssFQCoDelOptions{}, fmt.Errorf("default quantum exceeds NSS qdisc UAPI limit")
	}
	options := nssFQCoDelOptions{
		interval:  100000, // SQM adapter default: 100ms.
		flows:     1024,
		quantum:   uint32(quantum),
		accelMode: tcNSSAccelModeNSSFW,
	}

	// Preserve the original tc argument order:
	// get_limit(), get_target(), QDISC_OPTS, set_default. Thus the values
	// from QDISC_OPTS override both the SQM-level values and the auto target.
	if strings.TrimSpace(limitRaw) != "" {
		limit, err := parseNSSU32Option(limitRaw, "limit")
		if err != nil {
			return nssFQCoDelOptions{}, err
		}
		options.limit = limit
	}

	target := strings.TrimSpace(targetRaw)
	if target == "" {
		target = "5ms" // egress()/ingress() default.
	}
	switch strings.ToLower(target) {
	case "auto":
		adapted := uint64(13992000) / speedKbit // SQM's ATM worst-case serialization delay.
		if adapted < 5000 {
			adapted = 5000
		}
		if adapted > math.MaxUint32 {
			return nssFQCoDelOptions{}, fmt.Errorf("auto target exceeds NSS qdisc UAPI limit")
		}
		options.targetUS = uint32(adapted)
		// SQM always appends an interval via QDISC_OPTS (100ms by default),
		// after get_target(). Therefore the adapter's interval value wins.
	case "default":
		// get_target(default) emits no option; a target in QDISC_OPTS remains.
	default:
		if parsed, ok := parseNSSQSMTarget(target); ok {
			options.targetUS = parsed
		}
		// The stock SQM get_target() ignores malformed values after logging a
		// warning. Keep any target subsequently supplied through QDISC_OPTS.
	}

	fields := shellFields(optionRaw)
	for i := 0; i < len(fields); i++ {
		key := fields[i]
		switch key {
		case "set_default":
			options.setDefault = 1
		case "ecn":
			return nssFQCoDelOptions{}, fmt.Errorf("nssfq_codel does not support ECN")
		case "target", "limit", "interval", "flows", "quantum", "accel_mode":
			if i+1 >= len(fields) {
				return nssFQCoDelOptions{}, fmt.Errorf("missing value for nssfq_codel option %q", key)
			}
			i++
			value := fields[i]
			switch key {
			case "target":
				parsed, err := parseNSSQdiscTimeUS(value)
				if err != nil {
					return nssFQCoDelOptions{}, fmt.Errorf("invalid nssfq_codel target: %w", err)
				}
				options.targetUS = parsed
			case "interval":
				parsed, err := parseNSSQdiscTimeUS(value)
				if err != nil {
					return nssFQCoDelOptions{}, fmt.Errorf("invalid nssfq_codel interval: %w", err)
				}
				options.interval = parsed
			case "limit":
				parsed, err := parseNSSU32Option(value, key)
				if err != nil {
					return nssFQCoDelOptions{}, err
				}
				options.limit = parsed
			case "flows":
				parsed, err := parseNSSU32Option(value, key)
				if err != nil {
					return nssFQCoDelOptions{}, err
				}
				options.flows = parsed
			case "quantum":
				parsed, err := parseNSSU32Option(value, key)
				if err != nil {
					return nssFQCoDelOptions{}, err
				}
				options.quantum = parsed
			case "accel_mode":
				parsed, err := strconv.ParseUint(value, 0, 8)
				if err != nil || parsed != uint64(tcNSSAccelModeNSSFW) {
					return nssFQCoDelOptions{}, fmt.Errorf("nssfq_codel requires accel_mode %d", tcNSSAccelModeNSSFW)
				}
				options.accelMode = uint8(parsed)
			}
		default:
			return nssFQCoDelOptions{}, fmt.Errorf("unsupported nssfq_codel option %q", key)
		}
	}

	// The SQM adapter always appends set_default after the options string.
	options.setDefault = 1
	if (options.targetUS != 0 && options.targetUS < 1000) || options.interval < 1000 {
		return nssFQCoDelOptions{}, fmt.Errorf("nssfq_codel target (when set) and interval must be at least 1ms")
	}
	if options.limit == 0 || options.flows == 0 || options.quantum == 0 {
		return nssFQCoDelOptions{}, fmt.Errorf("nssfq_codel limit, flows, and quantum must be greater than zero")
	}
	return options, nil
}

func parseNSSU32Option(raw, name string) (uint32, error) {
	parts := nssSizeValueRE.FindStringSubmatch(strings.TrimSpace(raw))
	if parts == nil {
		return 0, fmt.Errorf("nssfq_codel %s must be a valid tc size", name)
	}
	value, err := strconv.ParseFloat(parts[1], 64)
	if err != nil || value < 0 || math.IsInf(value, 0) || math.IsNaN(value) {
		return 0, fmt.Errorf("invalid nssfq_codel %s %q", name, raw)
	}
	var multiplier float64 = 1
	switch strings.ToLower(parts[2]) {
	case "", "b":
	case "k", "kb":
		multiplier = 1024
	case "m", "mb":
		multiplier = 1024 * 1024
	case "g", "gb":
		multiplier = 1024 * 1024 * 1024
	case "kbit":
		multiplier = 1024.0 / 8
	case "mbit":
		multiplier = 1024.0 * 1024 / 8
	case "gbit":
		multiplier = 1024.0 * 1024 * 1024 / 8
	default:
		return 0, fmt.Errorf("unsupported tc size suffix in %q", raw)
	}
	sized := math.Trunc(value * multiplier) // iproute2 get_size() stores an unsigned integer.
	if sized < 1 || sized > math.MaxUint32 {
		return 0, fmt.Errorf("nssfq_codel %s must be a positive 32-bit size", name)
	}
	return uint32(sized), nil
}

func parseNSSQdiscTimeUS(raw string) (uint32, error) {
	valuePart := strings.TrimSpace(raw)
	unit := ""
	if parts := nssSizeValueRE.FindStringSubmatch(valuePart); parts != nil {
		valuePart, unit = parts[1], parts[2]
	} else {
		return 0, fmt.Errorf("time %q must contain a valid numeric value", raw)
	}
	value, err := strconv.ParseFloat(valuePart, 64)
	if err != nil || value <= 0 || math.IsInf(value, 0) || math.IsNaN(value) {
		return 0, fmt.Errorf("invalid time value %q", raw)
	}
	multiplier := float64(1) // Bare get_time() values are already microseconds.
	switch strings.ToLower(unit) {
	case "":
	case "s", "sec", "secs":
		multiplier = 1_000_000
	case "ms", "msec", "msecs":
		multiplier = 1_000
	case "us", "usec", "usecs":
		multiplier = 1
	default:
		return 0, fmt.Errorf("unsupported time unit in %q", raw)
	}
	micros := math.Trunc(value * multiplier) // iproute2 get_time() truncates into __u32.
	if micros < 1 || micros > math.MaxUint32 {
		return 0, fmt.Errorf("time %q is outside the 32-bit microsecond range", raw)
	}
	return uint32(micros), nil
}

// parseNSSQSMTarget mirrors functions.sh get_target(): it extracts the leading
// integer and trailing unit independently, so a value like 1.5ms is passed to
// tc as 1ms, while an option in QDISC_OPTS is parsed by get_time() directly.
func parseNSSQSMTarget(raw string) (uint32, bool) {
	value := nssQMTargetPrefixRE.FindString(strings.TrimSpace(raw))
	unit := nssQMTargetSuffixRE.FindString(strings.TrimSpace(raw))
	if value == "" || unit == "" {
		return 0, false
	}
	parsed, err := parseNSSQdiscTimeUS(value + unit)
	return parsed, err == nil
}

func encodeNSSNSSTBLQopt(burst, rate, peakrate, mtu uint32, accelMode uint8) []byte {
	payload := make([]byte, tcNSSNSSTBLQoptSize)
	hostNativeEndian.PutUint32(payload[0:4], burst)
	hostNativeEndian.PutUint32(payload[4:8], rate)
	hostNativeEndian.PutUint32(payload[8:12], peakrate)
	hostNativeEndian.PutUint32(payload[12:16], mtu)
	payload[16] = accelMode
	return payload
}

func encodeNSSNSSCODELQopt(options nssFQCoDelOptions) []byte {
	payload := make([]byte, tcNSSNSSCODELQoptSize)
	hostNativeEndian.PutUint32(payload[0:4], options.targetUS)
	hostNativeEndian.PutUint32(payload[4:8], options.limit)
	hostNativeEndian.PutUint32(payload[8:12], options.interval)
	hostNativeEndian.PutUint32(payload[12:16], options.flows)
	hostNativeEndian.PutUint32(payload[16:20], options.quantum)
	payload[20] = 0 // ECN is unsupported by NSS FQ-CoDel.
	payload[21] = options.setDefault
	payload[22] = options.accelMode
	return payload
}

func buildNSSQdiscAdd(ifindex int, handle, parent uint32, kind string, optionType uint16, optionPayload []byte) ([]byte, []byte) {
	payload := make([]byte, tcMessageLen)
	payload[0] = syscall.AF_UNSPEC
	hostNativeEndian.PutUint32(payload[4:8], uint32(int32(ifindex)))
	hostNativeEndian.PutUint32(payload[8:12], handle)
	hostNativeEndian.PutUint32(payload[12:16], parent)

	nested := appendRouteNetlinkAttribute(nil, optionType, optionPayload)
	attrs := appendRouteNetlinkAttribute(nil, tcaKind, append([]byte(kind), 0))
	attrs = appendRouteNetlinkAttribute(attrs, tcaOptions, nested)
	return payload, attrs
}
