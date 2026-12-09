package traffic

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TCCollector reads traffic-control state and link counters directly from
// Linux kernel interfaces and rtnetlink.
type TCCollector struct {
	SysNet      string
	NetworkFile string
	UCIFile     string
	cacheMu     sync.Mutex
	cached      tcResolution
	cacheAt     time.Time

	// Optional readers keep resolver tests deterministic without substituting
	// the production generic-netlink implementation.
	devlinkParamsReader func() ([]devlinkDeviceParams, error)
	devlinkPortsReader  func() ([]devlinkPort, error)
}

type tcResolution struct {
	Backend    string
	Diag       string
	WANs       []tcWAN
	PPEHW      bool
	Fallback   bool
	CacheAt    time.Time
	TopologyID string
}

type tcWAN struct {
	Iface        string
	TXDev        string
	RXDev        string
	RXRaw        bool
	UploadKbit   uint64
	DownloadKbit uint64
	PPECPU       bool
}

type tcWANJSON struct {
	Iface        string  `json:"iface"`
	RXBytes      *uint64 `json:"rx_bytes"`
	TXBytes      *uint64 `json:"tx_bytes"`
	DownloadKbit uint64  `json:"download_kbit"`
	UploadKbit   uint64  `json:"upload_kbit"`
}

type TCFragment struct {
	TCDiag  string           `json:"tc_diag"`
	Backend string           `json:"backend"`
	PPEHW   int              `json:"ppe_hw"`
	Iface   TCFragmentIface  `json:"iface"`
	Shaper  TCFragmentShaper `json:"shaper"`
	SQM     TCFragmentSQM    `json:"sqm"`
	WAN     []tcWANJSON      `json:"wan"`
	Shapers []tcPerWANShaper `json:"shapers"`
}

type tcPerWANShaper struct {
	Iface string         `json:"iface"`
	RX    map[string]any `json:"rx"`
	TX    map[string]any `json:"tx"`
}

type TCResult struct {
	// TopologyID changes whenever the resolved WAN route/device/shaper topology
	// changes. The aggregator uses it to start fresh counter baselines without
	// resetting cumulative traffic totals.
	TopologyID string
	Fragment   TCFragment
	RXBytes    *uint64
	TXBytes    *uint64
	RXPackets  *uint64
	TXPackets  *uint64
	RXDropped  *uint64
	RXECN      *uint64
	TXDropped  *uint64
	TXECN      *uint64
	RXBacklog  *uint64
	TXBacklog  *uint64
	// SampledAt is the instant after the qdisc/sysfs counters were read; the
	// legacy tc_update() samples its own uptime after the helper returns.
	SampledAt time.Time
	// PollStartedAt is the outer-loop t0. The legacy lagk() uses dtp between
	// these poll starts, not the midpoint timestamps.
	PollStartedAt time.Time
	// AccountingAt is the midpoint between the outer-loop start and the end
	// of parse_pass(). trafficchart-agg passes that tn to un_update(), while
	// tc_update() and rates_update() use their later own-clock sample time.
	// Direct callers may leave it zero, in which case SampledAt is used.
	AccountingAt time.Time
}

type tcQdisc struct {
	Kind                  string
	Header                string
	SentBytes             *uint64
	SentPackets           *uint64
	SentJSON              any
	SentPacketsJSON       any
	HasSent               bool
	Dropped               *uint64
	DroppedNumber         *float64 // raw AWK double before the final %.0f formatting
	Overlimits            *uint64
	OverlimitsNumber      *float64
	BacklogBytes          *uint64
	BacklogBytesNumber    *float64
	BacklogPackets        *uint64
	BacklogPacketsNumber  *float64
	ECN                   *uint64
	ECNNumber             *float64
	DropOverlimit         *uint64
	DropOverlimitNumber   *float64
	NewFlowCount          *uint64
	NewFlowCountNumber    *float64
	FlowsNew              *uint64
	FlowsNewNumber        *float64
	FlowsOld              *uint64
	FlowsOldNumber        *float64
	MaxPacket             *uint64
	MaxPacketNumber       *float64
	Rate                  string
	Bandwidth             string
	Target                string
	Limit                 string
	Flows                 int32
	Marks                 uint64
	HasMarks              bool
	HasCakeMetrics        bool // AWK hascake[q]: memory used, Tin target, or sp_flows row observed
	HasCakeFlows          bool // AWK hasfl[q]: sp_flows row observed (bk_flows alone is insufficient)
	CakeTarget            string
	CakeMemoryLimit       string
	CakeSparseFlowsNumber *float64
	CakeBulkFlowsNumber   *float64
	CakeMaxLengthNumber   *float64
	HasCakeMaxLength      bool
}

var (
	tcIfaceRE     = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,15}$`)
	tcDevOfNameRE = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)
	tcUintRE      = regexp.MustCompile(`^[0-9]+$`)
)

func NewTCCollector() *TCCollector {
	return &TCCollector{
		SysNet:      env("TC_SYSNET", "/sys/class/net"),
		NetworkFile: networkConfigPath(),
		UCIFile:     env("TC_CONF", "/etc/config/trafficchart"),
	}
}

func (c *TCCollector) netExists(dev string) bool {
	if !tcIfaceRE.MatchString(dev) {
		return false
	}
	st, err := os.Stat(filepath.Join(c.SysNet, dev))
	return err == nil && st.IsDir()
}

func (c *TCCollector) listDevices() []string {
	entries, err := os.ReadDir(c.SysNet)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !tcIfaceRE.MatchString(e.Name()) {
			continue
		}
		// /sys/class/net entries are symlinks to /sys/devices/...; DirEntry.IsDir
		// reports false for those symlinks. Follow the link just as the shell's
		// `[ -e "$SYSNET/$dev" ]` and directory checks do.
		st, statErr := os.Stat(filepath.Join(c.SysNet, e.Name()))
		if statErr == nil && st.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (c *TCCollector) uci() map[string]string { return loadGlobalUCI(c.UCIFile) }

type tcRuntimeInterfaceStatus struct {
	Device   string `json:"device"`
	L3Device string `json:"l3_device"`
}

func (c *TCCollector) runtimeInterfaceStatus(logical string) (tcRuntimeInterfaceStatus, error) {
	var status tcRuntimeInterfaceStatus
	// The shell helpers pass the logical name literally to ubus after a
	// case-pattern whitelist check. Do not TrimSpace: whitespace is part of
	// the supplied token and must make it invalid, not silently normalize it.
	if logical == "" || !tcDevOfNameRE.MatchString(logical) {
		return status, fmt.Errorf("invalid logical interface name %q", logical)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	data, err := callUbusJSON(ctx, ubusSocketPath(), "network.interface."+logical, "status")
	if err != nil {
		return status, err
	}
	if err := json.Unmarshal(data, &status); err != nil {
		return status, fmt.Errorf("decode runtime status for %s: %w", logical, err)
	}
	return status, nil
}

// resolveDevice mirrors trafficchart-common's tc_dev_of(): an existing
// netdevice wins; otherwise netifd's live l3_device is preferred over device.
// Static UCI network.device entries are deliberately not used here because
// they can describe stale or inactive topology.
func (c *TCCollector) resolveDevice(name string) string {
	// tc_dev_of validates the raw argument before checking sysfs. In
	// particular, it does not trim a configured value such as " eth0 ".
	if name == "" || !tcDevOfNameRE.MatchString(name) {
		return ""
	}
	if c.netExists(name) {
		return name
	}
	status, err := c.runtimeInterfaceStatus(name)
	if err != nil {
		return ""
	}
	candidate := status.L3Device
	if candidate == "" {
		candidate = status.Device
	}
	if !tcDevOfNameRE.MatchString(candidate) || !tcIfaceRE.MatchString(candidate) || !c.netExists(candidate) {
		return ""
	}
	return candidate
}

// runtimeL3Device mirrors the automatic WAN fallback in tc_detect_wan_dev,
// which asks ubus specifically for .l3_device (not the underlying .device).
func (c *TCCollector) runtimeL3Device(logical string) string {
	status, err := c.runtimeInterfaceStatus(logical)
	if err != nil {
		return ""
	}
	candidate := status.L3Device
	if !tcDevOfNameRE.MatchString(candidate) || !tcIfaceRE.MatchString(candidate) || !c.netExists(candidate) {
		return ""
	}
	return candidate
}

// detectedWANDevice mirrors the complete tc_detect_wan_dev() priority chain.
// This is called both for an unresolved topology and when validating a cached
// raw-counter fallback. In particular, the latter must re-check the configured
// wan_dev before wan/wan6: netifd can activate or move a configured logical
// interface while the old fallback device remains present and the UCI file
// itself does not change.
func (c *TCCollector) detectedWANDevice() string {
	cfg := c.uci()["wan_dev"]
	if cfg != "" {
		if dev, rate := c.ppePortForLogical(cfg); rate > 0 {
			return dev
		}
		if dev, rate := c.findPPEWAN(); rate > 0 {
			return dev
		}
		if dev := c.resolveDevice(cfg); dev != "" {
			return dev
		}
		// Same diagnostic and call site as the shell; like there it is repeated
		// whenever detection runs again.
		log.Printf("trafficchart: option wan_dev is not a usable device - auto-detecting")
	}
	for _, logical := range []string{"wan", "wan6"} {
		if dev, rate := c.ppePortForLogical(logical); rate > 0 {
			return dev
		}
	}
	if dev, rate := c.findPPEWAN(); rate > 0 {
		return dev
	}
	if dev := c.runtimeL3Device("wan"); dev != "" {
		return dev
	}
	if dev := c.runtimeL3Device("wan6"); dev != "" {
		return dev
	}
	return c.defaultWAN()
}

// resolutionCacheTTL follows tc_resolve_cached's progressively shorter
// cache lifetime: ordinary shaped devices use 60 seconds, raw RX counters
// use 10 seconds, and an unresolved topology uses 5 seconds.
func resolutionCacheTTL(r tcResolution) time.Duration {
	// trafficchart-common applies the configured TC_CACHE_TTL only to ordinary
	// shaped resolutions. Its two fallback branches override that value in
	// order: unresolved topologies use 5 seconds, and raw-counter resolutions
	// use 10 seconds.
	if len(r.WANs) == 0 {
		return 5 * time.Second
	}
	for _, wan := range r.WANs {
		if wan.RXRaw {
			return 10 * time.Second
		}
	}

	// Shell uses ${TC_CACHE_TTL:-60}: both an unset and an empty variable select
	// 60 seconds. A malformed integer makes the original `[ age -lt "$ttl" ]`
	// test fail, which is a cache miss rather than silently restoring the
	// default. Zero and negative values likewise disable cache hits.
	rawTTL := os.Getenv("TC_CACHE_TTL")
	if rawTTL == "" {
		return 60 * time.Second
	}
	// BusyBox's integer test uses strtol-style ASCII surrounding whitespace
	// handling. Do not use strings.TrimSpace here: Unicode whitespace is not
	// accepted by the shell's numeric comparison.
	rawTTL = strings.Trim(rawTTL, " \t\n\v\f\r")
	seconds, err := strconv.ParseInt(rawTTL, 10, 64)
	if err != nil {
		return 0
	}

	// Saturate rather than allowing time.Duration multiplication to wrap.
	maxSeconds := int64((time.Duration(1<<63 - 1)) / time.Second)
	minSeconds := int64((time.Duration(-1 << 63)) / time.Second)
	if seconds > maxSeconds {
		return time.Duration(1<<63 - 1)
	}
	if seconds < minSeconds {
		return time.Duration(-1 << 63)
	}
	return time.Duration(seconds) * time.Second
}

// defaultWAN mirrors the last stage of tc_detect_wan_dev:
//
//	for n in -4 -6; do
//	    d=$(ip $n route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
//	    case "$d" in ''|*[!A-Za-z0-9._@-]*) continue ;; esac
//	    [ -e "$SYSNET/$d" ] && { echo "$d"; return 0; }
//	done
//
// awk stops at the first "dev <name>" pair of the whole output. If that one
// name is empty, has an unusable character or does not exist, the whole address
// family is skipped; later routes of the same family are never consulted.
func (c *TCCollector) defaultWAN() string {
	for _, family := range []int{4, 6} {
		b, err := readDefaultRouteSnapshot(family)
		if err != nil {
			continue
		}
		dev := firstAWKDevField(string(b))
		if dev == "" || !tcDevOfNameRE.MatchString(dev) || !c.netExists(dev) {
			continue
		}
		return dev
	}
	return ""
}

// firstAWKDevField returns what `{ for (i = 1; i < NF; i++) if ($i == "dev")
// { print $(i + 1); exit } }` prints for the given text: the field after the
// first "dev" token (not counting a trailing one) of the first matching record.
func firstAWKDevField(text string) string {
	for _, line := range strings.Split(text, "\n") {
		fields := awkFields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				return fields[i+1]
			}
		}
	}
	return ""
}

// stableRouteOutput removes IPv6 Router Advertisement expiry countdowns.
// A route that has not changed otherwise may print a decreasing `expires`
// value on each poll; that is not a topology change.
func stableRouteOutput(raw []byte) []byte {
	s := bufio.NewScanner(strings.NewReader(string(raw)))
	var lines []string
	for s.Scan() {
		fields := awkFields(s.Text())
		stable := fields[:0]
		for i := 0; i < len(fields); i++ {
			if fields[i] == "expires" && i+1 < len(fields) {
				i++
				continue
			}
			stable = append(stable, fields[i])
		}
		if len(stable) > 0 {
			lines = append(lines, strings.Join(stable, " "))
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

// stableIPAddressOutput removes only the lifetime countdown fields printed
// by iproute2. Those values decrease on every poll and must not make a stable
// WAN appear to have a new topology on every sample.
func stableIPAddressOutput(raw []byte) []byte {
	return stableIPAddressOutputForDevices(raw, nil)
}

func stableIPAddressOutputForDevices(raw []byte, devices map[string]struct{}) []byte {
	s := bufio.NewScanner(strings.NewReader(string(raw)))
	var lines []string
	for s.Scan() {
		fields := awkFields(s.Text())
		if len(fields) < 2 {
			continue
		}
		dev := strings.SplitN(fields[1], "@", 2)[0]
		if devices != nil {
			if _, ok := devices[dev]; !ok {
				continue
			}
		}
		for i, field := range fields {
			if field == "valid_lft" || field == "preferred_lft" {
				fields = fields[:i]
				break
			}
		}
		if len(fields) > 0 {
			lines = append(lines, strings.Join(fields, " "))
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

// topologyFingerprint creates the diagnostic identity attached to a newly
// resolved TC topology. It is deliberately not a cache invalidator: the
// shipped tc_resolve_cached() checks TTL, config-file mtime, resolved-device
// existence, and the selected WAN only for raw-counter fallback. Changes to
// addresses, qdiscs, filters, routes or devlink state therefore wait for the
// same cache-expiry conditions as the shell implementation.
func (c *TCCollector) topologyFingerprint(r tcResolution) string {
	h := sha256.New()
	write := func(label string, value []byte, err error) {
		_, _ = io.WriteString(h, label)
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(value)
		if err != nil {
			_, _ = io.WriteString(h, "!"+err.Error())
		}
		_, _ = h.Write([]byte{0})
	}

	// Default route output captures gateway, metric, table and active device
	// changes for both address families, including failover between WANs.
	for _, family := range []struct {
		version int
		name    string
	}{{4, "IPv4 default routes"}, {6, "IPv6 default routes"}} {
		b, err := readDefaultRouteSnapshot(family.version)
		write(family.name, stableRouteOutput(b), err)
	}

	cfg := c.uci()
	write("uci/backend", []byte(cfg["backend"]), nil)
	write("uci/wan_dev", []byte(cfg["wan_dev"]), nil)
	_, _ = io.WriteString(h, "backend="+r.Backend+";ppe="+strconv.FormatBool(r.PPEHW)+"\x00")
	devlinkParams, devlinkParamsErr := c.readDevlinkParameters()
	devlinkPorts, devlinkPortsErr := c.readDevlinkPorts()
	devlinkState, _ := json.Marshal(struct {
		Parameters []devlinkDeviceParams `json:"parameters"`
		Ports      []devlinkPort         `json:"ports"`
	}{devlinkParams, devlinkPorts})
	write("devlink generic-netlink state", devlinkState, errors.Join(devlinkParamsErr, devlinkPortsErr))

	devices := make(map[string]struct{})
	for _, w := range r.WANs {
		for _, dev := range []string{w.Iface, w.TXDev, w.RXDev} {
			if dev != "" {
				devices[dev] = struct{}{}
			}
		}
	}
	names := make([]string, 0, len(devices))
	for dev := range devices {
		names = append(names, dev)
	}
	sort.Strings(names)
	for _, dev := range names {
		base := filepath.Join(c.SysNet, dev)
		for _, name := range []string{"ifindex", "address", "operstate", "carrier", "phys_port_name", "phys_port_id"} {
			b, err := os.ReadFile(filepath.Join(base, name))
			write(dev+"/"+name, b, err)
		}
		qdisc, qdiscErr := readTCQdiscSnapshot(os.Getenv("TC_QDISC_FILE"), dev, false)
		write("qdisc/"+dev, qdisc, qdiscErr)
		classes, classErr := readTCClassSnapshot(os.Getenv("TC_CLASS_FILE"), dev)
		write("class/"+dev, classes, classErr)
	}
	// Read all interface addresses once, then retain only the resolved WAN,
	// TX/RX and IFB devices. This catches DHCP/PPP address changes without
	// spawning one `ip` process per device on every poll.
	addrOutput, addrErr := readInterfaceAddressSnapshot(os.Getenv("ADDR_FILE"))
	write("interface addresses", stableIPAddressOutputForDevices(addrOutput, devices), addrErr)
	for _, w := range r.WANs {
		_, _ = io.WriteString(h, strings.Join([]string{w.Iface, w.TXDev, w.RXDev, strconv.FormatBool(w.RXRaw), strconv.FormatUint(w.UploadKbit, 10), strconv.FormatUint(w.DownloadKbit, 10)}, "|")+"\x00")
		for _, direction := range []string{"ingress", "egress"} {
			if !c.netExists(w.Iface) {
				write("filter/"+w.Iface+"/"+direction, nil, fmt.Errorf("interface %s missing", w.Iface))
				continue
			}
			b, err := readTCFilterSnapshot(os.Getenv("TC_FILTER_FILE"), w.Iface, direction)
			write("filter/"+w.Iface+"/"+direction, b, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *TCCollector) readQdisc(dev string, stats bool) string {
	if !c.netExists(dev) {
		return ""
	}
	b, err := readTCQdiscSnapshot(os.Getenv("TC_QDISC_FILE"), dev, stats)
	if err != nil && len(b) == 0 {
		return ""
	}
	return string(b)
}

func (c *TCCollector) allQdisc() string {
	b, err := readTCQdiscSnapshot(os.Getenv("TC_QDISC_FILE"), "", false)
	if err != nil && len(b) == 0 {
		return ""
	}
	return string(b)
}

// filterTCQdiscOutput keeps the iproute2-shaped records for one device from a
// shared qdisc snapshot. stats=false retains headers only, matching the
// topology fingerprint path; stats=true keeps the corresponding detail rows.
func filterTCQdiscOutput(raw []byte, device string, stats bool) []byte {
	var out strings.Builder
	include := false
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := scanner.Text()
		header := strings.HasPrefix(strings.TrimSpace(line), "qdisc ")
		if header {
			_, dev := qdiscDevice(line)
			include = device == "" || dev == device
		}
		if include && (stats || header) {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return []byte(out.String())
}

func qdiscDevice(line string) (kind, dev string) {
	f := awkFields(line)
	if len(f) < 4 || f[0] != "qdisc" {
		return "", ""
	}
	kind = f[1]
	for i := 2; i+1 < len(f); i++ {
		if f[i] == "dev" {
			dev = f[i+1]
			break
		}
	}
	return
}

func (c *TCCollector) findRedirect(wan string) string {
	if !c.netExists(wan) {
		return ""
	}
	// Only an explicit mirred redirect associates an IFB with a WAN. Name-only
	// and single-IFB guessing is handled separately after the WAN count is
	// known; otherwise one unbound IFB could be assigned to every WAN.
	b, err := readTCFilterSnapshot(os.Getenv("TC_FILTER_FILE"), wan, "ingress")
	if err != nil {
		return ""
	}
	// tc_ifb_of: awk takes every `device <name>` pair (case-sensitive token,
	// fields split like awk), deletes characters outside [A-Za-z0-9._@-] from
	// the name and remembers each non-empty name once; the first one that has
	// a configured rate wins.
	seen := map[string]bool{}
	var order []string
	_ = forEachAWKLine(strings.NewReader(string(b)), func(line string) {
		f := awkFields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[i] != "device" {
				continue
			}
			if d := tcStripDevName(f[i+1]); d != "" && !seen[d] {
				seen[d] = true
				order = append(order, d)
			}
		}
	})
	for _, d := range order {
		if c.deviceRateKbit(d) > 0 {
			return d
		}
	}
	return ""
}

// tcStripDevName mirrors gsub(/[^A-Za-z0-9._@-]/, "", d).
func tcStripDevName(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '@' || ch == '-' {
			out = append(out, ch)
		}
	}
	return string(out)
}

// findFallbackIFB mirrors the legacy resolver's only-if-unambiguous fallback:
// conventional names or the sole rate-limited IFB are safe only with one WAN.
func (c *TCCollector) findFallbackIFB(wan string, wanCount int) string {
	if wanCount != 1 || !c.netExists(wan) {
		return ""
	}
	for _, cand := range []string{"ifb4" + wan, truncateIface("ifb4" + wan), "ifb-" + wan} {
		if c.netExists(cand) {
			return cand
		}
	}
	var ifbs []string
	for _, dev := range c.listDevices() {
		if strings.HasPrefix(dev, "ifb") {
			ifbs = append(ifbs, dev)
		}
	}
	if len(ifbs) == 1 {
		return ifbs[0]
	}
	return ""
}

var nssVLANComponentRE = regexp.MustCompile(`\.[0-9]*`)

// nssUploadAccountingDevice mirrors `sed 's/\.[0-9]*//g'` in the legacy
// trafficchart-tc helper. Remove every VLAN component so nested VLAN/QinQ
// devices are accounted on their physical parent, as NSS does in the kernel.
func nssUploadAccountingDevice(wan string) string {
	return nssVLANComponentRE.ReplaceAllString(wan, "")
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func truncateIface(s string) string {
	if len(s) > 15 {
		return s[:15]
	}
	return s
}

func (c *TCCollector) deviceRateKbit(dev string) uint64 {
	if !c.netExists(dev) {
		return 0
	}
	q := c.readQdisc(dev, false)
	cl, _ := readTCClassSnapshot(os.Getenv("TC_CLASS_FILE"), dev)
	text := q + "\n" + string(cl)
	raw := firstTCConfiguredRateToken(text)
	if raw == "" {
		return 0
	}
	return rateToKbit(raw)
}

// firstTCConfiguredRateToken mirrors tc_dev_rate_kbit() in
// trafficchart-common. The original AWK scans complete, case-sensitive
// fields in record order and returns the first numeric operand following an
// exact "bandwidth" or "rate" field. A regex search is not equivalent: it
// accepts differently-cased keywords and can match text that is not an AWK
// field.
func firstTCConfiguredRateToken(text string) string {
	var result string
	_ = forEachAWKLine(strings.NewReader(text), func(line string) {
		if result != "" {
			return
		}
		fields := awkFields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != "bandwidth" && fields[i] != "rate" {
				continue
			}
			next := fields[i+1]
			if next != "" && next[0] >= '0' && next[0] <= '9' {
				result = next
				return
			}
		}
	})
	return result
}

var (
	tcAWKDecimalPrefixRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?`)
	tcAWKUnitStripRE     = regexp.MustCompile(`^[0-9.]+`)
	tcAWKHexPrefixRE     = regexp.MustCompile(`^0[xX][0-9a-fA-F]+`)
)

// rateToKbit mirrors the kbit() AWK helper in trafficchart-common. In
// particular it uses the first unit character, truncates with int(), and
// returns zero for values that BusyBox awk's signed int conversion cannot
// represent (the shell then normalizes those through tc_num).
func rateToKbit(raw string) uint64 {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw[0] < '0' || raw[0] > '9' {
		return 0
	}

	var n float64
	if hex := tcAWKHexPrefixRE.FindString(raw); hex != "" {
		v, err := strconv.ParseUint(hex[2:], 16, 64)
		if err != nil {
			return 0
		}
		n = float64(v)
	} else {
		prefix := tcAWKDecimalPrefixRE.FindString(raw)
		if prefix == "" {
			return 0
		}
		v, err := strconv.ParseFloat(prefix, 64)
		if err != nil {
			return 0
		}
		n = v
	}

	unit := tcAWKUnitStripRE.ReplaceAllString(strings.ToLower(raw), "")
	switch {
	case strings.HasPrefix(unit, "g"):
		n *= 1_000_000
	case strings.HasPrefix(unit, "m"):
		n *= 1_000
	case strings.HasPrefix(unit, "k"):
		// already kbit
	default:
		n /= 1_000
	}

	// BusyBox awk's int() truncates toward zero. For NaN, infinities and
	// out-of-range values the result is a non-decimal signed sentinel; the
	// surrounding tc_num() turns that into zero.
	if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n >= math.Exp2(63) {
		return 0
	}
	return uint64(math.Trunc(n))
}

func (c *TCCollector) detectBackend(cfg map[string]string) string {
	if b := strings.ToLower(strings.TrimSpace(cfg["backend"])); b == "nss" || b == "generic" {
		return b
	}
	if c.netExists("nssifb") {
		if _, err := os.Stat("/sys/module/nss_ifb"); err == nil {
			return "nss"
		}
	}
	return "generic"
}

func (c *TCCollector) readDevlinkParameters() ([]devlinkDeviceParams, error) {
	if c.devlinkParamsReader != nil {
		return c.devlinkParamsReader()
	}
	return readDevlinkParameters()
}

func (c *TCCollector) readDevlinkPorts() ([]devlinkPort, error) {
	if c.devlinkPortsReader != nil {
		return c.devlinkPortsReader()
	}
	return readDevlinkPorts()
}

func (c *TCCollector) devlinkRows() [][4]string {
	devices, err := c.readDevlinkParameters()
	if err != nil {
		return nil
	}
	var active [][4]string
	for _, device := range devices {
		values := device.Values
		up, dl, ul := values["uplink"], values["dl_shaper"], values["ul_shaper"]
		if dl != "" && (!c.netExists(dl) || c.deviceRateKbit(dl) == 0) {
			dl = "-"
		}
		if ul != "" && (!c.netExists(ul) || c.deviceRateKbit(ul) == 0) {
			ul = "-"
		}
		if dl != "" && dl != "-" || ul != "" && ul != "-" {
			if up == "" {
				up = "-"
			}
			if dl == "" {
				dl = "-"
			}
			if ul == "" {
				ul = "-"
			}
			active = append(active, [4]string{device.ID, up, dl, ul})
		}
	}
	return active
}

func (c *TCCollector) devlinkForPort(port string) string {
	if !c.netExists(port) {
		return ""
	}
	ports, err := c.readDevlinkPorts()
	if err != nil {
		return ""
	}
	return devlinkDeviceForNetdev(ports, port)
}

func (c *TCCollector) cpuPortRateForPort(port string) uint64 {
	if _, err := os.Stat(filepath.Join(c.SysNet, port, "phys_switch_id")); err != nil {
		return 0
	}
	dev := c.devlinkForPort(port)
	if dev == "" {
		return 0
	}
	devices, err := c.readDevlinkParameters()
	if err != nil {
		return 0
	}
	for _, device := range devices {
		if device.ID == dev {
			rate, _ := strconv.ParseUint(device.Values["cpu_port_rate"], 10, 64)
			return rate
		}
	}
	return 0
}

func (c *TCCollector) ppePortForLogical(name string) (string, uint64) {
	// tc_ppe_port_for_iface rejects the raw logical name before checking a
	// directly named DSA port or asking netifd. Do not trim or split it here:
	// tc_detect_wan_dev passes the complete configured wan_dev value as one
	// quoted shell argument.
	if name == "" || !tcDevOfNameRE.MatchString(name) {
		return "", 0
	}
	// The shell helper checks a directly named DSA port first, then the live
	// netifd .device and .l3_device fields. Static UCI candidates are not
	// equivalent when the interface is down or its runtime device changed.
	candidates := []string{name}
	if status, err := c.runtimeInterfaceStatus(name); err == nil {
		candidates = append(candidates, status.Device, status.L3Device)
	}
	seen := map[string]bool{}
	for _, device := range candidates {
		if device == "" || !tcDevOfNameRE.MatchString(device) || seen[device] {
			continue
		}
		seen[device] = true
		if rate := c.cpuPortRateForPort(device); rate > 0 {
			return device, rate
		}
	}
	return "", 0
}

func (c *TCCollector) findPPEWAN() (string, uint64) {
	// trafficchart-common uses case-sensitive grep for both the exact
	// "dst_mac <address>" substring and the skbedit priority expression. Do
	// not normalize the tc output or make the expression case-insensitive:
	// doing so would accept text the shipped shell helper rejects.
	priority8 := regexp.MustCompile(`skbedit[[:space:]]+priority[[:space:]]+(8|0x0*8)([[:space:]]|$)`)
	for _, device := range c.listDevices() {
		if _, err := os.Stat(filepath.Join(c.SysNet, device, "phys_switch_id")); err != nil {
			continue
		}
		macRaw, err := os.ReadFile(filepath.Join(c.SysNet, device, "address"))
		if err != nil {
			continue
		}
		mac := strings.TrimSpace(string(macRaw))
		if _, err := net.ParseMAC(mac); err != nil {
			continue
		}
		filters, _ := readTCFilterSnapshot(os.Getenv("TC_FILTER_FILE"), device, "ingress")
		if !strings.Contains(string(filters), "dst_mac "+mac) || !priority8.Match(filters) {
			continue
		}
		if rate := c.cpuPortRateForPort(device); rate > 0 {
			return device, rate
		}
	}
	return "", 0
}

func devlinkRowMatchesWAN(uplink, wan string, rowCount, wanCount int, resolve func(string) string) bool {
	if uplink == "-" || uplink == "" {
		return rowCount == 1 && wanCount == 1
	}
	if uplink == wan {
		return true
	}
	return resolve != nil && resolve(uplink) == wan
}

func (c *TCCollector) devlinkUplinkMatchesWAN(uplink, wan string, rowCount, wanCount int) bool {
	return devlinkRowMatchesWAN(uplink, wan, rowCount, wanCount, c.resolveDevice)
}

// configNewerThanCache mirrors the shell test `[ "$f" -nt "$TC_CACHE" ]`.
// Runtime network state is not a cache invalidator in trafficchart-common;
// only the configured list of config files can bypass the ordinary TTL.
func (c *TCCollector) configNewerThanCache() bool {
	files := shellFields(os.Getenv("TC_CFG_FILES"))
	if len(files) == 0 {
		path := c.UCIFile
		if path == "" {
			path = env("TC_CONF", "/etc/config/trafficchart")
		}
		files = []string{path}
	}
	for _, path := range files {
		info, err := os.Stat(path)
		if err == nil && info.ModTime().After(c.cacheAt) {
			return true
		}
	}
	return false
}

func (c *TCCollector) resolve(now time.Time) tcResolution {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if !c.cacheAt.IsZero() {
		age := now.Sub(c.cacheAt)
		valid := age >= 0 && age < resolutionCacheTTL(c.cached)
		if valid && c.cached.Backend == "" {
			valid = false
		}
		// tc_resolve_cached() invalidates only when a configured file is newer
		// than the cache file. The shipped default is trafficchart's UCI file;
		// TC_CFG_FILES is retained as the exact multi-file override used by the
		// shell helper. Network runtime, routes, qdiscs, filters and addresses
		// are deliberately NOT fingerprinted on every poll: AWK waits for the
		// TTL unless a cached device disappears or the resolution is a raw
		// fallback whose detected WAN changed.
		if valid && c.configNewerThanCache() {
			valid = false
		}
		for _, w := range c.cached.WANs {
			if !c.netExists(w.Iface) || !c.netExists(w.TXDev) || !c.netExists(w.RXDev) {
				valid = false
				break
			}
		}
		// The shell cache explicitly re-runs tc_detect_wan_dev() when the
		// previous resolution was a raw-counter fallback. This is the one
		// topology probe performed before the TTL expires.
		if valid && c.cached.Fallback {
			currentWAN := c.detectedWANDevice()
			valid = len(c.cached.WANs) == 1 && currentWAN != "" && currentWAN == c.cached.WANs[0].Iface
		}
		if valid {
			return c.cached
		}
	}
	cfg := c.uci()
	r := tcResolution{Backend: c.detectBackend(cfg)}
	allQ := c.allQdisc()
	wanSet := map[string]bool{}
	var wans []string
	push := func(d string) {
		if c.netExists(d) && !wanSet[d] {
			wanSet[d] = true
			wans = append(wans, d)
		}
	}
	// tc_resolve: `for w in $cfg` splits on the default IFS only (space, tab,
	// newline); commas and semicolons stay part of the word and make it unusable.
	configuredWANs := shellFields(cfg["wan_dev"])
	ppeRates := make(map[string]uint64)
	for _, item := range configuredWANs {
		if d, rate := c.ppePortForLogical(item); rate > 0 {
			ppeRates[d] = rate
			push(d)
			continue
		}
		if d, rate := c.findPPEWAN(); rate > 0 {
			ppeRates[d] = rate
			push(d)
			continue
		}
		push(c.resolveDevice(item))
	}

	// Match tc_resolve() priority exactly: configured wan_dev, then active
	// kernel shapers (NSS root qdisc or generic ingress redirect), then active
	// devlink uplinks, then PPE WAN discovery, then ubus WAN L3 device and the
	// default route. Shaped interfaces are an alternative discovery source,
	// not extra WANs to append to an already-resolved explicit WAN list.
	if len(wans) == 0 && r.Backend == "nss" {
		s := bufio.NewScanner(strings.NewReader(allQ))
		for s.Scan() {
			kind, dev := qdiscDevice(s.Text())
			if kind == "nsstbl" && dev != "nssifb" {
				push(dev)
			}
		}
	}
	if len(wans) == 0 && r.Backend != "nss" {
		s := bufio.NewScanner(strings.NewReader(allQ))
		for s.Scan() {
			kind, dev := qdiscDevice(s.Text())
			if (kind == "ingress" || kind == "clsact") && c.findRedirect(dev) != "" {
				push(dev)
			}
		}
	}
	devlinkRows := c.devlinkRows()
	if len(wans) == 0 {
		for _, row := range devlinkRows {
			if row[1] != "-" {
				push(c.resolveDevice(row[1]))
			}
		}
	}
	if len(wans) == 0 {
		for _, logical := range []string{"wan", "wan6"} {
			if d, rate := c.ppePortForLogical(logical); rate > 0 {
				ppeRates[d] = rate
				push(d)
			}
		}
	}
	if len(wans) == 0 {
		if d, rate := c.findPPEWAN(); rate > 0 {
			ppeRates[d] = rate
			push(d)
		}
	}
	// tc_detect_wan_dev returns the first usable runtime L3 device (wan,
	// then wan6), falling back to the default route only when neither exists.
	// Remember that automatically selected device so TC_FALLBACK semantics
	// and diagnostics also apply to the ubus path, not only the route path.
	fallbackWAN := ""
	if len(wans) == 0 {
		fallbackWAN = c.detectedWANDevice()
		push(fallbackWAN)
	}
	if len(wans) == 0 {
		r.Diag = "no shaper and no WAN device found - set option wan_dev in Traffic Chart Settings"
	}

	// The PPE CPU-port rate belongs to the physical switch port, not the PPPoE
	// device. Keep it per physical WAN so a multi-WAN router cannot inherit one
	// port's download limit on another link.
	for _, wan := range wans {
		ppeCPU := ppeRates[wan]
		if ppeCPU == 0 {
			ppeCPU = c.cpuPortRateForPort(wan)
		}
		tx, rx, rxRaw := wan, "", true
		up := c.deviceRateKbit(wan)
		down := uint64(0)
		if r.Backend == "nss" {
			// NSS upload accounting always follows the physical parent, whether or
			// not a shared nssifb download shaper is present. The legacy shell
			// resolves TX before testing the optional RX device.
			if parent := nssUploadAccountingDevice(wan); parent != wan && c.netExists(parent) {
				tx = parent
			}
			// Read the upload rate from the resolved TX device, not from the
			// logical VLAN that was used before NSS parent resolution.
			up = c.deviceRateKbit(tx)
			if c.netExists("nssifb") && c.deviceRateKbit("nssifb") > 0 && ppeCPU == 0 {
				rx = "nssifb"
				rxRaw = false
				down = c.deviceRateKbit(rx)
			}
		}
		if r.Backend != "nss" {
			target := c.findRedirect(wan)
			if target == "" {
				target = c.findFallbackIFB(wan, len(wans))
			}
			// tc_resolve only adopts a candidate IFB when its qdisc exposes an
			// active rate. tc_find_ifb itself deliberately selects by existence,
			// not by rate; the rate check belongs here after candidate selection.
			if target != "" {
				if rate := c.deviceRateKbit(target); rate > 0 {
					rx = target
					rxRaw = false
					down = rate
				}
			}
		}
		for _, row := range devlinkRows {
			upLink := row[1]
			if !c.devlinkUplinkMatchesWAN(upLink, wan, len(devlinkRows), len(wans)) {
				continue
			}
			if row[2] != "-" {
				rx = row[2]
				rxRaw = false
				down = c.deviceRateKbit(rx)
			}
			if row[3] != "-" {
				tx = row[3]
				up = c.deviceRateKbit(tx)
			}
		}
		if rx == "" {
			rx = wan
			rxRaw = true
		}
		if rxRaw && ppeCPU > 0 {
			down = ppeCPU
			r.PPEHW = true
			r.Diag = fmt.Sprintf("PPE CPU-port download shaper active at %d kbit/s; download bytes use physical WAN RX counters", ppeCPU)
		}
		if up == 0 {
			up = c.deviceRateKbit(tx)
		}
		if wan == fallbackWAN {
			// trafficchart-common clears TC_FALLBACK when a PPE CPU-port
			// download shaper is active, even though the measured RX bytes
			// still come from the physical WAN's raw sysfs counter. Keep this
			// distinct from an actually unshaped default-WAN fallback: only
			// the latter re-runs tc_detect_wan_dev() before the cache TTL.
			if up == 0 && ppeCPU == 0 {
				r.Fallback = true
				if r.Diag == "" {
					r.Diag = fmt.Sprintf("no shaper found - using raw counters of %s (no configured rate)", wan)
				}
			} else if r.Diag == "" {
				r.Diag = fmt.Sprintf("upload shaper found on %s; download uses raw counters unless a download device is detected", wan)
			}
		}
		if rxRaw && ppeCPU == 0 && r.Diag == "" {
			r.Diag = fmt.Sprintf("no download qdisc/IFB or active PPE cpu_port_rate found for %s; using physical WAN RX counters", wan)
		}
		r.WANs = append(r.WANs, tcWAN{Iface: wan, TXDev: tx, RXDev: rx, RXRaw: rxRaw, UploadKbit: up, DownloadKbit: down, PPECPU: rxRaw && ppeCPU > 0})
	}
	if r.PPEHW && r.Backend == "nss" {
		r.Backend = "generic"
	}
	r.TopologyID = c.topologyFingerprint(r)
	r.CacheAt = now
	c.cached = r
	c.cacheAt = now
	return r
}

func readSysCounter(root, dev, counter string) *uint64 {
	p := filepath.Join(root, dev, "statistics", counter)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func parseTCQdiscs(raw, backend string, cfgKbit uint64) ([]tcQdisc, *uint64) {
	var qs []tcQdisc
	var cur *tcQdisc
	var rootPackets *uint64
	_ = forEachAWKLine(strings.NewReader(raw), func(line string) {
		// The shipped awk uses /^qdisc /, not a Unicode-aware TrimSpace.
		if strings.HasPrefix(line, "qdisc ") {
			f := awkFields(line)
			if len(f) < 2 {
				return
			}
			q := tcQdisc{Kind: f[1], Header: line}
			// trafficchart-common iterates i <= NF, so a keyword in the
			// final header field is assigned the empty AWK value of $(NF+1).
			// Keep that overwrite behavior for target/limit/flows/nsstbl rate.
			for i := 0; i < len(f); i++ {
				next := ""
				if i+1 < len(f) {
					next = f[i+1]
				}
				switch f[i] {
				case "target":
					q.Target = next
				case "limit":
					q.Limit = next
				case "flows":
					q.Flows = tcAWKIntCount(next)
				case "rate":
					if q.Kind == "nsstbl" {
						q.Rate = next
					}
				case "bandwidth":
					// trafficchart-common stores the first bandwidth token
					// encountered across the whole qdisc dump (bw == "").
					// shapeDetails selects the first non-empty qdisc value, so
					// retaining only the first value in each header preserves
					// that global first-match behavior.
					if q.Bandwidth == "" {
						q.Bandwidth = next
					}
				}
			}
			qs = append(qs, q)
			cur = &qs[len(qs)-1]
			return
		}
		if cur == nil {
			return
		}

		// tc_dev_stats uses /^ *Sent /: only literal leading spaces are
		// accepted. A leading tab or a non-ASCII whitespace byte is data.
		sentLine := strings.TrimLeft(line, " ")
		if strings.HasPrefix(sentLine, "Sent ") {
			if !cur.HasSent {
				cur.HasSent = true
				// trafficchart-common replaces parentheses and commas with
				// spaces, then locates fields by keyword. Keep the first Sent
				// row even when its byte token is unusable (CAKE has Tin rows
				// later in the same qdisc block).
				sentFields := awkFields(strings.NewReplacer("(", " ", ")", " ", ",", " ").Replace(sentLine))
				valueAt := func(index int) string {
					if index >= 0 && index < len(sentFields) {
						return sentFields[index]
					}
					return ""
				}
				for i := 0; i < len(sentFields); i++ {
					switch sentFields[i] {
					case "Sent":
						bytesToken, packetsToken := valueAt(i+1), valueAt(i+3)
						cur.SentBytes = tcDecimalCounterPtr(bytesToken)
						cur.SentPackets = tcDecimalCounterPtr(packetsToken)
						cur.SentJSON = tcAWKJSONNumber(bytesToken)
						cur.SentPacketsJSON = tcAWKJSONNumber(packetsToken)
					case "dropped":
						cur.DroppedNumber = float64Pointer(awkNumeric(valueAt(i + 1)))
						cur.Dropped = tcAWKCounterPtrFromFloat(*cur.DroppedNumber)
					case "overlimits":
						cur.OverlimitsNumber = float64Pointer(awkNumeric(valueAt(i + 1)))
						cur.Overlimits = tcAWKCounterPtrFromFloat(*cur.OverlimitsNumber)
					}
				}
			}
			return
		}

		// /^ *backlog / is also space-indented only. The common tc output
		// format is deliberately parsed byte-for-byte rather than with
		// strings.TrimSpace, which would consume NBSP/NEL and tabs.
		backlogLine := strings.TrimLeft(line, " ")
		if strings.HasPrefix(backlogLine, "backlog ") {
			backlogFields := awkFields(backlogLine)
			if len(backlogFields) >= 3 && regexp.MustCompile(`^[0-9.]+p$`).MatchString(backlogFields[2]) {
				cur.BacklogBytesNumber = float64Pointer(tcAWKQdiscNumber(backlogFields[1]))
				cur.BacklogPacketsNumber = float64Pointer(tcAWKQdiscNumber(backlogFields[2]))
				cur.BacklogBytes = tcAWKCounterPtrFromFloat(*cur.BacklogBytesNumber)
				cur.BacklogPackets = tcAWKCounterPtrFromFloat(*cur.BacklogPacketsNumber)
			}
			return
		}

		// These patterns in the source awk explicitly allow both spaces and
		// tabs before their keyword; field splitting itself is awk FS=" ".
		optionLine := strings.TrimLeft(line, " \t")
		optionFields := awkFields(optionLine)
		if strings.HasPrefix(optionLine, "memory used:") {
			for i := 0; i+1 < len(optionFields); i++ {
				if optionFields[i] == "of" {
					cur.Limit = optionFields[i+1]
					cur.CakeMemoryLimit = optionFields[i+1]
					cur.HasCakeMetrics = true
					break
				}
			}
			return
		}
		if len(optionFields) >= 2 && optionFields[0] == "target" && optionFields[1] != "" && optionFields[1][0] >= '0' && optionFields[1][0] <= '9' {
			seen := make(map[string]bool)
			var targets []string
			for _, value := range optionFields[1:] {
				if !seen[value] {
					seen[value] = true
					targets = append(targets, value)
				}
			}
			cur.Target = strings.Join(targets, "/")
			cur.CakeTarget = cur.Target
			cur.HasCakeMetrics = true
			return
		}
		if len(optionFields) >= 2 && (optionFields[0] == "sp_flows" || optionFields[0] == "bk_flows" || optionFields[0] == "max_len") && optionFields[1] != "" && optionFields[1][0] >= '0' && optionFields[1][0] <= '9' {
			var sum, maximum float64
			for _, value := range optionFields[1:] {
				n := awkNumeric(value)
				sum += n
				if n > maximum {
					maximum = n
				}
			}
			switch optionFields[0] {
			case "sp_flows":
				cur.CakeSparseFlowsNumber = float64Pointer(sum)
				cur.HasCakeMetrics = true
				cur.HasCakeFlows = true
			case "bk_flows":
				cur.CakeBulkFlowsNumber = float64Pointer(sum)
			case "max_len":
				cur.CakeMaxLengthNumber = float64Pointer(maximum)
				cur.HasCakeMaxLength = true
			}
			return
		}

		// The original /maxpacket/ rule gates every fq_codel xstat on one
		// line containing maxpacket; a standalone ecn_mark is not consumed.
		fields := awkFields(line)
		if strings.Contains(line, "maxpacket") {
			// The AWK rule iterates i < NF, so a key in the final field is
			// deliberately ignored rather than coerced from a missing operand.
			for i := 0; i+1 < len(fields); i++ {
				v := fields[i+1]
				switch fields[i] {
				case "ecn_mark":
					cur.ECNNumber = float64Pointer(awkNumeric(v))
					cur.ECN = tcAWKCounterPtrFromFloat(*cur.ECNNumber)
				case "drop_overlimit":
					cur.DropOverlimitNumber = float64Pointer(awkNumeric(v))
					cur.DropOverlimit = tcAWKCounterPtrFromFloat(*cur.DropOverlimitNumber)
				case "new_flow_count":
					cur.NewFlowCountNumber = float64Pointer(awkNumeric(v))
					cur.NewFlowCount = tcAWKCounterPtrFromFloat(*cur.NewFlowCountNumber)
				case "maxpacket":
					cur.MaxPacketNumber = float64Pointer(awkNumeric(v))
					cur.MaxPacket = tcAWKCounterPtr(v)
				}
			}
			// The original AWK action ends in `next`; a line containing
			// maxpacket must not also pass through the new_flows_len rule below.
			return
		}
		if strings.Contains(line, "new_flows_len") {
			// AWK reads $2 and $4, not the token following the key names;
			// missing fields are empty strings and therefore coerce to zero.
			newValue, oldValue := "", ""
			if len(fields) > 1 {
				newValue = fields[1]
			}
			if len(fields) > 3 {
				oldValue = fields[3]
			}
			cur.FlowsNewNumber = float64Pointer(awkNumeric(newValue))
			cur.FlowsOldNumber = float64Pointer(awkNumeric(oldValue))
			cur.FlowsNew = tcAWKCounterPtrFromFloat(*cur.FlowsNewNumber)
			cur.FlowsOld = tcAWKCounterPtrFromFloat(*cur.FlowsOldNumber)
		}
		if strings.HasPrefix(optionLine, "marks ") || strings.HasPrefix(optionLine, "marks\t") {
			if len(optionFields) > 1 && optionFields[1] != "" && optionFields[1][0] >= '0' && optionFields[1][0] <= '9' {
				var total float64
				for _, v := range optionFields[1:] {
					// The source awk accepts only all-decimal Tin columns here,
					// but accumulates them as IEEE-754 doubles.
					if tcUintRE.MatchString(v) {
						total += awkNumeric(v)
					}
				}
				// trafficchart-common uses `se[q] += marks_total`. A qdisc may
				// already have contributed ecn_mark through its fq_codel xstats,
				// so CAKE marks extend (rather than replace) that double counter.
				base := float64(0)
				if cur.ECNNumber != nil {
					base = *cur.ECNNumber
				}
				cur.ECNNumber = float64Pointer(base + total)
				cur.ECN = tcAWKCounterPtrFromFloat(*cur.ECNNumber)
				if cur.ECN != nil {
					cur.Marks = *cur.ECN
				}
				cur.HasMarks = true
			}
		}
	})
	if len(qs) > 0 && qs[0].Kind != "noqueue" && qs[0].SentBytes != nil {
		// trafficchart-common emits the outer packet column only when the
		// root Sent byte token is a decimal counter. The shell then falls
		// back to sysfs tx_packets when either bytes or packets are absent.
		rootPackets = qs[0].SentPackets
	}
	return qs, rootPackets
}

func tcDecimalCounterPtr(s string) *uint64 {
	if s == "" {
		return nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

// tcAWKCounterPtr mirrors the source awk's `value + 0` followed by
// `sprintf("%.0f", value)`: BusyBox awk accepts decimal/exponent and
// hexadecimal prefixes, and rounds the resulting floating-point value when
// it is rendered. Values outside uint64 cannot be represented by the Go
// counter contract and are left unavailable.
func tcAWKCounterPtr(raw string) *uint64 {
	return tcAWKCounterPtrFromFloat(awkNumeric(raw))
}

func tcAWKCounterPtrFromFloat(value float64) *uint64 {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value >= math.Exp2(64) {
		return nil
	}
	rounded := math.RoundToEven(value)
	if rounded >= math.Exp2(64) {
		return nil
	}
	result := uint64(rounded)
	return &result
}

// tcAWKJSONNumberFromFloat preserves AWK's sprintf("%.0f", value) result even
// when the rounded double is outside Go's uint64 range. JSON presence and the
// later ash/sample counter representation are deliberately kept independent.
func tcAWKJSONNumberFromFloat(value float64) any {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return json.Number("0")
	}
	if integer := tcAWKCounterPtrFromFloat(value); integer != nil {
		return *integer
	}
	return json.Number(strconv.FormatFloat(value, 'f', 0, 64))
}

// tcAWKShellCounterPtrFromFloat models the subsequent trafficchart-tc ash
// accumulator. tc_dev_stats first emits a rounded decimal number; the shell
// accepts non-negative decimal text and adds it with signed 64-bit arithmetic.
// The returned uint64 preserves the signed result's two's-complement bit
// pattern. TCCollector converts it back to int64 before summing devices and
// only exposes a final non-negative aggregate through its unsigned API.
func tcAWKShellCounterPtrFromFloat(value float64) *uint64 {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return nil
	}
	raw := strconv.FormatFloat(value, 'f', 0, 64)
	integer, ok := new(big.Int).SetString(raw, 10)
	if !ok {
		return nil
	}
	modulus := new(big.Int).Lsh(big.NewInt(1), 64)
	integer.Mod(integer, modulus)
	signed := integer.Int64()
	result := uint64(signed)
	return &result
}

// tcAWKIntCount mirrors BusyBox awk's printf("%d", fl[q] + 0) conversion
// used for the qdisc `flows` field. It truncates fractional values toward zero
// and uses the signed 32-bit int conversion used by the shipped BusyBox build;
// out-of-range values produce INT_MIN on that implementation.
// tcAWKJSONNumber mirrors `sprintf("%.0f", token)` for the Sent/packet
// members in the original shaper JSON. Those members use AWK numeric coercion,
// while the outer byte/packet columns separately require an all-decimal token.
func tcAWKJSONNumber(raw string) any {
	// The reference always coerces Sent/packet tokens to AWK double before
	// sprintf("%.0f"). Even an integer token above 2^53 can therefore round.
	return tcAWKJSONNumberFromFloat(awkNumeric(raw))
}

func tcAWKIntCount(raw string) int32 {
	value := awkNumeric(raw)
	if math.IsNaN(value) || math.IsInf(value, 0) || value < -math.Exp2(31) || value >= math.Exp2(31) {
		return math.MinInt32
	}
	return int32(math.Trunc(value))
}

// tcAWKQdiscNumber mirrors trafficchart-common's local num() helper for
// backlog values: parse with AWK numeric-prefix coercion, then apply the
// uppercase K/M/G size suffix multiplier used by iproute2's human formatter.
func tcAWKQdiscNumber(raw string) float64 {
	value := awkNumeric(raw)
	index := 0
	for index < len(raw) && (raw[index] == '.' || (raw[index] >= '0' && raw[index] <= '9')) {
		index++
	}
	suffix := raw[index:]
	switch {
	case strings.HasPrefix(suffix, "K"):
		value *= 1024
	case strings.HasPrefix(suffix, "M"):
		value *= 1024 * 1024
	case strings.HasPrefix(suffix, "G"):
		value *= 1024 * 1024 * 1024
	}
	return value
}

func sumAWKDoubleValues(values ...*float64) (float64, bool) {
	if len(values) == 0 {
		return 0, false
	}
	var sum float64
	for _, value := range values {
		if value == nil {
			return 0, false
		}
		sum += *value
	}
	return sum, true
}

func maximumAWKDoubleValues(values ...*float64) (float64, bool) {
	if len(values) == 0 {
		return 0, false
	}
	var maximum float64
	for _, value := range values {
		if value == nil {
			return 0, false
		}
		if *value > maximum {
			maximum = *value
		}
	}
	return maximum, true
}

func sumAWKDoubleJSON(values ...*float64) (*uint64, any, bool) {
	sum, ok := sumAWKDoubleValues(values...)
	if !ok {
		return nil, nil, false
	}
	return tcAWKShellCounterPtrFromFloat(sum), tcAWKJSONNumberFromFloat(sum), true
}

func maximumAWKDoubleJSON(values ...*float64) (*uint64, any, bool) {
	maximum, ok := maximumAWKDoubleValues(values...)
	if !ok {
		return nil, nil, false
	}
	return tcAWKShellCounterPtrFromFloat(maximum), tcAWKJSONNumberFromFloat(maximum), true
}

func float64Pointer(value float64) *float64 { return &value }

func shapeDetails(qs []tcQdisc, backend string, cfgKbit uint64) (map[string]any, *uint64, *uint64, *uint64, *uint64, *uint64) {
	if len(qs) == 0 || qs[0].Kind == "noqueue" {
		return map[string]any{}, nil, nil, nil, nil, nil
	}

	root := qs[0]
	var drops, ecn, backlogB, backlogP *uint64
	var over *uint64
	var displayQ tcQdisc
	var cakeDisplayTarget, cakeDisplayLimit string
	hasCakeMetricRows := false
	var rate string
	var dropOverlimit, newFlowCount, flowsNew, flowsOld, maxPacket *uint64
	var droppedJSON, ecnJSON, backlogBJSON, backlogPJSON, overlimitsJSON any
	var dropOverlimitJSON, newFlowCountJSON, flowsNewJSON, flowsOldJSON, maxPacketJSON any
	nssTableIndex := -1

	if backend == "nss" {
		qf, qt := -1, -1
		for i, q := range qs {
			switch q.Kind {
			case "nssfq_codel":
				qf = i
			case "nsstbl":
				qt = i
			}
		}
		nssTableIndex = qt
		if qf < 0 && qt < 0 {
			// The shell implementation only emits an NSS shaper object for an
			// nsstbl root. A coincidental generic qdisc is not an NSS shaper.
			return map[string]any{}, nil, nil, nil, nil, root.SentBytes
		}
		if qf >= 0 {
			displayQ = qs[qf]
		} else {
			// tc_dev_stats formats target/limit/flows from tg[qf],
			// lm[qf] and fl[qf]. With no nssfq_codel, qf is zero
			// (AWK's unset array element), not the nsstbl index.
			displayQ = tcQdisc{}
		}
		var droppedNumber *float64
		if qf >= 0 && qs[qf].DroppedNumber != nil {
			droppedNumber = qs[qf].DroppedNumber
		} else if qt >= 0 {
			droppedNumber = qs[qt].DroppedNumber
		}
		if droppedNumber != nil {
			drops = tcAWKShellCounterPtrFromFloat(*droppedNumber)
			droppedJSON = tcAWKJSONNumberFromFloat(*droppedNumber)
		}
		if qf >= 0 && qs[qf].ECNNumber != nil {
			ecn = tcAWKShellCounterPtrFromFloat(*qs[qf].ECNNumber)
			ecnJSON = tcAWKJSONNumberFromFloat(*qs[qf].ECNNumber)
		}
		var backlogBytes, backlogPackets []*float64
		for _, q := range qs {
			if q.Kind != "nsstbl" && q.Kind != "nssfq_codel" {
				continue
			}
			backlogBytes = append(backlogBytes, q.BacklogBytesNumber)
			backlogPackets = append(backlogPackets, q.BacklogPacketsNumber)
		}
		if value, valid := sumAWKDoubleValues(backlogBytes...); valid {
			backlogB = tcAWKShellCounterPtrFromFloat(value)
			backlogBJSON = tcAWKJSONNumberFromFloat(value)
		}
		if value, valid := sumAWKDoubleValues(backlogPackets...); valid {
			backlogP = tcAWKShellCounterPtrFromFloat(value)
			backlogPJSON = tcAWKJSONNumberFromFloat(value)
		}
		var dropOverlimitNumber, newFlowCountNumber *float64
		var flowsNewNumber, flowsOldNumber, maxPacketNumber *float64
		if qf >= 0 && qs[qf].DropOverlimitNumber != nil {
			dropOverlimitNumber = qs[qf].DropOverlimitNumber
		} else if qt >= 0 {
			dropOverlimitNumber = qs[qt].DropOverlimitNumber
		}
		if dropOverlimitNumber != nil {
			dropOverlimitJSON = tcAWKJSONNumberFromFloat(*dropOverlimitNumber)
			dropOverlimit = tcAWKShellCounterPtrFromFloat(*dropOverlimitNumber)
		}
		if qf >= 0 && qs[qf].NewFlowCountNumber != nil {
			newFlowCountNumber = qs[qf].NewFlowCountNumber
		} else if qt >= 0 {
			newFlowCountNumber = qs[qt].NewFlowCountNumber
		}
		if newFlowCountNumber != nil {
			newFlowCountJSON = tcAWKJSONNumberFromFloat(*newFlowCountNumber)
			newFlowCount = tcAWKShellCounterPtrFromFloat(*newFlowCountNumber)
		}
		if qf >= 0 && qs[qf].FlowsNewNumber != nil {
			flowsNewNumber, flowsOldNumber = qs[qf].FlowsNewNumber, qs[qf].FlowsOldNumber
		} else if qt >= 0 {
			flowsNewNumber, flowsOldNumber = qs[qt].FlowsNewNumber, qs[qt].FlowsOldNumber
		}
		if flowsNewNumber != nil {
			flowsNewJSON = tcAWKJSONNumberFromFloat(*flowsNewNumber)
			flowsNew = tcAWKShellCounterPtrFromFloat(*flowsNewNumber)
		}
		if flowsOldNumber != nil {
			flowsOldJSON = tcAWKJSONNumberFromFloat(*flowsOldNumber)
			flowsOld = tcAWKShellCounterPtrFromFloat(*flowsOldNumber)
		}
		if qf >= 0 && qs[qf].MaxPacketNumber != nil {
			maxPacketNumber = qs[qf].MaxPacketNumber
		} else if qt >= 0 {
			maxPacketNumber = qs[qt].MaxPacketNumber
		}
		if maxPacketNumber != nil {
			maxPacketJSON = tcAWKJSONNumberFromFloat(*maxPacketNumber)
			maxPacket = tcAWKShellCounterPtrFromFloat(*maxPacketNumber)
		}
		if qt >= 0 {
			rate = qs[qt].Rate
			over = qs[qt].Overlimits
			if qs[qt].OverlimitsNumber != nil {
				overlimitsJSON = tcAWKJSONNumberFromFloat(*qs[qt].OverlimitsNumber)
			}
		}
	} else {
		fqIndexes := make([]int, 0, len(qs))
		cakeIndexes := make([]int, 0, len(qs))
		for i, q := range qs {
			if strings.HasSuffix(q.Kind, "fq_codel") {
				fqIndexes = append(fqIndexes, i)
			}
			if q.Kind == "cake" {
				cakeIndexes = append(cakeIndexes, i)
			}
			if rate == "" && q.Bandwidth != "" {
				rate = q.Bandwidth
			}
		}

		mixedMQ := false
		if root.Kind == "mq" {
			for i := 1; i < len(qs); i++ {
				if !strings.HasSuffix(qs[i].Kind, "fq_codel") {
					mixedMQ = true
				}
			}
		}
		mixedCakeMQ := false
		hasCakeChildren := false
		if root.Kind == "cake_mq" {
			for i := 1; i < len(qs); i++ {
				if qs[i].Kind == "cake" {
					hasCakeChildren = true
				} else {
					mixedCakeMQ = true
				}
			}
		}

		if len(fqIndexes) > 0 && root.Kind != "cake_mq" {
			var dv, ev, bv, bpv, dolv, nfcv, fnv, fov, ovv, mpv []*float64
			for _, i := range fqIndexes {
				q := qs[i]
				dv = append(dv, q.DroppedNumber)
				ev = append(ev, q.ECNNumber)
				bv = append(bv, q.BacklogBytesNumber)
				bpv = append(bpv, q.BacklogPacketsNumber)
				dolv = append(dolv, q.DropOverlimitNumber)
				nfcv = append(nfcv, q.NewFlowCountNumber)
				fnv = append(fnv, q.FlowsNewNumber)
				fov = append(fov, q.FlowsOldNumber)
				mpv = append(mpv, q.MaxPacketNumber)
				ovv = append(ovv, q.OverlimitsNumber)
			}
			if !mixedMQ {
				drops, droppedJSON, _ = sumAWKDoubleJSON(dv...)
				ecn, ecnJSON, _ = sumAWKDoubleJSON(ev...)
				backlogB, backlogBJSON, _ = sumAWKDoubleJSON(bv...)
				backlogP, backlogPJSON, _ = sumAWKDoubleJSON(bpv...)
			}
			dropOverlimit, dropOverlimitJSON, _ = sumAWKDoubleJSON(dolv...)
			newFlowCount, newFlowCountJSON, _ = sumAWKDoubleJSON(nfcv...)
			flowsNew, flowsNewJSON, _ = sumAWKDoubleJSON(fnv...)
			flowsOld, flowsOldJSON, _ = sumAWKDoubleJSON(fov...)
			maxPacket, maxPacketJSON, _ = maximumAWKDoubleJSON(mpv...)
			if root.Kind == "mq" {
				if mixedMQ {
					over = nil
				} else {
					over, overlimitsJSON, _ = sumAWKDoubleJSON(ovv...)
				}
			} else {
				over = root.Overlimits
				if root.OverlimitsNumber != nil {
					overlimitsJSON = tcAWKJSONNumberFromFloat(*root.OverlimitsNumber)
				}
			}
		} else if hasCakeChildren {
			var dv, ev, bv, bpv, ovv []*float64
			for _, i := range cakeIndexes {
				q := qs[i]
				dv = append(dv, q.DroppedNumber)
				ev = append(ev, q.ECNNumber)
				bv = append(bv, q.BacklogBytesNumber)
				bpv = append(bpv, q.BacklogPacketsNumber)
				ovv = append(ovv, q.OverlimitsNumber)
			}
			if !mixedCakeMQ {
				drops, droppedJSON, _ = sumAWKDoubleJSON(dv...)
				ecn, ecnJSON, _ = sumAWKDoubleJSON(ev...)
				backlogB, backlogBJSON, _ = sumAWKDoubleJSON(bv...)
				backlogP, backlogPJSON, _ = sumAWKDoubleJSON(bpv...)
				over, overlimitsJSON, _ = sumAWKDoubleJSON(ovv...)
			}
		} else if root.Kind != "cake_mq" {
			// Single-root qdiscs also use AWK double values for JSON, even when
			// the following ash/sample counter cannot represent the same value.
			if root.DroppedNumber != nil {
				drops = tcAWKShellCounterPtrFromFloat(*root.DroppedNumber)
				droppedJSON = tcAWKJSONNumberFromFloat(*root.DroppedNumber)
			}
			if root.ECNNumber != nil {
				ecn = tcAWKShellCounterPtrFromFloat(*root.ECNNumber)
				ecnJSON = tcAWKJSONNumberFromFloat(*root.ECNNumber)
			}
			if root.BacklogBytesNumber != nil {
				backlogB = tcAWKShellCounterPtrFromFloat(*root.BacklogBytesNumber)
				backlogBJSON = tcAWKJSONNumberFromFloat(*root.BacklogBytesNumber)
			}
			if root.BacklogPacketsNumber != nil {
				backlogP = tcAWKShellCounterPtrFromFloat(*root.BacklogPacketsNumber)
				backlogPJSON = tcAWKJSONNumberFromFloat(*root.BacklogPacketsNumber)
			}
			if root.OverlimitsNumber != nil {
				over = tcAWKShellCounterPtrFromFloat(*root.OverlimitsNumber)
				overlimitsJSON = tcAWKJSONNumberFromFloat(*root.OverlimitsNumber)
			}
		}

		if root.Kind == "cake_mq" && mixedCakeMQ {
			over = nil
		}
		if len(fqIndexes) == 0 {
			// AWK's ncake counts only cake qdiscs which emitted one of the
			// hascake rows (memory used, Tin target, or sp_flows). A cake child
			// header alone is not enough to replace the root display fields or
			// contribute Tin-table flow/length metrics.
			var cakeMetricIndexes []int
			for _, i := range cakeIndexes {
				if qs[i].HasCakeMetrics {
					cakeMetricIndexes = append(cakeMetricIndexes, i)
				}
			}
			if len(cakeMetricIndexes) > 0 {
				hasCakeMetricRows = true
				var sparse, bulk []*float64
				allFlows, allLengths := true, true
				var cakeMaxLength float64
				for _, i := range cakeMetricIndexes {
					q := qs[i]
					if !q.HasCakeFlows {
						allFlows = false
					}
					// AWK's unset cbk[] coerces to zero when hasfl[] is present;
					// keep CAKE Tin counters separate from fq_codel xstats fields.
					if q.CakeBulkFlowsNumber == nil {
						bulk = append(bulk, float64Pointer(0))
					} else {
						bulk = append(bulk, q.CakeBulkFlowsNumber)
					}
					if q.CakeSparseFlowsNumber == nil {
						sparse = append(sparse, float64Pointer(0))
					} else {
						sparse = append(sparse, q.CakeSparseFlowsNumber)
					}
					if !q.HasCakeMaxLength || q.CakeMaxLengthNumber == nil {
						allLengths = false
					} else if *q.CakeMaxLengthNumber > cakeMaxLength {
						cakeMaxLength = *q.CakeMaxLengthNumber
					}
				}
				if allFlows {
					flowsNew, flowsNewJSON, _ = sumAWKDoubleJSON(sparse...)
					flowsOld, flowsOldJSON, _ = sumAWKDoubleJSON(bulk...)
				} else {
					flowsNew, flowsOld = nil, nil
					flowsNewJSON, flowsOldJSON = nil, nil
				}
				if allLengths {
					maxPacket = tcAWKShellCounterPtrFromFloat(cakeMaxLength)
					maxPacketJSON = tcAWKJSONNumberFromFloat(cakeMaxLength)
				} else {
					maxPacket, maxPacketJSON = nil, nil
				}
				// ctgv/cmv use the first non-empty value among CAKE metric rows;
				// they intentionally do not reuse qdisc-header target/limit tokens.
				for _, i := range cakeMetricIndexes {
					if cakeDisplayTarget == "" && qs[i].CakeTarget != "" {
						cakeDisplayTarget = qs[i].CakeTarget
					}
					if cakeDisplayLimit == "" && qs[i].CakeMemoryLimit != "" {
						cakeDisplayLimit = qs[i].CakeMemoryLimit
					}
				}
			}
		}

		lf := root
		if len(fqIndexes) > 0 {
			lf = qs[fqIndexes[0]]
		}
		displayQ = lf
		if len(fqIndexes) == 0 && hasCakeMetricRows {
			displayQ.Target, displayQ.Limit = cakeDisplayTarget, cakeDisplayLimit
		}
		if rate == "" && cfgKbit > 0 {
			if cfgKbit >= 1000 {
				rate = strconv.FormatFloat(float64(cfgKbit)/1000, 'g', 6, 64) + "Mbit"
			} else {
				rate = strconv.FormatUint(cfgKbit, 10) + "kbit"
			}
		}
	}

	// The original emits generic shaper JSON from qdisc 1, but NSS shaper
	// JSON specifically comes from the selected nsstbl (`qt`) record. Keep
	// this separate from the first qdisc's counters used by the outer sample.
	jsonQdisc := root
	if backend == "nss" {
		if nssTableIndex < 0 || !qs[nssTableIndex].HasSent {
			return map[string]any{}, drops, ecn, backlogB, backlogP, root.SentBytes
		}
		jsonQdisc = qs[nssTableIndex]
	} else if !root.HasSent {
		return map[string]any{}, drops, ecn, backlogB, backlogP, nil
	}
	flows := displayQ.Flows
	jsonValue := func(raw any, fallback *uint64) any {
		if raw != nil {
			return raw
		}
		return numberOrNil(fallback)
	}
	obj := map[string]any{
		"rate":           rate,
		"target":         displayQ.Target,
		"limit":          displayQ.Limit,
		"flows":          flows,
		"sent":           jsonQdisc.SentJSON,
		"pkts":           jsonQdisc.SentPacketsJSON,
		"dropped":        jsonValue(droppedJSON, drops),
		"overlimits":     jsonValue(overlimitsJSON, over),
		"backlog_b":      jsonValue(backlogBJSON, backlogB),
		"backlog_p":      jsonValue(backlogPJSON, backlogP),
		"ecn":            jsonValue(ecnJSON, ecn),
		"drop_overlimit": jsonValue(dropOverlimitJSON, dropOverlimit),
		"new_flow_count": jsonValue(newFlowCountJSON, newFlowCount),
		"flows_new":      jsonValue(flowsNewJSON, flowsNew),
		"flows_old":      jsonValue(flowsOldJSON, flowsOld),
		"maxpacket":      jsonValue(maxPacketJSON, maxPacket),
	}
	return obj, drops, ecn, backlogB, backlogP, root.SentBytes
}

func numberOrNil(p *uint64) any {
	if p == nil {
		return nil
	}
	return *p
}

func (c *TCCollector) sampleDeviceWithQdisc(dev, direction, backend string, cfgKbit uint64, raw string) (*uint64, *uint64, map[string]any, *uint64, *uint64, *uint64, *uint64, bool) {
	if !c.netExists(dev) {
		return nil, nil, map[string]any{}, nil, nil, nil, nil, false
	}
	if direction == "rxraw" {
		return readSysCounter(c.SysNet, dev, "rx_bytes"), readSysCounter(c.SysNet, dev, "rx_packets"), map[string]any{}, nil, nil, nil, nil, false
	}
	qs, packets := parseTCQdiscs(raw, backend, cfgKbit)
	var bytes *uint64
	if len(qs) > 0 && qs[0].Kind != "noqueue" {
		bytes = qs[0].SentBytes
	}
	usedSysfs := false
	counter := "tx_bytes"
	pCounter := "tx_packets"
	if direction == "rxraw" {
		counter = "rx_bytes"
		pCounter = "rx_packets"
	}
	if bytes == nil {
		bytes = readSysCounter(c.SysNet, dev, counter)
		usedSysfs = bytes != nil
	}
	// trafficchart-tc falls back for packets independently of the byte
	// counter: tc_dev_stats may provide Sent bytes but no packet count.
	if packets == nil {
		packets = readSysCounter(c.SysNet, dev, pCounter)
	}
	shape, d, e, bp, bpp, _ := shapeDetails(qs, backend, cfgKbit)
	return bytes, packets, shape, d, e, bp, bpp, usedSysfs
}

// Sample returns a coherent link/shaper snapshot and the exact JSON contract
// consumed by the existing LuCI frontend.
type tcSampledDevice struct {
	bytes      *uint64
	packets    *uint64
	shaper     map[string]any
	dropped    *uint64
	ecn        *uint64
	backlogB   *uint64
	backlogP   *uint64
	sysfsBytes bool
}

func (c *TCCollector) Sample(now time.Time) TCResult {
	res := TCResult{SampledAt: now}
	r := c.resolve(now)
	res.TopologyID = r.TopologyID
	frag := TCFragment{TCDiag: r.Diag, Backend: r.Backend, WAN: []tcWANJSON{}, Shapers: []tcPerWANShaper{}}
	if r.PPEHW {
		frag.PPEHW = 1
	}

	// The configured rate belongs to a sampled qdisc device, not necessarily
	// to a logical WAN. NSS shares nssifb across WANs, and VLAN WANs can share
	// their physical TX parent. Count each direction/device once so a shared
	// whole-link queue does not inflate the main utilization denominator.
	var foundUpload, foundDownload int64
	configuredUploadDevices, configuredDownloadDevices := make(map[string]bool), make(map[string]bool)
	for _, wan := range r.WANs {
		txKey := "tx\x00" + wan.TXDev
		if !configuredUploadDevices[txKey] {
			configuredUploadDevices[txKey] = true
			// trafficchart-common accumulates these values with BusyBox ash
			// arithmetic (signed 64-bit), not uint64 arithmetic.
			foundUpload += int64(wan.UploadKbit)
		}
		rxDirection := "rxraw"
		if !wan.RXRaw {
			rxDirection = "tx"
		}
		rxKey := rxDirection + "\x00" + wan.RXDev
		if !configuredDownloadDevices[rxKey] {
			configuredDownloadDevices[rxKey] = true
			foundDownload += int64(wan.DownloadKbit)
		}
	}
	frag.SQM.UploadKbit = foundUpload
	frag.SQM.DownloadKbit = foundDownload
	cfgUpload, cfgDownload := nonNegativeShellCounterValue(foundUpload), nonNegativeShellCounterValue(foundDownload)

	// The shell builds TX_DEVS, RX_DEVS and RX_RAW with tc_push(), so each
	// kernel device contributes once to whole-direction counters. Cache the
	// per-device parse as well: multi-WAN NSS shares one nssifb and some devices
	// can be referenced by more than one logical WAN.
	samples := make(map[string]tcSampledDevice)
	var qdiscSnapshot []byte
	var qdiscSnapshotErr error
	qdiscSnapshotLoaded := false
	sample := func(dev, direction string, rate uint64) tcSampledDevice {
		key := direction + "\x00" + dev
		if cached, ok := samples[key]; ok {
			return cached
		}
		rawQdisc := ""
		if direction != "rxraw" {
			if !qdiscSnapshotLoaded {
				// One coherent rtnetlink qdisc dump serves every device sampled
				// during this poll, instead of issuing a full dump per device.
				qdiscSnapshot, qdiscSnapshotErr = readTCQdiscSnapshot(os.Getenv("TC_QDISC_FILE"), "", true)
				qdiscSnapshotLoaded = true
			}
			if qdiscSnapshotErr != nil && len(qdiscSnapshot) == 0 {
				// Preserve the old per-device retry path if the shared dump fails.
				rawQdisc = c.readQdisc(dev, true)
			} else {
				rawQdisc = string(filterTCQdiscOutput(qdiscSnapshot, dev, true))
			}
		}
		b, p, shape, d, e, backlogB, backlogP, sysfs := c.sampleDeviceWithQdisc(dev, direction, r.Backend, rate, rawQdisc)
		if shape == nil {
			shape = map[string]any{}
		}
		got := tcSampledDevice{bytes: b, packets: p, shaper: shape, dropped: d, ecn: e,
			backlogB: backlogB, backlogP: backlogP, sysfsBytes: sysfs}
		samples[key] = got
		return got
	}

	var rxBytes, txBytes, rxPackets, txPackets int64
	var rxN, txN, rxPktN, txPktN int
	rxBytesOK, txBytesOK := true, true
	var rxDropped, rxECN, rxBacklogB, rxBacklogP int64
	var txDropped, txECN, txBacklogB, txBacklogP int64
	rxHealthN, txHealthN := 0, 0
	// Keep each health counter independently usable. NSS/vendor qdiscs and
	// older kernels do not always expose ECN or backlog even when the lifetime
	// drop counter is present. History must not lose known drops because an
	// unrelated queue metric is unavailable.
	rxDropOK, rxECNOK, rxBacklogOK := true, true, true
	txDropOK, txECNOK, txBacklogOK := true, true, true
	seenRX, seenTX := make(map[string]bool), make(map[string]bool)
	seenRXTC, seenRXRaw, seenTXSource := make(map[string]bool), make(map[string]bool), make(map[string]bool)
	var rxTCSource, rxRawSource, txSource []string
	var primaryRX, primaryTX map[string]any
	// Per-WAN counters and queue diagnostics are only attributable when the
	// logical WANs use distinct sampled devices. NSS can share a physical TX
	// parent across VLAN WANs; generic drivers can also share an RX redirect.
	// The whole-link totals below still count each sampled device exactly once.
	rxDeviceUses, txDeviceUses := make(map[string]int), make(map[string]int)
	for _, wan := range r.WANs {
		rxDirection := "rxraw"
		if !wan.RXRaw {
			rxDirection = "tx"
		}
		rxDeviceUses[rxDirection+"\x00"+wan.RXDev]++
		txDeviceUses["tx\x00"+wan.TXDev]++
	}

	for _, wan := range r.WANs {
		rxDirection := "rxraw"
		if !wan.RXRaw {
			rxDirection = "tx"
		}
		rxKey := rxDirection + "\x00" + wan.RXDev
		txKey := "tx\x00" + wan.TXDev
		sharedRXDevice := rxDeviceUses[rxKey] > 1
		sharedTXDevice := txDeviceUses[txKey] > 1
		rxSample := sample(wan.RXDev, rxDirection, cfgDownload)
		txSample := sample(wan.TXDev, "tx", cfgUpload)

		// Whole-link byte and packet totals use unique devices. Per-WAN JSON
		// below deliberately retains the individual WAN attribution.
		if !seenRX[rxKey] {
			seenRX[rxKey] = true
			rxN++
			if rxSample.bytes == nil {
				rxBytesOK = false
			} else {
				rxBytes += int64(*rxSample.bytes)
			}
			if rxSample.packets == nil {
				rxPktN = -1
			} else if rxPktN >= 0 {
				rxPackets += int64(*rxSample.packets)
				rxPktN++
			}
			if wan.RXRaw {
				if rxSample.bytes != nil && !seenRXRaw[wan.Iface] {
					seenRXRaw[wan.Iface] = true
					rxRawSource = append(rxRawSource, counterSource(wan.Iface, true, r.Backend, r.PPEHW, r.Fallback, rxSample.sysfsBytes))
				}
			} else {
				if rxSample.bytes != nil && !seenRXTC[wan.RXDev] {
					seenRXTC[wan.RXDev] = true
					rxTCSource = append(rxTCSource, counterSource(wan.RXDev, false, r.Backend, r.PPEHW, r.Fallback, rxSample.sysfsBytes))
				}
				rxHealthN++
				if rxSample.dropped == nil {
					rxDropOK = false
				} else {
					rxDropped += int64(*rxSample.dropped)
				}
				if rxSample.ecn == nil {
					rxECNOK = false
				} else {
					rxECN += int64(*rxSample.ecn)
				}
				if rxSample.backlogB == nil || rxSample.backlogP == nil {
					rxBacklogOK = false
				} else {
					rxBacklogB += int64(*rxSample.backlogB)
					rxBacklogP += int64(*rxSample.backlogP)
				}
				if primaryRX == nil {
					primaryRX = rxSample.shaper
				}
			}
		}

		if !seenTX[txKey] {
			seenTX[txKey] = true
			txN++
			if txSample.bytes == nil {
				txBytesOK = false
			} else {
				txBytes += int64(*txSample.bytes)
			}
			if txSample.packets == nil {
				txPktN = -1
			} else if txPktN >= 0 {
				txPackets += int64(*txSample.packets)
				txPktN++
			}
			if txSample.bytes != nil && !seenTXSource[wan.TXDev] {
				seenTXSource[wan.TXDev] = true
				txSource = append(txSource, counterSource(wan.TXDev, false, r.Backend, r.PPEHW, r.Fallback, txSample.sysfsBytes))
			}
			txHealthN++
			if txSample.dropped == nil {
				txDropOK = false
			} else {
				txDropped += int64(*txSample.dropped)
			}
			if txSample.ecn == nil {
				txECNOK = false
			} else {
				txECN += int64(*txSample.ecn)
			}
			if txSample.backlogB == nil || txSample.backlogP == nil {
				txBacklogOK = false
			} else {
				txBacklogB += int64(*txSample.backlogB)
				txBacklogP += int64(*txSample.backlogP)
			}
			if primaryTX == nil {
				primaryTX = txSample.shaper
			}
		}

		downloadKbit, uploadKbit := wan.DownloadKbit, wan.UploadKbit
		if sharedRXDevice {
			downloadKbit = 0
		}
		if sharedTXDevice {
			uploadKbit = 0
		}
		wanJSON := tcWANJSON{Iface: wan.Iface, DownloadKbit: downloadKbit, UploadKbit: uploadKbit,
			RXBytes: rxSample.bytes, TXBytes: txSample.bytes}
		// A counter from a device shared by several WANs is a whole-device total,
		// not a per-WAN measurement. Keep the aggregate counters above, but publish
		// null in each per-WAN row rather than copying the same rate to every WAN.
		if sharedRXDevice {
			wanJSON.RXBytes = nil
		}
		if sharedTXDevice {
			wanJSON.TXBytes = nil
		}
		frag.WAN = append(frag.WAN, wanJSON)
		rxShape := rxSample.shaper
		if r.Backend == "nss" || sharedRXDevice {
			rxShape = map[string]any{}
		}
		txShape := txSample.shaper
		if sharedTXDevice {
			txShape = map[string]any{}
		}
		frag.Shapers = append(frag.Shapers, tcPerWANShaper{Iface: wan.Iface, RX: rxShape, TX: txShape})
	}

	if len(r.WANs) > 0 {
		frag.Iface.Name = strings.Join(ifaceNames(r.WANs), ", ")
	}
	if rxBytesOK && rxN > 0 {
		frag.Iface.RXBytes = int64Ptr(rxBytes)
		res.RXBytes = nonNegativeShellCounter(rxBytes)
	}
	if txBytesOK && txN > 0 {
		frag.Iface.TXBytes = int64Ptr(txBytes)
		res.TXBytes = nonNegativeShellCounter(txBytes)
	}
	// trafficchart-tc's tc_build_frag substitutes zero for an unavailable
	// direction's byte total in iface JSON, while its first output line keeps
	// the value unavailable as '-'.
	if frag.Iface.RXBytes == nil {
		zero := int64(0)
		frag.Iface.RXBytes = &zero
	}
	if frag.Iface.TXBytes == nil {
		zero := int64(0)
		frag.Iface.TXBytes = &zero
	}
	if rxBytesOK && rxN > 0 && rxPktN == rxN {
		res.RXPackets = nonNegativeShellCounter(rxPackets)
	}
	if txBytesOK && txN > 0 && txPktN == txN {
		res.TXPackets = nonNegativeShellCounter(txPackets)
	}
	// Drops, ECN and backlog are independent measurements. In particular,
	// a qdisc may export a valid lifetime drop counter while its vendor driver
	// omits ECN or queue-depth statistics. Preserve each complete direction's
	// metric independently rather than suppressing History drops because an
	// ancillary statistic is unavailable.
	if rxHealthN > 0 {
		if rxDropOK {
			res.RXDropped = nonNegativeShellCounter(rxDropped)
		}
		if rxECNOK {
			res.RXECN = nonNegativeShellCounter(rxECN)
		}
		if rxBacklogOK {
			res.RXBacklog = nonNegativeShellCounter(rxBacklogB)
		}
	}
	if txHealthN > 0 {
		if txDropOK {
			res.TXDropped = nonNegativeShellCounter(txDropped)
		}
		if txECNOK {
			res.TXECN = nonNegativeShellCounter(txECN)
		}
		if txBacklogOK {
			res.TXBacklog = nonNegativeShellCounter(txBacklogB)
		}
	}
	frag.Iface.RXSource = strings.Join(append(rxTCSource, rxRawSource...), ", ")
	frag.Iface.TXSource = strings.Join(txSource, ", ")
	if primaryRX == nil {
		primaryRX = map[string]any{}
	}
	if primaryTX == nil {
		primaryTX = map[string]any{}
	}
	frag.Shaper.RX = primaryRX
	frag.Shaper.TX = primaryTX
	if len(r.WANs) <= 1 {
		frag.WAN = []tcWANJSON{}
		frag.Shapers = []tcPerWANShaper{}
	}
	res.Fragment = frag
	return res
}

func uint64Ptr(value uint64) *uint64 { return &value }

func int64Ptr(value int64) *int64 { return &value }

// nonNegativeShellCounter mirrors trafficchart-agg's /^[0-9]+$/ parsing of
// the trafficchart-tc first line. BusyBox ash accumulates counters as signed
// 64-bit values; after overflow a negative field is emitted by the helper but
// rejected by the AWK parser, so the Go API represents it as unavailable.
func nonNegativeShellCounterValue(value int64) uint64 {
	if value < 0 {
		return 0
	}
	return uint64(value)
}

func nonNegativeShellCounter(value int64) *uint64 {
	if value < 0 {
		return nil
	}
	return uint64Ptr(uint64(value))
}

func counterSource(dev string, raw bool, backend string, ppe, fallback, sysfs bool) string {
	if raw {
		if ppe {
			return dev + " (raw WAN RX; download shaped by PPE CPU-port devlink rate)"
		}
		if fallback {
			return dev + " (raw, no shaper)"
		}
		return dev + " (raw, ingress shaping inactive)"
	}
	if sysfs {
		note := ""
		if ppe {
			note = ", hw_ppe.qos CPU-port download shaper; CPU-port queue stats unavailable"
		} else if backend == "nss" {
			note = ", unreliable under NSS offload"
		}
		return dev + " (sysfs" + note + ")"
	}
	if ppe {
		return dev + " (tc qdisc / hw_ppe.qos WAN TBF)"
	}
	if backend == "nss" {
		return dev + " (tc qdisc, hw stats)"
	}
	return dev + " (tc qdisc)"
}
func ifaceNames(wans []tcWAN) []string {
	out := make([]string, 0, len(wans))
	for _, w := range wans {
		out = append(out, w.Iface)
	}
	return out
}

// ValidateTCFragment is used by tests and packaging diagnostics to guarantee
// that the generated fragment keeps the keys expected by the LuCI page.
func ValidateTCFragment(f TCFragment) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	var got map[string]json.RawMessage
	if err = json.Unmarshal(b, &got); err != nil {
		return err
	}
	for _, k := range []string{"tc_diag", "backend", "ppe_hw", "iface", "shaper", "sqm", "wan", "shapers"} {
		if _, ok := got[k]; !ok {
			return fmt.Errorf("TC fragment misses %q", k)
		}
	}
	return nil
}
