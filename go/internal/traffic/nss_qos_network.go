package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	nssQoSWANWaitAttempts = 24
	nssQoSWANWaitInterval = 5 * time.Second
	// The timeout warning reports the shell's 24 * 5-second sleep budget.
	// Time spent in the ubus command itself is additional, as in check_wan().
	nssQoSWANWaitTimeout = nssQoSWANWaitAttempts * nssQoSWANWaitInterval
)

// RunNSSQoSCheckInstances replaces the old `uci show sqm | grep` warning with
// the shared Go UCI parser. Multiple enabled instances are still unsupported
// by the single shared nssifb/nft table, but this diagnostic never blocks SQM.
func RunNSSQoSCheckInstances(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-check-instances")
	}
	path := filepath.Join(env("UCI_CONFIG_DIR", "/etc/config"), "sqm")
	sections, err := loadUCIConfigSections(path)
	if err != nil {
		// The shipped shell uses `uci -q show sqm 2>/dev/null | grep -c ...`.
		// Any UCI read/parse failure therefore becomes an empty grep result and
		// is intentionally silent; this check is diagnostic-only and never
		// blocks SQM startup.
		return nil
	}
	if countEnabledSQMInstances(sections) > 1 {
		fmt.Fprintln(os.Stderr, "trafficchartd sqm-nss-check-instances: warning: more than one SQM queue is enabled; nss-trafficchart.qos supports a single instance")
	}
	return nil
}

func countEnabledSQMInstances(sections []UCIConfigSection) int {
	count := 0
	for _, section := range sections {
		// `uci show` emits one `.enabled='value'` line per effective list
		// element. The original `grep -c "\.enabled='1'"` therefore counts
		// every matching value, not just one enabled section. Match the literal
		// value exactly: grep does not trim whitespace inside the quoted value.
		for _, value := range section.Options["enabled"] {
			if value == "1" {
				count++
			}
		}
	}
	return count
}

type nssNetworkInterface struct {
	Logical  string            `json:"interface"`
	Protocol string            `json:"proto"`
	Device   string            `json:"device"`
	L3Device string            `json:"l3_device"`
	Up       json.RawMessage   `json:"up"`
	Routes   []nssNetworkRoute `json:"route"`
}

type nssNetworkRoute struct {
	Target string          `json:"target"`
	Mask   json.RawMessage `json:"mask"`
	Metric json.RawMessage `json:"metric"`
}

type nssDefaultRouteDevice struct {
	Family int
	Metric uint64
	Device string
}

type nssNetworkDump struct {
	Interfaces []nssNetworkInterface `json:"interface"`
}

type nssNetworkAddress struct {
	// jsonfilter prints scalar values as text; keep the raw JSON value so an
	// unexpected non-string address does not make the entire status unusable.
	Address json.RawMessage `json:"address"`
}

type nssNetworkStatus struct {
	Logical string `json:"-"`
	// The shell queries `up` only for a diagnostic branch after both address
	// queries. Its JSON type must not gate parsing of the address fields.
	Up          json.RawMessage     `json:"up"`
	IPv4Address []nssNetworkAddress `json:"ipv4-address"`
	IPv6Address []nssNetworkAddress `json:"ipv6-address"`
}

// RunNSSQoSWANWait preserves the SQM script's bounded WAN-readiness wait,
// using the native ubus client rather than ubus/jsonfilter/head subprocesses.
// A timeout remains non-fatal: NSS SQM is allowed to start before an address
// is present, exactly as the former plugin did.
func RunNSSQoSWANWait(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-wan-wait <iface> <iface-raw>")
	}
	iface, ifaceRaw := strings.TrimSpace(args[0]), strings.TrimSpace(args[1])
	if !nssQoSIfnameRE.MatchString(iface) || (ifaceRaw != "" && !nssQoSIfnameRE.MatchString(ifaceRaw)) {
		return fmt.Errorf("invalid WAN interface arguments")
	}

	logicalLabel := "active uplink (unresolved)"
	fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: check_wan: resolving active routed interface for SQM device %s\n", ifaceRaw)
	waitCtx := context.Background()
	var lastQueryErr error
	query := func(ctx context.Context) (nssNetworkStatus, error) {
		logicals, resolveErr := discoverNSSLogicalInterfaces(ctx, iface, ifaceRaw)
		if resolveErr != nil {
			lastQueryErr = fmt.Errorf("resolve active routed interface: %w", resolveErr)
			return nssNetworkStatus{}, lastQueryErr
		}
		if len(logicals) == 0 {
			lastQueryErr = fmt.Errorf("no unambiguous active logical interface is routed through SQM device %s", ifaceRaw)
			return nssNetworkStatus{}, lastQueryErr
		}
		logicalLabel = strings.Join(logicals, ",")
		var firstStatus nssNetworkStatus
		haveFirstStatus := false
		for _, logical := range logicals {
			queryCtx, queryCancel := context.WithTimeout(ctx, 5*time.Second)
			statusJSON, queryErr := callUbusJSON(queryCtx, ubusSocketPath(), "network.interface."+logical, "status")
			queryCancel()
			if queryErr != nil {
				lastQueryErr = fmt.Errorf("ubus status query failed for %s: %w", logical, queryErr)
				continue
			}
			status, parseErr := parseNSSNetworkStatus(statusJSON)
			if parseErr != nil {
				lastQueryErr = fmt.Errorf("decode status for %s: %w", logical, parseErr)
				continue
			}
			lastQueryErr = nil
			status.Logical = logical
			if !haveFirstStatus {
				firstStatus = status
				haveFirstStatus = true
			}
			if status.hasAddress() {
				lastQueryErr = nil
				return status, nil
			}
		}
		if haveFirstStatus {
			return firstStatus, nil
		}
		return nssNetworkStatus{}, lastQueryErr
	}
	status, ready := waitForNSSWANAddress(waitCtx, query, sleepNSSQoSWAN, func(attempt int, status nssNetworkStatus) {
		if lastQueryErr != nil {
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: check_wan: active uplink probe failed: %v\n", lastQueryErr)
		}
		if status.Logical != "" {
			logicalLabel = status.Logical
		}
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: %s\n", nssQoSWANWaitMessage(logicalLabel, attempt, status))
	})
	if ready {
		logical := status.Logical
		if logical == "" {
			logical = logicalLabel
		}
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: %s\n", nssQoSWANReadyMessage(logical, status))
		return nil
	}

	fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: %s\n", nssQoSWANTimeoutMessage(logicalLabel))
	return nil
}

// discoverNSSLogicalInterfaces resolves only logical interfaces that are
// attached to the SQM device AND own an active default route. This avoids
// choosing an unrelated modem/backup interface merely because it shares a
// VLAN parent with the primary PPPoE interface. If no route is installed yet,
// a single unambiguous device match is retained so startup can wait for it.
func discoverNSSLogicalInterfaces(ctx context.Context, iface, ifaceRaw string) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	dump, err := callUbusJSON(queryCtx, ubusSocketPath(), "network.interface", "dump")
	cancel()
	if err != nil {
		return nil, fmt.Errorf("ubus network.interface dump: %w", err)
	}
	var route4, route6 []byte
	if route4, err = readDefaultRouteSnapshot(4); err != nil {
		route4 = nil
	}
	if route6, err = readDefaultRouteSnapshot(6); err != nil {
		route6 = nil
	}
	return resolveNSSLogicalInterfaces(dump, iface, ifaceRaw, route4, route6)
}

// resolveNSSLogicalInterfaces ties the configured SQM device to the current
// egress path. Per-family active default routes are taken from both netifd's
// interface route records and the kernel main-table route snapshot. Logical
// interfaces are ranked by: (1) their own netifd default route, (2) an exact
// kernel-route match on l3_device, then (3) a match on device. If multiple
// un-routed logical interfaces share one L2/VLAN device, the result is
// deliberately ambiguous instead of silently selecting the first entry.
func resolveNSSLogicalInterfaces(raw []byte, iface, ifaceRaw string, route4, route6 []byte) ([]string, error) {
	var dump nssNetworkDump
	if err := json.Unmarshal(raw, &dump); err != nil {
		return nil, fmt.Errorf("decode network.interface dump: %w", err)
	}
	type candidate struct {
		item          nssNetworkInterface
		kernelRanks   map[int]int
		kernelMetrics map[int]uint64
		ubusRoutes    map[int]uint64
	}
	var candidates []candidate
	for _, item := range dump.Interfaces {
		if item.Logical == "" {
			continue
		}
		if item.Device != ifaceRaw && item.L3Device != ifaceRaw && item.Device != iface && item.L3Device != iface {
			continue
		}
		candidates = append(candidates, candidate{
			item: item, kernelRanks: make(map[int]int), kernelMetrics: make(map[int]uint64), ubusRoutes: make(map[int]uint64),
		})
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no logical interface matches SQM device %s (raw %s)", iface, ifaceRaw)
	}

	addKernelRoute := func(index, family, rank int, metric uint64) {
		if index < 0 || index >= len(candidates) || (family != 4 && family != 6) {
			return
		}
		if known, ok := candidates[index].kernelRanks[family]; !ok || rank > known || (rank == known && metric < candidates[index].kernelMetrics[family]) {
			candidates[index].kernelRanks[family] = rank
			candidates[index].kernelMetrics[family] = metric
		}
	}

	// netifd route records identify which logical interface actually owns a
	// default route, even when several logical interfaces share one device.
	for i, candidate := range candidates {
		if rawBoolIsFalse(candidate.item.Up) {
			continue
		}
		for _, route := range candidate.item.Routes {
			family, ok := nssDefaultRouteFamily(route.Target, route.Mask)
			if !ok {
				continue
			}
			metric := nssJSONUint(route.Metric)
			if known, ok := candidate.ubusRoutes[family]; !ok || metric < known {
				candidates[i].ubusRoutes[family] = metric
			}
		}
	}

	// The kernel route table is the authoritative tie-breaker for active
	// routing and covers devices created dynamically by PPPoE, Wi-Fi STA,
	// DHCP, static addressing, USB modems and cellular protocols.
	for family, snapshot := range map[int][]byte{4: route4, 6: route6} {
		for _, route := range parseNSSDefaultRouteDevices(snapshot, family) {
			for i, candidate := range candidates {
				if rawBoolIsFalse(candidate.item.Up) {
					continue
				}
				if candidate.item.L3Device != "" && candidate.item.L3Device == route.Device {
					addKernelRoute(i, family, 2, route.Metric)
				} else if candidate.item.Device != "" && candidate.item.Device == route.Device {
					addKernelRoute(i, family, 1, route.Metric)
				}
			}
		}
	}

	// For each family, a kernel route match proves the actual main-table
	// egress. When multiple logical interfaces share the same L2 device, a
	// netifd-owned default route disambiguates the logical owner before the
	// generic device match is considered. If no kernel route can be mapped
	// (for example policy-routing setups), use netifd's route metrics. IPv4
	// and IPv6 may legitimately use different uplinks, so combine both sets.
	selected := make(map[string]bool)
	for _, family := range []int{4, 6} {
		var kernelMatches []int
		var ubusBackedKernelMatches []int
		for i, candidate := range candidates {
			if candidate.kernelRanks[family] == 0 {
				continue
			}
			kernelMatches = append(kernelMatches, i)
			if _, ok := candidate.ubusRoutes[family]; ok {
				ubusBackedKernelMatches = append(ubusBackedKernelMatches, i)
			}
		}
		if len(kernelMatches) > 0 {
			pool := kernelMatches
			if len(ubusBackedKernelMatches) > 0 {
				pool = ubusBackedKernelMatches
				// If multiple logical interfaces advertise a default route on
				// the same shared device, route metric is the primary selector;
				// kernel l3_device/device specificity breaks only equal-metric ties.
				bestUBUSMetric := ^uint64(0)
				for _, i := range pool {
					if metric := candidates[i].ubusRoutes[family]; metric < bestUBUSMetric {
						bestUBUSMetric = metric
					}
				}
				filtered := pool[:0]
				for _, i := range pool {
					if candidates[i].ubusRoutes[family] == bestUBUSMetric {
						filtered = append(filtered, i)
					}
				}
				pool = filtered
			}
			bestRank := 0
			bestMetric := ^uint64(0)
			for _, i := range pool {
				candidate := candidates[i]
				rank := candidate.kernelRanks[family]
				metric := candidate.kernelMetrics[family]
				if rank > bestRank || (rank == bestRank && metric < bestMetric) {
					bestRank, bestMetric = rank, metric
				}
			}
			for _, i := range pool {
				candidate := candidates[i]
				if candidate.kernelRanks[family] == bestRank && candidate.kernelMetrics[family] == bestMetric {
					selected[candidate.item.Logical] = true
				}
			}
			continue
		}

		// A policy-routing configuration can have no matching main-table route.
		// In that case, netifd's own route list is the available source of truth.
		bestMetric := ^uint64(0)
		for _, candidate := range candidates {
			if metric, ok := candidate.ubusRoutes[family]; ok && metric < bestMetric {
				bestMetric = metric
			}
		}
		if bestMetric != ^uint64(0) {
			for _, candidate := range candidates {
				if metric, ok := candidate.ubusRoutes[family]; ok && metric == bestMetric {
					selected[candidate.item.Logical] = true
				}
			}
		}
	}
	if len(selected) == 0 {
		if len(candidates) == 1 {
			return []string{candidates[0].item.Logical}, nil
		}
		names := make([]string, 0, len(candidates))
		for _, candidate := range candidates {
			names = append(names, candidate.item.Logical)
		}
		return nil, fmt.Errorf("ambiguous logical interfaces for device %s (%s); waiting for an active default route", ifaceRaw, strings.Join(names, ","))
	}
	result := make([]string, 0, len(selected))
	for _, candidate := range candidates {
		if selected[candidate.item.Logical] {
			result = append(result, candidate.item.Logical)
		}
	}
	return result, nil
}

func parseNSSDefaultRouteDevices(raw []byte, family int) []nssDefaultRouteDevice {
	if len(raw) == 0 || (family != 4 && family != 6) {
		return nil
	}
	var routes []nssDefaultRouteDevice
	bestMetric := ^uint64(0)
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		metric := routeMetric(line)
		var devices []string
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" && nssQoSIfnameRE.MatchString(fields[i+1]) {
				devices = append(devices, fields[i+1])
			}
		}
		if len(devices) == 0 {
			continue
		}
		if metric < bestMetric {
			bestMetric = metric
			routes = routes[:0]
		}
		if metric == bestMetric {
			for _, device := range devices {
				routes = append(routes, nssDefaultRouteDevice{Family: family, Metric: metric, Device: device})
			}
		}
	}
	return routes
}

func nssDefaultRouteFamily(target string, mask json.RawMessage) (int, bool) {
	target = strings.TrimSpace(target)
	switch target {
	case "default", "0.0.0.0", "0.0.0.0/0":
		if len(mask) == 0 || nssJSONUint(mask) == 0 {
			return 4, true
		}
	case "::", "::/0":
		if len(mask) == 0 || nssJSONUint(mask) == 0 {
			return 6, true
		}
	}
	return 0, false
}

func nssJSONUint(raw json.RawMessage) uint64 {
	if len(raw) == 0 {
		return 0
	}
	var number uint64
	if json.Unmarshal(raw, &number) == nil {
		return number
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		number, _ = strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	}
	return number
}

func rawBoolIsFalse(raw json.RawMessage) bool {
	var value bool
	return len(raw) > 0 && json.Unmarshal(raw, &value) == nil && !value
}

// waitForNSSWANAddress mirrors check_wan(): a failed attempt is followed by
// the five-second sleep even after attempt 24. The final sleep is part of the
// shell's 24 * 5-second wait before its timeout warning.
func waitForNSSWANAddress(
	ctx context.Context,
	query func(context.Context) (nssNetworkStatus, error),
	sleep func(context.Context, time.Duration) error,
	onWait func(int, nssNetworkStatus),
) (nssNetworkStatus, bool) {
	for attempt := 1; attempt <= nssQoSWANWaitAttempts; attempt++ {
		if ctx.Err() != nil {
			return nssNetworkStatus{}, false
		}
		status, err := query(ctx)
		if err != nil {
			// The shell suppresses both ubus and jsonfilter diagnostics and
			// treats an unavailable/malformed status as empty values.
			status = nssNetworkStatus{}
		}
		if status.hasAddress() {
			return status, true
		}
		if onWait != nil {
			onWait(attempt, status)
		}
		if err := sleep(ctx, nssQoSWANWaitInterval); err != nil {
			return status, false
		}
	}
	return nssNetworkStatus{}, false
}

func sleepNSSQoSWAN(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func nssQoSWANCheckingMessage(logical, ifaceRaw string) string {
	return fmt.Sprintf("check_wan: checking ubus logical interface '%s' for device %s", logical, ifaceRaw)
}

func nssQoSWANReadyMessage(logical string, status nssNetworkStatus) string {
	ipv4 := firstNSSAddressText(status.IPv4Address)
	ipv6 := firstNSSAddressText(status.IPv6Address)
	if ipv4 == "" {
		ipv4 = "none"
	}
	if ipv6 == "" {
		ipv6 = "none"
	}
	return fmt.Sprintf("check_wan: %s ready (ipv4=%s ipv6=%s)", logical, ipv4, ipv6)
}

func nssQoSWANWaitMessage(logical string, attempt int, status nssNetworkStatus) string {
	if status.isUp() {
		return fmt.Sprintf("check_wan: %s is up but has no address yet (attempt %d/%d), sleeping 5 seconds...", logical, attempt, nssQoSWANWaitAttempts)
	}
	return fmt.Sprintf("check_wan: %s not ready yet (attempt %d/%d), sleeping 5 seconds...", logical, attempt, nssQoSWANWaitAttempts)
}

func nssQoSWANTimeoutMessage(logical string) string {
	return fmt.Sprintf("check_wan: timed out after %ds waiting for %s to get an address (neither IPv4 nor IPv6). Continuing anyway - SQM may start before the WAN is fully ready.", int(nssQoSWANWaitTimeout/time.Second), logical)
}

func resolveNSSPPPoEDevice(ctx context.Context, iface, ifaceRaw string) string {
	iface = strings.TrimSpace(iface)
	ifaceRaw = strings.TrimSpace(ifaceRaw)
	if direct := resolveNSSPPPoEDeviceValue(iface, ifaceRaw, nil); direct != "" {
		return direct
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	data, err := callUbusJSON(ctx, ubusSocketPath(), "network.interface", "dump")
	if err != nil {
		return ""
	}
	return resolveNSSPPPoEDeviceFromDump(data, iface, ifaceRaw)
}

func resolveNSSPPPoEDeviceValue(iface, ifaceRaw string, dump []byte) string {
	if strings.HasPrefix(strings.TrimSpace(iface), "pppoe-") {
		return strings.TrimSpace(iface)
	}
	return resolveNSSPPPoEDeviceFromDump(dump, iface, ifaceRaw)
}

func resolveNSSPPPoEDeviceFromDump(raw []byte, iface, ifaceRaw string) string {
	var dump nssNetworkDump
	if err := json.Unmarshal(raw, &dump); err != nil {
		return ""
	}
	// nft_setup() in the shipped SQM script performs two separate jsonfilter
	// queries: it searches the original (possibly VLAN-tagged) device first,
	// and only if that produces no result does it search the VLAN-stripped
	// device. Do not combine these predicates into one pass: an earlier
	// PPPoE interface on the stripped device must not shadow the exact raw
	// device match on a later interface (important for multi-WAN setups).
	find := func(device string) string {
		for _, item := range dump.Interfaces {
			if item.Protocol != "pppoe" || item.Device != device || strings.TrimSpace(item.L3Device) == "" {
				continue
			}
			if nssQoSIfnameRE.MatchString(item.L3Device) {
				return item.L3Device
			}
		}
		return ""
	}
	if shadow := find(ifaceRaw); shadow != "" {
		return shadow
	}
	if ifaceRaw != iface {
		return find(iface)
	}
	return ""
}

func parseNSSNetworkStatus(raw []byte) (nssNetworkStatus, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nssNetworkStatus{}, err
	}
	status := nssNetworkStatus{Up: fields["up"]}
	// jsonfilter evaluates the two paths independently. A wrongly typed
	// ipv4-address field must not prevent a valid ipv6-address query (or vice
	// versa), so decode each list independently and treat a non-array as an
	// empty result for that one query.
	status.IPv4Address = parseNSSNetworkAddresses(fields["ipv4-address"])
	status.IPv6Address = parseNSSNetworkAddresses(fields["ipv6-address"])
	return status, nil
}

func parseNSSNetworkAddresses(raw json.RawMessage) []nssNetworkAddress {
	if len(raw) == 0 {
		return nil
	}
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil
	}
	addresses := make([]nssNetworkAddress, len(values))
	for i, value := range values {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(value, &fields); err == nil && fields != nil {
			addresses[i].Address = fields["address"]
		}
	}
	return addresses
}

func (s nssNetworkStatus) isUp() bool {
	// check_wan() compares the command-substitution text exactly with "true".
	// jsonfilter stringifies scalar JSON values and command substitution strips
	// trailing LF bytes before the shell's string comparison.
	return strings.TrimRight(jsonFilterText(s.Up), "\n") == "true"
}

func firstNSSAddressText(addresses []nssNetworkAddress) string {
	if len(addresses) == 0 {
		return ""
	}
	return strings.TrimRight(jsonFilterText(addresses[0].Address), "\n")
}

func (s nssNetworkStatus) hasAddress() bool {
	// The shipped shell asks jsonfilter for [0].address in each family and
	// then tests the resulting string with `[ -n "$value" ]`. Do not scan
	// later array elements or trim whitespace: either would make Go declare
	// the WAN ready in cases where the original SQM script keeps waiting.
	return firstNSSAddressPresent(s.IPv4Address) || firstNSSAddressPresent(s.IPv6Address)
}

func firstNSSAddressPresent(addresses []nssNetworkAddress) bool {
	// jsonfilter emits scalar values as text. Decode strings (including their
	// embedded escapes), preserve other JSON values as compact JSON text, and
	// treat null/missing properties as no output. Shell command substitution
	// removes trailing LF bytes but retains every other whitespace byte.
	return firstNSSAddressText(addresses) != ""
}

func jsonFilterText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err == nil {
		return value
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return string(raw)
	}
	return compact.String()
}
