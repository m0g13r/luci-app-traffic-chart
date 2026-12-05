package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	Logical  string `json:"interface"`
	Protocol string `json:"proto"`
	Device   string `json:"device"`
	L3Device string `json:"l3_device"`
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

	logical := "wan"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	dump, err := callUbusJSON(ctx, ubusSocketPath(), "network.interface", "dump")
	cancel()
	if err == nil {
		if resolved := resolveNSSLogicalInterface(dump, iface, ifaceRaw); resolved != "" {
			logical = resolved
		}
	}
	fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: %s\n", nssQoSWANCheckingMessage(logical, ifaceRaw))

	waitCtx := context.Background()
	query := func(ctx context.Context) (nssNetworkStatus, error) {
		queryCtx, queryCancel := context.WithTimeout(ctx, 5*time.Second)
		defer queryCancel()
		statusJSON, queryErr := callUbusJSON(queryCtx, ubusSocketPath(), "network.interface."+logical, "status")
		if queryErr != nil {
			return nssNetworkStatus{}, queryErr
		}
		return parseNSSNetworkStatus(statusJSON)
	}
	status, ready := waitForNSSWANAddress(waitCtx, query, sleepNSSQoSWAN, func(attempt int, status nssNetworkStatus) {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: %s\n", nssQoSWANWaitMessage(logical, attempt, status))
	})
	if ready {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: %s\n", nssQoSWANReadyMessage(logical, status))
		return nil
	}

	fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-wan-wait: %s\n", nssQoSWANTimeoutMessage(logical))
	return nil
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

func resolveNSSLogicalInterface(raw []byte, iface, ifaceRaw string) string {
	var dump nssNetworkDump
	if err := json.Unmarshal(raw, &dump); err != nil {
		return ""
	}
	for _, item := range dump.Interfaces {
		if item.Logical == "" {
			continue
		}
		if item.Device == ifaceRaw || item.L3Device == ifaceRaw || item.Device == iface || item.L3Device == iface {
			return item.Logical
		}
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
