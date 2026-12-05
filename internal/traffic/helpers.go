package traffic

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RunHelper dispatches the remaining OpenWrt service-integration entry points.
// Data collection used by the aggregator is called directly in-process.
func RunHelper(name string, args []string) error {
	switch name {
	case "rdns":
		return runRDNS()
	case "capture":
		if len(args) != 0 {
			return fmt.Errorf("usage: trafficchartd capture")
		}
		return runCaptureSupervisor()
	case "domains-update":
		return RunDomainsUpdate(args)
	case "persist":
		return RunPersist(args)
	case "rpcd":
		return RunRPCD(args)
	case "service-startup":
		return RunServiceStartup(args)
	case "sqm-nss-rules":
		return RunNSSQoSRules(args)
	case "sqm-nss-native-apply":
		return RunNSSQoSNativeApply(args)
	case "sqm-nss-wan-wait":
		return RunNSSQoSWANWait(args)
	case "sqm-nss-calc-limit":
		return RunNSSQoSCalcLimit(args)
	case "sqm-nss-post-apply":
		return RunNSSQoSPostApply(args)
	case "sqm-nss-check-instances":
		return RunNSSQoSCheckInstances(args)
	case "sqm-nss-link":
		return RunNSSQoSLink(args)
	case "sqm-nss-qdisc":
		return RunNSSQoSQdisc(args)
	case "sqm-nss-module":
		return RunNSSQoSModule(args)
	case "sqm-nss-nft":
		return RunNSSQoSNFT(args)
	case "sqm-nss-start":
		return RunNSSQoSStart(args)
	case "sqm-nss-stop":
		return RunNSSQoSStop(args)
	default:
		return fmt.Errorf("unknown helper %q (supported: rdns, capture, domains-update, persist, rpcd, service-startup, sqm-nss-rules, sqm-nss-native-apply, sqm-nss-wan-wait, sqm-nss-calc-limit, sqm-nss-post-apply, sqm-nss-check-instances, sqm-nss-link, sqm-nss-qdisc, sqm-nss-module, sqm-nss-nft, sqm-nss-start, sqm-nss-stop)", name)
	}
}

var macRE = regexp.MustCompile(`(?i)^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

func normalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "-", ":")))
	if !macRE.MatchString(s) || s == "00:00:00:00:00:00" {
		return ""
	}
	first, _ := strconv.ParseUint(s[:2], 16, 8)
	if first&1 != 0 { // multicast/broadcast MAC is not a client identity
		return ""
	}
	return s
}

// canonicalIP is the strict general-purpose textual address parser used by
// helper inputs such as SNI and proxy metadata. DNS-map and ctnetlink paths use
// their own family-preserving normalization where the legacy scripts require it.
func canonicalIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexByte(raw, '%'); i >= 0 {
		raw = raw[:i]
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is6() {
		return expandIPv6(ip)
	}
	return ip.String()
}

// canonicalHostIP mirrors v6full() in trafficchart-hosts, including its
// deliberately permissive handling of address text. Unlike canonicalIP, it
// preserves IPv4-mapped IPv6 and converts an inet_ntop-style dotted IPv4 tail
// into two hextets. Keep this helper rule separate from canonicalIP(), which
// validates addresses and unmaps mapped IPv4 for its generic helper-input keys.
func canonicalHostIP(raw string) string {
	return legacyV6Full(raw, true)
}

// legacyV6Full implements the string-level AWK v6full() algorithm rather than
// netip.ParseAddr. The shell helper intentionally forwards malformed text and
// only expands colon-containing strings when its simple split rules permit it.
func legacyV6Full(raw string, expandDottedTail bool) string {
	a := raw
	if !strings.Contains(a, ":") {
		return a
	}
	if expandDottedTail && strings.Contains(a, ".") {
		if !legacyDottedIPv6Tail.MatchString(a) {
			return strings.ToLower(a)
		}
		tail := a[strings.LastIndexByte(a, ':')+1:]
		octets := strings.Split(tail, ".")
		var values [4]uint64
		for i, part := range octets {
			value, err := strconv.ParseUint(part, 10, 16)
			if err != nil || value > 255 {
				return strings.ToLower(a)
			}
			values[i] = value
		}
		converted := fmt.Sprintf("%x:%x", values[0]*256+values[1], values[2]*256+values[3])
		a = a[:strings.LastIndexByte(a, ':')+1] + converted
	}
	a = strings.ToLower(a)
	if strings.Contains(a, ":::") {
		return a
	}
	if strings.Count(a, "::") > 1 {
		return a
	}
	var left, right []string
	missing := 0
	if strings.Contains(a, "::") {
		parts := strings.SplitN(a, "::", 2)
		if parts[0] != "" {
			left = strings.Split(parts[0], ":")
		}
		if parts[1] != "" {
			right = strings.Split(parts[1], ":")
		}
		missing = 8 - len(left) - len(right)
		if missing < 0 {
			return a
		}
	} else {
		left = strings.Split(a, ":")
	}
	groups := make([]string, 0, len(left)+missing+len(right))
	pad := func(group string) string {
		if len(group) < 4 {
			return strings.Repeat("0", 4-len(group)) + group
		}
		return group
	}
	for _, group := range left {
		groups = append(groups, pad(group))
	}
	for i := 0; i < missing; i++ {
		groups = append(groups, "0000")
	}
	for _, group := range right {
		groups = append(groups, pad(group))
	}
	return strings.Join(groups, ":")
}

var legacyDottedIPv6Tail = regexp.MustCompile(`:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$`)

func expandIPv6(ip netip.Addr) string {
	if !ip.Is6() {
		return ip.String()
	}
	if s, ok := addrExpandedCache.load(ip); ok {
		return s
	}
	s := expandIPv6Uncached(ip)
	addrExpandedCache.store(ip, s)
	return s
}

// ------------------------------- hosts -----------------------------------

type hostInventory struct {
	ipMAC   map[string]string
	macName map[string]string
	router  map[string]bool
}

func newHostInventory() *hostInventory {
	return &hostInventory{ipMAC: map[string]string{}, macName: map[string]string{}, router: map[string]bool{}}
}

func collectHostInventory() (*hostInventory, error) {
	inv := newHostInventory()
	// DHCP_NOW="${DHCP_NOW:-$(date +%s)}": the helper accepts an injected
	// clock for deterministic tests and applies AWK's `now + 0` coercion.
	now := time.Now().Unix()
	if raw := os.Getenv("DHCP_NOW"); raw != "" {
		now = int64(awkNumeric(raw))
	}
	dhcpSections, dhcpConfigErr := loadDHCPConfigSections()
	// A DHCP_LEASE_FILE that is set (even to the empty string) overrides the
	// uci/default lookup; an empty value then means "no lease file".
	leasePath, leasePathSet := os.LookupEnv("DHCP_LEASE_FILE")
	if !leasePathSet {
		leasePath = firstDNSMasqLeaseFile(dhcpSections)
		if leasePath == "" {
			leasePath = "/tmp/dhcp.leases"
		}
	}
	if leasePath != "" {
		if b, err := os.ReadFile(leasePath); err == nil {
			parseLeaseRows(string(b), now, inv)
		}
	}
	// odhcpd does not expose its active leases in dnsmasq's flat lease file.
	// Read its stable ubus snapshots as an additional optional source, keeping
	// the dnsmasq and neighbour precedence used by the legacy helper.
	if out, err := callUbusJSON(context.Background(), ubusSocketPath(), "dhcp", "ipv4leases"); err == nil {
		if parseErr := parseODHCPDIPv4Leases(out, inv); parseErr != nil {
			log.Printf("trafficchartd hosts: ignoring malformed odhcpd IPv4 snapshot: %v", parseErr)
		}
	}

	pingUnresolvedV6()

	neighPath := os.Getenv("NEIGH_FILE")
	neigh, err := readNeighbourSnapshot(neighPath)
	if err != nil {
		return nil, fmt.Errorf("read neighbour table: %w", err)
	}
	neighbourMAC := parseNeighbourRows(string(neigh), inv)
	if out, err := callUbusJSON(context.Background(), ubusSocketPath(), "dhcp", "ipv6leases"); err == nil {
		if parseErr := parseODHCPDIPv6Names(out, neighbourMAC, inv); parseErr != nil {
			log.Printf("trafficchartd hosts: ignoring malformed odhcpd IPv6 snapshot: %v", parseErr)
		}
	}

	addrPath := os.Getenv("ADDR_FILE")
	addrs, err := readInterfaceAddressSnapshot(addrPath)
	if err != nil {
		return nil, fmt.Errorf("read interface addresses: %w", err)
	}
	parseRouterAddresses(string(addrs), inv)

	if dhcpConfigErr == nil {
		applyDHCPConfigSections(dhcpSections, inv)
	} else if !os.IsNotExist(dhcpConfigErr) {
		log.Printf("trafficchartd hosts: cannot read DHCP UCI config: %v", dhcpConfigErr)
	}
	return inv, nil
}

func hostInventorySnapshot(inv *hostInventory) []byte {
	rows := make([]string, 0, len(inv.ipMAC)+len(inv.macName)+len(inv.router))
	for ip, mac := range inv.ipMAC {
		rows = append(rows, "I\t"+ip+"\t"+mac)
	}
	for mac, name := range inv.macName {
		rows = append(rows, "N\t"+mac+"\t"+name)
	}
	for ip := range inv.router {
		rows = append(rows, "R\t"+ip)
	}
	sort.Strings(rows)
	if len(rows) == 0 {
		return nil
	}
	return []byte(strings.Join(rows, "\n") + "\n")
}

var (
	awkBlankRun    = regexp.MustCompile(`[ \t]+`)
	awkDigitsOnly  = regexp.MustCompile(`^[0-9]+$`)
	awkColonMAC    = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	awkMACOKDigits = "0123456789abcdef"
)

// helperMAC mirrors the helper's MAC acceptance for neighbour rows: the
// lowercased text must be six colon-separated octets, not all zero, with an
// even first octet (a unicast host address). Unlike normalizeMAC it does not
// rewrite '-' separators.
func helperMAC(raw string) string {
	mac := strings.ToLower(raw)
	if !awkColonMAC.MatchString(mac) || mac == "00:00:00:00:00:00" {
		return ""
	}
	if strings.IndexByte(awkMACOKDigits, mac[1])%2 != 0 {
		return ""
	}
	return mac
}

// parseLeaseRows mirrors read_lease_file() in trafficchart-hosts. Lines are
// split with AWK's split(line, f, /[ \t]+/): leading or trailing blanks yield
// empty fields, so a line that starts with whitespace has no numeric expiry
// and is skipped. A row needs at least four fields, a decimal expiry that is
// 0 or in the future, a MAC key and an address that are neither empty nor
// "*". The address row ("I") additionally needs a six-octet MAC; the host
// name row ("N") is emitted independently of whether the address parses.
func parseLeaseRows(raw string, now int64, inv *hostInventory) {
	for _, line := range strings.Split(raw, "\n") {
		f := awkBlankRun.Split(line, -1)
		if len(f) < 4 || !awkDigitsOnly.MatchString(f[0]) {
			continue
		}
		expiry, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			expiry = 0
		}
		if expiry != 0 && expiry <= float64(now) {
			continue
		}
		mac := strings.ToLower(f[1])
		if mac == "" || mac == "*" || f[2] == "" || f[2] == "*" {
			continue
		}
		if awkColonMAC.MatchString(mac) {
			if ip := canonicalHostIP(f[2]); ip != "" {
				inv.ipMAC[ip] = mac
			}
			if f[3] != "" && f[3] != "*" {
				if name := sanitizeDeviceName(f[3]); name != "" {
					inv.macName[mac] = name
				}
			}
		}
	}
}

func parseNeighbourRows(raw string, inv *hostInventory) map[string]string {
	// Keep a separate neighbour snapshot for odhcpd IPv6-hostname joins. The
	// latter must use a real kernel IP->MAC observation, not a DHCP/static
	// address claim that happens to share the same IPv6 address.
	neighbourMAC := make(map[string]string)
	s := bufio.NewScanner(strings.NewReader(raw))
	s.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for s.Scan() {
		f := awkFields(s.Text())
		// `for (i = 2; i < NF; i++) if ($i == "lladdr") mac = tolower($(i+1))`:
		// the last "lladdr" token wins and a row such as "<ip> lladdr <mac>"
		// (three fields) is valid.
		mac := ""
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "lladdr" {
				mac = f[i+1]
			}
		}
		if len(f) == 0 {
			continue
		}
		mac = helperMAC(mac)
		if mac == "" {
			continue
		}
		if ip := canonicalHostIP(f[0]); ip != "" {
			inv.ipMAC[ip] = mac
			neighbourMAC[ip] = mac
		}
	}
	return neighbourMAC
}

// normalizeODHCPDMAC accepts the compact 12-hex-digit representation returned
// by odhcpd's ipv4leases ubus method as well as its colon-separated variant.
// It then applies the same unicast/zero-address identity rules as other host
// sources.
func normalizeODHCPDMAC(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) == 12 && !strings.Contains(s, ":") {
		for _, r := range s {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				return ""
			}
		}
		s = s[0:2] + ":" + s[2:4] + ":" + s[4:6] + ":" + s[6:8] + ":" + s[8:10] + ":" + s[10:12]
	}
	return normalizeMAC(s)
}

// odhcpd wraps per-interface lease arrays below the top-level "device" key.
// Leases deliberately remain RawMessage arrays: jshn's json_is_a loop stops
// at the first non-object element and keeps rows processed before it. A Go
// []struct decode instead returns a type error for the whole snapshot.
type odhcpdIPv4Response struct {
	Device json.RawMessage `json:"device"`
}

type odhcpdIPv6Response struct {
	Device json.RawMessage `json:"device"`
}

func odhcpdObjectArray(raw json.RawMessage) []json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil
	}
	var values []json.RawMessage
	if err := json.Unmarshal(trimmed, &values); err != nil {
		return nil
	}
	return values
}

func odhcpdObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &object); err != nil || object == nil {
		return nil, false
	}
	return object, true
}

func odhcpdStringField(object map[string]json.RawMessage, key string) string {
	var value string
	if err := json.Unmarshal(object[key], &value); err != nil {
		return ""
	}
	return value
}

func odhcpdDeviceObject(raw json.RawMessage) map[string]json.RawMessage {
	devices, ok := odhcpdObject(raw)
	if !ok {
		return nil
	}
	return devices
}

// odhcpdInterfaceOrder returns the keys of the top-level "device" object in
// document order. The helper walks them with jshn's json_get_keys, so when the
// same address or MAC shows up on several interfaces the last interface in
// odhcpd's output wins. A Go map decode would lose that order. Interfaces
// missing from the document order (not possible for a valid decode) are
// appended in sorted order so the walk is always complete and deterministic.
func odhcpdInterfaceOrder[T any](raw []byte, devices map[string]T) []string {
	var ordered []string
	seen := make(map[string]bool, len(devices))
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err == nil && tok == json.Delim('{') {
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				break
			}
			key, _ := keyTok.(string)
			if key == "device" {
				if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
					break
				}
				for dec.More() {
					nameTok, err := dec.Token()
					if err != nil {
						break
					}
					if name, ok := nameTok.(string); ok && !seen[name] {
						if _, exists := devices[name]; exists {
							seen[name] = true
							ordered = append(ordered, name)
						}
					}
					var skip json.RawMessage
					if err := dec.Decode(&skip); err != nil {
						break
					}
				}
				break
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				break
			}
		}
	}
	var rest []string
	for name := range devices {
		if !seen[name] {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	return append(ordered, rest...)
}

func parseODHCPDIPv4Leases(raw []byte, inv *hostInventory) error {
	var response odhcpdIPv4Response
	if err := json.Unmarshal(raw, &response); err != nil {
		return fmt.Errorf("decode odhcpd IPv4 leases: %w", err)
	}
	devices := odhcpdDeviceObject(response.Device)
	for _, ifaceName := range odhcpdInterfaceOrder(raw, devices) {
		iface, ok := odhcpdObject(devices[ifaceName])
		if !ok {
			// trafficchart-hosts uses `json_select iface || continue` for
			// each device entry; a non-object interface does not poison later ones.
			continue
		}
		for _, rawLease := range odhcpdObjectArray(iface["leases"]) {
			lease, ok := odhcpdObject(rawLease)
			if !ok {
				// trafficchart-hosts uses `while json_is_a idx object`;
				// the first non-object terminates this interface's lease walk.
				break
			}
			mac := normalizeODHCPDMAC(odhcpdStringField(lease, "mac"))
			ip := canonicalHostIP(odhcpdStringField(lease, "address"))
			parsed, err := netip.ParseAddr(ip)
			if mac == "" || err != nil || !parsed.Is4() {
				continue
			}
			inv.ipMAC[ip] = mac
			hostname := odhcpdStringField(lease, "hostname")
			if hostname != "" && hostname != "*" {
				if name := sanitizeDeviceName(hostname); name != "" {
					inv.macName[mac] = name
				}
			}
		}
	}
	return nil
}

func parseODHCPDIPv6Names(raw []byte, neighbourMAC map[string]string, inv *hostInventory) error {
	var response odhcpdIPv6Response
	if err := json.Unmarshal(raw, &response); err != nil {
		return fmt.Errorf("decode odhcpd IPv6 leases: %w", err)
	}
	devices := odhcpdDeviceObject(response.Device)
	for _, ifaceName := range odhcpdInterfaceOrder(raw, devices) {
		iface, ok := odhcpdObject(devices[ifaceName])
		if !ok {
			continue
		}
		for _, rawLease := range odhcpdObjectArray(iface["leases"]) {
			lease, ok := odhcpdObject(rawLease)
			if !ok {
				// Match json_is_a on the one-based lease index: stop at the
				// first scalar/null/array rather than rejecting the snapshot.
				break
			}
			name := sanitizeDeviceName(odhcpdStringField(lease, "hostname"))
			if name == "" {
				continue
			}
			for _, rawAddress := range odhcpdObjectArray(lease["ipv6-addr"]) {
				address, ok := odhcpdObject(rawAddress)
				if !ok {
					// The inner jshn loop also terminates at its first
					// non-object address entry.
					break
				}
				ip := canonicalHostIP(odhcpdStringField(address, "address"))
				parsed, err := netip.ParseAddr(ip)
				if err != nil || !parsed.Is6() {
					continue
				}
				if mac := neighbourMAC[ip]; mac != "" {
					inv.macName[mac] = name
				}
			}
		}
	}
	return nil
}

func parseRouterAddresses(raw string, inv *hostInventory) {
	s := bufio.NewScanner(strings.NewReader(raw))
	for s.Scan() {
		f := awkFields(s.Text())
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "inet" || f[i] == "inet6" {
				addr := strings.SplitN(f[i+1], "/", 2)[0]
				if ip := canonicalHostIP(addr); ip != "" {
					inv.router[ip] = true
				}
			}
		}
	}
}

// sanitizeDeviceName mirrors the legacy aggregator's display-label cleanup:
// gsub(/[^A-Za-z0-9._ -]/, "_", name). Keep case, spaces, dots, underscores,
// and hyphens; replace every other character without applying DNS-label rules.
// DNS hostnames continue to use cleanHostName, which intentionally has stricter
// validation semantics for resolver and domain-map keys.
func sanitizeDeviceName(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	// BusyBox awk's gsub character class operates on the original byte string
	// in OpenWrt's C locale. Replace each disallowed byte, not each Unicode
	// code point: e.g. the two UTF-8 bytes in "ü" become two underscores.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ' ' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func cleanHostName(s string) string {
	s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
	if len(s) == 0 || len(s) > 253 || strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	return s
}

type uciSection struct {
	kind        string
	name        string // normalized lookup key for config domain aliases
	displayName string // sanitized, case-preserving device label
	macs        []string
	ips         []string
	domains     []string
}

// parseDHCPConfig reads /etc/config/dhcp directly, avoiding read-only `uci
// show dhcp` subprocesses in the host and resolver paths. It preserves section
// and list order while using the same UCI tokenizer as the trafficchart config.
func parseDHCPConfig(raw string, inv *hostInventory) {
	parsed := parseUCIConfigSections(raw)
	applyDHCPConfigSections(parsed, inv)
}

func applyDHCPConfigSections(parsed []UCIConfigSection, inv *hostInventory) {
	sections := make([]*uciSection, 0, len(parsed))
	anonymousIndex := make(map[string]int)
	displayMACs := make(map[string][]string)
	displayNames := make(map[string]string)
	displayOrder := newBusyBoxAWKArray()
	for _, item := range parsed {
		sec := &uciSection{kind: item.Type}
		if values := item.Options["name"]; len(values) != 0 {
			// `uci show` emits one assignment per option; the AWK source keeps
			// the last `name=` value seen for a section, rather than joining list
			// entries into a synthetic name.
			value := values[len(values)-1]
			sec.name = strings.ToLower(strings.TrimSuffix(value, "."))
			sec.displayName = sanitizeDeviceName(value)
		}
		var staticDisplayMACs []string
		for _, value := range item.Options["mac"] {
			// The display-name AWK pass only checks the six-octet spelling; it
			// does not apply mac_ok()'s unicast/zero-address identity filter.
			// Keep that syntactic set separate from sec.macs, which is used for
			// actual device/IP ownership and therefore requires normalizeMAC().
			appendDHCPValues(&staticDisplayMACs, value, normalizeStaticDisplayMAC)
			// Ownership uses the same syntax-only test: the helper counts every
			// well-formed MAC of a host section (so a list holding one multicast
			// MAC is still "several MACs") and leaves the unicast/zero filter
			// (mac_ok) to the aggregator, which refreshHosts() reproduces.
			appendDHCPValues(&sec.macs, value, normalizeStaticDisplayMAC)
		}
		for _, value := range item.Options["ip"] {
			// ipval[] is split on blanks and tabs only; a comma stays part of
			// the token and the resulting text can never match a flow address.
			for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' }) {
				if ip := canonicalHostIP(token); ip != "" {
					sec.ips = appendUniqueString(sec.ips, ip)
				}
			}
		}
		if item.Type == "dnsmasq" {
			for _, value := range item.Options["domain"] {
				if value != "" {
					sec.domains = appendUniqueString(sec.domains, strings.ToLower(strings.TrimSuffix(value, ".")))
				}
			}
		}

		sectionKey := item.Name
		if sectionKey == "" {
			index := anonymousIndex[item.Type]
			sectionKey = fmt.Sprintf("@%s[%d]", item.Type, index)
			anonymousIndex[item.Type] = index + 1
		}
		// The first UCI/AWK pass builds nmac[section] only when at least one
		// syntactically valid MAC is present. Its `for (s in nmac)` walk decides
		// which repeated static label is read last by trafficchart-agg.
		if len(staticDisplayMACs) != 0 {
			displayOrder.Insert(sectionKey)
			displayMACs[sectionKey] = staticDisplayMACs
			displayNames[sectionKey] = sec.displayName
		}
		sections = append(sections, sec)
	}

	// `trafficchart-hosts` emits static N rows by iterating its BusyBox awk
	// nmac array. The aggregator consumes those rows in order, so the final
	// row for a MAC wins. Do not replace this observable order with Go map or
	// lexical ordering.
	for _, sectionKey := range displayOrder.Keys() {
		name := displayNames[sectionKey]
		if name == "" {
			continue
		}
		for _, mac := range displayMACs[sectionKey] {
			inv.macName[mac] = name
		}
	}
	applyDHCPSections(sections, inv)
}

// normalizeStaticDisplayMAC mirrors the first trafficchart-hosts AWK pass:
// require the exact colon-separated six-octet syntax and lowercase it, but
// retain zero and multicast addresses because that pass does not call mac_ok().
func normalizeStaticDisplayMAC(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !macRE.MatchString(s) {
		return ""
	}
	return s
}

func appendDHCPValues(dst *[]string, raw string, normalize func(string) string) {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
	for _, field := range fields {
		if value := normalize(field); value != "" {
			*dst = appendUniqueString(*dst, value)
		}
	}
}

func applyDHCPSections(sections []*uciSection, inv *hostInventory) {

	nameMACs := map[string]map[string]bool{}
	ambiguousStaticIP := map[string]bool{}
	staticIP := map[string]string{}
	var localDomains []string
	for _, sec := range sections {
		switch sec.kind {
		case "host":
			if sec.name != "" {
				for _, mac := range sec.macs {
					if nameMACs[sec.name] == nil {
						nameMACs[sec.name] = map[string]bool{}
					}
					nameMACs[sec.name][mac] = true
				}
			}
			// A static host section with multiple MACs does not identify which MAC
			// owns a shared address. Suppress that mapping instead of guessing.
			if len(sec.macs) == 1 {
				for _, ip := range sec.ips {
					if old, ok := staticIP[ip]; ok && old != sec.macs[0] {
						delete(staticIP, ip)
						ambiguousStaticIP[ip] = true
					} else if !ambiguousStaticIP[ip] {
						staticIP[ip] = sec.macs[0]
					}
				}
			}
		case "dnsmasq":
			localDomains = append(localDomains, sec.domains...)
		}
	}
	// The helper prints the static host rows after the neighbour and lease
	// rows and the aggregator keeps the last row per address, so a
	// single-owner static reservation overrides live observations.
	for ip, mac := range staticIP {
		if !ambiguousStaticIP[ip] {
			inv.ipMAC[ip] = mac
		}
	}
	ambiguousName := map[string]bool{}
	nameMAC := map[string]string{}
	for name, mset := range nameMACs {
		if len(mset) == 1 {
			for mac := range mset {
				nameMAC[name] = mac
			}
		} else {
			ambiguousName[name] = true
		}
	}
	// config domain aliases can map a configured local FQDN to the unique
	// matching static host. Multiple domains/hosts for one address are treated
	// as ambiguous and intentionally omitted.
	domainMAC := map[string]string{}
	domainAmbiguous := map[string]bool{}
	for _, sec := range sections {
		if sec.kind != "domain" || len(sec.ips) == 0 || sec.name == "" {
			continue
		}
		candidate := ""
		if mac := nameMAC[sec.name]; mac != "" && !ambiguousName[sec.name] {
			candidate = mac
		}
		if candidate == "" {
			for _, suffix := range localDomains {
				tail := "." + suffix
				if strings.HasSuffix(sec.name, tail) {
					short := strings.TrimSuffix(sec.name, tail)
					if mac := nameMAC[short]; mac != "" && !ambiguousName[short] {
						if candidate == "" {
							candidate = mac
						} else if candidate != mac {
							candidate = "!ambiguous"
						}
					}
				}
			}
		}
		if candidate == "" && strings.HasSuffix(sec.name, ".lan") {
			short := strings.TrimSuffix(sec.name, ".lan")
			if mac := nameMAC[short]; mac != "" && !ambiguousName[short] {
				candidate = mac
			}
		}
		if candidate == "" || candidate == "!ambiguous" {
			continue
		}
		for _, ip := range sec.ips {
			// A static host address (unique owner or conflicting owners) is
			// never taken over by a domain alias; live neighbour/lease rows
			// do not block an alias, which is printed after them.
			if _, static := staticIP[ip]; static || ambiguousStaticIP[ip] {
				continue
			}
			if old, exists := domainMAC[ip]; exists && old != candidate {
				delete(domainMAC, ip)
				domainAmbiguous[ip] = true
			} else if !domainAmbiguous[ip] {
				domainMAC[ip] = candidate
			}
		}
	}
	for ip, mac := range domainMAC {
		if !domainAmbiguous[ip] {
			inv.ipMAC[ip] = mac
		}
	}
}

func appendUniqueString(a []string, s string) []string {
	for _, v := range a {
		if v == s {
			return a
		}
	}
	return append(a, s)
}

// ------------------------------- Wi-Fi -----------------------------------

type WiFiCounter struct {
	MAC       string
	RXBytes   uint64
	TXBytes   uint64
	RXPackets uint64
	TXPackets uint64
}

var stationMACRE = regexp.MustCompile(`(?i)^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// hasShellVisibleDirectoryEntry mirrors the original `[ -n "$(ls DIR)" ]`
// preflight: ls omits dot-prefixed entries by default. Sysfs normally has no
// hidden PHY names, but retaining this detail keeps synthetic and unusual
// mount layouts from turning an empty wireless directory into a hard error.
func hasShellVisibleDirectoryEntry(entries []os.DirEntry) bool {
	for _, entry := range entries {
		name := entry.Name()
		if name != "" && name[0] != '.' {
			return true
		}
	}
	return false
}

func readWiFiCounters() ([]WiFiCounter, error) {
	// trafficchart-wifi checks `command -v iw` before even checking for wireless
	// hardware. A missing command is a successful empty sample, not a native
	// nl80211 probe.
	iwPath := wifiCommandPath(rdnsResolverSearchPath(), "iw")
	if iwPath == "" {
		return nil, nil
	}
	// A wired-only router has no nl80211 PHY and produces a valid empty sample.
	if entries, err := os.ReadDir(env("IEEE80211_DIR", "/sys/class/ieee80211")); err != nil || !hasShellVisibleDirectoryEntry(entries) {
		return nil, nil
	}
	candidateNames, err := readIWDevInterfaces(iwPath)
	if err != nil {
		return nil, err
	}
	if len(candidateNames) == 0 {
		return nil, nil
	}
	snapshot, err := readNL80211WiFiSnapshot(candidateNames)
	if err != nil {
		return nil, fmt.Errorf("nl80211 Wi-Fi snapshot: %w", err)
	}
	if snapshot.APInterfaces == 0 {
		return nil, nil
	}
	if snapshot.Success == 0 {
		return nil, errors.New("all AP/mesh station dumps failed")
	}
	if snapshot.TotalStations > 0 && snapshot.TotalCounted == 0 {
		return nil, errors.New("station byte counters are unavailable (driver peer_stats support may be missing)")
	}
	if snapshot.Failed > 0 && len(snapshot.Rows) == 0 {
		return nil, errors.New("some station dumps failed and no complete rows were collected")
	}
	return snapshot.Rows, nil
}

// ---------------------------- IPv6 prefixes -----------------------------

func ipv6LANPrefixPattern() (string, error) {
	wan, err := discoverWANInterfaces()
	if err != nil {
		return "", err
	}
	routes, err := readIPv6GlobalRouteSnapshot()
	if err != nil {
		return "", fmt.Errorf("read IPv6 global routes: %w", err)
	}
	var patterns []string
	s := bufio.NewScanner(strings.NewReader(string(routes)))
	for s.Scan() {
		line := s.Text()
		f := awkFields(line)
		// `!/^default/ && $1 ~ /^[23]/`: the first test is on the whole line,
		// the second on the text of the first field.
		if len(f) == 0 || strings.HasPrefix(line, "default") || (f[0][0] != '2' && f[0][0] != '3') {
			continue
		}
		pattern, ok := awkRoutePrefixPattern(f[0])
		if !ok {
			continue
		}
		dev := ""
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "dev" {
				dev = f[i+1]
				break
			}
		}
		// Prefixes without a device, or on a WAN device, are skipped.
		if dev == "" || wan[dev] {
			continue
		}
		// One pattern per matching route; nothing removes repeats.
		patterns = append(patterns, pattern)
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return strings.Join(patterns, "|"), nil
}

func discoverWANInterfaces() (map[string]bool, error) {
	wan := map[string]bool{}
	for _, family := range []struct {
		version int
		name    string
	}{{4, "IPv4"}, {6, "IPv6"}} {
		out, err := readDefaultRouteSnapshot(family.version)
		if err != nil {
			return nil, fmt.Errorf("read %s default routes: %w", family.name, err)
		}
		s := bufio.NewScanner(strings.NewReader(string(out)))
		for s.Scan() {
			addRouteDev(s.Text(), wan)
		}
	}
	// Explicitly configured overrides may be physical devices or logical UCI
	// interface names. Resolve logical names from the committed network config.
	// WAN overrides are part of the committed trafficchart UCI file. Read them
	// with the same parser as the daemon instead of spawning `uci get` from the
	// periodic host/prefix helper path.
	// The original trafficchart-v6prefixes helper resolves logical WAN names
	// through `ubus call network.interface.<name> status` and excludes both
	// runtime `device` and `l3_device`. UCI alone is insufficient for devices
	// created by netifd (notably PPPoE, tunnels and dynamic L3 replacements).
	// Keep ubus lookups best-effort, as the shell helper does, and share one
	// bounded deadline across the small set of logical interfaces.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if configured := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))["wan_dev"]; configured != "" {
		for _, v := range shellFields(configured) {
			// add_wan_iface validates the token, but the shell still performs
			// the quoted ubus lookup for every token returned by UCI. Keep those
			// two operations separate: an unusual logical name may resolve to
			// valid runtime device names even when the name itself is not a
			// kernel-interface token.
			if validWANDeviceName(v) {
				wan[v] = true
			}
			// The shell helper adds the explicit wan_dev token itself and
			// resolves its physical/L3 devices only from ubus runtime status.
			// Do not infer devices from static /etc/config/network: stale or
			// inactive UCI values would hide LAN GUA routes from the matcher.
			addRuntimeNetworkDevices(ctx, v, wan)
		}
	}
	for _, name := range []string{"wan", "wan6"} {
		// Automatic logical WANs are resolved by ubus only, exactly like
		// trafficchart-v6prefixes. Static device/proto UCI is not authoritative
		// when netifd has no active runtime interface.
		addRuntimeNetworkDevices(ctx, name, wan)
	}
	return wan, nil
}

// addRuntimeNetworkDevices mirrors the runtime ubus lookups in
// trafficchart-v6prefixes. A logical interface can have a physical `device`
// and a different `l3_device`; both must be excluded from LAN GUA prefixes.
// Lookup and JSON failures are intentionally non-fatal, matching the shell
// helper's best-effort command substitutions.
func addRuntimeNetworkDevices(ctx context.Context, logical string, set map[string]bool) {
	// The shell passes every non-empty UCI token as one quoted ubus object
	// path. Do not trim Unicode whitespace or apply the kernel-interface
	// length/character checks before the lookup; add_wan_iface applies its
	// own allowlist only when inserting returned device names into WAN_IFACES.
	if logical == "" || set == nil {
		return
	}
	raw, err := callUbusJSON(ctx, ubusSocketPath(), "network.interface."+logical, "status")
	if err != nil {
		return
	}
	addRuntimeNetworkDevicesFromStatus(raw, set)
}

func addRuntimeNetworkDevicesFromStatus(raw []byte, set map[string]bool) {
	if set == nil {
		return
	}
	var status struct {
		Device   string `json:"device"`
		L3Device string `json:"l3_device"`
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return
	}
	for _, candidate := range []string{status.L3Device, status.Device} {
		// The shell helper feeds both jsonfilter results through an unquoted
		// command substitution and `for d in $(...)`. Match its default-IFS
		// splitting (space, tab and newline only) before validating each token.
		for _, device := range shellFields(candidate) {
			if validWANDeviceName(device) {
				set[device] = true
			}
		}
	}
}

func addRouteDev(line string, set map[string]bool) {
	f := awkFields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" && validWANDeviceName(f[i+1]) {
			set[f[i+1]] = true
		}
	}
}

// validWANDeviceName mirrors trafficchart-v6prefixes' add_wan_iface case
// pattern exactly. Unlike validIfaceName, the shell helper does not impose a
// kernel IFNAMSIZ/length limit on tokens collected from UCI, ubus, or routes.
func validWANDeviceName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@-", r)) {
			return false
		}
	}
	return true
}

func validIfaceName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@-", r)) {
			return false
		}
	}
	return true
}

// parseLegacyIPv6RoutePrefix mirrors the address/mask extraction in
// trafficchart-v6prefixes. iproute2 may omit "/128" for host routes; the AWK
// helper treats that spelling as a 128-bit prefix. It also clamps masks above
// 128 instead of rejecting the entire route token.
func parseLegacyIPv6RoutePrefix(raw string) (netip.Prefix, bool) {
	addressText, maskText, hasMask := strings.Cut(raw, "/")
	address, err := netip.ParseAddr(addressText)
	if err != nil || !address.Is6() {
		return netip.Prefix{}, false
	}
	mask := 128
	if hasMask {
		mask = int(awkNumeric(maskText))
	}
	if mask <= 0 {
		return netip.Prefix{}, false
	}
	if mask > 128 {
		mask = 128
	}
	return netip.PrefixFrom(address, mask).Masked(), true
}

func prefixRegex(p netip.Prefix) string {
	addr := p.Addr().As16()
	groups := make([]string, 8)
	for i := 0; i < 8; i++ {
		groups[i] = fmt.Sprintf("%04x", uint16(addr[2*i])<<8|uint16(addr[2*i+1]))
	}
	fullGroups, rem := p.Bits()/16, p.Bits()%16
	parts := make([]string, 0, 8)
	for i := 0; i < fullGroups; i++ {
		parts = append(parts, groups[i])
	}
	if rem > 0 && fullGroups < 8 {
		g := groups[fullGroups]
		nfull, nrem := rem/4, rem%4
		part := g[:nfull]
		if nrem > 0 {
			v, _ := strconv.ParseUint(string(g[nfull]), 16, 4)
			part += nibbleClass(int(v), nrem)
		}
		parts = append(parts, part)
	}
	return "^" + strings.Join(parts, ":")
}

func nibbleClass(v, bits int) string {
	if bits <= 0 {
		return "[0-9a-f]"
	}
	if bits >= 4 {
		return fmt.Sprintf("%x", v)
	}
	size := 1 << (4 - bits)
	lo := v / size * size
	hi := lo + size - 1
	digit := func(n int) string { return fmt.Sprintf("%x", n) }
	if lo == hi {
		return digit(lo)
	}
	return "[" + digit(lo) + "-" + digit(hi) + "]"
}

// ----------------------------- Reverse DNS ------------------------------

const (
	rdnsPositiveTTL = 24 * time.Hour
	rdnsNegativeTTL = 6 * time.Hour
	rdnsBatch       = 3
	rdnsMaxEntries  = 4096
)

func runRDNS() error {
	outDir := shellDefaultEnv(os.Getenv("OUT_DIR"), "/var/run/trafficchart")
	uci := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	rdnsEnabled := typedSetting("RDNS_NAMES", "rdns_names", "1", "int", osEnvLookup, uci)
	if !rdnsWorkerEnabled(rdnsEnabled) {
		// The original script enters its early sleep loop before installing
		// TERM/INT/HUP traps. Keep the process under default signal handling.
		waitRDNSWithoutSignalTrap()
	}
	server := typedSetting("RDNS_SERVER", "rdns_server", "", "text", osEnvLookup, uci)
	if server != "" && !rdnsServerToken(server) {
		rdnsLogMessage(fmt.Sprintf("rdns_server '%s' is not an IP address - using the system resolver", server))
	}
	// Same order as the shell worker: refuse a symlinked runtime directory
	// *before* mkdir/chmod, because chmod would follow the link.
	if fi, err := os.Lstat(outDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("runtime directory must not be a symlink")
	}
	if err := os.MkdirAll(outDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(outDir, 0700); err != nil {
		return err
	}
	cachePath := filepath.Join(outDir, "rdns.map")
	if _, err := os.Stat(cachePath); errors.Is(err, os.ErrNotExist) {
		_ = atomicWrite(cachePath, nil, 0600)
	}
	lookupCommand, haveLookupTool := selectRDNSLookupCommand(rdnsResolverSearchPath(), server)
	if !haveLookupTool {
		rdnsLogMessage("reverse DNS disabled: none of dig / drill / nslookup is installed")
		// The original no-tool branch is before the signal trap. It remains
		// resident until the service supervisor terminates it with default
		// signal handling.
		waitRDNSWithoutSignalTrap()
	}
	started := time.Now().Unix() // shell's `started=$(date +%s)` is before trap
	ctx, stop := signalContext()
	defer stop()
	w := &rdnsWorker{
		reqPath:   filepath.Join(outDir, "rdns.req"),
		cachePath: cachePath,
		verPath:   filepath.Join(outDir, "rdns.map.ver"),
		started:   started,
		now:       func() int64 { return time.Now().Unix() },
		lookup:    lookupCommand.lookup,
	}
	// The shell loop works first and sleeps afterwards ("sleep 5; wait"), so the
	// period is the work time plus five seconds rather than a fixed tick.
	for {
		if err := w.cycle(ctx); err != nil {
			if errors.Is(err, errRDNSStopped) {
				return nil
			}
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
}

// rdnsWorkerEnabled mirrors the literal [ "$RDNS_NAMES" = "1" ] guard in
// trafficchart-rdns. This is intentionally stricter than configIntFlag:
// trafficchart-agg passes the same integer to AWK, where any nonzero value is
// truthy, but the standalone shell worker only runs for the canonical value 1.
func rdnsWorkerEnabled(raw string) bool {
	return raw == "1"
}

// shellDefaultEnv mirrors shell's ${NAME:-fallback} expansion: only an
// unset/empty value selects the fallback; whitespace is part of a non-empty
// value and must not be trimmed.
func shellDefaultEnv(raw, fallback string) string {
	if raw == "" {
		return fallback
	}
	return raw
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
}

func makeRDNSResolver(server string) *net.Resolver {
	return makeRDNSResolverAtPort(server, "53")
}

func makeRDNSResolverAtPort(server, port string) *net.Resolver {
	// The shell worker accepts only hexadecimal digits, dots and colons in
	// RDNS_SERVER. A value containing another character is treated as unset
	// and therefore uses the system resolver. Keep that distinction instead
	// of silently interpreting malformed IP-like values as the system server.
	if server == "" || !rdnsServerToken(server) {
		return &net.Resolver{PreferGo: true}
	}
	addr, err := netip.ParseAddr(server)
	if err != nil {
		// The legacy helper passes an allowed-character but invalid address to
		// dig/drill/nslookup, which fails the lookup. Falling back to the system
		// resolver here could disclose/query a different resolver and produce a
		// PTR name the configured server never supplied.
		return &net.Resolver{PreferGo: true, StrictErrors: false, Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("invalid RDNS_SERVER address %q", server)
		}}
	}
	if port == "" {
		port = "53"
	}
	endpoint := net.JoinHostPort(addr.String(), port)
	return &net.Resolver{PreferGo: true, StrictErrors: false, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// Go's resolver retries a truncated UDP response over TCP. Honor the
		// requested transport just as dig/drill/nslookup do; forcing UDP here
		// made the TCP retry another datagram and lost large PTR responses.
		if network != "udp" && network != "tcp" {
			return nil, fmt.Errorf("unsupported DNS transport %q", network)
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, endpoint)
	}}
}

func rdnsServerToken(server string) bool {
	for _, r := range server {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == ':' || r == '.') {
			return false
		}
	}
	return true
}

func lookupPTR(ctx context.Context, resolver *net.Resolver, rawIP string) string {
	ip, err := netip.ParseAddr(rawIP)
	if err != nil {
		return ""
	}
	// The shell helper uses dig/drill/nslookup directly, not NSS or /etc/hosts.
	// Use the DNS wire protocol for every address family so the selected PTR
	// owner is derived from the address as written. In particular, do not let
	// net.IP.To4() collapse an IPv4-mapped IPv6 address into in-addr.arpa.
	return lookupPTRDNS(ctx, resolver, ip)
}

// firstLegacyPTRName mirrors the shell worker's resolver-output pipeline:
//
//	awk 'NR == 1 { n = tolower($1); sub(/\.$/, "", n); ... }'
//
// It examines only the first answer, takes its first whitespace-separated
// field, lower-cases ASCII letters only (awk's tolower is not Unicode-aware, so
// e.g. U+212A KELVIN SIGN must stay invalid instead of turning into "k") and
// removes a single trailing dot. An invalid first answer rejects the lookup; a
// later answer is never used instead.
func firstLegacyPTRName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	line := names[0]
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	n := strings.TrimSuffix(asciiLower(awkFirstField(line)), ".")
	if !validPTRName(n) {
		return ""
	}
	return n
}

// shellFields performs only the word-splitting phase of an unquoted POSIX
// shell expansion under the default IFS: only space, tab and newline separate
// words. Everything else (CR, VT, FF, multi-byte spaces) stays inside the
// word. It deliberately does not perform pathname expansion; callers which
// use an unquoted command substitution followed by a shell loop must model that
// additional expansion separately.
func shellFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
}

// awkDefaultFSSpace is the single place that defines which bytes separate
// fields under awk's special default FS=" " (record newlines are already
// removed by callers). Only ASCII space and tab separate fields; multi-byte
// characters such as U+00A0 or U+0085 never do, unlike strings.Fields.
//
// CR, VT and FF: the target is OpenWrt 24.10, which ships BusyBox v1.36.1. Its
// awk splits default-FS fields at every isspace() byte of the C locale, so CR,
// VT and FF separate fields exactly like space and tab (newline ends the
// record before this function sees it). BusyBox v1.37.0 instead keeps them
// inside the field; that behavior is no longer modelled.
func awkDefaultFSSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v'
}

// awkFields splits a record like awk's default FS=" " does.
func awkFields(line string) []string {
	var fields []string
	i := 0
	for {
		for i < len(line) && awkDefaultFSSpace(line[i]) {
			i++
		}
		if i >= len(line) {
			return fields
		}
		j := i
		for j < len(line) && !awkDefaultFSSpace(line[j]) {
			j++
		}
		fields = append(fields, line[i:j])
		i = j
	}
}

// awkFirstField returns $1 under awk's default FS=" ".
func awkFirstField(line string) string {
	if f := awkFields(line); len(f) > 0 {
		return f[0]
	}
	return ""
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for ; i < len(b); i++ {
				if b[i] >= 'A' && b[i] <= 'Z' {
					b[i] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

func validPTRName(n string) bool {
	if len(n) == 0 || len(n) > 253 || !strings.Contains(n, ".") || strings.Contains(n, "..") || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "-") {
		return false
	}
	if strings.HasSuffix(n, ".in-addr.arpa") || strings.HasSuffix(n, ".ip6.arpa") {
		return false
	}
	numericOrDots := true
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
		if !(r >= '0' && r <= '9' || r == '.') {
			numericOrDots = false
		}
	}
	// The shell implementation rejects every all-numeric/dot token, not just
	// strings that net.ParseIP recognizes as a syntactically valid IP address.
	if numericOrDots {
		return false
	}
	return true
}

// pingUnresolvedV6 schedules active IPv6 reachability probes for LAN addresses
// that do not yet have a neighbour entry. On Linux the probes are emitted
// directly through a raw ICMPv6 socket; no ping6/ping executable is required.
// The legacy helper bounded each invocation to 32 unique destinations.
func unresolvedV6FilePath() string {
	dir := shellDefaultEnv(os.Getenv("OUT_DIR"), "/var/run/trafficchart")
	return shellDefaultEnv(os.Getenv("UNRESOLVED_FILE"), filepath.Join(dir, "unresolved_v6"))
}

func pingUnresolvedV6() {
	path := unresolvedV6FilePath()
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	sendIPv6EchoProbes(parseUnresolvedIPv6(b, 32))
}

func parseUnresolvedIPv6(data []byte, limit int) []netip.Addr {
	if limit <= 0 {
		return nil
	}
	seen := make(map[netip.Addr]struct{}, limit)
	addresses := make([]netip.Addr, 0, limit)
	for _, line := range strings.Split(string(data), "\n") {
		raw := strings.TrimSpace(line)
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is6() || addr.Is4In6() {
			continue
		}
		if _, exists := seen[addr]; exists {
			continue
		}
		seen[addr] = struct{}{}
		addresses = append(addresses, addr)
		if len(addresses) >= limit {
			break
		}
	}
	return addresses
}

// awkRoutePrefixPattern is the per-route body of the awk program in
// trafficchart-v6prefixes, translated literally. It does not validate the
// address: groups of any length (left padded to four characters, never
// truncated), short uncompressed forms (missing groups become 0000 after the
// listed ones), non-hex characters, and a mask that is read with awk's numeric
// coercion ("64abc" is 64, "abc" is 0, "64.5" is fractional) are all accepted
// or rejected exactly as the script does.
func awkRoutePrefixPattern(field string) (string, bool) {
	parts := strings.Split(field, "/")
	mask := 128.0
	if len(parts) == 2 {
		mask = awkNumeric(parts[1])
	}
	if mask <= 0 {
		return "", false
	}
	if mask > 128 {
		mask = 128
	}
	var left, right string
	switch halves := strings.Split(parts[0], "::"); len(halves) {
	case 2:
		left, right = halves[0], halves[1]
	case 1:
		left = halves[0]
	default:
		return "", false
	}
	var leftGroups, rightGroups []string
	if left != "" {
		leftGroups = strings.Split(left, ":")
	}
	if right != "" {
		rightGroups = strings.Split(right, ":")
	}
	missing := 8 - len(leftGroups) - len(rightGroups)
	if missing < 0 {
		return "", false
	}
	pad := func(g string) string {
		for len(g) < 4 {
			g = "0" + g
		}
		b := []byte(g)
		for i, c := range b { // tolower(): ASCII only
			if c >= 'A' && c <= 'Z' {
				b[i] = c + 'a' - 'A'
			}
		}
		return string(b)
	}
	full := make([]string, 0, 8)
	for _, g := range leftGroups {
		full = append(full, pad(g))
	}
	for i := 0; i < missing; i++ {
		full = append(full, "0000")
	}
	for _, g := range rightGroups {
		full = append(full, pad(g))
	}
	fullGroups := int(math.Trunc(mask / 16))
	remBits := mask - float64(fullGroups)*16
	out, sep := "^", ""
	for i := 0; i < fullGroups; i++ {
		out += sep + full[i]
		sep = ":"
	}
	if remBits > 0 && fullGroups < 8 {
		g := full[fullGroups]
		nfull := int(math.Trunc(remBits / 4))
		nrem := remBits - float64(nfull)*4
		part := g
		if nfull < len(g) {
			part = g[:nfull]
		}
		if nrem > 0 {
			dv := -1 // index("0123456789abcdef", substr(g, nfull+1, 1)) - 1
			if nfull < len(g) {
				dv = strings.IndexByte("0123456789abcdef", g[nfull])
			}
			part += awkNibbleClass(dv, nrem)
		}
		out += sep + part
	}
	return out, true
}

// awkNibbleClass is nibble_class(v, bits) with awk's float arithmetic.
func awkNibbleClass(v int, bits float64) string {
	if bits <= 0 {
		return "[0-9a-f]"
	}
	if bits >= 4 {
		return string("0123456789abcdef"[v&15])
	}
	size := 2.0
	if bits == 1 {
		size = 8
	} else if bits == 2 {
		size = 4
	}
	lo := int(math.Trunc(float64(v)/size) * size)
	hi := lo + int(size) - 1
	return "[" + string("0123456789abcdef"[lo&15]) + "-" + string("0123456789abcdef"[hi&15]) + "]"
}
