//go:build linux

package traffic

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWiFiIWAvailabilityMatchesBusyBoxCommandV(t *testing.T) {
	bb := requireBusyBox(t)
	root := t.TempDir()
	withIW := filepath.Join(root, "with-iw")
	withoutIW := filepath.Join(root, "without-iw")
	if err := os.MkdirAll(withIW, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(withoutIW, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withIW, "iw"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withoutIW, "iw"), []byte("not executable\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	directoryNamedIW := filepath.Join(root, "directory-named-iw")
	if err := os.MkdirAll(directoryNamedIW, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(directoryNamedIW, "iw"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{withIW, withoutIW, directoryNamedIW, filepath.Join(root, "missing")} {
		cmd := exec.Command(bb, "sh", "-c", `if command -v iw >/dev/null 2>&1; then printf yes; else printf no; fi`)
		cmd.Env = []string{"PATH=" + path}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("BusyBox command -v with PATH=%q: %v", path, err)
		}
		want := string(out) == "yes"
		t.Setenv("PATH", path)
		got := wifiCommandPath(path, "iw") != ""
		if got != want {
			t.Errorf("wifiCommandPath() with PATH=%q found=%t, BusyBox command -v = %t", path, got, want)
		}
	}
}

func TestIEEE80211DirectoryVisibilityMatchesBusyBoxLSPreflight(t *testing.T) {
	bb := requireBusyBox(t)
	root := t.TempDir()
	cases := []struct {
		name    string
		entries []string
	}{
		{name: "empty"},
		{name: "hidden only", entries: []string{".phy0"}},
		{name: "visible entry", entries: []string{"phy0"}},
		{name: "hidden plus visible", entries: []string{".cache", "phy1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(root, strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			var entries []os.DirEntry
			for _, name := range tc.entries {
				if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			entries, err = os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bb, "sh", "-c", `[ -n "$(ls "$1" 2>/dev/null)" ] && printf yes || printf no`, "busybox-ls-preflight", dir)
			wantOut, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			want := string(wantOut) == "yes"
			got := hasShellVisibleDirectoryEntry(entries)
			if got != want {
				t.Fatalf("hasShellVisibleDirectoryEntry(%v)=%t, BusyBox ls preflight=%t", tc.entries, got, want)
			}
		})
	}
}

func TestReadWiFiCountersTreatsMissingIWAsValidEmptySample(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ieee80211", "phy0"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Join(root, "no-bin"))
	t.Setenv("IEEE80211_DIR", filepath.Join(root, "ieee80211"))
	rows, err := readWiFiCounters()
	if err != nil {
		t.Fatalf("missing iw must produce a valid empty sample, got err=%v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("missing iw returned station rows: %#v", rows)
	}
}

func TestReadWiFiCountersFindsButCannotExecuteNonExecutableIWLikeBusyBox(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "iw"), []byte("not executable\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	phy := filepath.Join(root, "ieee80211", "phy0")
	if err := os.MkdirAll(phy, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("IEEE80211_DIR", filepath.Dir(phy))
	_, err := readWiFiCounters()
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		t.Fatalf("non-executable iw must pass command-v then fail at invocation, got %v", err)
	}
}

func TestParseIWDevInterfacesMatchesShippedBusyBoxAWK(t *testing.T) {
	bb := requireBusyBox(t)
	cases := []struct {
		name   string
		output string
	}{
		{
			name: "AP and AP-VLAN and mesh only",
			output: `phy#0
	Interface wlan0
		ifindex 7
		type AP
	Interface wlan0-1
		ifindex 8
		type AP/VLAN
	Interface mesh0
		ifindex 9
		type mesh point
	Interface client0
		ifindex 10
		type managed
`,
		},
		{
			name: "new Interface resets prior name even before type",
			output: `Interface stale0
Interface wlan1
	 type AP
Interface mon0
	 type monitor
`,
		},
		{
			name:   "empty",
			output: "phy#0\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := `awk '
    $1 == "Interface" { iface = $2; next }
    $1 == "type" && ($2 == "AP" || $2 == "AP/VLAN" || ($2 == "mesh" && $3 == "point")) {
        if (iface != "") print iface
    }
'`
			cmd := exec.Command(bb, "sh", "-c", script)
			cmd.Env = []string{}
			cmd.Stdin = strings.NewReader(tc.output)
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Fields(string(out))
			got := parseIWDevInterfaces(tc.output)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("parseIWDevInterfaces()=%q, BusyBox AWK=%q", got, want)
			}
		})
	}
}

func TestReadIWDevInterfacesPropagatesCommandFailureAndParsesOutput(t *testing.T) {
	root := t.TempDir()
	iw := filepath.Join(root, "iw")
	if err := os.WriteFile(iw, []byte("#!/bin/sh\n[ \"$1\" = dev ] || exit 91\nprintf 'Interface wlan0\\n\\ttype AP\\n'\nprintf hidden-error >&2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	names, err := readIWDevInterfaces(iw)
	if err != nil || len(names) != 1 || names[0] != "wlan0" {
		t.Fatalf("iw dev names=%q err=%v, want [wlan0]", names, err)
	}
	if err := os.WriteFile(iw, []byte("#!/bin/sh\necho partial-output\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if names, err := readIWDevInterfaces(iw); err == nil || names != nil {
		t.Fatalf("failed iw dev accepted partial output: names=%q err=%v", names, err)
	}
}

func genlTestU32(n uint32) []byte {
	b := make([]byte, 4)
	hostNativeEndian.PutUint32(b, n)
	return b
}

func genlTestU64(n uint64) []byte {
	b := make([]byte, 8)
	hostNativeEndian.PutUint64(b, n)
	return b
}

func genlTestPayload(command byte, attrs []byte) []byte {
	return append([]byte{command, 1, 0, 0}, attrs...)
}

func TestParseNL80211InterfaceTypes(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  uint32
		want bool
	}{
		{"wlan0", nl80211InterfaceTypeAP, true},
		{"wlan0-1", nl80211InterfaceTypeAPVLAN, true},
		{"mesh0", nl80211InterfaceTypeMeshPoint, true},
		{"client0", 2, false},
		{"monitor0", 6, false},
	} {
		attrs := appendGenericAttribute(nil, nl80211AttributeIfIndex, genlTestU32(7))
		attrs = appendGenericAttribute(attrs, nl80211AttributeIfName, append([]byte(tc.name), 0))
		attrs = appendGenericAttribute(attrs, nl80211AttributeIfType, genlTestU32(tc.typ))
		got, ok, err := parseNL80211Interface(genlTestPayload(nl80211CommandGetInterface, attrs))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if ok != tc.want {
			t.Errorf("%s type %d accepted=%v, want %v", tc.name, tc.typ, ok, tc.want)
		}
		if ok && (got.Index != 7 || got.Name != tc.name || got.Type != tc.typ) {
			t.Errorf("%s parsed as %#v", tc.name, got)
		}
	}
}

func TestParseNL80211StationPrefers64BitCounters(t *testing.T) {
	stationInfo := appendGenericAttribute(nil, nl80211StationInfoRXBytes, genlTestU32(100))
	stationInfo = appendGenericAttribute(stationInfo, nl80211StationInfoTXBytes, genlTestU32(200))
	stationInfo = appendGenericAttribute(stationInfo, nl80211StationInfoRXBytes64, genlTestU64(1<<40+123))
	stationInfo = appendGenericAttribute(stationInfo, nl80211StationInfoTXBytes64, genlTestU64(1<<41+456))
	stationInfo = appendGenericAttribute(stationInfo, nl80211StationInfoRXPackets, genlTestU32(31))
	stationInfo = appendGenericAttribute(stationInfo, nl80211StationInfoTXPackets, genlTestU32(42))
	attrs := appendGenericAttribute(nil, nl80211AttributeMAC, []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	attrs = appendGenericAttribute(attrs, nl80211AttributeStationInfo|nlAttributeFlagNested, stationInfo)
	row, isStation, hasCounters, err := parseNL80211Station(genlTestPayload(nl80211CommandGetStation, attrs))
	if err != nil {
		t.Fatal(err)
	}
	if !isStation || !hasCounters {
		t.Fatalf("station flags isStation=%v hasCounters=%v", isStation, hasCounters)
	}
	if row.MAC != "02:11:22:33:44:55" || row.RXBytes != 1<<40+123 || row.TXBytes != 1<<41+456 || row.RXPackets != 31 || row.TXPackets != 42 {
		t.Fatalf("unexpected station counters: %#v", row)
	}
}

func TestParseNL80211StationFallsBackTo32BitByteCounters(t *testing.T) {
	stationInfo := appendGenericAttribute(nil, nl80211StationInfoRXBytes, genlTestU32(1234))
	stationInfo = appendGenericAttribute(stationInfo, nl80211StationInfoTXBytes, genlTestU32(5678))
	attrs := appendGenericAttribute(nil, nl80211AttributeMAC, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02})
	attrs = appendGenericAttribute(attrs, nl80211AttributeStationInfo|nlAttributeFlagNested, stationInfo)
	row, isStation, hasCounters, err := parseNL80211Station(genlTestPayload(nl80211CommandGetStation, attrs))
	if err != nil {
		t.Fatal(err)
	}
	if !isStation || !hasCounters || row.RXBytes != 1234 || row.TXBytes != 5678 {
		t.Fatalf("32-bit fallback failed: row=%#v station=%v counters=%v", row, isStation, hasCounters)
	}
}

func TestParseNL80211StationWithoutByteCountersIsUncounted(t *testing.T) {
	stationInfo := appendGenericAttribute(nil, nl80211StationInfoRXPackets, genlTestU32(5))
	attrs := appendGenericAttribute(nil, nl80211AttributeMAC, []byte{0x02, 0, 0, 0, 0, 1})
	attrs = appendGenericAttribute(attrs, nl80211AttributeStationInfo|nlAttributeFlagNested, stationInfo)
	row, isStation, hasCounters, err := parseNL80211Station(genlTestPayload(nl80211CommandGetStation, attrs))
	if err != nil {
		t.Fatal(err)
	}
	if !isStation || hasCounters || row.RXPackets != 5 {
		t.Fatalf("unexpected station result: row=%#v station=%v counters=%v", row, isStation, hasCounters)
	}
}

func TestParseNL80211StationRejectsInvalidMAC(t *testing.T) {
	attrs := appendGenericAttribute(nil, nl80211AttributeMAC, []byte{1, 2, 3, 4, 5})
	_, isStation, _, err := parseNL80211Station(genlTestPayload(nl80211CommandGetStation, attrs))
	if err != nil {
		t.Fatal(err)
	}
	if isStation {
		t.Fatal("station with malformed MAC was accepted")
	}
}

func TestParseGenericNetlinkAttributesRejectsMalformedInput(t *testing.T) {
	for _, raw := range [][]byte{
		{1, 2, 3},
		{3, 0, 1, 0},
		{9, 0, 1, 0, 1, 2, 3, 4},
	} {
		if _, err := parseGenericNetlinkAttributes(raw); err == nil {
			t.Errorf("accepted malformed attributes % x", raw)
		}
	}
}

func TestBuildGenericNetlinkRequest(t *testing.T) {
	attrs := appendGenericAttribute(nil, nl80211AttributeIfIndex, genlTestU32(17))
	request := buildGenericNetlinkRequest(0x31, nl80211CommandGetStation, 1, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, 99, attrs)
	if len(request) < netlinkHeaderLen+genlHeaderLen+8 {
		t.Fatalf("request too short: %d", len(request))
	}
	if got := hostNativeEndian.Uint32(request[:4]); int(got) != len(request) {
		t.Fatalf("netlink length=%d, actual=%d", got, len(request))
	}
	if got := hostNativeEndian.Uint16(request[4:6]); got != 0x31 {
		t.Fatalf("family id=%d", got)
	}
	if got := hostNativeEndian.Uint16(request[6:8]); got != syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP {
		t.Fatalf("flags=%#x", got)
	}
	if got := hostNativeEndian.Uint32(request[8:12]); got != 99 {
		t.Fatalf("sequence=%d", got)
	}
	if request[netlinkHeaderLen] != nl80211CommandGetStation {
		t.Fatalf("command=%d", request[netlinkHeaderLen])
	}
	if got := hostNativeEndian.Uint32(request[netlinkHeaderLen+genlHeaderLen+4 : netlinkHeaderLen+genlHeaderLen+8]); got != 17 {
		t.Fatalf("ifindex=%d", got)
	}
}

func TestNL80211NLAUsesNativeEndian(t *testing.T) {
	// A simple round trip guards against accidentally treating Generic Netlink
	// scalar attributes as network byte order.
	var expected [4]byte
	hostNativeEndian.PutUint32(expected[:], 0x12345678)
	attrs := appendGenericAttribute(nil, 1, expected[:])
	parsed, err := parseGenericNetlinkAttributes(attrs)
	if err != nil || len(parsed) != 1 || hostNativeEndian.Uint32(parsed[0].Value) != 0x12345678 {
		t.Fatalf("native-endian attribute round trip failed: attrs=%#v err=%v", parsed, err)
	}
}

func TestGenericNetlinkControllerResolvesControlFamily(t *testing.T) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkGenericProtocol)
	if err != nil {
		t.Skipf("generic netlink socket unavailable: %v", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		t.Skipf("generic netlink bind unavailable: %v", err)
	}
	timeout := syscall.NsecToTimeval((2 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		t.Skipf("generic netlink timeout unavailable: %v", err)
	}
	client := &nl80211Client{fd: fd}
	family, err := client.resolveFamily("nlctrl")
	if err != nil {
		t.Skipf("kernel generic-netlink controller query unavailable: %v", err)
	}
	if family != genlControlFamilyID {
		t.Fatalf("nlctrl family id=%#x, want %#x", family, genlControlFamilyID)
	}
}

func TestAggregateNL80211WiFiRowsMatchBusyBoxAWKHashWalk(t *testing.T) {
	// Model the original helper's multi-interface input. Duplicate station MACs
	// are summed, then trafficchart-wifi's `for (mac in rx)` emits its hash walk;
	// trafficchart-agg subsequently inserts that stream into wifi_sample and
	// performs a second `for (mac in wifi_sample)` walk.
	perm := rand.New(rand.NewSource(42)).Perm(96)
	groups := make([][]WiFiCounter, 3)
	for _, n := range perm[:64] {
		mac := fmt.Sprintf("02:00:00:%02x:%02x:%02x", n>>16, (n>>8)&0xff, n&0xff)
		groups[0] = append(groups[0], WiFiCounter{MAC: mac, RXBytes: uint64(n + 100), TXBytes: uint64(n + 200), RXPackets: uint64(n + 3), TXPackets: uint64(n + 7)})
	}
	for _, n := range perm[32:80] {
		mac := fmt.Sprintf("02:00:00:%02x:%02x:%02x", n>>16, (n>>8)&0xff, n&0xff)
		groups[1] = append(groups[1], WiFiCounter{MAC: mac, RXBytes: 11, TXBytes: 13, RXPackets: 2, TXPackets: 3})
	}
	for _, n := range perm[80:] {
		mac := fmt.Sprintf("02:00:00:%02x:%02x:%02x", n>>16, (n>>8)&0xff, n&0xff)
		groups[2] = append(groups[2], WiFiCounter{MAC: mac, RXBytes: uint64(n + 1), TXBytes: uint64(n + 2), RXPackets: 1, TXPackets: 1})
	}

	var awk strings.Builder
	awk.WriteString("BEGIN {\n")
	for _, group := range groups {
		for _, row := range group {
			fmt.Fprintf(&awk,
				" rx[%s] += %d; tx[%s] += %d; rxp[%s] += %d; txp[%s] += %d\n",
				awkQuote(row.MAC), row.RXBytes, awkQuote(row.MAC), row.TXBytes,
				awkQuote(row.MAC), row.RXPackets, awkQuote(row.MAC), row.TXPackets)
		}
	}
	awk.WriteString(` for (mac in rx) {
  printf "R %s %.0f %.0f %.0f %.0f\n", mac, rx[mac], tx[mac], rxp[mac], txp[mac]
  wifi_sample[mac] = 1
 }
 for (mac in wifi_sample) printf "W %s\n", mac
}
`)

	wantRows := make([]WiFiCounter, 0, 96)
	var wantSecondWalk []string
	for _, line := range runBusyBoxAWK(t, awk.String()) {
		fields := strings.Fields(line)
		switch fields[0] {
		case "R":
			var row WiFiCounter
			row.MAC = fields[1]
			_, _ = fmt.Sscan(fields[2], &row.RXBytes)
			_, _ = fmt.Sscan(fields[3], &row.TXBytes)
			_, _ = fmt.Sscan(fields[4], &row.RXPackets)
			_, _ = fmt.Sscan(fields[5], &row.TXPackets)
			wantRows = append(wantRows, row)
		case "W":
			wantSecondWalk = append(wantSecondWalk, fields[1])
		default:
			t.Fatalf("unexpected BusyBox AWK output: %q", line)
		}
	}

	gotRows := aggregateNL80211WiFiRows(groups...)
	if len(gotRows) != len(wantRows) {
		t.Fatalf("aggregated rows=%d, BusyBox AWK rows=%d", len(gotRows), len(wantRows))
	}
	for i := range wantRows {
		if gotRows[i] != wantRows[i] {
			t.Fatalf("helper hash-walk row %d: Go=%#v BusyBox=%#v", i, gotRows[i], wantRows[i])
		}
	}

	sample := make(map[string]WiFiCounter, len(gotRows))
	var helperOrder []string
	for _, row := range gotRows {
		sample[row.MAC] = row
		helperOrder = append(helperOrder, row.MAC)
	}
	_, gotSecondWalk := wifiSampleWalk(sample, helperOrder)
	if len(gotSecondWalk) != len(wantSecondWalk) {
		t.Fatalf("wifi_sample walk rows=%d, BusyBox AWK=%d", len(gotSecondWalk), len(wantSecondWalk))
	}
	for i := range wantSecondWalk {
		if gotSecondWalk[i] != wantSecondWalk[i] {
			t.Fatalf("wifi_sample hash-walk row %d: Go=%q BusyBox=%q", i, gotSecondWalk[i], wantSecondWalk[i])
		}
	}
}

func TestAggregateNL80211WiFiRowsMatchesBusyBoxAWKTwoStageCounterRounding(t *testing.T) {
	// trafficchart-wifi first prints each Station block with %.0f, then a
	// second awk sums duplicate MAC rows and prints %.0f again. Beyond 2^53,
	// the first formatting pass is observable: Go's exact uint64 addition used
	// to preserve units that BusyBox awk had already rounded away.
	const base = uint64(1<<53 + 1)
	groups := [][]WiFiCounter{
		{
			{MAC: "02:00:00:00:00:01", RXBytes: base, TXBytes: base + 2, RXPackets: base + 4, TXPackets: base + 6},
			{MAC: "02:00:00:00:00:01", RXBytes: 1, TXBytes: 1, RXPackets: 1, TXPackets: 1},
		},
		{
			{MAC: "02:00:00:00:00:01", RXBytes: 1, TXBytes: 1, RXPackets: 1, TXPackets: 1},
		},
	}

	wantRows := runBusyBoxAWK(t, `BEGIN {
  # First AWK: one %.0f output per Station block.
  a = sprintf("%.0f", 9007199254740993)
  b = sprintf("%.0f", 1)
  c = sprintf("%.0f", 1)
  d = sprintf("%.0f", 1)
  e = sprintf("%.0f", 9007199254740995)
  f = sprintf("%.0f", 1)
  g = sprintf("%.0f", 9007199254740997)
  h = sprintf("%.0f", 1)
  i = sprintf("%.0f", 9007199254740999)
  j = sprintf("%.0f", 1)
  # Second AWK: parse the rounded strings back to numbers, sum by MAC,
  # and format the final result again.
  printf "02:00:00:00:00:01 %.0f %.0f %.0f %.0f\n", (a+0)+(b+0)+(c+0), (e+0)+(f+0), (g+0)+(h+0), (i+0)+(j+0)
}`)
	if len(wantRows) != 1 {
		t.Fatalf("BusyBox AWK emitted %d rows, want one: %v", len(wantRows), wantRows)
	}

	gotRows := aggregateNL80211WiFiRows(groups...)
	if len(gotRows) != 1 {
		t.Fatalf("Go emitted %d rows, want one: %#v", len(gotRows), gotRows)
	}
	got := fmt.Sprintf("%s %d %d %d %d", gotRows[0].MAC, gotRows[0].RXBytes, gotRows[0].TXBytes, gotRows[0].RXPackets, gotRows[0].TXPackets)
	if got != wantRows[0] {
		t.Fatalf("Wi-Fi duplicate-MAC counters differ from the two BusyBox AWK passes:\nGo:  %s\nAWK: %s", got, wantRows[0])
	}
}
