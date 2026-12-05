package traffic

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func makeClientHelloSNI(host string) []byte {
	hostBytes := []byte(host)
	nameEntry := []byte{0, byte(len(hostBytes) >> 8), byte(len(hostBytes))}
	nameEntry = append(nameEntry, hostBytes...)
	serverNameList := []byte{byte(len(nameEntry) >> 8), byte(len(nameEntry))}
	serverNameList = append(serverNameList, nameEntry...)
	sniExt := []byte{0, 0, byte(len(serverNameList) >> 8), byte(len(serverNameList))}
	sniExt = append(sniExt, serverNameList...)
	extensions := append([]byte(nil), sniExt...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // no session id
	body = append(body, 0, 2, 0x13, 0x01) // one cipher suite
	body = append(body, 1, 0)             // one null compression method
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	handshake := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{22, 3, 1, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}

func makeIPv4TCPPacket(src, dst string, sport, dport uint16, seq uint32, payload []byte) []byte {
	sip := netip.MustParseAddr(src).As4()
	dip := netip.MustParseAddr(dst).As4()
	ipLen := 20
	tcpLen := 20
	total := ipLen + tcpLen + len(payload)
	packet := make([]byte, total)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(total))
	binary.BigEndian.PutUint16(packet[6:8], 0x4000)
	packet[8] = 64
	packet[9] = 6
	copy(packet[12:16], sip[:])
	copy(packet[16:20], dip[:])
	binary.BigEndian.PutUint16(packet[20:22], sport)
	binary.BigEndian.PutUint16(packet[22:24], dport)
	binary.BigEndian.PutUint32(packet[24:28], seq)
	packet[32] = 0x50
	copy(packet[40:], payload)
	return packet
}

func TestParseTLSClientHelloSNI(t *testing.T) {
	clientHello := makeClientHelloSNI("Video.Example.COM")
	if got := parseTLSClientHelloSNI(clientHello); got != "video.example.com" {
		t.Fatalf("SNI parse = %q", got)
	}
	if got := parseTLSClientHelloSNI(clientHello[:len(clientHello)-1]); got != "" {
		t.Fatalf("truncated ClientHello returned %q", got)
	}
}

func TestParseTLSClientHelloSNIUsesStrictOriginalHostnameValidation(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{name: "video.example.com", want: "video.example.com"},
		{name: "Video.Example.COM", want: "video.example.com"},
		{name: ".video.example.com"},
		{name: "video.example.com."},
		{name: "video..example.com"},
		{name: "-video.example.com"},
		{name: "video-.example.com"},
		{name: "video.example_1.com"},
		{name: "video.example.com/path"},
		{name: strings.Repeat("a", 64) + ".example"},
		{name: strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 63), "e"}, ".")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseTLSClientHelloSNI(makeClientHelloSNI(tt.name))
			if got != tt.want {
				t.Fatalf("SNI parse(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}

func TestSNIReassemblesTCPClientHelloAndWritesMap(t *testing.T) {
	out := t.TempDir()
	r := newSNIReader(out, 4*time.Hour)
	now := time.Now()
	hello := makeClientHelloSNI("video.example.com")
	split := len(hello) / 2
	first := makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, hello[:split])
	second := makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000+uint32(split), hello[split:])
	firstPacket, ok := parseNetworkPacket(first)
	if !ok {
		t.Fatal("first ClientHello TCP packet did not decode")
	}
	r.processNetworkPacket(firstPacket, now)
	if len(r.entries) != 0 {
		t.Fatal("SNI learned before complete ClientHello arrived")
	}
	secondPacket, ok := parseNetworkPacket(second)
	if !ok {
		t.Fatal("second ClientHello TCP packet did not decode")
	}
	r.processNetworkPacket(secondPacket, now.Add(time.Second))
	if len(r.entries) != 1 {
		t.Fatalf("expected one learned SNI entry, got %d", len(r.entries))
	}
	if err := r.flush(now.Add(2*time.Second), true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "sni.map"))
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := "192.0.2.10\t198.51.100.20\t52345\t443\tvideo.example.com\t"
	if !strings.HasPrefix(string(b), wantPrefix) {
		t.Fatalf("unexpected sni.map row: %q", b)
	}
	if _, err := os.Stat(filepath.Join(out, "sni.map.ver")); err != nil {
		t.Fatalf("version file missing: %v", err)
	}
}

func TestSNIStreamPayloadLimitMatchesOriginalHexBuffer(t *testing.T) {
	out := t.TempDir()
	r := newSNIReader(out, 4*time.Hour)
	now := time.Unix(1_800_000_000, 0)

	// trafficchart-sni keeps a hexadecimal stream buffer and drops it only
	// after its length exceeds 65,536 characters (32,768 payload bytes).
	payload := make([]byte, sniMaxPayload)
	payload[0], payload[1] = 0x16, 0x03 // Begin a TLS record; keep it incomplete.
	packet := makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, payload)
	decoded, ok := parseNetworkPacket(packet)
	if !ok {
		t.Fatal("32-KiB TLS payload did not decode")
	}
	r.processNetworkPacket(decoded, now)
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 52345, dport: 443}
	stream := r.streams[key]
	if stream == nil || len(stream.data) != 32*1024 {
		t.Fatalf("stream at exact AWK buffer limit = %#v; want 32 KiB retained", stream)
	}

	// The first byte beyond the AWK hexadecimal buffer limit drops the stream.
	packet = makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000+uint32(len(payload)), []byte{0})
	decoded, ok = parseNetworkPacket(packet)
	if !ok {
		t.Fatal("one-byte-over-limit TCP segment did not decode")
	}
	r.processNetworkPacket(decoded, now.Add(time.Second))
	if _, exists := r.streams[key]; exists {
		t.Fatal("SNI stream survived one byte beyond original 65,536-hex-character limit")
	}
}

func TestSNIStreamEvictionTieBreakMatchesBusyBoxAWK(t *testing.T) {
	const initial = sniMaxStreams
	const client = "192.0.2.10"
	const server = "198.51.100.20"
	const dport = uint16(443)
	now := time.Unix(1_800_000_000, 0)

	awk := `BEGIN {
  for (i = 0; i < 128; i++) {
    key = "192.0.2.10" SUBSEP "198.51.100.20" SUBSEP (10000 + i) SUBSEP "443"
    stream_time[key] = 1800000000
  }
  for (key in stream_time) { print key; break }
}`
	rows := runBusyBoxAWK(t, awk)
	if len(rows) != 1 {
		t.Fatalf("BusyBox AWK stream walk returned %d victims, want 1", len(rows))
	}
	wantVictim := rows[0]

	r := newSNIReader(t.TempDir(), time.Hour)
	for i := 0; i < initial; i++ {
		key := sniKey{client: client, server: server, sport: uint16(10000 + i), dport: dport}
		r.streams[key] = &sniTCPStream{next: 1, data: []byte{0x16, 0x03}, last: now}
		r.rememberStreamOrder(key)
	}
	if len(r.streams) != initial {
		t.Fatalf("seeded SNI streams=%d want %d", len(r.streams), initial)
	}
	newKey := sniKey{client: client, server: server, sport: 20000, dport: dport}
	packet, ok := parseNetworkPacket(makeIPv4TCPPacket(client, server, newKey.sport, dport, 50, []byte{0x16, 0x03}))
	if !ok {
		t.Fatal("new SNI stream packet did not decode")
	}
	r.processNetworkPacket(packet, now)
	if _, exists := r.streams[sniKey{client: client, server: server, sport: 10000, dport: dport}]; exists && wantVictim == sniAWKArrayKey(sniKey{client: client, server: server, sport: 10000, dport: dport}) {
		t.Fatal("BusyBox's first stream victim was retained")
	}
	for key := range r.streams {
		if sniAWKArrayKey(key) == wantVictim {
			t.Fatalf("Go retained BusyBox AWK's eviction victim %q", wantVictim)
		}
	}
	if len(r.streams) != initial {
		t.Fatalf("SNI stream count after eviction=%d want %d", len(r.streams), initial)
	}
}

func TestSNICacheEvictionAndFlushOrderMatchBusyBoxAWK(t *testing.T) {
	out := t.TempDir()
	r := newSNIReader(out, time.Hour)
	now := time.Unix(1_800_000_000, 0)
	const initial = sniMaxMaps
	var source strings.Builder
	for i := 0; i < initial; i++ {
		fmt.Fprintf(&source, "192.0.2.10\t198.51.100.20\t%d\t443\thost-%d.example.com\t%d\t%d\n",
			10000+i, i, now.Add(time.Hour).Unix(), now.UnixNano())
	}
	if err := os.WriteFile(r.mapPath, []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.load(now); err != nil {
		t.Fatalf("load full SNI map: %v", err)
	}
	if len(r.entries) != initial {
		t.Fatalf("loaded SNI entries=%d want %d", len(r.entries), initial)
	}

	newKey := sniKey{client: "192.0.2.11", server: "198.51.100.20", sport: 50000, dport: 443}
	awkNewKey := sniAWKArrayKey(newKey)
	awkProgram := `BEGIN {
  while ((getline line < MAP) > 0) {
    n = split(line, f, "\t")
    if (n >= 6) {
      key = f[1] SUBSEP f[2] SUBSEP f[3] SUBSEP f[4]
      mexp[key] = f[6] + 0
      nmap++
    }
  }
  close(MAP)
  extra = EXTRA
  if (!(extra in mexp)) {
    if (nmap >= 4096) {
      victim = ""; oldest = 0
      for (k in mexp) if (oldest == 0 || mexp[k] < oldest) { oldest = mexp[k]; victim = k }
      if (victim != "") { delete mexp[victim]; nmap-- }
    }
    nmap++
  }
  mexp[extra] = NEWEXP
  print "V\t" victim
  for (k in mexp) print "K\t" k
}`
	cmd := referenceAWKCommand(t, "-v", "MAP="+r.mapPath, "-v", "EXTRA="+awkNewKey,
		"-v", "NEWEXP="+strconv.FormatInt(now.Add(time.Hour).Unix(), 10), awkProgram)
	wantBytes, err := cmd.Output()
	if err != nil {
		t.Fatalf("run BusyBox AWK SNI-cache reference: %v", err)
	}
	wantRows := strings.Split(strings.TrimSpace(string(wantBytes)), "\n")
	if len(wantRows) != initial+1 || !strings.HasPrefix(wantRows[0], "V\t") {
		t.Fatalf("unexpected AWK victim/order output (%d rows): %q", len(wantRows), wantRows[:min(3, len(wantRows))])
	}
	wantVictimKey := strings.TrimPrefix(wantRows[0], "V\t")
	wantOrder := make([]string, 0, initial)
	for _, row := range wantRows[1:] {
		if !strings.HasPrefix(row, "K\t") {
			t.Fatalf("unexpected AWK order row %q", row)
		}
		wantOrder = append(wantOrder, strings.TrimPrefix(row, "K\t"))
	}
	wantVictim := strings.Split(wantVictimKey, awkSubsep)
	if len(wantVictim) != 4 {
		t.Fatalf("invalid AWK victim key %q", wantVictimKey)
	}
	victimPort, err := strconv.ParseUint(wantVictim[2], 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	victim := sniKey{client: wantVictim[0], server: wantVictim[1], sport: uint16(victimPort), dport: 443}

	r.learn(newKey, "new.example.com", now)
	if _, exists := r.entries[victim]; exists {
		t.Fatalf("Go eviction retained BusyBox's first victim %q", wantVictimKey)
	}
	if _, exists := r.entries[newKey]; !exists {
		t.Fatal("new SNI entry was not retained after eviction")
	}
	if err := r.flush(now.Add(time.Second), true); err != nil {
		t.Fatalf("flush SNI map: %v", err)
	}
	written, err := os.ReadFile(r.mapPath)
	if err != nil {
		t.Fatal(err)
	}
	var gotOrder []string
	for _, line := range strings.Split(strings.TrimSpace(string(written)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 6 {
			t.Fatalf("malformed flushed SNI row %q", line)
		}
		gotOrder = append(gotOrder, strings.Join(fields[:4], awkSubsep))
	}
	if strings.Join(gotOrder, "\n") != strings.Join(wantOrder, "\n") {
		for i := range gotOrder {
			if i >= len(wantOrder) || gotOrder[i] != wantOrder[i] {
				t.Fatalf("SNI flush order differs from BusyBox AWK at %d: Go=%q AWK=%q", i, gotOrder[i], wantOrder[i])
			}
		}
		t.Fatalf("SNI flush row count Go=%d AWK=%d", len(gotOrder), len(wantOrder))
	}
}

func TestNativeCaptureRejectsIPFragmentsForSNILikeLegacyReader(t *testing.T) {
	now := time.Unix(1_700_000_100, 0)
	hello := makeClientHelloSNI("fragment.example.test")
	const client, server = "192.0.2.10", "198.51.100.20"

	// Unfragmented packets remain eligible and establish the baseline.
	plain := makeIPv4TCPPacket(client, server, 52345, 443, 1000, hello)
	if legacySNIRejectsIPFragment(plain) {
		t.Fatal("unfragmented IPv4 packet was rejected for SNI")
	}
	decoded, ok := parseNetworkPacket(plain)
	if !ok {
		t.Fatal("unfragmented packet did not decode")
	}
	plainSNI := newSNIReader(t.TempDir(), time.Hour)
	processNativeCapturePacket(nil, plainSNI, newDNSTCPAssembler(), decoded, now, nil, nil, true)
	if len(plainSNI.entries) != 1 {
		t.Fatalf("unfragmented packet did not establish SNI entry: %#v", plainSNI.entries)
	}

	// trafficchart-sni rejects both the first fragment (MF set) and later
	// fragments (non-zero offset). The native DNS path may reassemble them,
	// but the completed datagram must not reach the SNI reader.
	fragmented := makeIPv4TCPPacket(client, server, 52345, 443, 1000, hello)
	first := makeIPv4Fragment(fragmented, 0, 24, true)
	last := makeIPv4Fragment(fragmented, 24, len(fragmented)-20-24, false)
	for name, raw := range map[string][]byte{"first": first, "last": last} {
		if !legacySNIRejectsIPFragment(raw) {
			t.Errorf("IPv4 %s fragment was not rejected", name)
		}
	}
	reassembler := newIPFragmentReassembler()
	fragmentSNI := newSNIReader(t.TempDir(), time.Hour)
	for _, raw := range [][]byte{last, first} {
		allowSNI := !legacySNIRejectsIPFragment(raw)
		packet, complete := reassembler.process("br-lan", raw, now)
		if complete {
			processNativeCapturePacket(nil, fragmentSNI, newDNSTCPAssembler(), packet, now, nil, nil, allowSNI)
		}
	}
	if len(fragmentSNI.entries) != 0 {
		t.Fatalf("reassembled IPv4 fragment incorrectly produced SNI entry: %#v", fragmentSNI.entries)
	}

	// The original AWK parser also rejects IPv6 Fragment headers when offset=0
	// and M=0 (atomic fragments), while the generic Go packet decoder accepts
	// those packets for its DNS path.
	ipv6 := makeIPv6TCP("2001:db8::10", "2001:db8::20", 52345, 443, 2000, hello)
	atomic := addIPv6FragmentHeader(ipv6, 0)
	if !legacySNIRejectsIPFragment(atomic) {
		t.Fatal("IPv6 atomic Fragment header was not rejected for SNI")
	}
	decoded, ok = parseNetworkPacket(atomic)
	if !ok {
		t.Fatal("IPv6 atomic fragment did not decode for the generic packet path")
	}
	atomicSNI := newSNIReader(t.TempDir(), time.Hour)
	processNativeCapturePacket(nil, atomicSNI, newDNSTCPAssembler(), decoded, now, nil, nil, false)
	if len(atomicSNI.entries) != 0 {
		t.Fatalf("IPv6 atomic fragment incorrectly produced SNI entry: %#v", atomicSNI.entries)
	}
}

func TestLegacySNIFragmentGuardWalksIPv6ExtensionHeaders(t *testing.T) {
	base := makeIPv6TCP("2001:db8::10", "2001:db8::20", 52345, 443, 1, []byte{0x16, 0x03})
	// Add a Destination Options header before an atomic Fragment header.
	withDestination := make([]byte, len(base)+8)
	copy(withDestination[:40], base[:40])
	binary.BigEndian.PutUint16(withDestination[4:6], uint16(len(withDestination)-40))
	withDestination[6] = 60
	withDestination[40] = 44
	withDestination[41] = 0
	copy(withDestination[48:], base[40:])
	withFragment := addIPv6FragmentHeader(withDestination, 0)
	if !legacySNIRejectsIPFragment(withFragment) {
		t.Fatal("IPv6 Fragment header behind Destination Options was not rejected")
	}
}

func TestSNIFragmentRejectionMatchesShippedBusyBoxAWK(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox ash is required for the shipped SNI differential")
	}
	awk, err := referenceAWKBinary(t)
	if err != nil {
		t.Skipf("AWK is unavailable: %v", err)
	}
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference := filepath.Join(root, "traffic-chart_original", "trafficchart-sni")
	if _, err := os.Stat(reference); err != nil {
		t.Fatalf("shipped SNI reference is unavailable: %v", err)
	}

	cases := []struct {
		name string
		raw  []byte
		want bool // true when the original SNI reader learns a map row.
	}{
		{
			name: "unfragmented IPv4",
			raw:  makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, makeClientHelloSNI("video.example.test")),
			want: true,
		},
		{
			name: "IPv4 first fragment",
			raw:  makeIPv4Fragment(makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, makeClientHelloSNI("video.example.test")), 0, 24, true),
			want: false,
		},
		{
			name: "IPv4 non-initial fragment",
			raw:  makeIPv4Fragment(makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, makeClientHelloSNI("video.example.test")), 24, len(makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, makeClientHelloSNI("video.example.test")))-20-24, false),
			want: false,
		},
		{
			name: "IPv6 atomic fragment",
			raw:  addIPv6FragmentHeader(makeIPv6TCP("2001:db8::10", "2001:db8::20", 52345, 443, 1000, makeClientHelloSNI("video.example.test")), 0),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == nil {
				t.Fatal("packet fixture is empty")
			}
			legacyLearned := runShippedSNIReaderOnce(t, busybox, awk, reference, tc.raw)
			if legacyLearned != tc.want {
				t.Fatalf("shipped SNI reader learned=%v, want=%v", legacyLearned, tc.want)
			}
			goRejects := legacySNIRejectsIPFragment(tc.raw)
			if goRejects == legacyLearned {
				t.Fatalf("Go fragment guard disagrees with shipped AWK: rejects=%v, legacyLearned=%v", goRejects, legacyLearned)
			}
		})
	}
}

func runShippedSNIReaderOnce(t *testing.T, busybox, awk, reference string, raw []byte) bool {
	t.Helper()
	return runShippedSNIReaderRecords(t, busybox, awk, reference, tcpdumpSNIRecord(raw))
}

func runShippedSNIReaderRecords(t *testing.T, busybox, awk, reference string, records ...string) bool {
	t.Helper()
	work := t.TempDir()
	outDir := filepath.Join(work, "out")
	if err := os.MkdirAll(outDir, 0700); err != nil {
		t.Fatal(err)
	}
	common := filepath.Join(work, "trafficchart-common")
	if err := os.WriteFile(common, []byte("tc_cfg() { :; }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(busybox, "ash", reference)
	cmd.Env = append(os.Environ(),
		"TC_COMMON="+common,
		"OUT_DIR="+outDir,
		"ONCE=1",
		"AWK="+awk,
		"DNS_IFACE=br-lan",
		"INTERVAL=4",
		"SNI_TTL=14400",
		"ATTR_PORTS=",
	)
	cmd.Stdin = strings.NewReader(strings.Join(records, ""))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("execute shipped trafficchart-sni: %v\n%s", err, output)
	}
	return len(bytes.TrimSpace(readShippedSNIMap(t, outDir))) != 0
}

func readShippedSNIMap(t *testing.T, outDir string) []byte {
	t.Helper()
	mapPath := filepath.Join(outDir, "sni.map")
	mapData, err := os.ReadFile(mapPath)
	if err == nil {
		return mapData
	}
	if !os.IsNotExist(err) {
		t.Fatalf("read shipped SNI map: %v", err)
	}
	// Some local BusyBox builds stub awk's system() as a successful no-op,
	// leaving the reader's final staging file in place instead of renaming it.
	// This helper checks parser output, not the shell's publish operation.
	staged, err := filepath.Glob(mapPath + ".tmp.*")
	if err != nil {
		t.Fatalf("find staged shipped SNI map: %v", err)
	}
	if len(staged) == 0 {
		return nil
	}
	mapData, err = os.ReadFile(staged[len(staged)-1])
	if err != nil {
		t.Fatalf("read staged shipped SNI map: %v", err)
	}
	return mapData
}

func tcpdumpSNIRecord(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10) + ".000000"
	var header string
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 20 {
			return ""
		}
		var src, dst netip.Addr
		src = netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]})
		dst = netip.AddrFrom4([4]byte{raw[16], raw[17], raw[18], raw[19]})
		srcPort, dstPort := uint16(0), uint16(0)
		if len(raw) >= 24 {
			srcPort = binary.BigEndian.Uint16(raw[20:22])
			dstPort = binary.BigEndian.Uint16(raw[22:24])
		}
		seq := binary.BigEndian.Uint32(raw[24:28])
		header = fmt.Sprintf("%s IP %s.%d > %s.%d: Flags [P.], seq %d, length %d\n", timestamp, src, srcPort, dst, dstPort, seq, len(raw)-40)
	case 6:
		if len(raw) < 40 {
			return ""
		}
		var srcBytes, dstBytes [16]byte
		copy(srcBytes[:], raw[8:24])
		copy(dstBytes[:], raw[24:40])
		src, dst := netip.AddrFrom16(srcBytes), netip.AddrFrom16(dstBytes)
		tcpOffset := 40
		if raw[6] == 44 && len(raw) >= 48 {
			tcpOffset = 48
		}
		srcPort, dstPort := uint16(0), uint16(0)
		if len(raw) >= tcpOffset+4 {
			srcPort = binary.BigEndian.Uint16(raw[tcpOffset : tcpOffset+2])
			dstPort = binary.BigEndian.Uint16(raw[tcpOffset+2 : tcpOffset+4])
		}
		seq := binary.BigEndian.Uint32(raw[tcpOffset+4 : tcpOffset+8])
		header = fmt.Sprintf("%s IP6 %s.%d > %s.%d: Flags [P.], seq %d, length %d\n", timestamp, src, srcPort, dst, dstPort, seq, len(raw)-tcpOffset-20)
	default:
		return ""
	}

	var dump strings.Builder
	dump.WriteString(header)
	for offset := 0; offset < len(raw); offset += 16 {
		end := offset + 16
		if end > len(raw) {
			end = len(raw)
		}
		dump.WriteString(fmt.Sprintf(" 0x%04x:  ", offset))
		for i := offset; i < end; i += 2 {
			j := i + 2
			if j > end {
				j = end
			}
			dump.WriteString(fmt.Sprintf("%x", raw[i:j]))
			if j < end {
				dump.WriteByte(' ')
			}
		}
		dump.WriteByte('\n')
	}
	return dump.String()
}

func TestSNIStreamSequenceWrapMatchesShippedBusyBoxAWK(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skipf("BusyBox is required for the shipped SNI differential: %v", err)
	}
	awk, err := referenceAWKBinary(t)
	if err != nil {
		t.Skipf("AWK is unavailable: %v", err)
	}
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference := filepath.Join(root, "traffic-chart_original", "trafficchart-sni")
	if _, err := os.Stat(reference); err != nil {
		t.Fatalf("shipped SNI reference is unavailable: %v", err)
	}

	hello := makeClientHelloSNI("wrap.example.test")
	cut := 24
	firstSeq := uint32(0xfffffff0)
	secondSeq := uint32(8) // firstSeq + cut crosses 2^32 and becomes 8 on a uint32 ring.
	client, server := "192.0.2.10", "198.51.100.20"
	first := makeIPv4TCPPacket(client, server, 52345, 443, firstSeq, hello[:cut])
	second := makeIPv4TCPPacket(client, server, 52345, 443, secondSeq, hello[cut:])

	legacyLearned := runShippedSNIReaderRecords(t, busybox, awk, reference,
		tcpdumpSNIRecord(first), tcpdumpSNIRecord(second))
	if legacyLearned {
		t.Fatal("original AWK reader unexpectedly wrapped its numeric TCP sequence end")
	}

	reader := newSNIReader(t.TempDir(), 4*time.Hour)
	for index, raw := range [][]byte{first, second} {
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatalf("parse TCP segment %d", index)
		}
		reader.processNetworkPacket(packet, time.Unix(1_800_000_000+int64(index), 0))
	}
	if len(reader.entries) != 0 {
		t.Fatalf("Go SNI reader diverged from original AWK on sequence wrap: %#v", reader.entries)
	}
	if len(reader.streams) != 1 {
		t.Fatalf("Go stream state=%d, want the incomplete stream retained as in AWK", len(reader.streams))
	}
	stream := reader.streams[sniKey{client: client, server: server, sport: 52345, dport: 443}]
	if stream == nil || stream.next != uint64(firstSeq)+uint64(cut) {
		t.Fatalf("Go stream next=%#v, want the non-wrapping AWK sequence end %#x", stream, uint64(firstSeq)+uint64(cut))
	}
}

func TestSNIRejectsFragmentsAndNonTLSPorts(t *testing.T) {
	packet := makeIPv4TCPPacket("192.0.2.1", "198.51.100.1", 5000, 443, 1, makeClientHelloSNI("x.example"))
	packet[6] = 0x20 // more fragments
	if _, ok := parseNetworkPacket(packet); ok {
		t.Fatal("fragmented IPv4 packet accepted")
	}
	packet[6] = 0x40 // DF only
	parsed, ok := parseNetworkPacket(packet)
	if !ok || parsed.dstPort != 443 || parsed.protocol != ipProtoTCP {
		t.Fatal("valid unfragmented IPv4 TCP packet rejected")
	}
	packet[9] = ipProtoUDP // UDP
	if _, ok := parseNetworkPacket(packet); ok {
		t.Fatal("UDP packet accepted as TCP test input")
	}
}

func TestAggregatorUsesExactSNIAndSameClientQUICFallback(t *testing.T) {
	cfg := Config{OutputDir: t.TempDir(), AppsMap: filepath.Join(t.TempDir(), "apps.map"), SNIMap: filepath.Join(t.TempDir(), "sni.map"), Interval: 4 * time.Second, HistoryKeep: 10}
	a := NewAggregator(cfg)
	future := time.Now().Add(time.Hour).Unix()
	contents := strings.Join([]string{
		"192.0.2.10\t198.51.100.20\t52345\t443\tvideo.example.com\t" + fmt.Sprint(future),
		"192.0.2.10\t198.51.100.20\t52346\t443\tother.example.com\t" + fmt.Sprint(future),
	}, "\n") + "\n"
	if err := os.WriteFile(cfg.SNIMap, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	a.loadSNIMap(time.Now())

	outbound := Flow{Protocol: "tcp", Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("198.51.100.20"), SrcPort: 52345, DstPort: 443}
	if got := a.resolveSNI(outbound, trafficClass{inOriginal: false}); got != "video.example.com" {
		t.Fatalf("exact SNI = %q", got)
	}
	quic := Flow{Protocol: "udp", Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("198.51.100.20"), SrcPort: 55000, DstPort: 443}
	if got := a.resolveSNI(quic, trafficClass{inOriginal: false}); got != "" {
		t.Fatalf("ambiguous QUIC fallback returned %q", got)
	}
}

func TestAggregatorSNIUsesForwardTupleAcrossNAT(t *testing.T) {
	cfg := Config{OutputDir: t.TempDir(), AppsMap: filepath.Join(t.TempDir(), "apps.map"), Interval: time.Second, HistoryKeep: 1}
	a := NewAggregator(cfg)
	remote := netip.MustParseAddr("203.0.113.9")
	public := netip.MustParseAddr("198.51.100.2")
	backend := netip.MustParseAddr("192.168.1.22")
	// The SNI reader on br-lan sees the post-DNAT forward packet:
	// remote:51000 -> final-backend:9443. Conntrack exposes that packet as
	// the reverse of its reply tuple.
	a.sniMap["203.0.113.9|192.168.1.22|51000|9443"] = sniMapEntry{
		Host: "forwarded.example", Expiry: time.Now().Add(time.Hour),
	}
	// This was the former bug: use reply.src -> reply.dst and its ports
	// directly. It is the reverse of the ClientHello packet and must not win.
	a.sniMap["192.168.1.22|203.0.113.9|9443|51000"] = sniMapEntry{
		Host: "wrong-direction.example", Expiry: time.Now().Add(time.Hour),
	}
	flow := Flow{
		Protocol: "tcp", Src: remote, Dst: public, SrcPort: 51000, DstPort: 443,
		ReplySrc: backend, ReplyDst: remote, ReplySPort: 9443, ReplyDPort: 51000,
	}
	if got := a.resolveSNI(flow, trafficClass{inOriginal: true}); got != "forwarded.example" {
		t.Fatalf("post-DNAT forward-tuple SNI = %q", got)
	}

	// A capture on the pre-DNAT side records the original public tuple. Both
	// representations must be usable, and neither may be looked up reversed.
	a.sniMap["203.0.113.9|198.51.100.2|51000|443"] = sniMapEntry{
		Host: "forwarded.example", Expiry: time.Now().Add(time.Hour),
	}
	if got := a.resolveSNI(flow, trafficClass{inOriginal: true}); got != "forwarded.example" {
		t.Fatalf("pre-DNAT original-tuple SNI = %q", got)
	}
}

func TestAggregatorSNISNATUsesTranslatedSourceTuple(t *testing.T) {
	cfg := Config{OutputDir: t.TempDir(), AppsMap: filepath.Join(t.TempDir(), "apps.map"), Interval: time.Second, HistoryKeep: 1}
	a := NewAggregator(cfg)
	client := netip.MustParseAddr("192.168.1.10")
	server := netip.MustParseAddr("203.0.113.40")
	natIP := netip.MustParseAddr("198.51.100.4")
	// WAN-side capture sees source-NAT address/port, represented by the
	// reverse of conntrack's reply tuple.
	a.sniMap["198.51.100.4|203.0.113.40|61000|443"] = sniMapEntry{
		Host: "snat-view.example", Expiry: time.Now().Add(time.Hour),
	}
	flow := Flow{
		Protocol: "tcp", Src: client, Dst: server, SrcPort: 51000, DstPort: 443,
		ReplySrc: server, ReplyDst: natIP, ReplySPort: 443, ReplyDPort: 61000,
	}
	if got := a.resolveSNI(flow, trafficClass{}); got != "snat-view.example" {
		t.Fatalf("post-SNAT forward-tuple SNI = %q", got)
	}
}

func TestAggregatorSNIRejectsConflictingPreAndPostNATObservations(t *testing.T) {
	cfg := Config{OutputDir: t.TempDir(), AppsMap: filepath.Join(t.TempDir(), "apps.map"), Interval: time.Second, HistoryKeep: 1}
	a := NewAggregator(cfg)
	expiry := time.Now().Add(time.Hour)
	a.sniMap["203.0.113.9|192.168.1.22|51000|9443"] = sniMapEntry{Host: "one.example", Expiry: expiry}
	a.sniMap["203.0.113.9|198.51.100.2|51000|443"] = sniMapEntry{Host: "two.example", Expiry: expiry}
	flow := Flow{
		Protocol: "tcp",
		Src:      netip.MustParseAddr("203.0.113.9"), Dst: netip.MustParseAddr("198.51.100.2"),
		SrcPort: 51000, DstPort: 443,
		ReplySrc: netip.MustParseAddr("192.168.1.22"), ReplyDst: netip.MustParseAddr("203.0.113.9"),
		ReplySPort: 9443, ReplyDPort: 51000,
	}
	if got := a.resolveSNI(flow, trafficClass{inOriginal: true}); got != "" {
		t.Fatalf("conflicting NAT capture names were not rejected: %q", got)
	}
}

func TestSNIMapVersionCacheAndTTLExpiry(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	verPath := mapPath + ".ver"
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	row := func(host string, expiry int64) string {
		return "192.0.2.10\t198.51.100.20\t52345\t443\t" + host + "\t" + fmt.Sprint(expiry) + "\n"
	}
	write(mapPath, row("first.example.com", 1100))
	write(verPath, "generation-1\n")
	a := NewAggregator(Config{SNIMap: mapPath})
	t0 := time.Unix(1000, 0)
	a.loadSNIMap(t0)
	firstGeneration := a.sniMapGeneration
	if firstGeneration == 0 {
		t.Fatal("initial SNI map load did not advance generation")
	}
	key := "192.0.2.10|198.51.100.20|52345|443"
	if got := a.sniMap[key].Host; got != "first.example.com" {
		t.Fatalf("initial SNI map host = %q", got)
	}

	// The data file is deliberately changed without a new commit marker.
	write(mapPath, row("other.example.net", 1100))
	a.loadSNIMap(t0.Add(time.Second))
	if a.sniMapGeneration != firstGeneration {
		t.Fatalf("unchanged SNI token advanced generation: %d -> %d", firstGeneration, a.sniMapGeneration)
	}
	if got := a.sniMap[key].Host; got != "first.example.com" {
		t.Fatalf("SNI map reloaded without a version change: %q", got)
	}

	write(verPath, "generation-2\n")
	a.loadSNIMap(t0.Add(2 * time.Second))
	if a.sniMapGeneration == firstGeneration {
		t.Fatal("new SNI commit marker did not advance generation")
	}
	if got := a.sniMap[key].Host; got != "other.example.net" {
		t.Fatalf("SNI map did not reload on version change: %q", got)
	}
	a.loadSNIGlobal(t0.Add(2 * time.Second))
	if got := a.L().sniIP["198.51.100.20"].Host; got != "other.example.net" {
		t.Fatalf("global SNI fallback was not rebuilt from versioned rows: %q", got)
	}

	// Expiry remains time-based even when the map generation stays the same.
	a.loadSNIMap(time.Unix(1101, 0))
	if _, ok := a.sniMap[key]; ok {
		t.Fatal("expired SNI entry remained active with an unchanged version token")
	}
	a.loadSNIGlobal(time.Unix(1101, 0))
	if _, ok := a.L().sniIP["198.51.100.20"]; ok {
		t.Fatal("expired SNI entry remained in the global fallback")
	}
}

func TestSNIMapWithoutVersionMarkerReloadsForLegacyWriter(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	write := func(host string) {
		t.Helper()
		row := "192.0.2.10\t198.51.100.20\t52345\t443\t" + host + "\t2000\n"
		if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("first.example.com")
	a := NewAggregator(Config{SNIMap: mapPath})
	now := time.Unix(1500, 0)
	key := "192.0.2.10|198.51.100.20|52345|443"
	a.loadSNIMap(now)
	write("second.example.com")
	a.loadSNIMap(now.Add(time.Second))
	if got := a.sniMap[key].Host; got != "second.example.com" {
		t.Fatalf("unversioned SNI map was not reread: %q", got)
	}
}

func TestSNIReaderDropsDestroyedTupleButAllowsFreshHandshake(t *testing.T) {
	out := t.TempDir()
	now := time.Unix(1_800_000_700, 0)
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 51000, dport: 443}
	oldLearned := now.Add(-time.Minute).UnixNano()
	line := fmt.Sprintf("%s\t%s\t%d\t%d\told.example.net\t%d\t%d\n", key.client, key.server, key.sport, key.dport, now.Add(time.Hour).Unix(), oldLearned)
	if err := os.WriteFile(filepath.Join(out, "sni.map"), []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "sni.map.ver"), []byte("1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cutoff := now.UnixNano()
	state := fmt.Sprintf("version\t1\n%s\t%s\t%d\t%d\t%d\n", key.client, key.server, key.sport, key.dport, cutoff)
	if err := os.WriteFile(filepath.Join(out, sniInvalidationFile), []byte(state), 0600); err != nil {
		t.Fatal(err)
	}

	r := newSNIReader(out, time.Hour)
	if err := r.load(now); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.entries[key]; ok {
		t.Fatal("destroyed tuple SNI cache entry survived reader load")
	}

	// A new ClientHello for a reused tuple after the destroy cutoff is valid.
	freshAt := now.Add(time.Second)
	r.learn(key, "new.example.org", freshAt)
	if err := r.flush(freshAt, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "sni.map"))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(strings.TrimSpace(string(data)), "\t")
	if len(fields) < 7 || fields[4] != "new.example.org" {
		t.Fatalf("fresh SNI row=%q, want new hostname and learnedAt", string(data))
	}
	learnedAt, err := strconv.ParseInt(fields[6], 10, 64)
	if err != nil || learnedAt <= cutoff {
		t.Fatalf("fresh learnedAt=%d err=%v, want > invalidation cutoff %d", learnedAt, err, cutoff)
	}
}

func TestSNIReaderRejectsPublicationFromOldCaptureGeneration(t *testing.T) {
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "capture.generation"), []byte("8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := []byte("keep\n")
	mapPath := filepath.Join(out, "sni.map")
	if err := os.WriteFile(mapPath, before, 0600); err != nil {
		t.Fatal(err)
	}
	r := newSNIReader(out, time.Hour)
	r.captureGeneration = "7"
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 51000, dport: 443}
	r.learn(key, "stale.example.net", time.Now())
	if err := r.flush(time.Now(), true); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("old capture generation published map contents %q", string(after))
	}
}

func TestAggregatorConntrackIdentityChangeInvalidatesOnlyMatchingSNITuples(t *testing.T) {
	out := t.TempDir()
	cfg := Config{OutputDir: out, Interval: time.Second, SNIMap: filepath.Join(out, "sni.map")}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=198.51.100.20 sport=51000 dport=443 packets=10 bytes=1000 src=198.51.100.20 dst=192.0.2.10 sport=443 dport=51000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	keys := flowSNITupleKeys(flow)
	if keys[0] == "" || keys[1] != "" {
		t.Fatalf("flow SNI keys=%v, expected original client tuple only", keys)
	}
	a.previous[flow.Key()] = flowBaseline{Bytes: flow.Bytes, Packets: flow.Packets, LastSeen: time.Now(), SNIKeys: keys}
	now := time.Unix(1_800_000_800, 0)
	a.invalidateConntrackFlowAt(flow.Key(), now)
	if a.sniInvalidations[keys[0]] != now.UnixNano() {
		t.Fatalf("SNI invalidation=%d want %d", a.sniInvalidations[keys[0]], now.UnixNano())
	}
	if _, ok := a.previous[flow.Key()]; ok {
		t.Fatal("invalidated flow baseline survived")
	}
	state, err := readSNIInvalidationState(filepath.Join(out, sniInvalidationFile))
	if err != nil {
		t.Fatal(err)
	}
	if state.Version == 0 || state.Keys[keys[0]] != now.UnixNano() {
		t.Fatalf("published SNI invalidation state=%+v", state)
	}
}

func TestConntrackIdentityChangeInvalidatesPreAndPostNATSNITuples(t *testing.T) {
	out := t.TempDir()
	cfg := Config{OutputDir: out, Interval: time.Second, SNIMap: filepath.Join(out, "sni.map")}
	a := NewAggregator(cfg)
	flow := Flow{
		Protocol: "tcp",
		// Original tuple before DNAT: remote:51000 -> public:443.
		Src: netip.MustParseAddr("203.0.113.9"), Dst: netip.MustParseAddr("198.51.100.2"),
		SrcPort: 51000, DstPort: 443,
		// Reply tuple carries the final backend and translated service port.
		ReplySrc: netip.MustParseAddr("192.168.1.22"), ReplyDst: netip.MustParseAddr("203.0.113.9"),
		ReplySPort: 9443, ReplyDPort: 51000,
	}
	keys := flowSNITupleKeys(flow)
	if keys[0] != "203.0.113.9|198.51.100.2|51000|443" || keys[1] != "203.0.113.9|192.168.1.22|51000|9443" {
		t.Fatalf("pre-/post-NAT SNI keys = %v", keys)
	}
	a.previous[flow.Key()] = flowBaseline{Bytes: flow.Bytes, Packets: flow.Packets, LastSeen: time.Now(), SNIKeys: keys}
	now := time.Unix(1_800_000_850, 0)
	a.invalidateConntrackFlowAt(flow.Key(), now)
	for _, key := range keys {
		if key == "" || a.sniInvalidations[key] != now.UnixNano() {
			t.Fatalf("SNI key %q invalidation=%d, want %d", key, a.sniInvalidations[key], now.UnixNano())
		}
	}
}

func TestConfirmedConntrackGenerationFlushInvalidatesAllSNICacheRows(t *testing.T) {
	out := t.TempDir()
	mapPath := filepath.Join(out, "sni.map")
	versionPath := mapPath + ".ver"
	now := time.Unix(1_800_000_900, 0)
	row := fmt.Sprintf("192.0.2.10\t198.51.100.20\t51000\t443\told.example.net\t%d\t%d\n", now.Add(time.Hour).Unix(), now.Add(-time.Second).UnixNano())
	if err := os.WriteFile(mapPath, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{OutputDir: out, Interval: time.Second, SNIMap: mapPath})
	a.loadSNIMap(now)
	if len(a.sniMap) != 1 {
		t.Fatalf("initial SNI cache rows=%d, want 1", len(a.sniMap))
	}
	a.resetConntrackGenerationAt(now)
	a.loadSNIMap(now.Add(time.Second))
	if len(a.sniMap) != 0 {
		t.Fatal("SNI tuple row survived confirmed conntrack generation flush")
	}
	a.loadSNIGlobal(now.Add(time.Second))
	if _, ok := a.L().sniIP["198.51.100.20"]; ok {
		t.Fatal("global SNI fallback survived confirmed conntrack generation flush")
	}
	state, err := readSNIInvalidationState(filepath.Join(out, sniInvalidationFile))
	if err != nil {
		t.Fatal(err)
	}
	if state.AllBefore != now.UnixNano() {
		t.Fatalf("global SNI invalidation=%d want %d", state.AllBefore, now.UnixNano())
	}
}

func TestConfiguredSNITTLMatchesLegacyPositiveIntegerContract(t *testing.T) {
	noEnv := func(string) (string, bool) { return "", false }
	for _, tc := range []struct {
		name string
		uci  string
		want time.Duration
	}{
		{name: "default", uci: "", want: 4 * time.Hour},
		{name: "minimum", uci: "60", want: 60 * time.Second},
		{name: "seven days", uci: "604800", want: 7 * 24 * time.Hour},
		{name: "above seven days remains valid", uci: "604801", want: 604801 * time.Second},
		{name: "zero rejected by pint", uci: "0", want: 4 * time.Hour},
		{name: "negative rejected", uci: "-60", want: 4 * time.Hour},
		{name: "not a decimal integer", uci: "60s", want: 4 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := configuredSNITTL(map[string]string{"sni_ttl": tc.uci}, noEnv)
			if got != tc.want {
				t.Fatalf("configuredSNITTL(%q)=%s want %s", tc.uci, got, tc.want)
			}
		})
	}

	env := func(string) (string, bool) { return "604801", true }
	if got := configuredSNITTL(map[string]string{"sni_ttl": "60"}, env); got != 604801*time.Second {
		t.Fatalf("explicit environment value=%s want %s", got, 604801*time.Second)
	}
	invalidEnv := func(string) (string, bool) { return "not-numeric", true }
	if got := configuredSNITTL(map[string]string{"sni_ttl": "604801"}, invalidEnv); got != 4*time.Hour {
		t.Fatalf("invalid explicit environment value=%s want fallback %s", got, 4*time.Hour)
	}
}

func TestSNIMapUnreadablePublishedGenerationClearsPreviousSnapshot(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	verPath := mapPath + ".ver"
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	row := "192.0.2.10\t198.51.100.20\t52345\t443\tfirst.example.net\t2000\n"
	write(mapPath, row)
	write(verPath, "generation-1\n")
	a := NewAggregator(Config{SNIMap: mapPath})
	now := time.Unix(1500, 0)
	a.loadSNIMap(now)
	if len(a.sniMap) != 1 {
		t.Fatalf("initial SNI map = %#v", a.sniMap)
	}
	generation := a.sniMapGeneration

	if err := os.Remove(mapPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mapPath, 0700); err != nil {
		t.Fatal(err)
	}
	write(verPath, "generation-2\n")
	a.loadSNIMap(now.Add(time.Second))
	if a.sniMapVersion != "generation-2" || len(a.sniMapRows) != 0 || len(a.sniMap) != 0 || a.sniMapGeneration != generation+1 {
		t.Fatalf("unreadable SNI replacement retained old rows: version=%q generation=%d rows=%#v map=%#v", a.sniMapVersion, a.sniMapGeneration, a.sniMapRows, a.sniMap)
	}

	// A row written under an already committed marker must stay invisible;
	// the producer must publish another marker after replacing the data file.
	if err := os.Remove(mapPath); err != nil {
		t.Fatal(err)
	}
	write(mapPath, row)
	a.loadSNIMap(now.Add(2 * time.Second))
	if len(a.sniMap) != 0 {
		t.Fatalf("SNI map reloaded without a new commit marker: %#v", a.sniMap)
	}
	write(verPath, "generation-3\n")
	a.loadSNIMap(now.Add(3 * time.Second))
	if len(a.sniMap) != 1 {
		t.Fatalf("SNI map did not reload after new commit marker: %#v", a.sniMap)
	}
}

func TestAggregatorSNIMapAcceptsEveryValidServerPortLikeOriginalAWK(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "sni.map")
	verPath := mapPath + ".ver"
	now := time.Unix(1_800_000_000, 0)
	rows := strings.Join([]string{
		"192.0.2.10\t198.51.100.20\t51000\t80\tweb.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51001\t8080\tadmin.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51002\t65535\tmaxport.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t70000\t443\twide-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t00080\t443\tleading-zero-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t9007199254740993\t443\tawk-rounded-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t9223372036854775807\t443\tawk-scientific-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t00080\t00080\tleading-zero-destination-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t+80\t443\tinvalid-source-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51005\t+443\tinvalid-destination-port.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51003\t0\tzeroport.example\t1800000100",
		"192.0.2.10\t198.51.100.20\t51004\t65536\toverflow.example\t1800000100",
	}, "\n") + "\n"
	if err := os.WriteFile(mapPath, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(verPath, []byte("generation-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(Config{SNIMap: mapPath})
	a.loadSNIMap(now)

	for _, tc := range []struct {
		key  string
		host string
	}{
		{"192.0.2.10|198.51.100.20|51000|80", "web.example"},
		{"192.0.2.10|198.51.100.20|51001|8080", "admin.example"},
		{"192.0.2.10|198.51.100.20|51002|65535", "maxport.example"},
		{"192.0.2.10|198.51.100.20|70000|443", "wide-source-port.example"},
		{"192.0.2.10|198.51.100.20|80|443", "leading-zero-source-port.example"},
		{"192.0.2.10|198.51.100.20|9007199254740992|443", "awk-rounded-source-port.example"},
		{"192.0.2.10|198.51.100.20|9.22337e+18|443", "awk-scientific-source-port.example"},
		{"192.0.2.10|198.51.100.20|80|80", "leading-zero-destination-port.example"},
	} {
		key := tc.key
		found := false
		for _, row := range a.sniMapRows {
			if row.Host == tc.host && row.Key == key {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("valid SNI tuple %q row %q not loaded; rows=%#v", tc.key, tc.host, a.sniMapRows)
		}
	}
	for _, host := range []string{"zeroport.example", "overflow.example", "invalid-source-port.example", "invalid-destination-port.example"} {
		for _, row := range a.sniMapRows {
			if row.Host == host {
				t.Errorf("invalid destination port row %q was loaded", host)
			}
		}
	}
}

func TestFlowSNITupleInvalidationIncludesNonTLSPortsLikeOriginalAWK(t *testing.T) {
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.10 dst=198.51.100.20 sport=51000 dport=8080 packets=10 bytes=1000 src=198.51.100.20 dst=192.0.2.10 sport=8080 dport=51000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	keys := flowSNITupleKeys(flow)
	want := sniTupleKey("192.0.2.10", "198.51.100.20", 51000, 8080)
	if keys[0] != want || keys[1] != "" {
		t.Fatalf("non-TLS TCP tuple invalidation keys=%v, want [%q empty]", keys, want)
	}
}
