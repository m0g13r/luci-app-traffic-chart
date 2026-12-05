package traffic

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testTLSExtension struct {
	typ   uint16
	value []byte
}

func makeFingerprintClientHello(legacyVersion uint16, ciphers []uint16, extensions []testTLSExtension) ([]byte, []byte) {
	body := make([]byte, 0, 512)
	body = append(body, byte(legacyVersion>>8), byte(legacyVersion))
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // session ID
	cipherBytes := make([]byte, 2*len(ciphers))
	for i, cipher := range ciphers {
		binary.BigEndian.PutUint16(cipherBytes[i*2:], cipher)
	}
	body = append(body, byte(len(cipherBytes)>>8), byte(len(cipherBytes)))
	body = append(body, cipherBytes...)
	body = append(body, 1, 0) // null compression
	if len(extensions) > 0 {
		var extBytes []byte
		for _, extension := range extensions {
			extBytes = append(extBytes, byte(extension.typ>>8), byte(extension.typ), byte(len(extension.value)>>8), byte(len(extension.value)))
			extBytes = append(extBytes, extension.value...)
		}
		body = append(body, byte(len(extBytes)>>8), byte(len(extBytes)))
		body = append(body, extBytes...)
	}
	handshake := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{22, 3, 1, byte(len(handshake) >> 8), byte(len(handshake))}
	record = append(record, handshake...)
	return record, handshake
}

func tlsSNIExtension(host string) []byte {
	name := []byte(host)
	entry := []byte{0, byte(len(name) >> 8), byte(len(name))}
	entry = append(entry, name...)
	list := []byte{byte(len(entry) >> 8), byte(len(entry))}
	list = append(list, entry...)
	return list
}

func tlsALPNExtension(protocols ...string) []byte {
	var list []byte
	for _, protocol := range protocols {
		list = append(list, byte(len(protocol)))
		list = append(list, protocol...)
	}
	value := []byte{byte(len(list) >> 8), byte(len(list))}
	return append(value, list...)
}

func tlsSelectedALPNExtension(protocol string) []byte {
	name := []byte(protocol)
	listLen := len(name) + 1
	value := []byte{byte(listLen >> 8), byte(listLen), byte(len(name))}
	return append(value, name...)
}

func makeTLSServerHelloRecord(version, cipher uint16, extensions []testTLSExtension) []byte {
	body := make([]byte, 0, 256)
	body = append(body, byte(version>>8), byte(version))
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // empty session ID echo
	body = append(body, byte(cipher>>8), byte(cipher))
	body = append(body, 0) // null compression
	var extBytes []byte
	for _, extension := range extensions {
		extBytes = append(extBytes, byte(extension.typ>>8), byte(extension.typ), byte(len(extension.value)>>8), byte(len(extension.value)))
		extBytes = append(extBytes, extension.value...)
	}
	body = append(body, byte(len(extBytes)>>8), byte(len(extBytes)))
	body = append(body, extBytes...)
	handshake := []byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{22, 3, 3, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}

func TestTLSServerHelloFingerprintJA3SUsesSalesforceFieldOrder(t *testing.T) {
	record := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}, {typ: 51}})
	got, raw, ok := parseTLSServerHelloRecord(record)
	if !ok {
		t.Fatal("TLS ServerHello did not parse")
	}
	if raw != "771,4865,43-51" {
		t.Fatalf("JA3S raw = %q, want %q", raw, "771,4865,43-51")
	}
	if got != "f4febc55ea12b31ae17cfb7e614afda8" {
		t.Fatalf("JA3S hash = %q, want reference MD5 of raw field vector", got)
	}
}

func TestTLSServerHelloFingerprintJA3SGREASEAndEmptyExtensions(t *testing.T) {
	greased := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 0x0a0a}, {typ: 43, value: []byte{3, 4}}, {typ: 0x1a1a}, {typ: 51}})
	plain := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}, {typ: 51}})
	greasedHash, greasedRaw, ok := parseTLSServerHelloRecord(greased)
	if !ok {
		t.Fatal("GREASE ServerHello did not parse")
	}
	plainHash, plainRaw, ok := parseTLSServerHelloRecord(plain)
	if !ok {
		t.Fatal("plain ServerHello did not parse")
	}
	if greasedHash != plainHash || greasedRaw != plainRaw {
		t.Fatalf("GREASE changed JA3S: %q/%q vs %q/%q", greasedHash, greasedRaw, plainHash, plainRaw)
	}

	empty := makeTLSServerHelloRecord(0x0303, 0x002f, nil)
	emptyHash, emptyRaw, ok := parseTLSServerHelloRecord(empty)
	if !ok || emptyRaw != "771,47," || emptyHash != "5397c414a9ebeaff1bf18b70ca22eaa0" {
		t.Fatalf("empty-extension JA3S = %q / %q / ok=%v", emptyHash, emptyRaw, ok)
	}
}

func TestTLSServerHelloFingerprintJA4SMatchesFoxIOReference(t *testing.T) {
	// FoxIO's published example: t13 / two ServerHello extensions / no ALPN,
	// TLS_AES_128_GCM_SHA256, and SHA-256("002b,0033")[:12].
	record := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
		{typ: 43, value: []byte{3, 4}},
		{typ: 51, value: []byte{0, 29, 0, 1, 1}},
	})
	fingerprints, ok := parseTLSServerHelloFingerprints(record, 't')
	if !ok {
		t.Fatal("reference TLS ServerHello did not parse")
	}
	if got, want := fingerprints.JA4S, "t130200_1301_a56c5b993250"; got != want {
		t.Fatalf("JA4S = %q, want FoxIO reference %q", got, want)
	}
	if fingerprints.JA3S != "f4febc55ea12b31ae17cfb7e614afda8" {
		t.Fatalf("JA3S changed while adding JA4S: %q", fingerprints.JA3S)
	}
}

func TestTLSServerHelloFingerprintJA4SUsesSelectedALPNAndLegacyVersion(t *testing.T) {
	// TLS 1.2 has no supported_versions ServerHello extension; JA4S falls back
	// to legacy_version and fingerprints the single ALPN selected by the server.
	record := makeTLSServerHelloRecord(0x0303, 0xc030, []testTLSExtension{
		{typ: 16, value: tlsSelectedALPNExtension("h2")},
	})
	fingerprints, ok := parseTLSServerHelloFingerprints(record, 't')
	if !ok {
		t.Fatal("TLS 1.2 ServerHello with selected ALPN did not parse")
	}
	if !strings.HasPrefix(fingerprints.JA4S, "t1201h2_c030_") {
		t.Fatalf("JA4S did not use TLS 1.2 and selected h2 ALPN: %q", fingerprints.JA4S)
	}
}

func TestTLSServerHelloFingerprintJA4SNonASCIIALPNEndpointUsesNine(t *testing.T) {
	record := makeTLSServerHelloRecord(0x0303, 0xc030, []testTLSExtension{
		{typ: 16, value: tlsSelectedALPNExtension(string([]byte{0xff, '2'}))},
	})
	fingerprints, ok := parseTLSServerHelloFingerprints(record, 't')
	if !ok {
		t.Fatal("ServerHello with a non-ASCII ALPN endpoint did not parse")
	}
	if !strings.HasPrefix(fingerprints.JA4S, "t120192_c030_") {
		t.Fatalf("JA4S non-ASCII ALPN token = %q, want prefix t120192_c030_", fingerprints.JA4S)
	}
}

func TestTLSServerHelloFingerprintJA4SRejectsMalformedSelectedALPN(t *testing.T) {
	for _, value := range [][]byte{
		{2, 'h', '2'},       // missing ProtocolNameList two-byte length
		{0, 4, 2, 'h', '2'}, // outer vector length does not match
		{0, 3, 0},           // empty selected ProtocolName
		{0, 4, 1, 'h', 1},   // more than one selected name / inconsistent list
	} {
		record := makeTLSServerHelloRecord(0x0303, 0xc030, []testTLSExtension{{typ: 16, value: value}})
		if _, ok := parseTLSServerHelloFingerprints(record, 't'); ok {
			t.Fatalf("malformed ServerHello ALPN extension parsed: %x", value)
		}
	}
}

func TestTLSServerHelloFingerprintJA4SKeepsGREASEInWireOrder(t *testing.T) {
	greased := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
		{typ: 0x0a0a}, {typ: 43, value: []byte{3, 4}}, {typ: 0x1a1a}, {typ: 51},
	})
	plain := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
		{typ: 43, value: []byte{3, 4}}, {typ: 51},
	})
	greasedFP, ok := parseTLSServerHelloFingerprints(greased, 't')
	if !ok {
		t.Fatal("GREASE ServerHello did not parse")
	}
	plainFP, ok := parseTLSServerHelloFingerprints(plain, 't')
	if !ok {
		t.Fatal("plain ServerHello did not parse")
	}
	if greasedFP.JA3S != plainFP.JA3S {
		t.Fatalf("JA3S should omit GREASE: greased=%s plain=%s", greasedFP.JA3S, plainFP.JA3S)
	}
	if greasedFP.JA4S == plainFP.JA4S || !strings.HasPrefix(greasedFP.JA4S, "t130400_") {
		t.Fatalf("JA4S should count and retain GREASE in wire order: greased=%s plain=%s", greasedFP.JA4S, plainFP.JA4S)
	}
}

func TestTLSServerHelloFingerprintJA4SEmptyExtensionsAndTransport(t *testing.T) {
	record := makeTLSServerHelloRecord(0x0303, 0x002f, nil)
	fingerprints, ok := parseTLSServerHelloFingerprints(record, 't')
	if !ok || fingerprints.JA4S != "t120000_002f_000000000000" {
		t.Fatalf("empty JA4S = %#v ok=%v", fingerprints, ok)
	}
	if _, ok := parseTLSServerHelloFingerprints(record, 'x'); ok {
		t.Fatal("unknown JA4S transport accepted")
	}
}

func TestValidJA4SFingerprintAndPairRule(t *testing.T) {
	ja4 := "t13d1517h2_8daaf6152771_cb7bf5808d99"
	ja4s := "t130200_1301_a56c5b993250"
	if !validJA4Fingerprint("t13d1517H2_8daaf6152771_cb7bf5808d99") || !validJA4SFingerprint("t1302H2_1301_a56c5b993250") {
		t.Fatal("JA4/JA4S validator rejected case-sensitive ALPN endpoint characters")
	}
	if !validJA4SFingerprint(ja4s) || !validJA4SPairRule(ja4+":"+ja4s) {
		t.Fatal("valid JA4S fingerprint/pair was rejected")
	}
	for _, invalid := range []string{"t1302_1301_a56c5b993250", "x130200_1301_a56c5b993250", "t130200_1301_not-a-hash", "t13xx00_1301_a56c5b993250"} {
		if validJA4SFingerprint(invalid) {
			t.Fatalf("invalid JA4S fingerprint accepted: %q", invalid)
		}
	}
}

func TestTLSServerHelloFingerprintRejectsMalformedRecords(t *testing.T) {
	record := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}})
	for _, cut := range []int{0, 4, 8, len(record) - 1} {
		if _, _, ok := parseTLSServerHelloRecord(record[:cut]); ok {
			t.Fatalf("truncated ServerHello of %d bytes parsed", cut)
		}
	}
	bad := append([]byte(nil), record...)
	// Corrupt the extension length so the parser must reject the entire vector.
	bad[47]++
	if _, _, ok := parseTLSServerHelloRecord(bad); ok {
		t.Fatal("ServerHello with inconsistent extension length parsed")
	}
}

func TestSNIReaderAssociatesServerHelloWithPreviouslyObservedClientHello(t *testing.T) {
	out := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	r := newSNIReader(out, time.Hour)
	clientHello, _ := ja4ReferenceClientHello()
	clientRaw := makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, clientHello)
	clientPacket, ok := parseNetworkPacket(clientRaw)
	if !ok {
		t.Fatal("ClientHello packet did not decode")
	}
	r.processNetworkPacket(clientPacket, now)
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 52345, dport: 443}
	if _, ok := r.tlsFingerprints[key]; !ok {
		t.Fatal("ClientHello fingerprint was not recorded before ServerHello")
	}

	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}, {typ: 51}})
	const firstSeq = uint32(9000)
	for offset := 0; offset < len(serverHello); {
		end := offset + 9
		if end > len(serverHello) {
			end = len(serverHello)
		}
		raw := makeIPv4TCPPacket("198.51.100.20", "192.0.2.10", 443, 52345, firstSeq+uint32(offset), serverHello[offset:end])
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatalf("ServerHello segment %d did not decode", offset)
		}
		r.processNetworkPacket(packet, now.Add(time.Duration(offset+1)*time.Millisecond))
		offset = end
	}
	want := "f4febc55ea12b31ae17cfb7e614afda8"
	if got := r.tlsFingerprints[key].Fingerprint.JA3S; got != want {
		t.Fatalf("learned JA3S = %q, want %q", got, want)
	}
	if got, want := r.tlsFingerprints[key].Fingerprint.JA4S, "t130200_1301_a56c5b993250"; got != want {
		t.Fatalf("learned JA4S = %q, want %q", got, want)
	}
	if len(r.serverStreams) != 0 {
		t.Fatalf("completed ServerHello stream retained: %#v", r.serverStreams)
	}
	if err := r.flush(now.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, tlsFingerprintMapFile))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(strings.TrimSuffix(string(data), "\n"), "\t")
	if len(fields) != 15 || fields[10] != want || fields[11] != "t130200_1301_a56c5b993250" ||
		fields[12] != "0304" || fields[13] != "1301" || fields[14] != "" {
		t.Fatalf("persisted TLS fingerprint row = %#v; raw=%q", fields, data)
	}
	r2 := newSNIReader(out, time.Hour)
	if err := r2.load(now.Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := r2.tlsFingerprints[key].Fingerprint.JA3S; got != want {
		t.Fatalf("reloaded JA3S = %q, want %q", got, want)
	}
	if got, want := r2.tlsFingerprints[key].Fingerprint.JA4S, "t130200_1301_a56c5b993250"; got != want {
		t.Fatalf("reloaded JA4S = %q, want %q", got, want)
	}
}

func TestSNIReaderPreservesJA3SWhenClientHelloIsRetransmitted(t *testing.T) {
	r := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_100, 0)
	clientHello, _ := ja4ReferenceClientHello()
	clientRaw := makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, clientHello)
	clientPacket, ok := parseNetworkPacket(clientRaw)
	if !ok {
		t.Fatal("ClientHello packet did not decode")
	}
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 52345, dport: 443}
	r.processNetworkPacket(clientPacket, now)
	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}, {typ: 51}})
	serverRaw := makeIPv4TCPPacket("198.51.100.20", "192.0.2.10", 443, 52345, 9000, serverHello)
	serverPacket, ok := parseNetworkPacket(serverRaw)
	if !ok {
		t.Fatal("ServerHello packet did not decode")
	}
	r.processNetworkPacket(serverPacket, now.Add(time.Millisecond))
	const want = "f4febc55ea12b31ae17cfb7e614afda8"
	if got := r.tlsFingerprints[key].Fingerprint.JA3S; got != want {
		t.Fatalf("initial JA3S=%q, want %q", got, want)
	}
	// The same ClientHello retransmitted at the original sequence restarts a
	// fresh assembly after the completed stream was removed.
	clientPacket.seq += 0
	r.processNetworkPacket(clientPacket, now.Add(2*time.Millisecond))
	if got := r.tlsFingerprints[key].Fingerprint.JA3S; got != want {
		t.Fatalf("retransmitted ClientHello erased JA3S: got %q want %q", got, want)
	}
	if got, want := r.tlsFingerprints[key].Fingerprint.JA4S, "t130200_1301_a56c5b993250"; got != want {
		t.Fatalf("retransmitted ClientHello erased JA4S: got %q want %q", got, want)
	}
}

func TestTCPJA3SDoesNotAttachToQUICFingerprintWithSameTuple(t *testing.T) {
	r := newSNIReader(t.TempDir(), time.Hour)
	now := time.Now()
	fp, ok := parseTLSClientHelloRecord(ja4ReferenceClientHelloRecordForTest(), 'q')
	if !ok {
		t.Fatal("QUIC ClientHello did not parse")
	}
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 52345, dport: 443}
	r.learnTLSFingerprint(key, fp, now)
	response := networkPacket{
		src: netip.MustParseAddr(key.server), dst: netip.MustParseAddr(key.client),
		protocol: ipProtoTCP, srcPort: key.dport, dstPort: key.sport,
	}
	if r.hasTLSClientFlowForServerPacketAt(response, now) {
		t.Fatal("QUIC fingerprint with same IP/ports was treated as a TCP ClientHello")
	}
	r.learnTLSServerFingerprint(key, "f4febc55ea12b31ae17cfb7e614afda8", now)
	if got := r.tlsFingerprints[key].Fingerprint.JA3S; got != "" {
		t.Fatalf("JA3S was attached to QUIC-only row: %q", got)
	}
}

func TestSNIReaderIgnoresUnsolicitedServerHello(t *testing.T) {
	r := newSNIReader(t.TempDir(), time.Hour)
	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, nil)
	raw := makeIPv4TCPPacket("198.51.100.20", "192.0.2.10", 443, 52345, 9000, serverHello)
	packet, ok := parseNetworkPacket(raw)
	if !ok {
		t.Fatal("ServerHello packet did not decode")
	}
	r.processNetworkPacket(packet, time.Now())
	if len(r.tlsFingerprints) != 0 || len(r.serverStreams) != 0 {
		t.Fatalf("unsolicited ServerHello created fingerprint state: %#v / %#v", r.tlsFingerprints, r.serverStreams)
	}
}

func tlsU16Vector(values ...uint16) []byte {
	value := make([]byte, 2, 2+2*len(values))
	binary.BigEndian.PutUint16(value, uint16(2*len(values)))
	for _, number := range values {
		value = append(value, byte(number>>8), byte(number))
	}
	return value
}

func ja3ReferenceClientHello() []byte {
	ciphers := []uint16{47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4}
	extensions := []testTLSExtension{
		{typ: 0, value: tlsSNIExtension("example.com")},
		{typ: 10, value: tlsU16Vector(23, 24, 25)},
		{typ: 11, value: []byte{1, 0}},
	}
	record, _ := makeFingerprintClientHello(0x0301, ciphers, extensions)
	return record
}

func ja4ReferenceClientHello() ([]byte, []byte) {
	ciphers := []uint16{
		0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
		0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
	signatures := tlsU16Vector(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
	extensions := []testTLSExtension{
		{typ: 0x001b},
		{typ: 0x0000, value: tlsSNIExtension("www.example.com")},
		{typ: 0x0033},
		{typ: 0x0010, value: tlsALPNExtension("h2", "http/1.1")},
		{typ: 0x4469},
		{typ: 0x0017},
		{typ: 0x002d},
		{typ: 0x000d, value: signatures},
		{typ: 0x0005},
		{typ: 0x0023},
		{typ: 0x0012},
		{typ: 0x002b, value: []byte{4, 3, 4, 3, 3}},
		{typ: 0xff01},
		{typ: 0x000b, value: []byte{1, 0}},
		{typ: 0x000a, value: tlsU16Vector(29, 23)},
		{typ: 0x0015},
	}
	return makeFingerprintClientHello(0x0303, ciphers, extensions)
}

func TestTLSClientHelloFingerprintJA3MatchesSalesforceReferenceVector(t *testing.T) {
	fingerprint, ok := parseTLSClientHelloRecord(ja3ReferenceClientHello(), 't')
	if !ok {
		t.Fatal("JA3 reference ClientHello did not parse")
	}
	wantRaw := "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
	if fingerprint.JA3Raw != wantRaw {
		t.Fatalf("JA3 string = %q, want %q", fingerprint.JA3Raw, wantRaw)
	}
	if fingerprint.JA3 != "ada70206e40642a3e4461f35503241d5" {
		t.Fatalf("JA3 hash = %q, want Salesforce reference hash", fingerprint.JA3)
	}
	if fingerprint.Host != "example.com" {
		t.Fatalf("SNI = %q, want example.com", fingerprint.Host)
	}
}

func TestTLSClientHelloFingerprintJA4MatchesFoxIOReferenceVector(t *testing.T) {
	record, _ := ja4ReferenceClientHello()
	fingerprint, ok := parseTLSClientHelloRecord(record, 't')
	if !ok {
		t.Fatal("JA4 reference ClientHello did not parse")
	}
	const want = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	if fingerprint.JA4 != want {
		t.Fatalf("JA4 = %q, want FoxIO reference %q", fingerprint.JA4, want)
	}
	if fingerprint.ALPN != "h2" {
		t.Fatalf("first ALPN = %q, want h2", fingerprint.ALPN)
	}
}

func TestTLSClientHelloFingerprintQUICPrefixAndGREASEFiltering(t *testing.T) {
	record, handshake := ja4ReferenceClientHello()
	tcp, ok := parseTLSClientHelloRecord(record, 't')
	if !ok {
		t.Fatal("TCP ClientHello did not parse")
	}
	quic, ok := parseTLSClientHelloHandshake(handshake, 'q')
	if !ok {
		t.Fatal("QUIC ClientHello did not parse")
	}
	if !strings.HasPrefix(tcp.JA4, "t13") || !strings.HasPrefix(quic.JA4, "q13") {
		t.Fatalf("transport-specific JA4 prefixes: TCP=%q QUIC=%q", tcp.JA4, quic.JA4)
	}
	if strings.TrimPrefix(tcp.JA4, "t") != strings.TrimPrefix(quic.JA4, "q") {
		t.Fatalf("TCP/QUIC fingerprint remainder differs: %q vs %q", tcp.JA4, quic.JA4)
	}

	// Inject a GREASE cipher, extension and supported group. JA3 and JA4
	// must ignore these values while retaining all non-GREASE wire values.
	ciphers := []uint16{0x0a0a, 0x1301, 0x1302}
	extensions := []testTLSExtension{
		{typ: 0x1a1a},
		{typ: 0x0000, value: tlsSNIExtension("www.example.com")},
		{typ: 0x000a, value: tlsU16Vector(0x2a2a, 29, 23)},
	}
	greasedRecord, _ := makeFingerprintClientHello(0x0303, ciphers, extensions)
	greased, ok := parseTLSClientHelloRecord(greasedRecord, 't')
	if !ok {
		t.Fatal("GREASE ClientHello did not parse")
	}
	plainRecord, _ := makeFingerprintClientHello(0x0303, []uint16{0x1301, 0x1302}, []testTLSExtension{
		{typ: 0x0000, value: tlsSNIExtension("www.example.com")},
		{typ: 0x000a, value: tlsU16Vector(29, 23)},
	})
	plain, ok := parseTLSClientHelloRecord(plainRecord, 't')
	if !ok {
		t.Fatal("non-GREASE reference ClientHello did not parse")
	}
	if greased.JA3 != plain.JA3 || greased.JA4 != plain.JA4 {
		t.Fatalf("GREASE changed fingerprints: greased JA3/JA4=%s/%s plain=%s/%s", greased.JA3, greased.JA4, plain.JA3, plain.JA4)
	}
}

func TestTLSClientHelloFingerprintRejectsMalformedVectors(t *testing.T) {
	record, _ := ja4ReferenceClientHello()
	for _, cut := range []int{0, 4, 8, len(record) - 1} {
		if _, ok := parseTLSClientHelloRecord(record[:cut], 't'); ok {
			t.Fatalf("truncated ClientHello of %d bytes parsed", cut)
		}
	}
	if _, ok := parseTLSClientHelloRecord(record, 'x'); ok {
		t.Fatal("unknown transport parsed")
	}
}

func TestTLSFingerprintCapturePersistsEvenWithoutSNIMap(t *testing.T) {
	out := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	r := newSNIReader(out, time.Hour)
	record, _ := makeFingerprintClientHello(0x0303, []uint16{0x1301}, []testTLSExtension{{typ: 0x000a, value: tlsU16Vector(29)}})
	packetRaw := makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", 52345, 443, 1000, record)
	packet, ok := parseNetworkPacket(packetRaw)
	if !ok {
		t.Fatal("TLS packet did not decode")
	}
	r.processNetworkPacket(packet, now)
	if len(r.entries) != 0 {
		t.Fatalf("no-SNI ClientHello unexpectedly created an SNI map row: %#v", r.entries)
	}
	if len(r.tlsFingerprints) != 1 {
		t.Fatalf("no-SNI ClientHello fingerprint rows=%d, want 1", len(r.tlsFingerprints))
	}
	if err := r.flush(now.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "sni.map")); err != nil {
		t.Fatalf("force flush did not create legacy SNI map: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(out, tlsFingerprintMapFile))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(strings.TrimSuffix(string(data), "\n"), "\t")
	if len(fields) != 12 || fields[4] == "" || fields[5] == "" || fields[7] != "t" || fields[10] != "" || fields[11] != "" {
		t.Fatalf("unexpected TLS fingerprint map row: %q", data)
	}

	// Restart-time loading must not depend on sni.map existing.
	r2 := newSNIReader(out, time.Hour)
	if err := os.Remove(filepath.Join(out, "sni.map")); err != nil {
		t.Fatal(err)
	}
	if err := r2.load(now.Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(r2.tlsFingerprints) != 1 {
		t.Fatalf("reloaded fingerprint rows=%d, want 1", len(r2.tlsFingerprints))
	}
}

func TestTLSFingerprintRulesMatchJA4BeforeJA3AndReloadAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls-fingerprints")
	fp := tlsClientHelloFingerprint{JA3: "ada70206e40642a3e4461f35503241d5", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1"}
	fp.JA3S = "f4febc55ea12b31ae17cfb7e614afda8"
	fp.JA4S = "t130200_1301_a56c5b993250"
	first := "ja3\t" + fp.JA3 + "\tJA3 App\n" + "ja4\t" + fp.JA4 + "\tJA4 App\n" + "ja3s\t" + fp.JA3S + "\tJA3S App\n" + "ja3s-pair\t" + fp.JA3 + ":" + fp.JA3S + "\tJA3S Pair App\n" + "ja4s\t" + fp.JA4S + "\tJA4S App\n" + "ja4s-pair\t" + fp.JA4 + ":" + fp.JA4S + "\tJA4S Pair App\n"
	if err := os.WriteFile(path, []byte(first), 0600); err != nil {
		t.Fatal(err)
	}
	rules := &tlsFingerprintRules{}
	now := time.Unix(1_800_000_000, 0)
	rules.refresh(path, now)
	if got := rules.classify(fp); got != "JA4S Pair App" {
		t.Fatalf("JA4+JA4S pair priority classification=%q, want JA4S Pair App", got)
	}
	ja3sOnlyPair := fp
	ja3sOnlyPair.JA4S = ""
	if got := rules.classify(ja3sOnlyPair); got != "JA3S Pair App" {
		t.Fatalf("JA3+JA3S pair classification=%q, want JA3S Pair App", got)
	}
	clientOnly := fp
	clientOnly.JA3S = ""
	clientOnly.JA4S = ""
	if got := rules.classify(clientOnly); got != "JA4 App" {
		t.Fatalf("JA4 priority classification=%q, want JA4 App", got)
	}
	ja3sOnly := tlsClientHelloFingerprint{JA3S: fp.JA3S}
	if got := rules.classify(ja3sOnly); got != "JA3S App" {
		t.Fatalf("JA3S fallback classification=%q, want JA3S App", got)
	}
	ja4sOnly := tlsClientHelloFingerprint{JA4S: fp.JA4S}
	if got := rules.classify(ja4sOnly); got != "JA4S App" {
		t.Fatalf("JA4S fallback classification=%q, want JA4S App", got)
	}
	if err := os.WriteFile(path, []byte("ja4\t"+fp.JA4+"\tUpdated App\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rules.refresh(path, now.Add(4*time.Second))
	if got := rules.classify(fp); got != "Updated App" {
		t.Fatalf("reloaded classification=%q, want Updated App", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	rules.refresh(path, now.Add(8*time.Second))
	if got := rules.classify(fp); got != "" {
		t.Fatalf("removed signature file retained stale app mapping %q", got)
	}
}

func TestTLSFingerprintRulesRejectControlCharactersInAppNames(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls-fingerprints")
	fp := tlsClientHelloFingerprint{JA3: "ada70206e40642a3e4461f35503241d5", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1"}
	content := "ja4\t" + fp.JA4 + "\tApp\x01Injected\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	rules := &tlsFingerprintRules{}
	rules.refresh(path, time.Unix(1_800_000_000, 0))
	if got := rules.classify(fp); got != "" {
		t.Fatalf("control characters in app label were accepted: %q", got)
	}
}

func TestAggregatorUsesExactTLSFingerprintRuleWithoutNetify(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	record, _ := ja4ReferenceClientHello()
	fp, ok := parseTLSClientHelloRecord(record, 't')
	if !ok {
		t.Fatal("reference TLS ClientHello did not parse")
	}
	mapPath := filepath.Join(dir, "tlsfp.map")
	entry := tlsFingerprintMapEntry{
		Key:         sniKey{client: "192.168.1.22", server: "203.0.113.9", sport: 50000, dport: 443},
		Fingerprint: fp, Expiry: now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano(),
	}
	if err := os.WriteFile(mapPath, []byte(formatTLSFingerprintMapEntry(entry)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath+".ver", []byte("tlsfp-generation-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "tls-fingerprints")
	if err := os.WriteFile(rulesPath, []byte("ja4\t"+fp.JA4+"\tFingerprint App\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Apps: true, TLSFingerprintMap: mapPath, TLSFingerprintRulesFile: rulesPath,
		DomainRulesFile: filepath.Join(dir, "missing-domains"), OutputDir: dir,
		AppsMap: filepath.Join(dir, "apps.map"), DNSMap: filepath.Join(dir, "dns.map"),
		DNSOldMap: filepath.Join(dir, "dns.old"), SNIMap: filepath.Join(dir, "sni.map"),
		Interval: time.Second, LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{flow}, now)
	flow.Bytes[0] += 200
	flow.Bytes[1] += 100
	flow.Packets[0]++
	flow.Packets[1]++
	a.Poll([]Flow{flow}, now.Add(time.Second))
	counts := a.apps["Fingerprint App"]
	if counts == nil || counts.OutBytes != 200 || counts.InBytes != 100 {
		t.Fatalf("TLS fingerprint app totals=%#v apps=%#v", counts, a.apps)
	}
	state := a.L().flows[flow.Key()]
	if state == nil || state.appSrc != "tlsfp" {
		t.Fatalf("TLS fingerprint app source=%#v, want tlsfp", state)
	}
}

func TestAggregatorUsesExactJA3SSignatureWithoutNetify(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	record, _ := ja4ReferenceClientHello()
	fp, ok := parseTLSClientHelloRecord(record, 't')
	if !ok {
		t.Fatal("reference TLS ClientHello did not parse")
	}
	fp.JA3S = "f4febc55ea12b31ae17cfb7e614afda8"
	mapPath := filepath.Join(dir, tlsFingerprintMapFile)
	entry := tlsFingerprintMapEntry{
		Key:         sniKey{client: "192.168.1.22", server: "203.0.113.9", sport: 50000, dport: 443},
		Fingerprint: fp, Expiry: now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano(),
	}
	if err := os.WriteFile(mapPath, []byte(formatTLSFingerprintMapEntry(entry)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath+".ver", []byte("tlsfp-generation-ja3s\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "tls-fingerprints")
	if err := os.WriteFile(rulesPath, []byte("ja3s\t"+fp.JA3S+"\tServer Response App\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Apps: true, TLSFingerprintMap: mapPath, TLSFingerprintRulesFile: rulesPath,
		DomainRulesFile: filepath.Join(dir, "missing-domains"), OutputDir: dir,
		AppsMap: filepath.Join(dir, "apps.map"), DNSMap: filepath.Join(dir, "dns.map"),
		DNSOldMap: filepath.Join(dir, "dns.old"), SNIMap: filepath.Join(dir, "sni.map"),
		Interval: time.Second, LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{flow}, now)
	flow.Bytes[0] += 200
	flow.Bytes[1] += 100
	flow.Packets[0]++
	flow.Packets[1]++
	a.Poll([]Flow{flow}, now.Add(time.Second))
	counts := a.apps["Server Response App"]
	if counts == nil || counts.OutBytes != 200 || counts.InBytes != 100 {
		t.Fatalf("JA3S app totals=%#v apps=%#v", counts, a.apps)
	}
	if state := a.L().flows[flow.Key()]; state == nil || state.appSrc != "tlsfp" {
		t.Fatalf("JA3S app source=%#v, want tlsfp", state)
	}
}

func TestAggregatorUsesExactJA4SSignatureWithoutNetify(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	record := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}, {typ: 51}})
	serverFP, ok := parseTLSServerHelloFingerprints(record, 't')
	if !ok {
		t.Fatal("JA4S reference ServerHello did not parse")
	}
	clientRecord, _ := ja4ReferenceClientHello()
	fp, ok := parseTLSClientHelloRecord(clientRecord, 't')
	if !ok {
		t.Fatal("reference ClientHello did not parse")
	}
	fp.JA3S, fp.JA4S = serverFP.JA3S, serverFP.JA4S
	mapPath := filepath.Join(dir, tlsFingerprintMapFile)
	entry := tlsFingerprintMapEntry{
		Key:         sniKey{client: "192.168.1.22", server: "203.0.113.9", sport: 50000, dport: 443},
		Fingerprint: fp, Expiry: now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano(),
	}
	if err := os.WriteFile(mapPath, []byte(formatTLSFingerprintMapEntry(entry)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath+".ver", []byte("tlsfp-generation-ja4s\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "tls-fingerprints")
	if err := os.WriteFile(rulesPath, []byte("ja4s\t"+fp.JA4S+"\tJA4S Server App\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Apps: true, TLSFingerprintMap: mapPath, TLSFingerprintRulesFile: rulesPath,
		DomainRulesFile: filepath.Join(dir, "missing-domains"), OutputDir: dir,
		AppsMap: filepath.Join(dir, "apps.map"), DNSMap: filepath.Join(dir, "dns.map"),
		DNSOldMap: filepath.Join(dir, "dns.old"), SNIMap: filepath.Join(dir, "sni.map"),
		Interval: time.Second, LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{flow}, now)
	flow.Bytes[0] += 200
	flow.Bytes[1] += 100
	flow.Packets[0]++
	flow.Packets[1]++
	a.Poll([]Flow{flow}, now.Add(time.Second))
	counts := a.apps["JA4S Server App"]
	if counts == nil || counts.OutBytes != 200 || counts.InBytes != 100 {
		t.Fatalf("JA4S app totals=%#v apps=%#v", counts, a.apps)
	}
	state := a.L().flows[flow.Key()]
	if state == nil || state.appSrc != "tlsfp" {
		t.Fatalf("JA4S app source=%#v, want tlsfp", state)
	}
}

func TestTLSFingerprintLookupRejectsConflictingNATViews(t *testing.T) {
	fp, ok := parseTLSClientHelloRecord(ja3ReferenceClientHello(), 't')
	if !ok {
		t.Fatal("reference ClientHello did not parse")
	}
	now := time.Now()
	a := &Aggregator{tlsFingerprintMap: map[string]tlsFingerprintMapEntry{
		"192.0.2.1|198.51.100.2|50000|443": {Fingerprint: fp, ExpiryUnix: float64(now.Add(time.Hour).Unix())},
		"192.0.2.1|198.51.100.3|50000|443": {Fingerprint: tlsClientHelloFingerprint{JA3: "00000000000000000000000000000000", JA4: fp.JA4, Transport: 't'}, ExpiryUnix: float64(now.Add(time.Hour).Unix())},
	}}
	flow := Flow{
		Protocol: "tcp", Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.2"), SrcPort: 50000, DstPort: 443,
		ReplySrc: netip.MustParseAddr("198.51.100.3"), ReplyDst: netip.MustParseAddr("192.0.2.1"), ReplySPort: 443, ReplyDPort: 50000,
	}
	if _, ok := a.lookupFlowTLSFingerprint(flow, now.Unix()); ok {
		t.Fatal("conflicting original/translated fingerprints were not rejected")
	}
}

func TestTLSFingerprintLookupMergesJA3SAcrossMatchingNATViews(t *testing.T) {
	fp, ok := parseTLSClientHelloRecord(ja4ReferenceClientHelloRecordForTest(), 't')
	if !ok {
		t.Fatal("reference ClientHello did not parse")
	}
	now := time.Now()
	client := netip.MustParseAddr("192.0.2.10")
	serverBeforeNAT := netip.MustParseAddr("198.51.100.20")
	serverAfterNAT := netip.MustParseAddr("10.0.0.20")
	flow := Flow{
		Protocol: "tcp", Src: client, Dst: serverBeforeNAT, SrcPort: 52345, DstPort: 443,
		ReplySrc: serverAfterNAT, ReplyDst: client, ReplySPort: 443, ReplyDPort: 52345,
	}
	withJA3S := fp
	withJA3S.JA3S = "f4febc55ea12b31ae17cfb7e614afda8"
	withJA3S.JA4S = "t130200_1301_a56c5b993250"
	plain := fp
	a := &Aggregator{tlsFingerprintMap: map[string]tlsFingerprintMapEntry{
		"192.0.2.10|198.51.100.20|52345|443": {Fingerprint: withJA3S, ExpiryUnix: float64(now.Add(time.Hour).Unix())},
		"192.0.2.10|10.0.0.20|52345|443":     {Fingerprint: plain, ExpiryUnix: float64(now.Add(time.Hour).Unix())},
	}}
	got, found := a.lookupFlowTLSFingerprint(flow, now.Unix())
	if !found || got.JA3S != withJA3S.JA3S || got.JA4S != withJA3S.JA4S {
		t.Fatalf("NAT tuple merge lost server fingerprints: got=%#v found=%v", got, found)
	}
}

func TestTLSFingerprintMapLineRoundTrip(t *testing.T) {
	now := time.Now()
	fp, ok := parseTLSClientHelloRecord(ja4ReferenceClientHelloRecordForTest(), 'q')
	if !ok {
		t.Fatal("QUIC-compatible test ClientHello did not parse")
	}
	fp.JA3S = "f4febc55ea12b31ae17cfb7e614afda8"
	fp.JA4S = "t130200_1301_a56c5b993250"
	entry := tlsFingerprintMapEntry{
		Key:         sniKey{client: "192.0.2.1", server: "198.51.100.2", sport: 12345, dport: 443},
		Fingerprint: fp, ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano(),
	}
	line := strings.TrimSpace(formatTLSFingerprintMapEntry(entry))
	got, ok := parseTLSFingerprintMapLine(line, now)
	if !ok || got.Fingerprint.JA3 != fp.JA3 || got.Fingerprint.JA4 != fp.JA4 || got.Fingerprint.JA3S != fp.JA3S || got.Fingerprint.JA4S != fp.JA4S || got.Fingerprint.Transport != 'q' {
		t.Fatalf("TLSFP map round trip = %#v, ok=%v; original=%#v", got, ok, entry)
	}
}

func TestTLSFingerprintRulesPreserveJA4ALPNCase(t *testing.T) {
	ja4Rule := "t13d1517H2_8DAAF6152771_CB7BF5808D99"
	ja4sRule := "t1302H2_1301_A56C5B993250"
	path := filepath.Join(t.TempDir(), "tls-fingerprints")
	rulesText := "ja4\t" + ja4Rule + "\tJA4 Uppercase ALPN\n" +
		"ja4s\t" + ja4sRule + "\tJA4S Uppercase ALPN\n" +
		"ja4s-pair\t" + ja4Rule + ":" + ja4sRule + "\tJA4 Pair Uppercase ALPN\n"
	if err := os.WriteFile(path, []byte(rulesText), 0600); err != nil {
		t.Fatal(err)
	}
	rules := &tlsFingerprintRules{}
	rules.refresh(path, time.Unix(1_800_000_000, 0))
	fp := tlsClientHelloFingerprint{JA4: "t13d1517H2_8daaf6152771_cb7bf5808d99", JA4S: "t1302H2_1301_a56c5b993250"}
	if got := rules.classify(fp); got != "JA4 Pair Uppercase ALPN" {
		t.Fatalf("case-sensitive JA4/JA4S pair classification=%q", got)
	}
	fp.JA4 = ""
	if got := rules.classify(fp); got != "JA4S Uppercase ALPN" {
		t.Fatalf("case-sensitive JA4S classification=%q", got)
	}
	fp.JA4S = ""
	fp.JA4 = "t13d1517H2_8daaf6152771_cb7bf5808d99"
	if got := rules.classify(fp); got != "JA4 Uppercase ALPN" {
		t.Fatalf("case-sensitive JA4 classification=%q", got)
	}
}

func TestTLSFingerprintMapLoaderAcceptsLegacyTenAndGo262ElevenColumnRows(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fp, ok := parseTLSClientHelloRecord(ja4ReferenceClientHelloRecordForTest(), 't')
	if !ok {
		t.Fatal("reference ClientHello did not parse")
	}
	entry := tlsFingerprintMapEntry{
		Key:         sniKey{client: "192.0.2.1", server: "198.51.100.2", sport: 12345, dport: 443},
		Fingerprint: fp, ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano(),
	}
	fields := strings.Split(strings.TrimSuffix(formatTLSFingerprintMapEntry(entry), "\n"), "\t")
	legacy := strings.Join(fields[:10], "\t")
	got, accepted := parseTLSFingerprintMapLine(legacy, now)
	if !accepted || got.Fingerprint.JA3 != fp.JA3 || got.Fingerprint.JA4 != fp.JA4 || got.Fingerprint.JA3S != "" || got.Fingerprint.JA4S != "" {
		t.Fatalf("legacy ten-column row = %#v accepted=%v", got, accepted)
	}

	// Go262 wrote an 11th JA3S column. Go263 must retain that field while
	// treating the newly added 12th JA4S column as absent.
	entry.Fingerprint.JA3S = "f4febc55ea12b31ae17cfb7e614afda8"
	fields = strings.Split(strings.TrimSuffix(formatTLSFingerprintMapEntry(entry), "\n"), "\t")
	previousRelease := strings.Join(fields[:11], "\t")
	got, accepted = parseTLSFingerprintMapLine(previousRelease, now)
	if !accepted || got.Fingerprint.JA3S != entry.Fingerprint.JA3S || got.Fingerprint.JA4S != "" {
		t.Fatalf("Go262 eleven-column row = %#v accepted=%v", got, accepted)
	}
}

func ja4ReferenceClientHelloRecordForTest() []byte {
	record, _ := ja4ReferenceClientHello()
	return record
}

func TestTLSFingerprintMapWriterUsesExpectedFieldOrder(t *testing.T) {
	fp, ok := parseTLSClientHelloRecord(ja3ReferenceClientHello(), 't')
	if !ok {
		t.Fatal("reference ClientHello did not parse")
	}
	entry := tlsFingerprintMapEntry{
		Key:         sniKey{client: "192.0.2.1", server: "198.51.100.2", sport: 1, dport: 443},
		Fingerprint: fp, ExpiryUnix: float64(time.Now().Add(time.Hour).Unix()), LearnedAt: 123,
	}
	line := formatTLSFingerprintMapEntry(entry)
	fields := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
	if len(fields) != 12 || fields[4] != fp.JA3 || fields[5] != fp.JA4 || fields[7] != "t" || fields[9] != "123" || fields[10] != "" || fields[11] != "" {
		t.Fatalf("TLSFP map field order = %#v; row=%q", fields, line)
	}
	if strings.Contains(line, "\n\n") {
		t.Fatalf("unexpected blank row ending %q", line)
	}
}

func TestNativeDomainServiceNameTakesPriorityOverTLSClientFingerprint(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	record, _ := ja4ReferenceClientHello()
	fp, ok := parseTLSClientHelloRecord(record, 't')
	if !ok {
		t.Fatal("reference TLS ClientHello did not parse")
	}
	rulesPath := filepath.Join(dir, "tls-fingerprints")
	if err := os.WriteFile(rulesPath, []byte("ja4\t"+fp.JA4+"\tTLS Client App\n"), 0600); err != nil {
		t.Fatal(err)
	}
	domainRules := filepath.Join(dir, "domains")
	if err := os.WriteFile(domainRules, []byte("youtube.com\tYouTube\t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sniMap := filepath.Join(dir, "sni.map")
	sniRow := fmt.Sprintf("192.168.1.22\t203.0.113.9\t50000\t443\twww.youtube.com\t%d\t%d\n", now.Add(time.Hour).Unix(), now.Unix())
	if err := os.WriteFile(sniMap, []byte(sniRow), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sniMap+".ver", []byte("sni-fp-domain-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mapPath := filepath.Join(dir, tlsFingerprintMapFile)
	fpEntry := tlsFingerprintMapEntry{
		Key:         sniKey{client: "192.168.1.22", server: "203.0.113.9", sport: 50000, dport: 443},
		Fingerprint: fp, Expiry: now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano(),
	}
	if err := os.WriteFile(mapPath, []byte(formatTLSFingerprintMapEntry(fpEntry)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath+".ver", []byte("tlsfp-domain-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Apps: true, DomainRulesFile: domainRules, TLSFingerprintMap: mapPath, TLSFingerprintRulesFile: rulesPath,
		OutputDir: dir, AppsMap: filepath.Join(dir, "apps.map"), DNSMap: filepath.Join(dir, "dns.map"),
		DNSOldMap: filepath.Join(dir, "dns.old"), SNIMap: sniMap, Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{flow}, now)
	flow.Bytes[0] += 100
	flow.Bytes[1] += 50
	a.Poll([]Flow{flow}, now.Add(time.Second))
	if got := a.apps["YouTube"]; got == nil || got.OutBytes != 100 || got.InBytes != 50 {
		t.Fatalf("domain app did not take priority over TLS client fingerprint: %#v; apps=%#v", got, a.apps)
	}
	if got := a.apps["TLS Client App"]; got != nil {
		t.Fatalf("TLS client fingerprint replaced known destination service: %#v", got)
	}
	if state := a.L().flows[flow.Key()]; state == nil || state.appSrc != "native" {
		t.Fatalf("final app label provenance=%#v, want native domain rule", state)
	}
}

func TestTLSFingerprintLookupHonorsTupleInvalidation(t *testing.T) {
	fp, ok := parseTLSClientHelloRecord(ja4ReferenceClientHelloRecordForTest(), 't')
	if !ok {
		t.Fatal("reference ClientHello did not parse")
	}
	now := time.Unix(1_800_000_000, 0)
	key := sniKey{client: "192.0.2.1", server: "198.51.100.2", sport: 50000, dport: 443}
	a := &Aggregator{
		tlsFingerprintMap: map[string]tlsFingerprintMapEntry{
			"192.0.2.1|198.51.100.2|50000|443": {
				Key: key, Fingerprint: fp, ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.Add(-time.Minute).UnixNano(),
			},
		},
		sniInvalidateAll: now.UnixNano(),
	}
	flow := Flow{Protocol: "tcp", Src: netip.MustParseAddr(key.client), Dst: netip.MustParseAddr(key.server), SrcPort: key.sport, DstPort: key.dport}
	if _, ok := a.lookupFlowTLSFingerprint(flow, now.Unix()); ok {
		t.Fatal("invalidated TLS fingerprint was still used for application classification")
	}
}

func TestTLSFingerprintParsesECHAndPersistsServerHelloMetadata(t *testing.T) {
	echOuter := []byte{
		0x00,                   // outer
		0x00, 0x01, 0x00, 0x01, // KDF/AEAD
		0x07,       // config_id
		0x00, 0x02, // enc len
		0xaa, 0xbb, // enc
		0x00, 0x02, // payload len
		0xcc, 0xdd, // payload
	}
	clientHello, _ := makeFingerprintClientHello(0x0303, []uint16{0x1301}, []testTLSExtension{
		{typ: 0, value: tlsSNIExtension("ech.example.test")},
		{typ: 0xfe0d, value: echOuter},
	})
	fp, ok := parseTLSClientHelloRecord(clientHello, 't')
	if !ok || fp.ECHVersion != 0xfe0d {
		t.Fatalf("parsed ClientHello ECHVersion = 0x%x, ok=%v; want 0xfe0d", fp.ECHVersion, ok)
	}
	// ServerHello must populate negotiated version and cipher without guessing from ClientHello offers.
	if fp.NegotiatedVersion != 0 || fp.ServerHelloSeen {
		t.Fatalf("ClientHello unexpectedly populated server negotiation fields: %#v", fp)
	}
	now := time.Unix(1_800_000_000, 0)
	key := sniKey{client: "192.0.2.1", server: "198.51.100.2", sport: 51000, dport: 443}
	r := newSNIReader(t.TempDir(), time.Minute)
	r.learnTLSFingerprint(key, fp, now)
	shRecord := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
		{typ: 43, value: []byte{0x03, 0x04}},
	})
	serverFP, ok := parseTLSServerHelloFingerprints(shRecord, 't')
	if !ok {
		t.Fatal("ServerHello did not parse")
	}
	r.learnTLSServerHello(key, serverFP, 't', now)
	entry := r.tlsFingerprints[key]
	line := strings.TrimSpace(formatTLSFingerprintMapEntry(entry))
	parsed, ok := parseTLSFingerprintMapLine(line, now)
	if !ok {
		t.Fatalf("extended tlsfp.map line failed to parse: %q", line)
	}
	if parsed.Fingerprint.NegotiatedVersion != 0x0304 || parsed.Fingerprint.Cipher != 0x1301 || !parsed.Fingerprint.ServerHelloSeen || parsed.Fingerprint.ECHVersion != 0xfe0d {
		t.Fatalf("round-tripped TLS metadata mismatch: %#v", parsed.Fingerprint)
	}
}
