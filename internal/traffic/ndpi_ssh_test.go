package traffic

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSHIdentificationParserAllowsFollowingBinaryKEX(t *testing.T) {
	banner := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	kex := makeSSHKEXInitPacket("aes128-ctr", "aes256-ctr")
	stream := append(append([]byte(nil), banner...), kex...)
	gotBanner, consumed, ok := parseSSHIdentificationLine(stream)
	if !ok || gotBanner != "SSH-2.0-OpenSSH_9.6" || consumed != len(banner) {
		t.Fatalf("banner parse=(%q,%d,%v)", gotBanner, consumed, ok)
	}
	if !parseSSHIdentification(stream) {
		t.Fatal("identification with following binary packet was rejected")
	}
	c2s, s2c, ok := parseSSHKeyExchangeInit(stream[consumed:])
	if !ok || c2s != "aes128-ctr" || s2c != "aes256-ctr" {
		t.Fatalf("KEXINIT=(%q,%q,%v)", c2s, s2c, ok)
	}
	if _, _, ok := parseSSHKeyExchangeInit(kex[:len(kex)-1]); ok {
		t.Fatal("truncated KEXINIT packet was accepted")
	}
}

func TestNDPISSHExtraPacketWindowIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	r := newNativeDPIReader("")
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.22")
	packet := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 51000, dstPort: 22, seq: 1, payload: []byte("SSH-2.0-OpenSSH_9.6\r\n")}
	if !r.processPacket(packet, now) {
		t.Fatal("initial SSH banner not detected")
	}
	state := r.flowStates[nativeDPIDetectionFlowKey(packet)]
	if state == nil || !state.extraPacketsPending || state.detectionComplete {
		t.Fatalf("initial SSH state=%#v, want bounded extra-packet processing", state)
	}
	// Twelve later packets complete the nDPI-style extra-packet stage even
	// when no KEXINIT messages are observed. Empty payloads count as packets.
	for i := 0; i < 12; i++ {
		packet.seq++
		packet.payload = nil
		if !r.processPacket(packet, now.Add(time.Duration(i+1)*time.Millisecond)) {
			t.Fatal("SSH label was lost during bounded extra-packet processing")
		}
	}
	if state.extraPacketsPending || !state.detectionComplete {
		t.Fatalf("SSH state after twelve packets=%#v, want complete", state)
	}
	if len(r.tcpStreams) != 0 {
		t.Fatalf("SSH stream retained after extra-packet limit: %d", len(r.tcpStreams))
	}
}

func makeSSHKEXInitPacket(clientToServer, serverToClient string) []byte {
	return makeSSHFullKEXInitPacket(sshKEXInit{
		KEXAlgorithms: "curve25519-sha256", ServerHostKeyAlgorithms: "ssh-ed25519",
		EncryptionClientToServer: clientToServer, EncryptionServerToClient: serverToClient,
		MACClientToServer: "hmac-sha2-256", MACServerToClient: "hmac-sha2-512",
		CompressionClientToServer: "none", CompressionServerToClient: "zlib@openssh.com,none",
		LanguagesClientToServer: "en-US", LanguagesServerToClient: "de-DE",
	})
}

func makeSSHFullKEXInitPacket(kex sshKEXInit) []byte {
	payload := []byte{20} // SSH_MSG_KEXINIT
	payload = append(payload, make([]byte, 16)...)
	fields := []string{
		kex.KEXAlgorithms, kex.ServerHostKeyAlgorithms,
		kex.EncryptionClientToServer, kex.EncryptionServerToClient,
		kex.MACClientToServer, kex.MACServerToClient,
		kex.CompressionClientToServer, kex.CompressionServerToClient,
		kex.LanguagesClientToServer, kex.LanguagesServerToClient,
	}
	for _, value := range fields {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	payload = append(payload, 0)          // first_kex_packet_follows
	payload = append(payload, 0, 0, 0, 0) // reserved
	paddingLength := 4
	for (4+1+len(payload)+paddingLength)%8 != 0 {
		paddingLength++
	}
	packetLength := 1 + len(payload) + paddingLength
	packet := make([]byte, 4, 4+packetLength)
	binary.BigEndian.PutUint32(packet, uint32(packetLength))
	packet = append(packet, byte(paddingLength))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, paddingLength)...)
	return packet
}

func TestSSHKeyExchangeReplyHostKeyFingerprint(t *testing.T) {
	keyBlob := appendSSHString(nil, []byte("ssh-ed25519"))
	keyBlob = appendSSHString(keyBlob, []byte{0x11, 0x22, 0x33, 0x44})
	signatureBlob := appendSSHString(nil, []byte("rsa-sha2-512"))
	signatureBlob = appendSSHString(signatureBlob, []byte{0xaa, 0xbb, 0xcc})
	packet := makeSSHKeyExchangeReplyPacketFromBlobs(keyBlob, []byte{0x01, 0x02}, signatureBlob)
	got, ok := parseSSHKeyExchangeReplyDetails(packet)
	if !ok {
		t.Fatal("valid SSH_MSG_KEXDH_REPLY was rejected")
	}
	sum := sha256.Sum256(keyBlob)
	wantFingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	if got.KeyType != "ssh-ed25519" || got.SHA256 != wantFingerprint || got.SignatureAlgorithm != "rsa-sha2-512" {
		t.Fatalf("host-key observation=%#v, want type ssh-ed25519 fingerprint %s signature rsa-sha2-512", got, wantFingerprint)
	}
	if _, ok := parseSSHKeyExchangeReplyDetails(packet[:len(packet)-1]); ok {
		t.Fatal("truncated host-key reply was accepted")
	}
	malformed := makeSSHKeyExchangeReplyPacketFromBlobs([]byte{0, 0, 0, 20, 's'}, []byte{0x01}, signatureBlob)
	if _, ok := parseSSHKeyExchangeReplyDetails(malformed); ok {
		t.Fatal("malformed nested host-key blob was accepted")
	}
}

func appendSSHString(dst, value []byte) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	dst = append(dst, length[:]...)
	return append(dst, value...)
}

func makeSSHKeyExchangeReplyPacket(keyType string, keyMaterial []byte, signatureAlgorithm string, signature []byte) []byte {
	keyBlob := appendSSHString(nil, []byte(keyType))
	keyBlob = appendSSHString(keyBlob, keyMaterial)
	signatureBlob := appendSSHString(nil, []byte(signatureAlgorithm))
	signatureBlob = appendSSHString(signatureBlob, signature)
	return makeSSHKeyExchangeReplyPacketFromBlobs(keyBlob, []byte{0x01, 0x02, 0x03}, signatureBlob)
}

func makeSSHKeyExchangeReplyPacketFromBlobs(keyBlob, exchangeValue, signatureBlob []byte) []byte {
	payload := []byte{31} // SSH_MSG_KEXDH_REPLY / SSH_MSG_ECDH_REPLY
	payload = appendSSHString(payload, keyBlob)
	payload = appendSSHString(payload, exchangeValue)
	payload = appendSSHString(payload, signatureBlob)
	paddingLength := 4
	for (4+1+len(payload)+paddingLength)%8 != 0 {
		paddingLength++
	}
	packetLength := 1 + len(payload) + paddingLength
	packet := make([]byte, 4, 4+packetLength)
	binary.BigEndian.PutUint32(packet, uint32(packetLength))
	packet = append(packet, byte(paddingLength))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, paddingLength)...)
	return packet
}

func containsUint16(values []uint16, want uint16) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestNDPISSHExtraPacketWindowHonorsDetectionPacketBudget(t *testing.T) {
	now := time.Unix(1_800_000_300, 0)
	r := newNativeDPIReader("")
	r.maxDetectionPkts = 1
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.22"),
		protocol: ipProtoTCP, srcPort: 51000, dstPort: 22, seq: 1,
		payload: []byte("SSH-2.0-OpenSSH_9.6\r\n"),
	}
	if !r.processPacket(packet, now) {
		t.Fatal("SSH banner was not detected at the configured packet budget")
	}
	state := r.flowStates[nativeDPIDetectionFlowKey(packet)]
	if state == nil || !state.detectionComplete || state.extraPacketsPending {
		t.Fatalf("SSH state=%#v, want immediate completion at max_detection_pkts=1", state)
	}
	if len(r.tcpStreams) != 0 {
		t.Fatalf("SSH stream retained after packet-budget completion: %d", len(r.tcpStreams))
	}
}

func TestSSHHASSHAlgorithmSelectionAndDigestVectors(t *testing.T) {
	kex := sshKEXInit{
		KEXAlgorithms: "curve25519-sha256", ServerHostKeyAlgorithms: "ssh-ed25519",
		EncryptionClientToServer: "aes128-ctr", EncryptionServerToClient: "aes256-ctr",
		MACClientToServer: "hmac-sha2-256", MACServerToClient: "hmac-sha2-512",
		CompressionClientToServer: "none", CompressionServerToClient: "zlib@openssh.com,none",
		LanguagesClientToServer: "en-US", LanguagesServerToClient: "de-DE",
	}
	clientAlgorithms := "curve25519-sha256;aes128-ctr;hmac-sha2-256;none"
	serverAlgorithms := "curve25519-sha256;aes256-ctr;hmac-sha2-512;zlib@openssh.com,none"
	if got := sshHASSHClientAlgorithms(kex); got != clientAlgorithms {
		t.Fatalf("client HASSH algorithm string=%q, want %q", got, clientAlgorithms)
	}
	if got := sshHASSHServerAlgorithms(kex); got != serverAlgorithms {
		t.Fatalf("server HASSH algorithm string=%q, want %q", got, serverAlgorithms)
	}
	if got := sshHASSHHash(clientAlgorithms); got != "e97d07603350d1111ec2b64bf25413c9" {
		t.Fatalf("client HASSH=%s, want known MD5 vector", got)
	}
	if got := sshHASSHHash(serverAlgorithms); got != "1bf75a98ad52f2905dc37c4541bb4e40" {
		t.Fatalf("server HASSH=%s, want known MD5 vector", got)
	}

	packet := makeSSHFullKEXInitPacket(kex)
	parsed, ok := parseSSHKeyExchangeInitDetails(packet)
	if !ok || parsed != kex {
		t.Fatalf("parsed KEXINIT=%#v ok=%v, want %#v", parsed, ok, kex)
	}
	clientCipher, serverCipher, ok := parseSSHKeyExchangeInit(packet)
	if !ok || clientCipher != kex.EncryptionClientToServer || serverCipher != kex.EncryptionServerToClient {
		t.Fatalf("compatibility cipher parser=(%q,%q,%v)", clientCipher, serverCipher, ok)
	}

	// Fields not selected by HASSH must not perturb the digest.
	other := kex
	other.ServerHostKeyAlgorithms = "rsa-sha2-512"
	other.LanguagesClientToServer = "fr"
	other.LanguagesServerToClient = "it"
	other.EncryptionServerToClient = "aes192-ctr"
	if got := sshHASSHHash(sshHASSHClientAlgorithms(other)); got != sshHASSHHash(clientAlgorithms) {
		t.Fatalf("non-client HASSH fields changed client digest: %s", got)
	}
	other.EncryptionClientToServer = "aes256-ctr,aes128-ctr"
	if got := sshHASSHHash(sshHASSHClientAlgorithms(other)); got == sshHASSHHash(clientAlgorithms) {
		t.Fatal("reordering the client's encryption list did not change HASSH")
	}
	if _, ok := parseSSHKeyExchangeInitDetails(packet[:len(packet)-1]); ok {
		t.Fatal("truncated KEXINIT was accepted")
	}
	malformed := makeSSHFullKEXInitPacket(kex)
	// The first KEX name-list begins at byte 22 in this fixture.
	malformed[22] = 0x01
	if _, ok := parseSSHKeyExchangeInitDetails(malformed); ok {
		t.Fatal("non-printable SSH name-list byte was accepted")
	}
	for _, invalid := range []string{",aes128-ctr", "aes128-ctr,", "aes128-ctr,,aes256-ctr", "aes128-ctr;none"} {
		badList := kex
		badList.EncryptionClientToServer = invalid
		if _, ok := parseSSHKeyExchangeInitDetails(makeSSHFullKEXInitPacket(badList)); ok {
			t.Fatalf("invalid SSH name-list %q was accepted", invalid)
		}
	}
}

func TestSSHStoredHASSHMapFieldsValidateDigestAndRoundTrip(t *testing.T) {
	client := "curve25519-sha256;aes128-ctr;hmac-sha2-256;none"
	server := "curve25519-sha256;aes256-ctr;hmac-sha2-512;zlib@openssh.com,none"
	clientHash, serverHash := sshHASSHHash(client), sshHASSHHash(server)
	line := "tcp|192.0.2.10|198.51.100.22|51000|22\tSSH\t92\t92\t0000000000000000\t1800000090\t" +
		clientHash + "\t" + serverHash + "\t" + encodeSSHMapField(client) + "\t" + encodeSSHMapField(server)
	key, entry, ok := parseNativeDPIMapLine(line, 1_800_000_000)
	if !ok || key == "" || entry.SSHClientHASSH != clientHash || entry.SSHServerHASSH != serverHash ||
		entry.SSHClientAlgorithms != client || entry.SSHServerAlgorithms != server {
		t.Fatalf("HASSH dpi.map roundtrip key=%q entry=%#v ok=%v", key, entry, ok)
	}
	bad := strings.Replace(line, clientHash, strings.Repeat("0", 32), 1)
	if _, _, ok := parseNativeDPIMapLine(bad, 1_800_000_000); ok {
		t.Fatal("dpi.map accepted a HASSH that did not match its stored algorithm list")
	}
}

func TestNDPISSHHASSHFlowsThroughIPv6NativeDPIMap(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	outDir := t.TempDir()
	r := newNativeDPIReader(outDir)
	client := netip.MustParseAddr("2001:db8::10")
	server := netip.MustParseAddr("2001:db8::22")
	const clientPort, serverPort = uint16(51000), uint16(22)
	clientBanner := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	serverBanner := []byte("SSH-2.0-OpenSSH_9.7\r\n")
	kex := sshKEXInit{
		KEXAlgorithms:             "curve25519-sha256,diffie-hellman-group14-sha256",
		ServerHostKeyAlgorithms:   "ssh-ed25519,rsa-sha2-512",
		EncryptionClientToServer:  "chacha20-poly1305@openssh.com,aes128-ctr",
		EncryptionServerToClient:  "aes256-ctr,chacha20-poly1305@openssh.com",
		MACClientToServer:         "hmac-sha2-256",
		MACServerToClient:         "hmac-sha2-512",
		CompressionClientToServer: "none",
		CompressionServerToClient: "none",
	}
	send := func(src, dst netip.Addr, sport, dport uint16, seq uint32, payload []byte, at time.Time) {
		t.Helper()
		packet := networkPacket{src: src, dst: dst, protocol: ipProtoTCP, srcPort: sport, dstPort: dport, seq: seq, payload: payload}
		if !r.processPacket(packet, at) {
			t.Fatalf("IPv6 SSH packet %s:%d -> %s:%d was not retained", src, sport, dst, dport)
		}
	}
	send(client, server, clientPort, serverPort, 100, clientBanner, now)
	send(server, client, serverPort, clientPort, 500, serverBanner, now.Add(time.Millisecond))
	send(client, server, clientPort, serverPort, 100+uint32(len(clientBanner)), makeSSHFullKEXInitPacket(kex), now.Add(2*time.Millisecond))
	send(server, client, serverPort, clientPort, 500+uint32(len(serverBanner)), makeSSHFullKEXInitPacket(kex), now.Add(3*time.Millisecond))
	if err := r.flush(now.Add(4*time.Millisecond), true); err != nil {
		t.Fatalf("flush IPv6 SSH HASSH metadata: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(outDir, nativeDPIMapFile))
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(rows) != 2 {
		t.Fatalf("IPv6 dpi.map rows=%d, want 2: %q", len(rows), data)
	}
	for _, row := range rows {
		_, entry, ok := parseNativeDPIMapLine(row, now.Unix())
		if !ok || entry.App != "SSH" || entry.SSHClientHASSH != sshHASSHHash(sshHASSHClientAlgorithms(kex)) ||
			entry.SSHServerHASSH != sshHASSHHash(sshHASSHServerAlgorithms(kex)) {
			t.Fatalf("IPv6 SSH HASSH row did not round-trip: %#v ok=%v", entry, ok)
		}
	}
}

func TestSSHNewFlowWithReusedTupleDoesNotInheritOldHASSH(t *testing.T) {
	now := time.Unix(1_800_000_600, 0)
	r := newNativeDPIReader("")
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.22")
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoTCP, srcPort: 51000, dstPort: 22,
		seq: 100, payload: []byte("SSH-2.0-OpenSSH_9.8\r\n"),
	}
	r.recordNativeFlowBothDirections(packet, "SSH", now)
	oldClient := "kex;aes128-ctr;hmac-sha2-256;none"
	oldServer := "kex;aes256-ctr;hmac-sha2-512;none"
	for key, entry := range r.entries {
		if strings.HasPrefix(key, "tcp|") {
			entry.SSHClientAlgorithms, entry.SSHServerAlgorithms = oldClient, oldServer
			entry.SSHClientHASSH, entry.SSHServerHASSH = sshHASSHHash(oldClient), sshHASSHHash(oldServer)
			r.entries[key] = entry
		}
	}
	if !r.processPacket(packet, now.Add(time.Second)) {
		t.Fatal("new SSH connection on reused tuple was not detected")
	}
	for key, entry := range r.entries {
		if strings.HasPrefix(key, "tcp|") && (entry.SSHClientHASSH != "" || entry.SSHServerHASSH != "" ||
			entry.SSHClientAlgorithms != "" || entry.SSHServerAlgorithms != "") {
			t.Fatalf("reused tuple %q inherited old SSH fingerprint: %#v", key, entry)
		}
	}
}

func TestSSHNewSYNISNStartsFreshNativeDPIIncarnation(t *testing.T) {
	now := time.Unix(1_800_000_700, 0)
	r := newNativeDPIReader("")
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.22")
	const clientPort, serverPort = uint16(51000), uint16(22)
	clientBanner := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	serverBanner := []byte("SSH-2.0-OpenSSH_9.7\r\n")
	kex1 := sshKEXInit{
		KEXAlgorithms: "curve25519-sha256", EncryptionClientToServer: "aes128-ctr",
		EncryptionServerToClient: "aes256-ctr", MACClientToServer: "hmac-sha2-256",
		MACServerToClient: "hmac-sha2-512", CompressionClientToServer: "none",
		CompressionServerToClient: "none",
	}
	kex2 := kex1
	kex2.KEXAlgorithms = "diffie-hellman-group14-sha256"
	kex2.EncryptionClientToServer = "chacha20-poly1305@openssh.com"
	kex2.EncryptionServerToClient = "aes192-ctr"
	stateKey := nativeDPIDetectionFlowKey(networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: clientPort, dstPort: serverPort})

	send := func(src, dst netip.Addr, sport, dport uint16, seq uint32, flags uint8, payload []byte, at time.Time) {
		t.Helper()
		packet := networkPacket{src: src, dst: dst, protocol: ipProtoTCP, srcPort: sport, dstPort: dport, seq: seq, tcpFlags: flags, payload: payload}
		r.processPacket(packet, at)
	}
	handshake := func(clientISN, serverISN uint32, kex sshKEXInit, at time.Time) {
		t.Helper()
		send(client, server, clientPort, serverPort, clientISN, 0x02, nil, at)                       // SYN
		send(server, client, serverPort, clientPort, serverISN, 0x12, nil, at.Add(time.Millisecond)) // SYN+ACK
		send(client, server, clientPort, serverPort, clientISN+1, 0x18, clientBanner, at.Add(2*time.Millisecond))
		send(server, client, serverPort, clientPort, serverISN+1, 0x18, serverBanner, at.Add(3*time.Millisecond))
		clientKEX := makeSSHFullKEXInitPacket(kex)
		serverKEX := makeSSHFullKEXInitPacket(kex)
		send(client, server, clientPort, serverPort, clientISN+1+uint32(len(clientBanner)), 0x18, clientKEX, at.Add(4*time.Millisecond))
		serverKEXSeq := serverISN + 1 + uint32(len(serverBanner))
		send(server, client, serverPort, clientPort, serverKEXSeq, 0x18, serverKEX, at.Add(5*time.Millisecond))
		keyReply := makeSSHKeyExchangeReplyPacket("ssh-ed25519", []byte{0x21, 0x22, 0x23}, "ssh-ed25519", []byte{0x31, 0x32, 0x33})
		send(server, client, serverPort, clientPort, serverKEXSeq+uint32(len(serverKEX)), 0x18, keyReply, at.Add(6*time.Millisecond))
	}

	handshake(100, 500, kex1, now)
	oldState := r.flowStates[stateKey]
	if oldState == nil || !oldState.detectionComplete || oldState.sshClientHASSH != sshHASSHHash(sshHASSHClientAlgorithms(kex1)) {
		t.Fatalf("first SSH incarnation was not fully fingerprinted: %#v", oldState)
	}
	forwardKey := tupleKey("tcp", client.String(), server.String(), int(clientPort), int(serverPort))
	oldEntry := r.entries[forwardKey]
	if oldEntry.SSHClientHASSH == "" || oldEntry.SSHServerHASSH == "" {
		t.Fatalf("first SSH incarnation did not publish both HASSH hashes: %#v", oldEntry)
	}

	// Same ISN is a SYN retransmission and must not erase the existing state.
	send(client, server, clientPort, serverPort, 100, 0x02, nil, now.Add(6*time.Millisecond))
	if r.flowStates[stateKey] != oldState || r.entries[forwardKey].SSHClientHASSH != oldEntry.SSHClientHASSH {
		t.Fatal("same-ISN SYN retransmission reset the existing SSH incarnation")
	}

	// A different client ISN on the same 5-tuple starts a new connection.
	send(client, server, clientPort, serverPort, 700, 0x02, nil, now.Add(time.Second))
	newState := r.flowStates[stateKey]
	if newState == nil || newState == oldState || newState.application != "" || newState.detectionComplete {
		t.Fatalf("different-ISN SYN did not reset the DPI state: %#v", newState)
	}
	if _, ok := r.entries[forwardKey]; ok {
		t.Fatal("old forward DPI-map entry survived tuple incarnation reset")
	}
	handshake(700, 900, kex2, now.Add(2*time.Second))
	newState = r.flowStates[stateKey]
	if newState == nil || !newState.detectionComplete || newState.sshClientHASSH != sshHASSHHash(sshHASSHClientAlgorithms(kex2)) ||
		newState.sshServerHASSH != sshHASSHHash(sshHASSHServerAlgorithms(kex2)) {
		t.Fatalf("second SSH incarnation did not get new fingerprints: %#v", newState)
	}
	newEntry := r.entries[forwardKey]
	if newEntry.SSHClientHASSH != sshHASSHHash(sshHASSHClientAlgorithms(kex2)) ||
		newEntry.SSHServerHASSH != sshHASSHHash(sshHASSHServerAlgorithms(kex2)) {
		t.Fatalf("forward DPI-map entry retained old fingerprints: %#v", newEntry)
	}
}

func TestSSHKEXINITAfterSYNWithPayloadUsesPostSYNSequence(t *testing.T) {
	now := time.Unix(1_800_000_800, 0)
	r := newNativeDPIReader("")
	client := netip.MustParseAddr("192.0.2.10")
	server := netip.MustParseAddr("198.51.100.22")
	const clientPort, serverPort = uint16(51000), uint16(22)
	clientBanner := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	serverBanner := []byte("SSH-2.0-OpenSSH_9.7\r\n")
	kex := sshKEXInit{
		KEXAlgorithms: "curve25519-sha256", EncryptionClientToServer: "aes128-ctr",
		EncryptionServerToClient: "aes256-ctr", MACClientToServer: "hmac-sha2-256",
		MACServerToClient: "hmac-sha2-512", CompressionClientToServer: "none",
		CompressionServerToClient: "none",
	}
	send := func(src, dst netip.Addr, sport, dport uint16, seq uint32, flags uint8, payload []byte, at time.Time) {
		t.Helper()
		packet := networkPacket{src: src, dst: dst, protocol: ipProtoTCP, srcPort: sport, dstPort: dport, seq: seq, tcpFlags: flags, payload: payload}
		r.processPacket(packet, at)
	}
	// The client banner is carried in the SYN data (TCP Fast Open style).
	send(client, server, clientPort, serverPort, 100, 0x02, clientBanner, now)
	send(server, client, serverPort, clientPort, 500, 0x12, nil, now.Add(time.Millisecond))
	send(server, client, serverPort, clientPort, 501, 0x18, serverBanner, now.Add(2*time.Millisecond))
	send(client, server, clientPort, serverPort, 101+uint32(len(clientBanner)), 0x18, makeSSHFullKEXInitPacket(kex), now.Add(3*time.Millisecond))
	serverKEX := makeSSHFullKEXInitPacket(kex)
	serverKEXSeq := uint32(501 + len(serverBanner))
	send(server, client, serverPort, clientPort, serverKEXSeq, 0x18, serverKEX, now.Add(4*time.Millisecond))
	keyReply := makeSSHKeyExchangeReplyPacket("ssh-ed25519", []byte{0x41, 0x42, 0x43}, "ssh-ed25519", []byte{0x51, 0x52, 0x53})
	send(server, client, serverPort, clientPort, serverKEXSeq+uint32(len(serverKEX)), 0x18, keyReply, now.Add(5*time.Millisecond))
	key := nativeDPIDetectionFlowKey(networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: clientPort, dstPort: serverPort})
	state := r.flowStates[key]
	if state == nil || !state.detectionComplete || state.sshClientHASSH != sshHASSHHash(sshHASSHClientAlgorithms(kex)) ||
		state.sshServerHASSH != sshHASSHHash(sshHASSHServerAlgorithms(kex)) {
		t.Fatalf("KEXINIT following SYN payload was not reassembled: %#v", state)
	}
}
