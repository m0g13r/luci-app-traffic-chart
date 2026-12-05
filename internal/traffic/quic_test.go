package traffic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQUICV1InitialPacketExtractsSNI(t *testing.T) {
	tlsRecord := makeClientHelloSNI("example.com")
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	protected := makeQUICInitialTestPacket(t, quicVersion1, dcid, 2, 0, tlsRecord[5:])

	r := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_000, 0)
	r.processNetworkPacket(networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 51000, dstPort: 443, payload: protected,
	}, now)
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 51000, dport: 443}
	if got := r.entries[key].host; got != "example.com" {
		t.Fatalf("QUIC v1 SNI = %q, want example.com; entries=%#v", got, r.entries)
	}
}

func TestQUICV1ClientInitialMatchesRFC9001Packet(t *testing.T) {
	// RFC 9001 Appendix A.2, complete protected Client Initial packet. The
	// independent packet vector checks header protection, PN reconstruction,
	// AEAD AAD/nonce handling, CRYPTO frame parsing and the TLS ClientHello SNI.
	const packetHex = `
		c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11
		d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399
		1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c
		8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212
		30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5
		457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208
		4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec
		4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3
		485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db
		059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c
		7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8
		9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556
		be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74
		68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a
		c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00
		f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632
		291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964
		25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd
		14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff
		ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198
		e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd
		c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73
		203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f
		cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e
		fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade
		a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047
		90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2
		162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4
		40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0
		6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e
		8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0
		be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400
		54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab
		760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9
		f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4
		056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064
		7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241
		e221af44860018ab0856972e194cd934`
	packet, err := hex.DecodeString(strings.Join(strings.Fields(packetHex), ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) != 1200 {
		t.Fatalf("RFC packet length = %d, want 1200", len(packet))
	}
	r := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_000, 0)
	r.processQUICPacket(networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoUDP, srcPort: 51000, dstPort: 443, payload: packet,
	}, now)
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 51000, dport: 443}
	if got := r.entries[key].host; got != "example.com" {
		t.Fatalf("RFC 9001 Client Initial SNI = %q, want example.com", got)
	}
}

func TestQUICInitialKeysMatchRFCVectors(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	v1, err := deriveQUICInitialKeys(quicVersion1, dcid)
	if err != nil {
		t.Fatal(err)
	}
	assertHexEqual(t, "v1 key", v1.key, "1f369613dd76d5467730efcbe3b1a22d")
	assertHexEqual(t, "v1 iv", v1.iv, "fa044b2f42a3fd3b46fb255c")
	assertHexEqual(t, "v1 hp", v1.hp, "9f50449e04a0e810283a1e9933adedd2")

	v2, err := deriveQUICInitialKeys(quicVersion2, dcid)
	if err != nil {
		t.Fatal(err)
	}
	assertHexEqual(t, "v2 key", v2.key, "8b1a0bc121284290a29e0971b5cd045d")
	assertHexEqual(t, "v2 iv", v2.iv, "91f73e2351d8fa91660e909f")
	assertHexEqual(t, "v2 hp", v2.hp, "45b95e15235d6f45a6b19cbcb0294ba9")
}

func TestQUICV2InitialExtractsSNIAcrossOutOfOrderCryptoFrames(t *testing.T) {
	tlsRecord := makeClientHelloSNI("video.example.test")
	handshake := tlsRecord[5:]
	split := len(handshake) / 2
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	first := makeQUICInitialTestPacket(t, quicVersion2, dcid, 1, uint64(split), handshake[split:])
	second := makeQUICInitialTestPacket(t, quicVersion2, dcid, 0, 0, handshake[:split])

	r := newSNIReader(t.TempDir(), time.Hour)
	now := time.Unix(1_800_000_000, 0)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.44"), dst: netip.MustParseAddr("198.51.100.44"),
		protocol: ipProtoUDP, srcPort: 52000, dstPort: 8443,
	}
	packet.payload = first
	r.processNetworkPacket(packet, now)
	if len(r.entries) != 0 {
		t.Fatalf("out-of-order CRYPTO tail completed ClientHello prematurely: %#v", r.entries)
	}
	packet.payload = second
	r.processNetworkPacket(packet, now.Add(time.Millisecond))
	key := sniKey{client: "192.0.2.44", server: "198.51.100.44", sport: 52000, dport: 8443}
	if got := r.entries[key].host; got != "video.example.test" {
		t.Fatalf("QUIC v2 reassembled SNI = %q, want video.example.test; entries=%#v", got, r.entries)
	}
	if len(r.quicInitial) != 1 || r.quicInitialMemory != 0 {
		t.Fatalf("completed ClientHello state should be retained for the server Initial but release CRYPTO memory: states=%d memory=%d", len(r.quicInitial), r.quicInitialMemory)
	}
	for _, state := range r.quicInitial {
		if !state.clientHelloDone || len(state.crypto) != 0 || len(state.present) != 0 {
			t.Fatalf("ClientHello state was not marked/released: %#v", state)
		}
	}
}

func TestQUICSNIFlowsIntoNativeAppAndHostTotals(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "domains")
	if err := os.WriteFile(rulesPath, []byte("youtube.com\tYouTube\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	client := netip.MustParseAddr("192.168.1.22")
	server := netip.MustParseAddr("203.0.113.9")
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	protected := makeQUICInitialTestPacket(t, quicVersion1, dcid, 0, 0, makeClientHelloSNI("www.youtube.com")[5:])

	sni := newSNIReader(dir, time.Hour)
	sni.allTCPUDP = true
	const quicPort = uint16(49152)
	sni.processNetworkPacket(networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 50000, dstPort: quicPort, payload: protected,
	}, now)
	if got := sni.entries[sniKey{client: client.String(), server: server.String(), sport: 50000, dport: quicPort}].host; got != "www.youtube.com" {
		t.Fatalf("native QUIC SNI = %q, want www.youtube.com", got)
	}
	if err := sni.flush(now, true); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Apps: true, DPIAllPorts: true, DomainRulesFile: rulesPath,
		OutputDir: dir, AppsMap: filepath.Join(dir, "apps.map"),
		DNSMap: filepath.Join(dir, "dns.map"), DNSOldMap: filepath.Join(dir, "dns.old"), SNIMap: filepath.Join(dir, "sni.map"),
		Interval:    time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		RouterIPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true},
	}
	a := NewAggregator(cfg)
	f, err := parseConntrackFixture("ipv4 2 udp 17 30 src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=49152 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=49152 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	a.Poll([]Flow{f}, now)
	f.Bytes[0] += 200
	f.Bytes[1] += 100
	f.Packets[0]++
	f.Packets[1]++
	a.Poll([]Flow{f}, now.Add(time.Second))

	app := a.apps["YouTube"]
	if app == nil || app.OutBytes != 200 || app.InBytes != 100 {
		t.Fatalf("QUIC-native app totals = %#v; apps=%#v", app, a.apps)
	}
	host := a.hosts["youtube.com"]
	if host == nil || host.OutBytes != 200 || host.InBytes != 100 {
		t.Fatalf("QUIC-native host totals = %#v; hosts=%#v", host, a.hosts)
	}
	if len(a.flows) != 1 || a.flows[0].App != "YouTube" || a.flows[0].Host != "www.youtube.com" {
		t.Fatalf("QUIC-native top-flow labels = %#v", a.flows)
	}
	state := a.L().flows[f.Key()]
	if state == nil || state.appSrc != "native" || state.hostSrc != "sni" {
		t.Fatalf("QUIC-native label provenance = %#v; want appSrc=native hostSrc=sni", state)
	}
}

func TestQUICServerInitialLearnsJA3SAndJA4SForV1AndV2(t *testing.T) {
	for _, version := range []uint32{quicVersion1, quicVersion2} {
		name := "v1"
		if version == quicVersion2 {
			name = "v2"
		}
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			now := time.Unix(1_800_000_100, 0)
			client := netip.MustParseAddr("192.0.2.90")
			server := netip.MustParseAddr("198.51.100.90")
			originalDCID := quicMustHex("8394c8f03e515708")
			clientSCID := quicMustHex("0102030405060708")
			serverSCID := quicMustHex("a1a2a3a4a5a6a7a8")

			clientHello := makeClientHelloSNI("quic-server-fingerprint.example.test")[5:]
			clientInitial := makeQUICInitialTestPacketWithRole(t, version, originalDCID, clientSCID, 0, 0, clientHello, false)
			serverHelloRecord := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
				{typ: 43, value: []byte{3, 4}}, // TLS 1.3 selected version
				{typ: 51},                      // key_share
			})
			serverHello := serverHelloRecord[5:] // QUIC CRYPTO carries Handshake, not TLS record framing.
			serverInitial := makeQUICServerInitialTestPacket(t, version, originalDCID, clientSCID, serverSCID, 0, 0, serverHello)

			sni := newSNIReader(out, time.Hour)
			clientPacket := networkPacket{
				src: client, dst: server, protocol: ipProtoUDP,
				srcPort: 52000, dstPort: 443, payload: clientInitial,
			}
			serverPacket := networkPacket{
				src: server, dst: client, protocol: ipProtoUDP,
				srcPort: 443, dstPort: 52000, payload: serverInitial,
			}
			sni.processNetworkPacket(clientPacket, now)
			key := sniKey{client: client.String(), server: server.String(), sport: 52000, dport: 443}
			if got := sni.entries[key].host; got != "quic-server-fingerprint.example.test" {
				t.Fatalf("Client Initial SNI=%q, want quic-server-fingerprint.example.test", got)
			}
			if !sni.hasQUICClientFlowForServerPacketAt(serverPacket, now.Add(time.Millisecond)) {
				t.Fatal("server Initial reverse tuple was not admitted after a complete ClientHello")
			}
			sni.processNetworkPacket(serverPacket, now.Add(time.Millisecond))
			entry, ok := sni.tlsFingerprints[key]
			if !ok {
				t.Fatal("QUIC ServerHello did not update the existing client fingerprint row")
			}
			if entry.Fingerprint.Transport != 'q' {
				t.Fatalf("QUIC fingerprint transport=%q, want q", entry.Fingerprint.Transport)
			}
			if entry.Fingerprint.JA3S != "f4febc55ea12b31ae17cfb7e614afda8" {
				t.Fatalf("QUIC JA3S=%q, want Salesforce reference hash", entry.Fingerprint.JA3S)
			}
			if entry.Fingerprint.JA4S != "q130200_1301_a56c5b993250" {
				t.Fatalf("QUIC JA4S=%q, want q130200_1301_a56c5b993250", entry.Fingerprint.JA4S)
			}
			rulesPath := filepath.Join(out, "tls-fingerprint.rules")
			rule := "ja4s-pair\t" + entry.Fingerprint.JA4 + ":" + entry.Fingerprint.JA4S + "\tQUIC Native App\n"
			if err := os.WriteFile(rulesPath, []byte(rule), 0o600); err != nil {
				t.Fatal(err)
			}
			rules := &tlsFingerprintRules{}
			rules.refresh(rulesPath, now.Add(2*time.Millisecond))
			if app := rules.classify(entry.Fingerprint); app != "QUIC Native App" {
				t.Fatalf("JA4+JA4S QUIC rule resolved app=%q, want QUIC Native App", app)
			}
			if len(sni.quicInitial) != 0 || sni.quicInitialMemory != 0 {
				t.Fatalf("completed QUIC handshake retained state: entries=%d memory=%d", len(sni.quicInitial), sni.quicInitialMemory)
			}
		})
	}
}

func TestQUICServerInitialMatchesRFC9001AndRFC9369ProtectedVectors(t *testing.T) {
	vectors := []struct {
		name      string
		version   uint32
		packetHex string
		wantJA3S  string
		wantJA4S  string
	}{
		{
			name:    "RFC 9001 Appendix A.3 QUIC v1 Server Initial",
			version: quicVersion1,
			packetHex: `
				cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
				5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
				dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
				022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
				2158407dd074ee`,
			wantJA3S: "eb1d94daa7e0344597e756a1fb6e7054",
			wantJA4S: "q130200_1301_234ea6891581",
		},
		{
			name:    "RFC 9369 Appendix A.3 QUIC v2 Server Initial",
			version: quicVersion2,
			packetHex: `
				dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698
				baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17
				f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2
				c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8
				4bed8521e2e140`,
			wantJA3S: "eb1d94daa7e0344597e756a1fb6e7054",
			wantJA4S: "q130200_1301_234ea6891581",
		},
	}
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			serverPacketBytes, err := hex.DecodeString(strings.Join(strings.Fields(vector.packetHex), ""))
			if err != nil {
				t.Fatal(err)
			}
			client := netip.MustParseAddr("192.0.2.94")
			server := netip.MustParseAddr("198.51.100.94")
			originalDCID := quicMustHex("8394c8f03e515708")
			// The RFC client sample has an empty source CID. The server Initial
			// therefore has an empty destination CID and a server-selected SCID.
			clientInitial := makeQUICInitialTestPacketWithRole(t, vector.version, originalDCID, nil, 0, 0,
				makeClientHelloSNI("rfc-server-initial.example.test")[5:], false)
			now := time.Unix(1_800_000_400, 0)
			sni := newSNIReader(t.TempDir(), time.Hour)
			sni.processNetworkPacket(networkPacket{src: client, dst: server, protocol: ipProtoUDP,
				srcPort: 54000, dstPort: 443, payload: clientInitial}, now)
			serverPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP,
				srcPort: 443, dstPort: 54000, payload: serverPacketBytes}
			if !sni.hasQUICClientFlowForServerPacketAt(serverPacket, now.Add(time.Millisecond)) {
				t.Fatal("RFC server Initial reverse tuple was not admitted")
			}
			sni.processNetworkPacket(serverPacket, now.Add(time.Millisecond))
			key := sniKey{client: client.String(), server: server.String(), sport: 54000, dport: 443}
			entry, ok := sni.tlsFingerprints[key]
			if !ok {
				t.Fatal("RFC protected Server Initial did not produce TLS fingerprint metadata")
			}
			if entry.Fingerprint.JA3S != vector.wantJA3S {
				t.Fatalf("RFC JA3S=%q, want %q", entry.Fingerprint.JA3S, vector.wantJA3S)
			}
			if entry.Fingerprint.JA4S != vector.wantJA4S {
				t.Fatalf("RFC JA4S=%q, want %q", entry.Fingerprint.JA4S, vector.wantJA4S)
			}
			if len(sni.quicInitial) != 0 || sni.quicInitialMemory != 0 {
				t.Fatalf("RFC server Initial state not released: states=%d memory=%d", len(sni.quicInitial), sni.quicInitialMemory)
			}
		})
	}
}

func TestQUICServerInitialRequiresMatchingClientSCIDAndTuple(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	client := netip.MustParseAddr("192.0.2.91")
	server := netip.MustParseAddr("198.51.100.91")
	originalDCID := quicMustHex("8394c8f03e515708")
	clientSCID := quicMustHex("0102030405060708")
	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
		{typ: 43, value: []byte{3, 4}},
		{typ: 51},
	})[5:]

	sni := newSNIReader(t.TempDir(), time.Hour)
	clientInitial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, makeClientHelloSNI("unmatched.example.test")[5:], false)
	clientPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51000, dstPort: 443, payload: clientInitial}
	sni.processNetworkPacket(clientPacket, now)

	wrongCIDPacket := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, []byte("wrongcid"), []byte("servercid"), 0, 0, serverHello)
	wrongCID := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51000, payload: wrongCIDPacket}
	if !sni.hasQUICClientFlowForServerPacketAt(wrongCID, now.Add(time.Millisecond)) {
		t.Fatal("reverse tuple candidate should pass the bounded capture gate; the QUIC parser verifies its connection ID")
	}
	sni.processNetworkPacket(wrongCID, now.Add(time.Millisecond))
	key := sniKey{client: client.String(), server: server.String(), sport: 51000, dport: 443}
	if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got != "" {
		t.Fatalf("wrong QUIC Initial DCID attached JA4S=%q", got)
	}

	// A matching header DCID with the wrong original-DCID-derived server
	// Initial secret passes tuple/CID association but fails packet AEAD.
	wrongSecretPacket := makeQUICServerInitialTestPacket(t, quicVersion1, []byte("otherodc"), clientSCID, []byte("serverid"), 0, 0, serverHello)
	wrongSecret := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51000, payload: wrongSecretPacket}
	sni.processNetworkPacket(wrongSecret, now.Add(1500*time.Microsecond))
	if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got != "" {
		t.Fatalf("server Initial with mismatched original DCID attached JA4S=%q", got)
	}

	// A matching connection ID on another reverse tuple is also rejected.
	other := networkPacket{src: server, dst: netip.MustParseAddr("192.0.2.92"), protocol: ipProtoUDP, srcPort: 443, dstPort: 51000, payload: makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, []byte("serverid"), 0, 0, serverHello)}
	sni.processNetworkPacket(other, now.Add(2*time.Millisecond))
	if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got != "" {
		t.Fatalf("QUIC ServerHello from a different tuple attached JA4S=%q", got)
	}
}

func TestNativeCaptureAdmitsQUICServerInitialOnlyForLearnedFlow(t *testing.T) {
	dir := t.TempDir()
	sni := newSNIReader(dir, time.Hour)
	now := time.Unix(1_800_000_300, 0)
	client := netip.MustParseAddr("192.0.2.93")
	server := netip.MustParseAddr("198.51.100.93")
	originalDCID := quicMustHex("8394c8f03e515708")
	clientSCID := quicMustHex("0102030405060708")
	clientInitial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, makeClientHelloSNI("capture-quic.example.test")[5:], false)
	serverInitial := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, []byte("serverid"), 0, 0,
		makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}})[5:])

	clientRaw := makeIPv4UDP(client.String(), server.String(), 53000, 443, clientInitial)
	clientPacket, ok := parseNetworkPacket(clientRaw)
	if !ok {
		t.Fatal("client QUIC Initial packet did not parse")
	}
	processNativeCapturePacket(nil, sni, nil, clientPacket, now, nil, nil, true)

	serverRaw := makeIPv4UDP(server.String(), client.String(), 443, 53000, serverInitial)
	serverPacket, ok := parseNetworkPacket(serverRaw)
	if !ok {
		t.Fatal("server QUIC Initial packet did not parse")
	}
	if !sni.hasQUICClientFlowForServerPacketAt(serverPacket, now.Add(time.Millisecond)) {
		t.Fatal("learned QUIC client flow did not admit its reverse Initial")
	}
	processNativeCapturePacket(nil, sni, nil, serverPacket, now.Add(time.Millisecond), nil, nil, true)
	key := sniKey{client: client.String(), server: server.String(), sport: 53000, dport: 443}
	if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got != "q130100_1301_"+hashJA4ServerExtensions([]uint16{43}) {
		t.Fatalf("captured QUIC server JA4S=%q", got)
	}

	unknown := newSNIReader(t.TempDir(), time.Hour)
	processNativeCapturePacket(nil, unknown, nil, serverPacket, now, nil, nil, true)
	if len(unknown.quicInitial) != 0 || len(unknown.tlsFingerprints) != 0 {
		t.Fatalf("unsolicited QUIC Server Initial created state: %#v / %#v", unknown.quicInitial, unknown.tlsFingerprints)
	}
}

func TestQUICRetryIntegrityMatchesRFC9001AndRFC9369Vectors(t *testing.T) {
	vectors := []struct {
		name      string
		version   uint32
		packetHex string
	}{
		{
			name:    "RFC 9001 Appendix A.4 QUIC v1 Retry",
			version: quicVersion1,
			packetHex: `
				ff000000010008f067a5502a4262b574
				6f6b656e04a265ba2eff4d829058fb3f0f2496ba`,
		},
		{
			name:    "RFC 9369 Appendix A.4 QUIC v2 Retry",
			version: quicVersion2,
			packetHex: `
				cf6b3343cf0008f067a5502a4262b574
				6f6b656ec8646ce8bfe33952d955543665dcc7b6`,
		},
	}
	originalDCID := quicMustHex("8394c8f03e515708")
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			packet, err := hex.DecodeString(strings.Join(strings.Fields(vector.packetHex), ""))
			if err != nil {
				t.Fatal(err)
			}
			header, ok := parseQUICLongHeader(packet)
			if !ok || !header.retry || !header.terminal || header.end != len(packet) {
				t.Fatalf("RFC Retry header not parsed: %#v ok=%v", header, ok)
			}
			if string(packet[header.tokenStart:header.retryTagStart]) != "token" {
				t.Fatalf("Retry token = %q, want token", packet[header.tokenStart:header.retryTagStart])
			}
			if !verifyQUICRetryIntegrity(packet, header, originalDCID) {
				t.Fatal("RFC Retry integrity tag did not validate")
			}
			if verifyQUICRetryIntegrity(packet, header, []byte("wrong-original-dcid")) {
				t.Fatal("Retry integrity tag validated with a different ODCID")
			}
			corrupt := append([]byte(nil), packet...)
			corrupt[len(corrupt)-1] ^= 0x80
			if verifyQUICRetryIntegrity(corrupt, header, originalDCID) {
				t.Fatal("corrupted Retry integrity tag validated")
			}
		})
	}
	emptyToken := makeQUICRetryTestPacket(t, quicVersion1, originalDCID, nil, []byte("retry-cid"), nil)
	if _, ok := parseQUICLongHeader(emptyToken); ok {
		t.Fatal("Retry with an empty token parsed successfully")
	}
}

func TestQUICRetryRekeysInitialAndLearnsServerFingerprintsForV1AndV2(t *testing.T) {
	for _, version := range []uint32{quicVersion1, quicVersion2} {
		name := "v1"
		if version == quicVersion2 {
			name = "v2"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			now := time.Unix(1_800_001_000, 0)
			client := netip.MustParseAddr("192.0.2.110")
			server := netip.MustParseAddr("198.51.100.110")
			originalDCID := quicMustHex("8394c8f03e515708")
			clientSCID := quicMustHex("0102030405060708")
			retrySCID := quicMustHex("1112131415161718")
			serverSCID := quicMustHex("a1a2a3a4a5a6a7a8")
			token := []byte("address-validation-token")
			clientHello := makeClientHelloSNI("retry-quic.example.test")[5:]
			split := len(clientHello) / 2

			sni := newSNIReader(dir, time.Hour)
			firstInitial := makeQUICInitialTestPacketWithRole(t, version, originalDCID, clientSCID, 0, 0, clientHello[:split], false)
			clientPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51110, dstPort: 443, payload: firstInitial}
			sni.processNetworkPacket(clientPacket, now)
			key := sniKey{client: client.String(), server: server.String(), sport: 51110, dport: 443}
			if _, ok := sni.entries[key]; ok {
				t.Fatal("partial pre-Retry ClientHello was marked complete")
			}

			retry := makeQUICRetryTestPacket(t, version, originalDCID, clientSCID, retrySCID, token)
			retryPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51110, payload: retry}
			if !sni.hasQUICClientFlowForServerPacketAt(retryPacket, now.Add(time.Millisecond)) {
				t.Fatal("authenticated client Initial did not admit Retry candidate")
			}
			sni.processNetworkPacket(retryPacket, now.Add(time.Millisecond))
			stateKey := quicInitialFlowKey{tuple: key, version: version, dcid: string(originalDCID)}
			state := sni.quicInitial[stateKey]
			if state == nil || !state.retryAccepted || string(state.initialKeyDCID) != string(retrySCID) {
				t.Fatalf("valid Retry did not rebind Initial key DCID: %#v", state)
			}

			// The client keeps its original SCID, changes DCID to the Retry SCID,
			// carries the opaque token, and continues the packet-number space.
			wrongTokenInitial := makeQUICInitialTestPacketWithSecretsAndToken(t, version, retrySCID, retrySCID, clientSCID, 1, 0, clientHello, false, []byte("not-the-retry-token"))
			clientPacket.payload = wrongTokenInitial
			sni.processNetworkPacket(clientPacket, now.Add(1500*time.Microsecond))
			if state := sni.quicInitial[stateKey]; state == nil || state.largestPN != 0 {
				t.Fatalf("Initial with a different token changed the packet-number state: %#v", state)
			}

			retriedInitial := makeQUICInitialTestPacketWithSecretsAndToken(t, version, retrySCID, retrySCID, clientSCID, 1, 0, clientHello, false, token)
			clientPacket.payload = retriedInitial
			sni.processNetworkPacket(clientPacket, now.Add(2*time.Millisecond))
			if sni.quicInitial[stateKey] == nil || !sni.quicInitial[stateKey].clientHelloDone || sni.quicInitial[stateKey].largestPN != 1 {
				t.Fatalf("post-Retry Client Initial was not authenticated/associated with the original flow: %#v", sni.quicInitial[stateKey])
			}
			if got := sni.entries[key].host; got != "retry-quic.example.test" {
				t.Fatalf("reassembled post-Retry ClientHello host=%q", got)
			}

			serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
				{typ: 43, value: []byte{3, 4}},
				{typ: 51},
			})[5:]
			// The server Initial secret uses the Retry SCID, not the pre-Retry ODCID.
			wrongSecret := makeQUICServerInitialTestPacket(t, version, originalDCID, clientSCID, serverSCID, 0, 0, serverHello)
			serverPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51110, payload: wrongSecret}
			sni.processNetworkPacket(serverPacket, now.Add(3*time.Millisecond))
			if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got != "" {
				t.Fatalf("pre-Retry key unexpectedly authenticated server Initial: %q", got)
			}

			// The first server Initial switches the client packet DCID to the
			// server SCID. It does not change Initial secrets, which still use
			// retrySCID, and the Retry token remains present.
			serverAck := makeQUICServerInitialTestPacket(t, version, retrySCID, clientSCID, serverSCID, 0, 0, nil)
			serverPacket.payload = serverAck
			sni.processNetworkPacket(serverPacket, now.Add(4*time.Millisecond))
			// The pre-Retry ODCID is no longer an accepted packet DCID. Even a
			// packet encrypted with the new Initial keys and carrying the Retry
			// token must not bypass the CID-aware lookup via the ODCID map key.
			staleODCID := makeQUICInitialTestPacketWithSecretsAndToken(t, version, originalDCID, retrySCID, clientSCID, 2, 0, clientHello, false, token)
			clientPacket.payload = staleODCID
			sni.processNetworkPacket(clientPacket, now.Add(5*time.Millisecond))
			if state := sni.quicInitial[stateKey]; state == nil || state.largestPN != 1 || !state.serverInitialSeen {
				t.Fatalf("stale pre-Retry ODCID bypassed CID transition checks: %#v", state)
			}
			// This packet was sent before the client observed the first server
			// Initial, but the passive capture sees it after that reverse packet.
			// The previous Retry SCID must remain valid for this in-flight packet.
			clientAfterServerInitial := makeQUICInitialTestPacketWithSecretsAndToken(t, version, retrySCID, retrySCID, clientSCID, 3, 0, clientHello, false, token)
			clientPacket.payload = clientAfterServerInitial
			sni.processNetworkPacket(clientPacket, now.Add(5500*time.Microsecond))
			if state := sni.quicInitial[stateKey]; state == nil || state.largestPN != 3 || !state.serverInitialSeen || string(state.serverSCID) != string(serverSCID) {
				t.Fatalf("in-flight client Initial on the previous Retry SCID was not tracked: %#v", state)
			}
			// Later packets use the first server SCID, while Initial keys remain
			// based on the Retry SCID despite the packet-header CID change.
			clientAfterServerCID := makeQUICInitialTestPacketWithSecretsAndToken(t, version, serverSCID, retrySCID, clientSCID, 4, 0, clientHello, false, token)
			clientPacket.payload = clientAfterServerCID
			sni.processNetworkPacket(clientPacket, now.Add(6*time.Millisecond))
			if state := sni.quicInitial[stateKey]; state == nil || state.largestPN != 4 || !state.serverInitialSeen || string(state.serverSCID) != string(serverSCID) {
				t.Fatalf("subsequent client Initial on server SCID was not tracked: %#v", state)
			}

			validServerInitial := makeQUICServerInitialTestPacket(t, version, retrySCID, clientSCID, serverSCID, 1, 0, serverHello)
			serverPacket.payload = validServerInitial
			sni.processNetworkPacket(serverPacket, now.Add(6*time.Millisecond))
			entry, ok := sni.tlsFingerprints[key]
			if !ok || entry.Fingerprint.JA4S != "q130200_1301_a56c5b993250" {
				t.Fatalf("post-Retry QUIC JA4S not learned: %#v", entry)
			}
			if len(sni.quicInitial) != 0 || sni.quicInitialMemory != 0 {
				t.Fatalf("completed Retry handshake retained state: states=%d memory=%d", len(sni.quicInitial), sni.quicInitialMemory)
			}
		})
	}
}

func TestQUICRetryTokenBoundsRejectMalformedHeader(t *testing.T) {
	now := time.Unix(1_800_001_050, 0)
	client := netip.MustParseAddr("192.0.2.115")
	server := netip.MustParseAddr("198.51.100.115")
	originalDCID := quicMustHex("8394c8f03e515708")
	retrySCID := quicMustHex("1112131415161718")
	clientSCID := quicMustHex("0102030405060708")
	token := []byte("valid-retry-token")
	key := quicInitialFlowKey{
		tuple:   sniKey{client: client.String(), server: server.String(), sport: 51115, dport: 443},
		version: quicVersion1, dcid: string(originalDCID),
	}
	state := &quicInitialState{
		originalDCID:      append([]byte(nil), originalDCID...),
		initialKeyDCID:    append([]byte(nil), retrySCID...),
		initialKeyDCIDSet: true,
		clientInitialSeen: true,
		clientSCID:        append([]byte(nil), clientSCID...),
		clientSCIDSet:     true,
		retryAccepted:     true,
		retrySCID:         append([]byte(nil), retrySCID...),
		retryTokenHash:    sha256.Sum256(token),
		retryTokenLength:  uint64(len(token)),
		last:              now,
	}
	sni := newSNIReader(t.TempDir(), time.Hour)
	sni.quicInitial = make(map[quicInitialFlowKey]*quicInitialState)
	sni.quicInitial[key] = state
	packetBytes := makeQUICInitialTestPacketWithSecretsAndToken(t, quicVersion1,
		retrySCID, retrySCID, clientSCID, 1, 0,
		makeClientHelloSNI("retry-bounds.example.test")[5:], false, token)
	header, ok := parseQUICLongHeader(packetBytes)
	if !ok || !header.initial {
		t.Fatal("could not parse valid post-Retry Initial fixture")
	}
	// Parsed wire headers cannot contain this offset, but keep the packet
	// processor fail-closed if a future caller passes a malformed header.
	header.tokenStart = len(packetBytes) + 1
	packet := networkPacket{src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 51115, dstPort: 443, payload: packetBytes}
	sni.processQUICClientInitial(packet, packetBytes, header, now.Add(time.Millisecond), true)
	if state.hasPN || state.largestPN != 0 || !state.last.Equal(now) {
		t.Fatalf("malformed token offset changed QUIC state: %#v", state)
	}
	if len(sni.entries) != 0 || len(sni.tlsFingerprints) != 0 {
		t.Fatalf("malformed token offset produced attribution: entries=%#v fingerprints=%#v", sni.entries, sni.tlsFingerprints)
	}
}

func TestQUICRetrySupportsZeroLengthRetrySCID(t *testing.T) {
	now := time.Unix(1_800_001_050, 0)
	client := netip.MustParseAddr("192.0.2.115")
	server := netip.MustParseAddr("198.51.100.115")
	originalDCID := quicMustHex("8394c8f03e515708")
	clientSCID := quicMustHex("0102030405060708")
	serverSCID := quicMustHex("a1a2a3a4a5a6a7a8")
	token := []byte("zero-length-retry-cid-token")
	handshake := makeClientHelloSNI("zero-retry-cid.example.test")[5:]

	sni := newSNIReader(t.TempDir(), time.Hour)
	clientPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51115, dstPort: 443,
		payload: makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, handshake, false)}
	sni.processNetworkPacket(clientPacket, now)
	retry := makeQUICRetryTestPacket(t, quicVersion1, originalDCID, clientSCID, nil, token)
	serverPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51115, payload: retry}
	sni.processNetworkPacket(serverPacket, now.Add(time.Millisecond))

	clientPacket.payload = makeQUICInitialTestPacketWithSecretsAndToken(t, quicVersion1, nil, nil, clientSCID, 1, 0, handshake, false, token)
	sni.processNetworkPacket(clientPacket, now.Add(2*time.Millisecond))
	key := sniKey{client: client.String(), server: server.String(), sport: 51115, dport: 443}
	if got := sni.entries[key].host; got != "zero-retry-cid.example.test" {
		t.Fatalf("zero-length Retry SCID ClientHello host=%q", got)
	}
	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{{typ: 43, value: []byte{3, 4}}})[5:]
	serverPacket.payload = makeQUICServerInitialTestPacket(t, quicVersion1, nil, clientSCID, serverSCID, 0, 0, serverHello)
	sni.processNetworkPacket(serverPacket, now.Add(3*time.Millisecond))
	if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got == "" {
		t.Fatal("zero-length Retry SCID did not derive server Initial keys")
	}
}

func TestQUICRetryRejectsBadSecondAndLateRetry(t *testing.T) {
	now := time.Unix(1_800_001_100, 0)
	client := netip.MustParseAddr("192.0.2.111")
	server := netip.MustParseAddr("198.51.100.111")
	originalDCID := quicMustHex("8394c8f03e515708")
	clientSCID := quicMustHex("0102030405060708")
	retrySCID := quicMustHex("1112131415161718")
	retrySCID2 := quicMustHex("2122232425262728")
	serverSCID := quicMustHex("a1a2a3a4a5a6a7a8")
	token := []byte("retry-token")

	t.Run("bad integrity ignored", func(t *testing.T) {
		sni := newSNIReader(t.TempDir(), time.Hour)
		initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, makeClientHelloSNI("bad-retry.example.test")[5:], false)
		sni.processNetworkPacket(networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51111, dstPort: 443, payload: initial}, now)
		bad := makeQUICRetryTestPacket(t, quicVersion1, originalDCID, clientSCID, retrySCID, token)
		bad[len(bad)-1] ^= 1
		sni.processNetworkPacket(networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51111, payload: bad}, now.Add(time.Millisecond))
		state := sni.quicInitial[quicInitialFlowKey{tuple: sniKey{client: client.String(), server: server.String(), sport: 51111, dport: 443}, version: quicVersion1, dcid: string(originalDCID)}]
		if state == nil || state.retryAccepted {
			t.Fatalf("invalid Retry changed connection state: %#v", state)
		}
	})

	t.Run("Retry with wrong client SCID ignored", func(t *testing.T) {
		sni := newSNIReader(t.TempDir(), time.Hour)
		initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, makeClientHelloSNI("wrong-retry-dcid.example.test")[5:], false)
		sni.processNetworkPacket(networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51114, dstPort: 443, payload: initial}, now)
		wrongClientSCID := quicMustHex("3132333435363738")
		validTagWrongDCID := makeQUICRetryTestPacket(t, quicVersion1, originalDCID, wrongClientSCID, retrySCID, token)
		sni.processNetworkPacket(networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51114, payload: validTagWrongDCID}, now.Add(time.Millisecond))
		state := sni.quicInitial[quicInitialFlowKey{tuple: sniKey{client: client.String(), server: server.String(), sport: 51114, dport: 443}, version: quicVersion1, dcid: string(originalDCID)}]
		if state == nil || state.retryAccepted {
			t.Fatalf("Retry addressed to another client SCID changed state: %#v", state)
		}
	})

	t.Run("only first Retry accepted", func(t *testing.T) {
		sni := newSNIReader(t.TempDir(), time.Hour)
		initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, makeClientHelloSNI("second-retry.example.test")[5:], false)
		sni.processNetworkPacket(networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51112, dstPort: 443, payload: initial}, now)
		first := makeQUICRetryTestPacket(t, quicVersion1, originalDCID, clientSCID, retrySCID, token)
		retryPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51112, payload: first}
		sni.processNetworkPacket(retryPacket, now.Add(time.Millisecond))
		second := makeQUICRetryTestPacket(t, quicVersion1, originalDCID, clientSCID, retrySCID2, token)
		retryPacket.payload = second
		sni.processNetworkPacket(retryPacket, now.Add(2*time.Millisecond))
		state := sni.quicInitial[quicInitialFlowKey{tuple: sniKey{client: client.String(), server: server.String(), sport: 51112, dport: 443}, version: quicVersion1, dcid: string(originalDCID)}]
		if state == nil || !state.retryAccepted || string(state.retrySCID) != string(retrySCID) {
			t.Fatalf("second Retry replaced the accepted Retry CID: %#v", state)
		}
	})

	t.Run("Retry after server Initial ignored", func(t *testing.T) {
		sni := newSNIReader(t.TempDir(), time.Hour)
		initial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, makeClientHelloSNI("late-retry.example.test")[5:], false)
		clientPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51113, dstPort: 443, payload: initial}
		sni.processNetworkPacket(clientPacket, now)
		ackOnly := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, serverSCID, 0, 0, nil)
		serverPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51113, payload: ackOnly}
		sni.processNetworkPacket(serverPacket, now.Add(time.Millisecond))
		retry := makeQUICRetryTestPacket(t, quicVersion1, originalDCID, clientSCID, retrySCID, token)
		serverPacket.payload = retry
		sni.processNetworkPacket(serverPacket, now.Add(2*time.Millisecond))
		state := sni.quicInitial[quicInitialFlowKey{tuple: sniKey{client: client.String(), server: server.String(), sport: 51113, dport: 443}, version: quicVersion1, dcid: string(originalDCID)}]
		if state == nil || state.retryAccepted || !state.serverInitialSeen {
			t.Fatalf("late Retry changed state after server Initial: %#v", state)
		}
	})
}

func TestQUICInitialDCIDTracksFirstServerCIDButKeepsOriginalInitialKeys(t *testing.T) {
	now := time.Unix(1_800_001_200, 0)
	client := netip.MustParseAddr("192.0.2.112")
	server := netip.MustParseAddr("198.51.100.112")
	originalDCID := quicMustHex("8394c8f03e515708")
	clientSCID := quicMustHex("0102030405060708")
	serverSCID := quicMustHex("a1a2a3a4a5a6a7a8")
	changedServerSCID := quicMustHex("b1b2b3b4b5b6b7b8")
	handshake := makeClientHelloSNI("cid-transition.example.test")[5:]
	split := len(handshake) / 2
	sni := newSNIReader(t.TempDir(), time.Hour)
	key := sniKey{client: client.String(), server: server.String(), sport: 51114, dport: 443}
	stateKey := quicInitialFlowKey{tuple: key, version: quicVersion1, dcid: string(originalDCID)}

	firstClientInitial := makeQUICInitialTestPacketWithRole(t, quicVersion1, originalDCID, clientSCID, 0, 0, handshake[:split], false)
	clientPacket := networkPacket{src: client, dst: server, protocol: ipProtoUDP, srcPort: 51114, dstPort: 443, payload: firstClientInitial}
	sni.processNetworkPacket(clientPacket, now)
	if sni.quicInitial[stateKey] == nil || sni.quicInitial[stateKey].clientHelloDone {
		t.Fatal("partial ClientHello was not retained")
	}

	// Receipt of the first server Initial changes the client's packet DCID to
	// serverSCID, but must not change its Initial protection keys.
	serverAck := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, serverSCID, 0, 0, nil)
	serverPacket := networkPacket{src: server, dst: client, protocol: ipProtoUDP, srcPort: 443, dstPort: 51114, payload: serverAck}
	sni.processNetworkPacket(serverPacket, now.Add(time.Millisecond))
	state := sni.quicInitial[stateKey]
	if state == nil || !state.serverInitialSeen || !state.serverSCIDSet || string(state.serverSCID) != string(serverSCID) {
		t.Fatalf("first server Initial CID not recorded: %#v", state)
	}

	// This second Initial was sent before the client received serverAck, but
	// the passive capture observes it afterwards. It must still be matched to
	// the existing flow under the immediately previous DCID.
	secondClientInitial := makeQUICInitialTestPacketWithSecretsAndToken(t, quicVersion1, originalDCID, originalDCID, clientSCID, 1, uint64(split), handshake[split:], false, nil)
	clientPacket.payload = secondClientInitial
	sni.processNetworkPacket(clientPacket, now.Add(2*time.Millisecond))
	if state = sni.quicInitial[stateKey]; state == nil || !state.clientHelloDone || state.largestPN != 1 {
		t.Fatalf("in-flight client Initial on previous DCID did not use original Initial keys: %#v", state)
	}
	// Later packets use the first server SCID, while Initial keys still use
	// the original Client Initial DCID.
	updatedCIDInitial := makeQUICInitialTestPacketWithSecretsAndToken(t, quicVersion1, serverSCID, originalDCID, clientSCID, 2, uint64(split), handshake[split:], false, nil)
	clientPacket.payload = updatedCIDInitial
	sni.processNetworkPacket(clientPacket, now.Add(3*time.Millisecond))
	if state = sni.quicInitial[stateKey]; state == nil || !state.clientHelloDone || state.largestPN != 2 {
		t.Fatalf("client Initial with updated server SCID did not use original Initial keys: %#v", state)
	}
	if got := sni.entries[key].host; got != "cid-transition.example.test" {
		t.Fatalf("reassembled ClientHello host=%q", got)
	}

	serverHello := makeTLSServerHelloRecord(0x0303, 0x1301, []testTLSExtension{
		{typ: 43, value: []byte{3, 4}},
		{typ: 51},
	})[5:]
	changedCIDInitial := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, changedServerSCID, 1, 0, serverHello)
	serverPacket.payload = changedCIDInitial
	sni.processNetworkPacket(serverPacket, now.Add(3*time.Millisecond))
	if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got != "" {
		t.Fatalf("server Initial with changed SCID was accepted: %q", got)
	}

	validServerInitial := makeQUICServerInitialTestPacket(t, quicVersion1, originalDCID, clientSCID, serverSCID, 1, 0, serverHello)
	serverPacket.payload = validServerInitial
	sni.processNetworkPacket(serverPacket, now.Add(4*time.Millisecond))
	if got := sni.tlsFingerprints[key].Fingerprint.JA4S; got != "q130200_1301_a56c5b993250" {
		t.Fatalf("server Initial with stable SCID JA4S=%q", got)
	}
}

func TestQUICInitialFrameParserAcceptsLargeACKRangesAndECN(t *testing.T) {
	var frames []byte
	frames = appendQUICVarint(frames, 0) // PADDING
	frames = appendQUICVarint(frames, 1) // PING
	frames = appendQUICVarint(frames, 2) // ACK with >256 ranges
	for _, value := range []uint64{0, 0, 257, 0} {
		frames = appendQUICVarint(frames, value)
	}
	for i := 0; i < 257; i++ {
		frames = appendQUICVarint(frames, 0) // Gap
		frames = appendQUICVarint(frames, 0) // ACK Range
	}
	frames = appendQUICVarint(frames, 3) // ACK_ECN
	for _, value := range []uint64{0, 0, 0, 0, 0, 0, 0} {
		frames = appendQUICVarint(frames, value)
	}
	handshake := makeClientHelloSNI("ack.example.test")[5:]
	frames = appendQUICVarint(frames, 6) // CRYPTO
	frames = appendQUICVarint(frames, 0)
	frames = appendQUICVarint(frames, uint64(len(handshake)))
	frames = append(frames, handshake...)
	got := []byte(nil)
	if !parseQUICInitialFrames(frames, func(_ uint64, data []byte) bool {
		got = append(got, data...)
		return true
	}) {
		t.Fatal("valid ACK/ACK_ECN/CRYPTO frame sequence was rejected")
	}
	if len(got) != len(handshake) || string(got) != string(handshake) {
		t.Fatalf("CRYPTO bytes after ACK parsing = %d bytes, want %d", len(got), len(handshake))
	}
}

func TestQUICInitialCryptoMemoryBudgetUsesExactAllocatedLength(t *testing.T) {
	r := newSNIReader(t.TempDir(), time.Hour)
	state := &quicInitialState{}
	r.quicInitial = map[quicInitialFlowKey]*quicInitialState{{}: state}
	if !r.addQUICCrypto(state, 1, []byte{1}) {
		t.Fatal("first sparse CRYPTO extent rejected")
	}
	if cap(state.crypto) != len(state.crypto) || cap(state.present) != len(state.present) {
		t.Fatalf("CRYPTO allocation has hidden capacity: bytes len/cap=%d/%d present=%d/%d", len(state.crypto), cap(state.crypto), len(state.present), cap(state.present))
	}
	if r.quicInitialMemory != 4 {
		t.Fatalf("tracked CRYPTO memory = %d, want exact 4 bytes", r.quicInitialMemory)
	}
	r.dropQUICInitial(quicInitialFlowKey{})
	if r.quicInitialMemory != 0 {
		t.Fatalf("CRYPTO memory after release = %d, want 0", r.quicInitialMemory)
	}
}

func TestQUICInitialStateExpiresAndReleasesMemory(t *testing.T) {
	r := newSNIReader(t.TempDir(), time.Hour)
	key := quicInitialFlowKey{tuple: sniKey{client: "192.0.2.1", server: "198.51.100.1", sport: 50000, dport: 443}, version: quicVersion1, dcid: "dcid"}
	state := &quicInitialState{last: time.Unix(100, 0)}
	r.quicInitial = map[quicInitialFlowKey]*quicInitialState{key: state}
	if !r.addQUICCrypto(state, 0, []byte{1, 2, 3, 4}) {
		t.Fatal("could not seed QUIC CRYPTO state")
	}
	r.cleanQUICInitial(state.last.Add(quicInitialStateTTL + time.Nanosecond))
	if len(r.quicInitial) != 0 || r.quicInitialMemory != 0 {
		t.Fatalf("expired QUIC state retained: states=%d memory=%d", len(r.quicInitial), r.quicInitialMemory)
	}
}

func makeQUICInitialTestPacket(t *testing.T, version uint32, dcid []byte, packetNumber, cryptoOffset uint64, cryptoData []byte) []byte {
	return makeQUICInitialTestPacketWithRole(t, version, dcid, nil, packetNumber, cryptoOffset, cryptoData, false)
}

func makeQUICInitialTestPacketWithRole(t *testing.T, version uint32, dcid, scid []byte, packetNumber, cryptoOffset uint64, cryptoData []byte, server bool) []byte {
	return makeQUICInitialTestPacketWithSecrets(t, version, dcid, dcid, scid, packetNumber, cryptoOffset, cryptoData, server)
}

func makeQUICServerInitialTestPacket(t *testing.T, version uint32, originalDCID, clientSCID, serverSCID []byte, packetNumber, cryptoOffset uint64, cryptoData []byte) []byte {
	return makeQUICInitialTestPacketWithSecrets(t, version, clientSCID, originalDCID, serverSCID, packetNumber, cryptoOffset, cryptoData, true)
}

func makeQUICInitialTestPacketWithSecrets(t *testing.T, version uint32, headerDCID, secretDCID, scid []byte, packetNumber, cryptoOffset uint64, cryptoData []byte, server bool) []byte {
	return makeQUICInitialTestPacketWithSecretsAndToken(t, version, headerDCID, secretDCID, scid, packetNumber, cryptoOffset, cryptoData, server, nil)
}

func makeQUICInitialTestPacketWithSecretsAndToken(t *testing.T, version uint32, headerDCID, secretDCID, scid []byte, packetNumber, cryptoOffset uint64, cryptoData []byte, server bool, token []byte) []byte {
	t.Helper()
	keys, err := deriveQUICInitialKeysForRole(version, secretDCID, server)
	if err != nil {
		t.Fatal(err)
	}
	frame := appendQUICVarint(nil, 6) // CRYPTO
	frame = appendQUICVarint(frame, cryptoOffset)
	frame = appendQUICVarint(frame, uint64(len(cryptoData)))
	frame = append(frame, cryptoData...)
	for len(frame) < 1170 { // with headers and AEAD tag, exceed the 1200-byte minimum
		frame = append(frame, 0) // PADDING
	}
	packetType := byte(0)
	if version == quicVersion2 {
		packetType = 1
	}
	first := byte(0xc0 | packetType<<4) // long header, fixed bit, one-byte PN
	header := []byte{first, byte(version >> 24), byte(version >> 16), byte(version >> 8), byte(version), byte(len(headerDCID))}
	header = append(header, headerDCID...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = appendQUICVarint(header, uint64(len(token)))
	header = append(header, token...)
	ciphertextLength := 1 + len(frame) + 16
	header = appendQUICVarint(header, uint64(ciphertextLength))
	pnOffset := len(header)
	header = append(header, byte(packetNumber))
	nonce := append([]byte(nil), keys.iv...)
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:], packetNumber)
	for i := 0; i < len(pnBytes); i++ {
		nonce[len(nonce)-len(pnBytes)+i] ^= pnBytes[i]
	}
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := aead.Seal(nil, nonce, frame, header)
	packet := append(header, ciphertext...)
	hp, err := aes.NewCipher(keys.hp)
	if err != nil {
		t.Fatal(err)
	}
	var mask [aes.BlockSize]byte
	hp.Encrypt(mask[:], packet[pnOffset+4:pnOffset+4+aes.BlockSize])
	packet[0] ^= mask[0] & 0x0f
	packet[pnOffset] ^= mask[1]
	if len(packet) < 1200 {
		t.Fatalf("test QUIC Initial packet size=%d, want at least 1200", len(packet))
	}
	return packet
}

func makeQUICRetryTestPacket(t *testing.T, version uint32, originalDCID, clientSCID, retrySCID, token []byte) []byte {
	t.Helper()
	var keyHex, nonceHex string
	packetType := byte(3)
	switch version {
	case quicVersion1:
		keyHex = "be0c690b9f66575a1d766b54e368c84e"
		nonceHex = "461599d35d632bf2239825bb"
	case quicVersion2:
		packetType = 0
		keyHex = "8fb4b01b56ac48e260fbcbcead7ccc92"
		nonceHex = "d86969bc2d7c6d9990efb04a"
	default:
		t.Fatalf("unsupported Retry test version %x", version)
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		t.Fatal(err)
	}
	first := byte(0xc0 | packetType<<4 | 0x0f) // unused bits may be arbitrary
	header := []byte{first, byte(version >> 24), byte(version >> 16), byte(version >> 8), byte(version), byte(len(clientSCID))}
	header = append(header, clientSCID...)
	header = append(header, byte(len(retrySCID)))
	header = append(header, retrySCID...)
	header = append(header, token...)
	aad := make([]byte, 0, 1+len(originalDCID)+len(header))
	aad = append(aad, byte(len(originalDCID)))
	aad = append(aad, originalDCID...)
	aad = append(aad, header...)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return append(header, aead.Seal(nil, nonce, nil, aad)...)
}

func appendQUICVarint(dst []byte, value uint64) []byte {
	switch {
	case value < 1<<6:
		return append(dst, byte(value))
	case value < 1<<14:
		return append(dst, byte(value>>8)|0x40, byte(value))
	case value < 1<<30:
		return append(dst, byte(value>>24)|0x80, byte(value>>16), byte(value>>8), byte(value))
	default:
		return append(dst, byte(value>>56)|0xc0, byte(value>>48), byte(value>>40), byte(value>>32), byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
}

func assertHexEqual(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Fatalf("%s = %x, want %s", name, got, want)
	}
}
