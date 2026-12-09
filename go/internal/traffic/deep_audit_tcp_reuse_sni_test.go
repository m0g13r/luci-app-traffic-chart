package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestDeepAuditTCPTupleReuseInvalidatesSharedSNIState(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	out := t.TempDir()
	sni := newSNIReader(out, time.Hour)
	sni.shareNativeDPI = true
	key := sniKey{client: "192.0.2.10", server: "198.51.100.20", sport: 52345, dport: 443}
	sni.learn(key, "old.example.com", now)
	sni.streams[key] = &nativeDPITCPStream{next: 2000, data: []byte{0x16, 0x03}, last: now}
	reverse := sniKey{client: key.server, server: key.client, sport: key.dport, dport: key.sport}
	sni.serverStreams[reverse] = &nativeDPITCPStream{next: 3000, data: []byte{0x16, 0x03}, last: now}
	fp := tlsClientHelloFingerprint{JA3: "old-ja3", JA4: "old-ja4", Transport: 't'}
	sni.tlsFingerprints[key] = tlsFingerprintMapEntry{Key: key, Fingerprint: fp, Expiry: now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano()}
	sni.indexTLSFingerprintTuple(key)

	dpi := newNativeDPIReader(t.TempDir())
	dpi.quicMetadata = sni
	mkPacket := func(seq uint32, flags byte, payload []byte) networkPacket {
		raw := makeIPv4TCPPacket(key.client, key.server, key.sport, key.dport, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("could not decode synthetic TCP packet")
		}
		return packet
	}

	sniEngine := newSNIMetadataEngine(sni, nil, nil)
	// The metadata engine sees both the SYN and ordinary payload packets before
	// Native DPI in the real capture registry.
	sniEngine.ProcessPacket(mkPacket(1000, 0x02, nil), nil, now)
	sniEngine.ProcessPacket(mkPacket(1001, 0x10, []byte{0x01}), nil, now.Add(time.Second))
	dpi.processPacket(mkPacket(1000, 0x02, nil), now)
	dpi.processPacket(mkPacket(1001, 0x10, []byte{0x01}), now.Add(time.Second))
	flowKey := nativeDPIDetectionFlowKey(mkPacket(1000, 0x02, nil))
	if state := dpi.flowStates[flowKey]; state == nil || !state.tcpSYNSSeen[0] || state.packets == 0 {
		t.Fatal("test precondition: Native DPI did not retain the old TCP incarnation")
	}

	replacementSYN := mkPacket(9000, 0x02, nil)
	// Production dispatch sends this packet through the SNI metadata engine
	// before Native DPI, then Native DPI detects the changed SYN sequence.
	sniEngine.ProcessPacket(replacementSYN, nil, now.Add(2*time.Second))
	dpi.processPacket(replacementSYN, now.Add(2*time.Second))

	if _, ok := sni.entries[key]; ok {
		t.Fatal("stale SNI hostname survived a new TCP incarnation on the same tuple")
	}
	if _, ok := sni.tlsFingerprints[key]; ok {
		t.Fatal("stale TLS client fingerprint survived a new TCP incarnation")
	}
	if _, ok := sni.streams[key]; ok {
		t.Fatal("stale client TLS reassembly stream survived a new TCP incarnation")
	}
	if _, ok := sni.serverStreams[reverse]; ok {
		t.Fatal("stale server TLS reassembly stream survived a new TCP incarnation")
	}
	if !sni.dirty || !sni.tlsFingerprintDirty {
		t.Fatal("SNI and TLS fingerprint snapshots were not marked dirty for persistence")
	}
	if !netip.MustParseAddr(key.client).IsValid() {
		t.Fatal("invalid test tuple")
	}
}

func TestDeepAuditTCPTupleReuseInvalidatesSNIWhenAppsDisabled(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	out := t.TempDir()
	sni := newSNIReader(out, time.Hour)
	// Apps=false is the standalone SNI mode. It must still recognize that a
	// captured tuple now belongs to a different TCP connection.
	sni.shareNativeDPI = false
	key := sniKey{client: "192.0.2.30", server: "198.51.100.40", sport: 52346, dport: 443}
	sni.learn(key, "previous.example.net", now)
	fp := tlsClientHelloFingerprint{JA3: "old-ja3", JA4: "old-ja4", Transport: 't'}
	sni.tlsFingerprints[key] = tlsFingerprintMapEntry{Key: key, Fingerprint: fp, Expiry: now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix()), LearnedAt: now.UnixNano()}
	sni.indexTLSFingerprintTuple(key)
	engine := newSNIMetadataEngine(sni, nil, nil)
	mkPacket := func(seq uint32, flags byte, payload []byte) networkPacket {
		raw := makeIPv4TCPPacket(key.client, key.server, key.sport, key.dport, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("could not decode synthetic TCP packet")
		}
		return packet
	}
	engine.ProcessPacket(mkPacket(4000, 0x02, nil), nil, now)
	engine.ProcessPacket(mkPacket(4001, 0x10, []byte{0x01}), nil, now.Add(time.Second))
	engine.ProcessPacket(mkPacket(9900, 0x02, nil), nil, now.Add(2*time.Second))
	if _, ok := sni.entries[key]; ok {
		t.Fatal("standalone SNI retained the previous hostname after TCP tuple reuse")
	}
	if _, ok := sni.tlsFingerprints[key]; ok {
		t.Fatal("standalone SNI retained the previous TLS fingerprint after TCP tuple reuse")
	}
	if !sni.dirty || !sni.tlsFingerprintDirty {
		t.Fatal("standalone SNI reset was not marked for persistence")
	}
}
