package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func deepAuditVLANPacket(protocol uint8, src, dst string, srcPort, dstPort, vlan uint16) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr(src), dst: netip.MustParseAddr(dst),
		protocol: protocol, srcPort: srcPort, dstPort: dstPort,
		vlanID: vlan, vlanKnown: true,
	}
}

func deepAuditMarkAmbiguousVLAN(t *testing.T, packet networkPacket, now time.Time) networkPacket {
	t.Helper()
	tracker := newNativeVLANTracker(t.TempDir(), "test-generation")
	tracker.observe(packet, now)
	otherVLAN := packet
	otherVLAN.vlanID++
	tracker.observe(otherVLAN, now.Add(time.Second))
	if !tracker.ambiguous(otherVLAN, now.Add(time.Second)) {
		t.Fatal("VLAN tracker did not identify a tuple observed on two VLANs")
	}
	otherVLAN.vlanAmbiguous = tracker.ambiguous(otherVLAN, now.Add(time.Second))
	return otherVLAN
}

func TestDeepAuditCrossVLANTupleSuppressesTCPMetadata(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	packet := deepAuditMarkAmbiguousVLAN(t,
		deepAuditVLANPacket(ipProtoTCP, "192.0.2.50", "198.51.100.60", 54321, 443, 10), now)
	forward := sniKey{client: packet.src.String(), server: packet.dst.String(), sport: packet.srcPort, dport: packet.dstPort}
	reverse := sniKey{client: packet.dst.String(), server: packet.src.String(), sport: packet.dstPort, dport: packet.srcPort}

	sni := newSNIReader(t.TempDir(), time.Hour)
	sni.learn(forward, "zone-one.example", now)
	sni.tlsFingerprints[forward] = tlsFingerprintMapEntry{Key: forward,
		Fingerprint: tlsClientHelloFingerprint{JA3: "old-ja3", JA4: "old-ja4", Transport: 't'},
		Expiry:      now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix())}
	sni.indexTLSFingerprintTuple(forward)
	sni.streams[forward] = &nativeDPITCPStream{last: now, data: []byte{0x16, 0x03}}
	sni.serverStreams[reverse] = &nativeDPITCPStream{last: now, data: []byte{0x16, 0x03}}

	dpi := newNativeDPIReader(t.TempDir())
	dpi.quicMetadata = sni
	forwardMap := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverseMap := tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	dpi.entries[forwardMap] = nativeDPIEntry{App: "HTTPS"}
	dpi.entries[reverseMap] = nativeDPIEntry{App: "HTTPS"}
	flowKey := nativeDPIDetectionFlowKey(packet)
	dpi.flowStates[flowKey] = &nativeDPIDetectionFlowState{lastSeen: now}
	dpi.tlsExtraFlows[flowKey] = nativeDPITLSExtraFlowState{}
	dpi.gtpFlows[flowKey] = &nativeDPIGTPFlowState{lastSeen: now}

	engine := newSNIMetadataEngine(sni, nil, nil)
	engine.ProcessPacket(packet, nil, now.Add(time.Second))
	dpi.processPacket(packet, now.Add(time.Second))

	if len(sni.entries) != 0 || len(sni.tlsFingerprints) != 0 || len(sni.streams) != 0 || len(sni.serverStreams) != 0 {
		t.Fatalf("tuple-only SNI/TLS state survived cross-VLAN ambiguity: SNI=%d fingerprints=%d streams=%d serverStreams=%d",
			len(sni.entries), len(sni.tlsFingerprints), len(sni.streams), len(sni.serverStreams))
	}
	if len(dpi.entries) != 0 || len(dpi.flowStates) != 0 || len(dpi.tlsExtraFlows) != 0 {
		t.Fatalf("tuple-only Native DPI state survived cross-VLAN ambiguity: entries=%d flows=%d extra=%d",
			len(dpi.entries), len(dpi.flowStates), len(dpi.tlsExtraFlows))
	}
	if len(dpi.gtpFlows) != 0 || !dpi.gtpDirty {
		t.Fatal("tuple-only GTP tunnel metadata was not invalidated for the ambiguous VLAN tuple")
	}
	if !sni.dirty || !sni.tlsFingerprintDirty || !dpi.dirty {
		t.Fatal("invalidated metadata snapshots were not marked dirty")
	}
}

func TestDeepAuditCrossVLANTupleSuppressesQUICMetadata(t *testing.T) {
	now := time.Unix(1_800_000_300, 0)
	packet := deepAuditMarkAmbiguousVLAN(t,
		deepAuditVLANPacket(ipProtoUDP, "192.0.2.70", "198.51.100.80", 55123, 443, 30), now)
	forward := sniKey{client: packet.src.String(), server: packet.dst.String(), sport: packet.srcPort, dport: packet.dstPort}
	reverse := sniKey{client: packet.dst.String(), server: packet.src.String(), sport: packet.dstPort, dport: packet.srcPort}

	sni := newSNIReader(t.TempDir(), time.Hour)
	sni.learn(forward, "quic-zone-one.example", now)
	sni.tlsFingerprints[forward] = tlsFingerprintMapEntry{Key: forward,
		Fingerprint: tlsClientHelloFingerprint{JA3: "quic-ja3", JA4: "quic-ja4", Transport: 'q'},
		Expiry:      now.Add(time.Hour), ExpiryUnix: float64(now.Add(time.Hour).Unix())}
	sni.indexTLSFingerprintTuple(forward)
	sni.quicClientFlows[forward] = now
	sni.quicClientALPN[forward] = "h3"
	sni.ensureQUICClientFlowIndex()
	initialKey := quicInitialFlowKey{tuple: forward, version: 1, dcid: "dcid-old"}
	sni.quicInitial[initialKey] = &quicInitialState{last: now, clientInitialSeen: true}
	sni.indexQUICInitial(initialKey, quicClientTuple(packet))

	dpi := newNativeDPIReader(t.TempDir())
	dpi.quicMetadata = sni
	forwardMap := tupleKey("udp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	dpi.entries[forwardMap] = nativeDPIEntry{App: "QUIC"}

	engine := newSNIMetadataEngine(sni, nil, nil)
	engine.ProcessPacket(packet, nil, now.Add(time.Second))
	dpi.processPacket(packet, now.Add(time.Second))

	if len(sni.entries) != 0 || len(sni.tlsFingerprints) != 0 || len(sni.quicClientFlows) != 0 || len(sni.quicClientALPN) != 0 || len(sni.quicInitial) != 0 || len(sni.quicInitialByTuple) != 0 {
		t.Fatalf("tuple-only QUIC metadata survived cross-VLAN ambiguity: SNI=%d fingerprints=%d clientFlows=%d ALPN=%d initial=%d index=%d",
			len(sni.entries), len(sni.tlsFingerprints), len(sni.quicClientFlows), len(sni.quicClientALPN), len(sni.quicInitial), len(sni.quicInitialByTuple))
	}
	if len(dpi.entries) != 0 || !dpi.dirty {
		t.Fatal("tuple-only Native DPI QUIC label survived cross-VLAN ambiguity")
	}
	if !sni.dirty || !sni.tlsFingerprintDirty {
		t.Fatal("invalidated QUIC snapshots were not marked dirty")
	}
	_ = reverse // documents the reverse tuple that resetAmbiguousUDPFlow must also remove
}

func TestDeepAuditSingleVLANTupleRetainsMetadata(t *testing.T) {
	now := time.Unix(1_800_000_400, 0)
	packet := deepAuditVLANPacket(ipProtoTCP, "192.0.2.90", "198.51.100.100", 54322, 443, 40)
	tracker := newNativeVLANTracker(t.TempDir(), "test-generation")
	tracker.observe(packet, now)
	if tracker.ambiguous(packet, now) {
		t.Fatal("single-VLAN tuple was marked ambiguous")
	}
	packet.vlanAmbiguous = false
	key := sniKey{client: packet.src.String(), server: packet.dst.String(), sport: packet.srcPort, dport: packet.dstPort}
	sni := newSNIReader(t.TempDir(), time.Hour)
	sni.learn(key, "valid-single-vlan.example", now)
	engine := newSNIMetadataEngine(sni, nil, nil)
	engine.ProcessPacket(packet, nil, now.Add(time.Second))
	if entry, ok := sni.entries[key]; !ok || entry.host != "valid-single-vlan.example" {
		t.Fatal("valid single-VLAN metadata was removed")
	}
}

func TestDeepAuditCrossVLANTupleSuppressesTFTPSessionState(t *testing.T) {
	now := time.Unix(1_800_000_500, 0)
	packet := deepAuditMarkAmbiguousVLAN(t,
		deepAuditVLANPacket(ipProtoUDP, "192.0.2.130", "198.51.100.140", 41000, 69, 50), now)
	reader := newNativeDPIReader(t.TempDir())
	clientKey := tftpClientSessionKey(packet.src, packet.srcPort, packet.dst)
	serverKey := tftpClientSessionKey(packet.dst, packet.dstPort, packet.src)
	reader.tftpSessions[clientKey] = nativeTFTPSession{expires: now.Add(time.Minute), serverPort: 41001}
	reader.tftpSessions[serverKey] = nativeTFTPSession{expires: now.Add(time.Minute), serverPort: 41002}
	reader.dynamicUDPPortsDirty = false

	reader.processPacket(packet, now.Add(time.Second))
	if len(reader.tftpSessions) != 0 {
		t.Fatalf("TFTP tuple state survived cross-VLAN ambiguity: %d sessions", len(reader.tftpSessions))
	}
	if !reader.dynamicUDPPortsDirty {
		t.Fatal("dynamic UDP capture filter was not told that ambiguous TFTP ports were removed")
	}
}

func TestDeepAuditCrossVLANTupleSuppressesSCTPAssemblyState(t *testing.T) {
	now := time.Unix(1_800_000_600, 0)
	packet := deepAuditMarkAmbiguousVLAN(t,
		deepAuditVLANPacket(ipProtoSCTP, "192.0.2.150", "198.51.100.160", 2905, 2906, 60), now)
	reader := newNativeDPIReader(t.TempDir())
	direction := nativeSCTPAssociationDirectionKey(packet)
	reverse := reverseNativeSCTPAssociationDirectionKey(direction)
	base := nativeSCTPAssociationBaseKey(packet)
	messageKey := nativeSCTPMessageKey(packet)
	reader.sctpAssociations[base] = &nativeSCTPAssociationState{last: now}
	reader.sctpMessages[messageKey] = &nativeSCTPMessageState{last: now}
	reader.sctpIDataMessages[nativeSCTPIDataMessageKey(messageKey, 7)] = &nativeSCTPIDataMessageState{last: now}
	reader.sctpMessages[reverse+"|other-vtag"] = &nativeSCTPMessageState{last: now}
	reader.sctpReconfigRequests[direction] = map[uint32]*nativeSCTPReconfigResetRequest{1: {last: now}}
	reader.sctpReconfigRequests[reverse] = map[uint32]*nativeSCTPReconfigResetRequest{2: {last: now}}

	reader.processPacket(packet, now.Add(time.Second))
	if len(reader.sctpAssociations) != 0 || len(reader.sctpMessages) != 0 || len(reader.sctpIDataMessages) != 0 || len(reader.sctpReconfigRequests) != 0 {
		t.Fatalf("SCTP tuple state survived cross-VLAN ambiguity: associations=%d messages=%d IData=%d reconfig=%d",
			len(reader.sctpAssociations), len(reader.sctpMessages), len(reader.sctpIDataMessages), len(reader.sctpReconfigRequests))
	}
}
