package traffic

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureMetadataStorePublishesTypedMapsAndAggregatorConsumesThem(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)

	// Seed the same typed state the live DNS observer maintains, then flush it
	// once so the versioned snapshot is committed.
	dns := newDNSObserver(dir, "", 3600, nil)
	entry := dnsMapEntry{
		Client: "192.0.2.10", IP: "203.0.113.5", Host: "dns.example.test", App: "HTTPS",
		Expiry: now.Add(5 * time.Minute).Unix(), ExpiryAWK: float64(now.Add(5 * time.Minute).Unix()),
		Keep: now.Add(time.Hour).Unix(), KeepAWK: float64(now.Add(time.Hour).Unix()),
	}
	dnsKey := dnsEntryKey(entry.Client, entry.IP, entry.Host)
	dns.entries[dnsKey] = entry
	dns.rememberEntryOrder(dnsKey, entry)
	if err := dns.flush(now.Unix(), true); err != nil {
		t.Fatalf("flush DNS source state: %v", err)
	}

	sni := newSNIReader(dir, time.Hour)
	sniKeyValue := sniKey{client: "192.0.2.10", server: "203.0.113.5", sport: 52100, dport: 443}
	sni.learn(sniKeyValue, "sni.example.test", now)
	if err := sni.flush(now, true); err != nil {
		t.Fatalf("flush SNI source state: %v", err)
	}

	dpi := newNativeDPIReader(dir)
	dpiKey := tupleKey("tcp", "192.0.2.10", "203.0.113.5", 52100, 443)
	dpi.entries[dpiKey] = nativeDPIEntry{App: "HTTPS", ExpiryUnix: now.Add(time.Minute).Unix()}
	dpi.dirty = true
	if err := dpi.flush(now, true); err != nil {
		t.Fatalf("flush native DPI source state: %v", err)
	}

	vlan := newNativeVLANTracker(dir, "")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("203.0.113.5"),
		protocol: ipProtoTCP, srcPort: 52100, dstPort: 443, vlanID: 37, vlanKnown: true,
	}
	vlan.observe(packet, now)
	if err := vlan.flush(now, true); err != nil {
		t.Fatalf("flush VLAN source state: %v", err)
	}

	macs := newCaptureMACTracker(dir)
	var sourceMAC [6]byte
	copy(sourceMAC[:], net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x10})
	macs.observe(packet, sourceMAC, true, now)
	if err := macs.flush(now, true); err != nil {
		t.Fatalf("flush capture MAC source state: %v", err)
	}

	store := NewCaptureMetadataStore()
	store.publishFrom(now, dns, sni, dpi, vlan, macs)
	snapshot := store.current()
	if snapshot == nil || snapshot.Generation == 0 {
		t.Fatal("capture metadata snapshot was not published")
	}
	if !snapshot.DNSLivePublished || !snapshot.SNIPublished || !snapshot.NativeDPIPublished || !snapshot.NativeVLANPublished || !snapshot.CaptureMACPublished {
		t.Fatalf("not all typed metadata sources were published: %+v", snapshot)
	}

	// Deliberately point every loader at absent files. A successful load proves
	// the co-hosted aggregator is consuming the typed in-memory snapshot rather
	// than silently falling back to serialization/parsing of the map files.
	cfg := Config{
		OutputDir:         dir,
		DNSMap:            filepath.Join(dir, "absent-dns.map"),
		DNSOldMap:         filepath.Join(dir, "absent-dns.old"),
		SNIMap:            filepath.Join(dir, "absent-sni.map"),
		TLSFingerprintMap: filepath.Join(dir, "absent-tlsfp.map"),
		NativeDPIMap:      filepath.Join(dir, "absent-dpi.map"),
	}
	agg := NewAggregator(cfg)
	agg.SetCaptureMetadataStore(store)
	epoch := now.Unix()
	agg.loadDNSMapsAtEpoch(epoch)
	agg.loadSNIMapAtEpoch(epoch)
	agg.loadTLSFingerprintMapAtEpoch(epoch)
	agg.loadNativeDPIMapAtEpoch(epoch)
	agg.loadNativeGTPMapAtEpoch(epoch)
	agg.loadNativeVLANMapAtEpoch(epoch)
	agg.loadCaptureMACMap()

	if got := agg.dnsMap["192.0.2.10|203.0.113.5"].Host; got != "dns.example.test" {
		t.Fatalf("DNS metadata from memory=%q, want dns.example.test", got)
	}
	if got := agg.sniMap[sniKeyValue.StringKey()].Host; got != "sni.example.test" {
		t.Fatalf("SNI metadata from memory=%q, want sni.example.test", got)
	}
	if got := agg.nativeDPIMap[dpiKey].App; got != "HTTPS" {
		t.Fatalf("Native DPI metadata from memory=%q, want HTTPS", got)
	}
	if got, ok := agg.lookupFlowNativeVLANID(Flow{Protocol: "tcp", Src: packet.src, Dst: packet.dst, SrcPort: packet.srcPort, DstPort: packet.dstPort}, epoch); !ok || got != 37 {
		t.Fatalf("VLAN metadata from memory=(%d,%v), want (37,true)", got, ok)
	}
	if got := agg.captureMACForFlow(packet.src, packet.vlanID, packet.vlanKnown); got != "02:00:00:00:00:10" {
		t.Fatalf("capture MAC metadata from memory=%q", got)
	}
}

func TestCaptureMetadataStoreDoesNotRepublishUnchangedSources(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	macs := newCaptureMACTracker(dir)
	var sourceMAC [6]byte
	copy(sourceMAC[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 1})
	packet := networkPacket{src: netip.MustParseAddr("192.0.2.20")}
	macs.observe(packet, sourceMAC, true, now)
	if err := macs.flush(now, true); err != nil {
		t.Fatal(err)
	}
	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, nil, nil, macs)
	first := store.current()
	store.publishFrom(now.Add(time.Second), nil, nil, nil, nil, macs)
	second := store.current()
	if first != second {
		t.Fatal("unchanged source generations allocated a redundant metadata snapshot")
	}
}

func TestCaptureMetadataStorePublishesLoadedEmptySNIState(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	sni := newSNIReader(dir, time.Hour)
	if err := sni.load(now); err != nil {
		t.Fatalf("load empty SNI state: %v", err)
	}
	if !sni.loaded {
		t.Fatal("successful empty SNI load was not marked as loaded")
	}

	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, sni, nil, nil, nil)
	snapshot := store.current()
	if snapshot == nil || !snapshot.SNIPublished || !snapshot.TLSFingerprintPublished {
		t.Fatalf("loaded empty SNI/TLS state was not published: %+v", snapshot)
	}
	if len(snapshot.SNIRows) != 0 || len(snapshot.TLSFingerprints) != 0 {
		t.Fatalf("empty SNI/TLS state unexpectedly contains rows: sni=%d tlsfp=%d", len(snapshot.SNIRows), len(snapshot.TLSFingerprints))
	}

	agg := NewAggregator(Config{
		SNIMap:            filepath.Join(dir, "missing-sni.map"),
		TLSFingerprintMap: filepath.Join(dir, "missing-tlsfp.map"),
	})
	agg.SetCaptureMetadataStore(store)
	agg.loadSNIMapAtEpoch(now.Unix())
	agg.loadTLSFingerprintMapAtEpoch(now.Unix())
	if agg.sniMapVersion != snapshot.SNIMapVersion || agg.tlsFingerprintVersion != snapshot.TLSFingerprintVersion {
		t.Fatalf("aggregator did not consume loaded empty snapshot: sni=%q tlsfp=%q", agg.sniMapVersion, agg.tlsFingerprintVersion)
	}
}

func TestAggregatorPinsOneCaptureGenerationForWholePoll(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	macs := newCaptureMACTracker(dir)
	var firstMAC [6]byte
	copy(firstMAC[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 1})
	firstPacket := networkPacket{src: netip.MustParseAddr("192.0.2.30")}
	macs.observe(firstPacket, firstMAC, true, now)
	if err := macs.flush(now, true); err != nil {
		t.Fatal(err)
	}

	store := NewCaptureMetadataStore()
	store.publishFrom(now, nil, nil, nil, nil, macs)
	first := store.current()

	agg := NewAggregator(Config{OutputDir: dir})
	agg.SetCaptureMetadataStore(store)
	restore := agg.beginCaptureMetadataPoll()
	defer restore()
	if got := agg.captureMetadataForPoll(); got != first {
		t.Fatal("poll did not pin the capture generation visible at poll start")
	}

	var secondMAC [6]byte
	copy(secondMAC[:], net.HardwareAddr{0x02, 0, 0, 0, 0, 2})
	secondPacket := networkPacket{src: netip.MustParseAddr("192.0.2.31")}
	macs.observe(secondPacket, secondMAC, true, now.Add(time.Second))
	if err := macs.flush(now.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	store.publishFrom(now.Add(time.Second), nil, nil, nil, nil, macs)
	second := store.current()
	if second == first {
		t.Fatal("capture source update did not publish a new generation")
	}
	if got := agg.captureMetadataForPoll(); got != first {
		t.Fatal("mid-poll capture publication changed the aggregator's pinned generation")
	}

	restore()
	if got := agg.captureMetadataForPoll(); got != second {
		t.Fatal("next poll did not observe the newest capture generation")
	}
}
