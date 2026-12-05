package traffic

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func go343Z3950Packet() []byte {
	payload := make([]byte, 20)
	payload[0], payload[1] = 20, 0
	for i := 0; i < 6; i++ {
		offset := 2 + i*3
		payload[offset] = byte(20 + i)
		payload[offset+1] = 1
		payload[offset+2] = 0
	}
	return payload
}

func go343FastCGIPacket() []byte {
	params := []byte{
		9, 4, 'H', 'T', 'T', 'P', '_', 'H', 'O', 'S', 'T', 'e', 'x', 'a', 'm',
		10, 3, 'S', 'C', 'R', 'I', 'P', 'T', '_', 'U', 'R', 'L', '/', 'a', 'p',
		14, 3, 'R', 'E', 'Q', 'U', 'E', 'S', 'T', '_', 'M', 'E', 'T', 'H', 'O', 'D', 'G', 'E', 'T',
	}
	return go343FastCGIRecord(4, params)
}

func go343FastCGIRecord(recordType byte, content []byte) []byte {
	payload := make([]byte, 8+len(content))
	payload[0], payload[1] = 1, recordType
	binary.BigEndian.PutUint16(payload[2:4], 1)
	binary.BigEndian.PutUint16(payload[4:6], uint16(len(content)))
	copy(payload[8:], content)
	return payload
}

func TestNativeDPIZ3950AndFastCGI(t *testing.T) {
	if !isZ3950Packet(go343Z3950Packet()) {
		t.Fatal("valid Z3950 PDU not recognized")
	}
	if isZ3950Packet(go343Z3950Packet()[:6]) {
		t.Fatal("truncated Z3950 PDU recognized")
	}
	if !isFastCGIMessage(go343FastCGIPacket()) {
		t.Fatal("valid FastCGI record not recognized")
	}
	bad := append([]byte(nil), go343FastCGIPacket()...)
	bad[0] = 2
	if isFastCGIMessage(bad) {
		t.Fatal("invalid FastCGI version recognized")
	}

	if info, ok := netifyProtocolForApp("Z3950"); !ok ||
		info.ID != netifyProtoZ3950 || info.MasterID != netifyProtoZ3950 ||
		info.DetectorID != ndpiProtoZ3950 {
		t.Fatalf("Z3950 mapping = %#v, ok=%v", info, ok)
	}
	if info, ok := netifyProtocolForApp("FastCGI"); !ok ||
		info.ID != netifyProtoFastCGI || info.MasterID != netifyProtoFastCGI ||
		info.DetectorID != ndpiProtoFastCGI {
		t.Fatalf("FastCGI mapping = %#v, ok=%v", info, ok)
	}
	if got := netifyDetectorByProtocolID[netifyProtoZ3950]; got != ndpiProtoZ3950 {
		t.Fatalf("Z3950 reverse mapping = %d", got)
	}
	if got := netifyDetectorByProtocolID[netifyProtoFastCGI]; got != ndpiProtoFastCGI {
		t.Fatalf("FastCGI reverse mapping = %d", got)
	}
}

func TestNativeDPIZ3950BidirectionalFlowAndFastCGIClassification(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := newNativeDPIReader("")

	client, server := extraTCPPacket(50000, 210, go343Z3950Packet()), extraTCPPacket(210, 50000, go343Z3950Packet())
	state := &nativeDPIDetectionFlowState{}
	if app := r.detectTCP(client, now, state); app != "" {
		t.Fatalf("Z3950 classified on first unidirectional packet: %q", app)
	}
	if app := r.detectTCP(server, now.Add(time.Millisecond), state); app != "" {
		t.Fatalf("Z3950 classified before the third packet: %q", app)
	}
	client.seq += 20
	if app := r.detectTCP(client, now.Add(2*time.Millisecond), state); app != "Z3950" {
		t.Fatalf("Z3950 app = %q, want Z3950", app)
	}

	dir := t.TempDir()
	r2 := newNativeDPIReader(dir)
	fast := extraTCPPacket(50000, 9000, go343FastCGIPacket())
	if !r2.processPacket(fast, now) {
		t.Fatal("FastCGI packet was not detected")
	}
	key := tupleKey("tcp", fast.src.String(), fast.dst.String(), int(fast.srcPort), int(fast.dstPort))
	entry := r2.entries[key]
	if entry.App != "FastCGI" ||
		entry.ProtocolID != uint16(netifyProtoFastCGI) ||
		entry.MasterID != uint16(netifyProtoFastCGI) {
		t.Fatalf("FastCGI entry = %#v", entry)
	}
	flowState := r2.flowStates[nativeDPIDetectionFlowKey(fast)]
	if flowState == nil || !flowState.detectionComplete || flowState.extraPacketsPending {
		t.Fatalf("FastCGI unexpectedly keeps per-flow metadata state: %#v", flowState)
	}
	if err := r2.flush(now, true); err != nil {
		t.Fatalf("flush FastCGI app map: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, nativeDPIMapFile))
	if err != nil {
		t.Fatalf("read FastCGI app map: %v", err)
	}
	if strings.Contains(string(data), "\tF\t") || strings.Count(strings.TrimSpace(string(data)), "\t") != 4 {
		t.Fatalf("FastCGI map still contains removed PARAMS metadata: %q", data)
	}

	r3 := newNativeDPIReader("")
	malformedParams := extraTCPPacket(50000, 9000, go343FastCGIRecord(4, []byte{1, 10, 'x'}))
	if !r3.processPacket(malformedParams, now) {
		t.Fatal("structurally valid FastCGI PARAMS record did not retain FastCGI classification")
	}
}

func TestNativeDPIGo343LegacyFastCGIMapMetadataIsIgnored(t *testing.T) {
	now := int64(1_800_000_000)
	key := tupleKey("tcp", "192.0.2.1", "198.51.100.1", 52000, 9000)
	info, ok := netifyProtocolForApp("FastCGI")
	if !ok {
		t.Fatal("FastCGI protocol mapping is missing")
	}
	base := []string{key, "FastCGI", strconv.Itoa(int(info.ID)), strconv.Itoa(int(info.MasterID)), strconv.FormatInt(now+300, 10)}
	legacyMetadata := []string{"F", "2f6170", "6578616d", "74657874", "636c69656e74", "737276", "474554"}
	go429 := strings.Join(append(append([]string(nil), base...), legacyMetadata...), "\t")
	go428 := strings.Join([]string{
		key, "FastCGI", strconv.Itoa(int(info.ID)), strconv.Itoa(int(info.MasterID)), "0", strconv.FormatInt(now+300, 10),
		"F", "2f6170", "6578616d", "74657874", "636c69656e74", "737276", "474554",
	}, "\t")
	for _, row := range []string{go429, go428} {
		_, entry, parsed := parseNativeDPIMapLine(row, now)
		if !parsed || entry.App != "FastCGI" || entry.ProtocolID != uint16(info.ID) {
			t.Fatalf("legacy FastCGI map row rejected or changed: entry=%#v parsed=%v row=%q", entry, parsed, row)
		}
	}
}
