package traffic

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func go333KerberosASReq() []byte {
	payload := make([]byte, 128)
	copy(payload[8:11], []byte{0x03, 0x02, 0x01})
	payload[11] = 0x0a // AS-REQ
	payload[12] = 0x05 // nDPI body-offset sentinel
	return payload
}

func TestNativeDPIGo333KerberosApplicationClassification(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	client := netip.MustParseAddr("192.0.2.111")
	server := netip.MustParseAddr("198.51.100.111")
	packet := networkPacket{
		src: client, dst: server, protocol: ipProtoUDP,
		srcPort: 52000, dstPort: 88, payload: go333KerberosASReq(),
	}
	reader := newNativeDPIReader("")
	if !reader.processPacket(packet, now) {
		t.Fatal("valid Kerberos AS-REQ was not classified")
	}
	key := tupleKey("udp", client.String(), server.String(), 52000, 88)
	entry, ok := reader.entries[key]
	if !ok || entry.App != "Kerberos" {
		t.Fatalf("Kerberos application entry=%#v present=%v", entry, ok)
	}
}

func TestNativeDPIGo333KerberosTCPClassificationSurvivesReassembly(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	client := netip.MustParseAddr("192.0.2.112")
	server := netip.MustParseAddr("198.51.100.112")
	body := go333KerberosASReq()
	frame := make([]byte, 4, len(body)+4)
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	frame = append(frame, body...)
	base := networkPacket{src: client, dst: server, protocol: ipProtoTCP, srcPort: 52002, dstPort: 88, seq: 1000}
	reader := newNativeDPIReader("")

	first := base
	first.payload = frame[:39]
	if reader.processPacket(first, now) {
		t.Fatal("incomplete Kerberos TCP record was classified before reassembly")
	}
	second := base
	second.seq += uint32(len(first.payload))
	second.payload = frame[len(first.payload):]
	if !reader.processPacket(second, now.Add(time.Millisecond)) {
		t.Fatal("complete Kerberos TCP record was not classified")
	}
	state := reader.flowStates[nativeDPIDetectionFlowKey(second)]
	if state == nil || state.application != "Kerberos" || !state.detectionComplete || state.extraPacketsPending {
		t.Fatalf("Kerberos classification state=%#v", state)
	}
}

func TestNativeDPIGo333LegacyKerberosMapMetadataIsIgnored(t *testing.T) {
	now := int64(1_800_000_000)
	key := tupleKey("udp", "192.0.2.1", "198.51.100.1", 52000, 88)
	info, ok := netifyProtocolForApp("Kerberos")
	if !ok {
		t.Fatal("Kerberos protocol mapping is missing")
	}
	base := []string{
		key, "Kerberos", strconv.Itoa(int(info.ID)), strconv.Itoa(int(info.MasterID)),
		strconv.FormatInt(now+300, 10),
	}
	// Go429 stored three encoded identity fields. Go428 placed its legacy
	// risk column before expiry. Both layouts must still load as app labels.
	go429 := strings.Join(append(append([]string(nil), base...), "6578616d706c652e636f6d", "", "616c696365"), "\t")
	go428 := strings.Join([]string{
		key, "Kerberos", strconv.Itoa(int(info.ID)), strconv.Itoa(int(info.MasterID)),
		"0", strconv.FormatInt(now+300, 10), "6578616d706c652e636f6d", "", "616c696365",
	}, "\t")
	for _, row := range []string{go429, go428} {
		_, entry, parsed := parseNativeDPIMapLine(row, now)
		if !parsed || entry.App != "Kerberos" || entry.ProtocolID != uint16(info.ID) {
			t.Fatalf("legacy Kerberos map row rejected or changed: entry=%#v parsed=%v row=%q", entry, parsed, row)
		}
	}
}
