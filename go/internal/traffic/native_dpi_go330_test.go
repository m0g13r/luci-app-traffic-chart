package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go330NFSUDP() []byte {
	p := make([]byte, 40)
	binary.BigEndian.PutUint32(p[4:8], 0)        // RPC CALL
	binary.BigEndian.PutUint32(p[8:12], 2)       // RPC version
	binary.BigEndian.PutUint32(p[12:16], 100003) // NFS program
	binary.BigEndian.PutUint32(p[16:20], 3)      // NFSv3
	return p
}

func go330NFSTCP() []byte {
	p := make([]byte, 44)
	binary.BigEndian.PutUint32(p[:4], 0x80000000|uint32(len(p)-4))
	binary.BigEndian.PutUint32(p[8:12], 0)  // RPC CALL
	binary.BigEndian.PutUint32(p[12:16], 2) // RPC version
	binary.BigEndian.PutUint32(p[16:20], 100003)
	binary.BigEndian.PutUint32(p[20:24], 3)
	return p
}

func go330ModbusPayload() []byte {
	p := make([]byte, 12)
	binary.BigEndian.PutUint16(p[0:2], 7) // transaction ID
	binary.BigEndian.PutUint16(p[2:4], 0) // protocol ID
	binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-6))
	p[6], p[7] = 1, 3 // unit ID, read holding registers
	return p
}

func go330MongoDBPayload(opcode uint32) []byte {
	p := make([]byte, 24)
	binary.LittleEndian.PutUint32(p[:4], uint32(len(p)))
	binary.LittleEndian.PutUint32(p[4:8], 1)
	binary.LittleEndian.PutUint32(p[8:12], 0)
	binary.LittleEndian.PutUint32(p[12:16], opcode)
	return p
}

func TestNativeDPIIdentifiesGo330NDPIV414Protocols(t *testing.T) {
	now := time.Unix(1_800_000_330, 0)
	tests := []struct {
		name       string
		packet     networkPacket
		app        string
		netifyID   uint16
		masterID   uint16
		detectorID uint16
	}{
		{"NFS UDP", extraUDPPacket(50000, 2049, go330NFSUDP()), "NFS", 11, 11, 11},
		{"NFS TCP", extraTCPPacket(50000, 2049, go330NFSTCP()), "NFS", 11, 11, 11},
		{"Syslog UDP", extraUDPPacket(50000, 514, []byte("<34>Oct 11 22:14:15 host app: message text\r\n")), "Syslog", 17, 17, 17},
		{"Syslog TCP", extraTCPPacket(50000, 514, []byte("<34>Oct 11 22:14:15 host app: message text\r\n")), "Syslog", 17, 17, 17},
		{"Modbus TCP", extraTCPPacket(50000, 502, go330ModbusPayload()), "Modbus", 44, 44, 44},
		{"UMAS TCP", extraTCPPacket(50000, 502, func() []byte { p := go330ModbusPayload(); p[7] = 0x5a; return p }()), "UMAS", 372, 44, 44},
		{"MongoDB TCP", extraTCPPacket(50000, 27017, go330MongoDBPayload(2013)), "MongoDB", 280, 280, 60},
		{"RTSP TCP", extraTCPPacket(50000, 554, []byte("OPTIONS rtsp://example.test/media RTSP/1.0\r\nCSeq: 1\r\n\r\n")), "RTSP", 50, 50, 50},
		{"RTSP UDP", extraUDPPacket(50000, 554, []byte("RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")), "RTSP", 50, 50, 50},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			if !reader.processPacket(tc.packet, now) {
				t.Fatal("processPacket did not accept protocol detection")
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := reader.entries[key]
			if !ok || entry.App != tc.app || entry.ProtocolID != tc.netifyID || entry.MasterID != tc.masterID {
				t.Fatalf("dpi.map entry=%#v present=%v; want app=%q Netify ID/master=%d", entry, ok, tc.app, tc.netifyID)
			}
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("protocol mapping=%#v known=%v; want nDPI detector ID %d", info, ok, tc.detectorID)
			}
		})
	}
}

func TestNativeDPIMemcachedRequiresMultipleMatches(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_800_000_331, 0)
	client := extraTCPPacket(50000, 11211, []byte("get cache-key\r\n"))
	if reader.processPacket(client, now) {
		t.Fatal("one Memcached text message unexpectedly completed detection")
	}
	server := client
	server.src, server.dst = client.dst, client.src
	server.srcPort, server.dstPort = client.dstPort, client.srcPort
	server.payload = []byte("END\r\n")
	server.seq = 2000
	if !reader.processPacket(server, now.Add(time.Millisecond)) {
		t.Fatal("second Memcached text message did not complete detection")
	}
	key := tupleKey("tcp", server.src.String(), server.dst.String(), int(server.srcPort), int(server.dstPort))
	entry, ok := reader.entries[key]
	if !ok || entry.App != "Memcached" || entry.ProtocolID != 40 || entry.MasterID != 40 {
		t.Fatalf("Memcached dpi.map entry=%#v present=%v", entry, ok)
	}
}

func TestNativeDPIGo330ProtocolParsersRejectMalformedPayloads(t *testing.T) {
	validNFS := go330NFSUDP()
	validModbus := go330ModbusPayload()
	validMongo := go330MongoDBPayload(2013)
	validSyslog := []byte("<34>Oct 11 22:14:15 host app: message text\r\n")
	validRTSP := extraTCPPacket(50000, 554, []byte("OPTIONS rtsp://example.test/media RTSP/1.0\r\n"))

	if isNFSMessage(extraUDPPacket(50000, 2049, validNFS[:19])) {
		t.Fatal("short NFS payload unexpectedly matched")
	}
	badNFS := append([]byte(nil), validNFS...)
	badNFS[8] = 9
	if isNFSMessage(extraUDPPacket(50000, 2049, badNFS)) {
		t.Fatal("invalid NFS RPC version unexpectedly matched")
	}
	if isSyslogMessage([]byte("<x>not a syslog message with enough bytes\r\n")) {
		t.Fatal("invalid Syslog priority unexpectedly matched")
	}
	if isModbusTCPMessage(extraTCPPacket(50000, 502, validModbus[:7])) {
		t.Fatal("short Modbus payload unexpectedly matched")
	}
	badModbus := append([]byte(nil), validModbus...)
	badModbus[3] = 1
	if isModbusTCPMessage(extraTCPPacket(50000, 502, badModbus)) {
		t.Fatal("nonzero Modbus protocol ID unexpectedly matched")
	}
	badMongo := append([]byte(nil), validMongo...)
	binary.LittleEndian.PutUint32(badMongo[12:16], 9999)
	if isMongoDBMessage(badMongo) {
		t.Fatal("unknown MongoDB opcode unexpectedly matched")
	}
	if isRTSPMessage(networkPacket{protocol: ipProtoTCP, payload: []byte("GET / HTTP/1.1\r\n\r\n")}) {
		t.Fatal("HTTP request unexpectedly matched RTSP")
	}
	if !isSyslogMessage(validSyslog) || !isRTSPMessage(validRTSP) {
		t.Fatal("valid Syslog or RTSP fixture was not recognized")
	}
}

func TestNativeDPIMemcachedUDPHeaderAndDetection(t *testing.T) {
	now := time.Unix(1_800_000_332, 0)
	makePayload := func(body string) []byte {
		p := make([]byte, 8, 8+len(body))
		p[4] = 1
		p = append(p, body...)
		return p
	}
	badReader := newNativeDPIReader("")
	bad := makePayload("get key\r\n")
	bad[6] = 1
	if badReader.processPacket(extraUDPPacket(50000, 11211, bad), now) {
		t.Fatal("invalid Memcached UDP header unexpectedly classified")
	}
	reader := newNativeDPIReader("")
	if reader.processPacket(extraUDPPacket(50000, 11211, makePayload("get key\r\n")), now.Add(time.Millisecond)) {
		t.Fatal("one Memcached UDP message unexpectedly completed detection")
	}
	if !reader.processPacket(extraUDPPacket(50000, 11211, makePayload("END\r\n")), now.Add(2*time.Millisecond)) {
		t.Fatal("second Memcached UDP message did not complete detection")
	}
}

func TestNetifyGo330ProtocolIDsAndPolicySelectors(t *testing.T) {
	tests := []struct {
		app        string
		netifyID   uint16
		masterID   uint16
		detectorID uint16
		selector   string
	}{
		{"NFS", 11, 11, 11, "NFS"},
		{"Syslog", 17, 17, 17, "SYSLOG"},
		{"Memcached", 40, 40, 40, "MEMCACHED"},
		{"Modbus", 44, 44, 44, "MODBUS"},
		{"RTSP", 50, 50, 50, "RTSP"},
		{"MongoDB", 280, 280, 60, "MONGODB"},
		{"UMAS", 372, 44, 44, "UMAS"},
	}
	if ndpiProtoUMAS != 364 {
		t.Fatalf("nDPI UMAS protocol ID=%d, want 364", ndpiProtoUMAS)
	}
	for _, tc := range tests {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.netifyID || uint16(info.MasterID) != tc.masterID || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("protocol mapping=%#v present=%v", info, ok)
			}
			if got, ok := netifyDetectorByProtocolID[netifyProtocolID(tc.netifyID)]; !ok || uint16(got) != tc.detectorID {
				t.Fatalf("reverse mapping=%d present=%v", got, ok)
			}
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + tc.selector + "=include")
			if err != nil || !policy.Allows(tc.app) {
				t.Fatalf("include selector %q: policy=%#v error=%v", tc.selector, policy, err)
			}
			policy, err = parseNetifyProtocolPolicy(tc.selector + "=exclude")
			if err != nil || policy.Allows(tc.app) {
				t.Fatalf("exclude selector %q: policy=%#v error=%v", tc.selector, policy, err)
			}
		})
	}
}

func TestNativeDPIRTSPHandshakeResponse(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_800_000_333, 0)
	first := extraTCPPacket(50000, 60000, []byte("opaque RTSP-over-HTTP negotiation payload"))
	if reader.processPacket(first, now) {
		t.Fatal("unclassified first handshake packet unexpectedly detected RTSP")
	}
	second := first
	second.src, second.dst = first.dst, first.src
	second.srcPort, second.dstPort = first.dstPort, first.srcPort
	second.payload = []byte("RTSP/1.0 200 OK with extended server response payload")
	second.seq = 2000
	if !reader.processPacket(second, now.Add(time.Millisecond)) {
		t.Fatal("opposite-direction RTSP response did not complete detection")
	}
	key := tupleKey("tcp", second.src.String(), second.dst.String(), int(second.srcPort), int(second.dstPort))
	if entry, ok := reader.entries[key]; !ok || entry.App != "RTSP" || entry.ProtocolID != 50 {
		t.Fatalf("RTSP response dpi.map entry=%#v present=%v", entry, ok)
	}
}

func TestNativeDPIMemcachedSixthPayloadPacketCanComplete(t *testing.T) {
	reader := newNativeDPIReader("")
	now := time.Unix(1_800_000_334, 0)
	for i := 0; i < 4; i++ {
		packet := extraTCPPacket(50000, 11211, []byte("unknown-protocol-payload"))
		packet.seq += uint32(i * 64)
		if reader.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatal("unrelated payload unexpectedly classified as Memcached")
		}
	}
	request := extraTCPPacket(50000, 11211, []byte("get cache-key\r\n"))
	request.seq += 4 * 64
	if reader.processPacket(request, now.Add(4*time.Millisecond)) {
		t.Fatal("single Memcached match unexpectedly completed detection")
	}
	response := request
	response.payload = []byte("END\r\n")
	response.seq += 64
	if !reader.processPacket(response, now.Add(5*time.Millisecond)) {
		t.Fatal("second Memcached match on payload packet six did not complete detection")
	}
}
