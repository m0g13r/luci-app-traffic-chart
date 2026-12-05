package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go331AMQPPayload() []byte {
	p := make([]byte, 12)
	p[0] = 1 // AMQP method frame
	binary.BigEndian.PutUint32(p[3:7], 4)
	binary.BigEndian.PutUint16(p[7:9], 10) // Connection class
	binary.BigEndian.PutUint16(p[9:11], 10)
	p[11] = 0
	return p
}

func go331CassandraCQLPayload() []byte {
	p := make([]byte, 64)
	p[0] = 0x01 // STARTUP request version
	copy(p[len(p)-20:len(p)-9], []byte("CQL_VERSION"))
	return p
}

func go331CassandraInternodePayload() []byte {
	p := make([]byte, 19)
	binary.BigEndian.PutUint32(p[:4], 0xCA552DFA)
	return p
}

func TestNativeDPIIdentifiesGo331NDPIV414Protocols(t *testing.T) {
	now := time.Unix(1_800_000_331, 0)
	tests := []struct {
		name       string
		packet     networkPacket
		app        string
		netifyID   uint16
		masterID   uint16
		detectorID uint16
	}{
		{"NATS", extraTCPPacket(50000, 4222, []byte("PING\r\n")), "NATS", 281, 281, 68},
		{"AMQP", extraTCPPacket(50000, 5672, go331AMQPPayload()), "AMQP", 192, 192, 192},
		{"Cassandra CQL", extraTCPPacket(50000, 9042, go331CassandraCQLPayload()), "Cassandra", 266, 266, 264},
		{"Cassandra internode", extraTCPPacket(50000, 7000, go331CassandraInternodePayload()), "Cassandra", 266, 266, 264},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			if !reader.processPacket(tc.packet, now) {
				t.Fatal("processPacket did not accept protocol detection")
			}
			key := tupleKey("tcp", tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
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

func TestNativeDPIGo331ProtocolParsersRejectMalformedPayloads(t *testing.T) {
	if isNATSMessage([]byte("PING without terminator")) {
		t.Fatal("NATS command without CRLF unexpectedly matched")
	}
	if isNATSMessage([]byte("NOOP\r\n")) {
		t.Fatal("unknown NATS command unexpectedly matched")
	}
	if !isNATSMessage([]byte("CONNECT {\"verbose\":false}\r\n")) {
		t.Fatal("valid NATS CONNECT line was not recognized")
	}

	validAMQP := go331AMQPPayload()
	if !isAMQPMessage(validAMQP) {
		t.Fatal("valid AMQP frame was not recognized")
	}
	badAMQP := append([]byte(nil), validAMQP...)
	badAMQP[0] = 4
	if isAMQPMessage(badAMQP) {
		t.Fatal("AMQP frame type outside nDPI range unexpectedly matched")
	}
	badAMQP = append([]byte(nil), validAMQP...)
	binary.BigEndian.PutUint16(badAMQP[7:9], 9)
	if isAMQPMessage(badAMQP) {
		t.Fatal("AMQP class below nDPI range unexpectedly matched")
	}
	badAMQP = append([]byte(nil), validAMQP...)
	binary.BigEndian.PutUint32(badAMQP[3:7], 32768)
	if isAMQPMessage(badAMQP) {
		t.Fatal("AMQP frame length above nDPI bound unexpectedly matched")
	}

	reader := newNativeDPIReader("")
	state := &nativeDPIDetectionFlowState{packets: 1, cassandraDirectionPackets: [2]uint8{1, 0}}
	cql := extraTCPPacket(50000, 9042, go331CassandraCQLPayload())
	if !reader.observeCassandra(cql, state) {
		t.Fatal("Cassandra CQL_VERSION startup marker was not recognized")
	}
	badState := &nativeDPIDetectionFlowState{packets: 8}
	if reader.observeCassandra(cql, badState) || !badState.cassandraExcluded {
		t.Fatal("Cassandra packet-budget limit was not enforced")
	}
	badState = &nativeDPIDetectionFlowState{packets: 3, cassandraDirectionPackets: [2]uint8{3, 0}}
	if reader.observeCassandra(cql, badState) || !badState.cassandraExcluded {
		t.Fatal("Cassandra per-direction packet limit was not enforced")
	}
	badInternode := append([]byte(nil), go331CassandraInternodePayload()...)
	badInternode[0] = 0
	if reader.observeCassandra(extraTCPPacket(50000, 7000, badInternode), &nativeDPIDetectionFlowState{packets: 1, cassandraDirectionPackets: [2]uint8{1, 0}}) {
		t.Fatal("invalid Cassandra internode magic unexpectedly matched")
	}
	if !reader.observeCassandra(extraTCPPacket(50000, 7000, go331CassandraInternodePayload()), &nativeDPIDetectionFlowState{packets: 8, cassandraDirectionPackets: [2]uint8{3, 0}}) {
		t.Fatal("Cassandra internode marker was not checked before the CQL packet budget")
	}
}

func TestNetifyGo331ProtocolIDsAndPolicySelectors(t *testing.T) {
	tests := []struct {
		app        string
		netifyID   uint16
		masterID   uint16
		detectorID uint16
		selector   string
	}{
		{"NATS", 281, 281, 68, "NATS"},
		{"AMQP", 192, 192, 192, "AMQP"},
		{"Cassandra", 266, 266, 264, "CASSANDRA"},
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
