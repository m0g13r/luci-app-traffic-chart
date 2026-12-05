package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

// TrafficChart uses protocol labels and selected metadata, not DPI risk inspection.
// These end-to-end checks protect application classification as that code stays removed.
func TestNativeDPIProtocolLabelsRemainAvailableWithoutCredentialInspectors(t *testing.T) {
	now := time.Unix(1_801_700_000, 0)

	t.Run("CAN malformed version", func(t *testing.T) {
		r := newNativeDPIReader("")
		p := extraUDPPacket(50000, 50001, go336CAN(2))
		if !r.processPacket(p, now) {
			t.Fatal("CAN app label was not detected")
		}
		key := tupleKey(protocolName(p.protocol), p.src.String(), p.dst.String(), int(p.srcPort), int(p.dstPort))
		if got := r.entries[key]; got.App != "CAN" {
			t.Fatalf("CAN entry=%#v; want CAN application label", got)
		}
	})

	t.Run("Munin banner and hostname", func(t *testing.T) {
		r := newNativeDPIReader("")
		p := extraTCPPacket(50000, 4949, []byte("# munin node at node-a\n"))
		if !r.processPacket(p, now) {
			t.Fatal("Munin app label was not detected")
		}
		key := tupleKey(protocolName(p.protocol), p.src.String(), p.dst.String(), int(p.srcPort), int(p.dstPort))
		if got := r.entries[key]; got.App != "Munin" {
			t.Fatalf("Munin entry=%#v; want Munin application label", got)
		}
	})

	t.Run("RSH command handshake", func(t *testing.T) {
		r := newNativeDPIReader("")
		p := extraTCPPacket(52014, 514, []byte("0\x00"))
		if r.processPacket(p, now) {
			t.Fatal("first RSH handshake packet classified too early")
		}
		p.seq += uint32(len(p.payload))
		p.payload = []byte("alice\x00bob\x00id\x00")
		if !r.processPacket(p, now.Add(time.Millisecond)) {
			t.Fatal("RSH app label was not detected")
		}
		key := tupleKey(protocolName(p.protocol), p.src.String(), p.dst.String(), int(p.srcPort), int(p.dstPort))
		if got := r.entries[key]; got.App != "RSH" {
			t.Fatalf("RSH entry=%#v; want RSH application label", got)
		}
	})

	t.Run("IRC command sequence", func(t *testing.T) {
		r := newNativeDPIReader("")
		p := extraTCPPacket(50000, 6667, []byte("USER alice 0 * :Alice Example\r\n"))
		if r.processPacket(p, now) {
			t.Fatal("first IRC command classified too early")
		}
		p.seq += uint32(len(p.payload))
		p.payload = []byte("NICK alice\r\n")
		if r.processPacket(p, now.Add(time.Millisecond)) {
			t.Fatal("second IRC command classified too early")
		}
		p.seq += uint32(len(p.payload))
		p.payload = []byte("PING server.example\r\n")
		if !r.processPacket(p, now.Add(2*time.Millisecond)) {
			t.Fatal("IRC app label was not detected")
		}
		key := tupleKey(protocolName(p.protocol), p.src.String(), p.dst.String(), int(p.srcPort), int(p.dstPort))
		if got := r.entries[key]; got.App != "IRC" {
			t.Fatalf("IRC entry=%#v; want IRC application label", got)
		}
	})

	t.Run("Radmin handshake", func(t *testing.T) {
		r := newNativeDPIReader("")
		client := extraTCPPacket(50000, 4899, nil)
		client.tcpFlags = 0x02
		if r.processPacket(client, now) {
			t.Fatal("SYN without payload classified as Radmin")
		}
		request := make([]byte, 10)
		binary.BigEndian.PutUint32(request[:4], 0x01000000)
		request[4] = 1
		binary.BigEndian.PutUint16(request[8:10], 0x0808)
		client.payload, client.tcpFlags = request, 0x18
		if r.processPacket(client, now.Add(time.Millisecond)) {
			t.Fatal("Radmin request classified before server response")
		}
		response := make([]byte, 46)
		binary.BigEndian.PutUint32(response[:4], 0x01000000)
		response[4] = 0x25
		binary.BigEndian.PutUint32(response[7:11], 0x02120802)
		response[13] = 0x0a
		server := client
		server.src, server.dst = client.dst, client.src
		server.srcPort, server.dstPort = client.dstPort, client.srcPort
		server.payload, server.seq = response, 2000
		if !r.processPacket(server, now.Add(2*time.Millisecond)) {
			t.Fatal("Radmin app label was not detected")
		}
		for _, p := range []networkPacket{client, server} {
			key := tupleKey(protocolName(p.protocol), p.src.String(), p.dst.String(), int(p.srcPort), int(p.dstPort))
			if got := r.entries[key]; got.App != "Radmin" {
				t.Errorf("Radmin entry=%#v; want Radmin application label", got)
			}
		}
	})
}
