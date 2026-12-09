package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func go364DiameterMessage() []byte {
	message := make([]byte, 20)
	message[0], message[4] = 1, 0x80
	message[9], message[10] = 1, 15 // command code 271 (AC)
	message[1], message[2], message[3] = 0, 0, byte(len(message))
	return message
}

func go364SCTPDataChunk(flags byte, ppid uint32, data []byte) []byte {
	chunkLength := 16 + len(data)
	paddedLength := (chunkLength + 3) &^ 3
	chunk := make([]byte, paddedLength)
	chunk[0], chunk[1] = sctpChunkData, flags
	binary.BigEndian.PutUint16(chunk[2:4], uint16(chunkLength))
	binary.BigEndian.PutUint32(chunk[4:8], 1)   // TSN
	binary.BigEndian.PutUint16(chunk[8:10], 0)  // stream identifier
	binary.BigEndian.PutUint16(chunk[10:12], 1) // stream sequence
	binary.BigEndian.PutUint32(chunk[12:16], ppid)
	copy(chunk[16:chunkLength], data)
	return chunk
}

func go364SCTPPacket(chunks []byte) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr("192.0.2.44"), dst: netip.MustParseAddr("198.51.100.44"),
		protocol: ipProtoSCTP, srcPort: 3868, dstPort: 3868, payload: chunks,
	}
}

func TestGo364DiameterOverSCTPUsesExplicitPPID(t *testing.T) {
	reader := newNativeDPIReader("")
	packet := go364SCTPPacket(go364SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, sctpPPIDDiameter, go364DiameterMessage()))
	if !reader.processPacket(packet, time.Unix(1_801_100_364, 0)) {
		t.Fatal("valid Diameter SCTP DATA chunk was not accepted")
	}

	key := tupleKey("sctp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	entry, ok := reader.entries[key]
	if !ok || entry.App != "Diameter" || entry.ProtocolID != 237 {
		t.Fatalf("dpi.map entry=%#v present=%v, want Diameter Netify ID 237", entry, ok)
	}
	reverse := tupleKey("sctp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	if reverseEntry, present := reader.entries[reverse]; !present || reverseEntry.App != "Diameter" {
		t.Fatalf("reverse SCTP entry=%#v present=%v, want Diameter", reverseEntry, present)
	}
}

func TestGo364SCTPDoesNotPromoteFragmentsOrEncryptedDiameter(t *testing.T) {
	diameter := go364DiameterMessage()
	cases := []struct {
		name  string
		chunk []byte
	}{
		{"begin-only fragment", go364SCTPDataChunk(sctpDataFlagBegin, sctpPPIDDiameter, diameter)},
		{"end-only fragment", go364SCTPDataChunk(sctpDataFlagEnd, sctpPPIDDiameter, diameter)},
		{"encrypted PPID", go364SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, sctpPPIDDiameterTLS, diameter)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if app := nativeSCTPApplication(go364SCTPPacket(tc.chunk)); app != "" {
				t.Fatalf("got application %q, want no clear-text classification", app)
			}
		})
	}
}

func TestGo364SCTPRejectsMalformedChunkAndDiameterLength(t *testing.T) {
	valid := go364SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, sctpPPIDDiameter, go364DiameterMessage())
	badLength := append([]byte(nil), valid...)
	binary.BigEndian.PutUint16(badLength[2:4], 3)
	if app := nativeSCTPApplication(go364SCTPPacket(badLength)); app != "" {
		t.Fatalf("malformed SCTP chunk classified as %q", app)
	}

	badDiameter := go364DiameterMessage()
	badDiameter[3]--
	badPayload := go364SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, sctpPPIDDiameter, badDiameter)
	if app := nativeSCTPApplication(go364SCTPPacket(badPayload)); app != "" {
		t.Fatalf("mismatched Diameter length classified as %q", app)
	}
}

func TestGo364SCTPChunkPaddingAndMultipleChunks(t *testing.T) {
	// A HEARTBEAT chunk (type 4) with a complete common header is a neutral
	// non-DATA chunk. Type 10 (COOKIE-ECHO) is not: since the association work
	// an empty cookie is correctly rejected (RFC 9260 requires the cookie).
	noise := []byte{0x04, 0, 0, 4}
	diameter := go364SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, sctpPPIDDiameter, go364DiameterMessage())
	packet := go364SCTPPacket(append(noise, diameter...))
	if got := nativeSCTPApplication(packet); got != "Diameter" {
		t.Fatalf("valid later DATA chunk classified as %q, want Diameter", got)
	}

	// Missing required 32-bit padding must invalidate the chunk walk.
	unpadded := go364SCTPPacket(go364SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, sctpPPIDDiameter, []byte{1, 2, 3}))
	unpadded.payload = unpadded.payload[:19]
	if got := nativeSCTPApplication(unpadded); got != "" {
		t.Fatalf("truncated padded chunk classified as %q", got)
	}

	// Do not accept an otherwise valid DATA chunk when a malformed trailing
	// chunk makes the complete SCTP packet structurally invalid.
	malformedTail := append(append([]byte(nil), diameter...), 0x01, 0x00, 0x00)
	if got := nativeSCTPApplication(go364SCTPPacket(malformedTail)); got != "" {
		t.Fatalf("valid first chunk plus malformed tail classified as %q", got)
	}
}
