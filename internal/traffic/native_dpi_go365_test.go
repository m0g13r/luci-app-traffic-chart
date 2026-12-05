package traffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func go365SCTPDataChunk(flags byte, tsn uint32, streamID, streamSeq uint16, ppid uint32, data []byte) []byte {
	chunkLength := 16 + len(data)
	paddedLength := (chunkLength + 3) &^ 3
	chunk := make([]byte, paddedLength)
	chunk[0], chunk[1] = sctpChunkData, flags
	binary.BigEndian.PutUint16(chunk[2:4], uint16(chunkLength))
	binary.BigEndian.PutUint32(chunk[4:8], tsn)
	binary.BigEndian.PutUint16(chunk[8:10], streamID)
	binary.BigEndian.PutUint16(chunk[10:12], streamSeq)
	binary.BigEndian.PutUint32(chunk[12:16], ppid)
	copy(chunk[16:chunkLength], data)
	return chunk
}

func go365SCTPPacket(chunks []byte, vtag uint32) networkPacket {
	return networkPacket{
		src: netip.MustParseAddr("192.0.2.45"), dst: netip.MustParseAddr("198.51.100.45"),
		protocol: ipProtoSCTP, srcPort: 3868, dstPort: 3868, sctpVTag: vtag, payload: chunks,
	}
}

func go365DiameterRecorded(r *nativeDPIReader, packet networkPacket) bool {
	key := tupleKey("sctp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	entry, ok := r.entries[key]
	return ok && entry.App == "Diameter" && entry.ProtocolID == 237
}

func TestGo365DiameterSCTPReassemblesConsecutiveDATAChunks(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_100_365, 0)
	message := go364DiameterMessage()
	first := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, 100, 2, 7, sctpPPIDDiameter, message[:6]), 0x11223344)
	middle := go365SCTPPacket(go365SCTPDataChunk(0, 101, 2, 7, sctpPPIDDiameter, message[6:13]), 0x11223344)
	last := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagEnd, 102, 2, 7, sctpPPIDDiameter, message[13:]), 0x11223344)

	r.processPacket(first, now) // Generic SCTP is expected; Diameter is not.
	if go365DiameterRecorded(r, first) {
		t.Fatal("first DATA fragment was classified as Diameter before the message was complete")
	}
	if len(r.sctpMessages) != 1 {
		t.Fatalf("first fragment state count=%d, want 1", len(r.sctpMessages))
	}
	r.processPacket(middle, now.Add(time.Millisecond))
	if go365DiameterRecorded(r, middle) {
		t.Fatal("middle DATA fragment was classified as Diameter before the E fragment")
	}
	if !r.processPacket(last, now.Add(2*time.Millisecond)) {
		t.Fatal("reassembled Diameter SCTP message was not accepted")
	}
	if len(r.sctpMessages) != 0 {
		t.Fatalf("completed SCTP message state was not released: %d", len(r.sctpMessages))
	}

	key := tupleKey("sctp", first.src.String(), first.dst.String(), int(first.srcPort), int(first.dstPort))
	if entry, ok := r.entries[key]; !ok || entry.App != "Diameter" || entry.ProtocolID != 237 {
		t.Fatalf("reassembled Diameter dpi.map entry=%#v present=%v", entry, ok)
	}
	reverse := tupleKey("sctp", first.dst.String(), first.src.String(), int(first.dstPort), int(first.srcPort))
	if entry, ok := r.entries[reverse]; !ok || entry.App != "Diameter" {
		t.Fatalf("reverse reassembled Diameter entry=%#v present=%v", entry, ok)
	}
}

func TestGo365SCTPReassemblyRejectsTSNGapsAndTupleMixups(t *testing.T) {
	message := go364DiameterMessage()
	t.Run("open TSN gap never classifies a message", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_100_366, 0)
		first := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, 200, 1, 4, sctpPPIDDiameter, message[:10]), 9)
		gap := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagEnd, 202, 1, 4, sctpPPIDDiameter, message[10:]), 9)
		r.processPacket(first, now)
		if go365DiameterRecorded(r, first) {
			t.Fatal("partial message classified as Diameter")
		}
		r.processPacket(gap, now.Add(time.Millisecond))
		if go365DiameterRecorded(r, gap) {
			t.Fatal("message with missing TSN was classified as Diameter")
		}
		// Since Go391 an open gap is held (bounded, TTL-expired) so reordered
		// packets can still complete; it must just never classify early.
		if len(r.sctpMessages) != 1 {
			t.Fatalf("open TSN gap state = %d, want one held message", len(r.sctpMessages))
		}
	})

	t.Run("verification tag isolates association", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_100_367, 0)
		first := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, 300, 1, 5, sctpPPIDDiameter, message[:10]), 10)
		last := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagEnd, 301, 1, 5, sctpPPIDDiameter, message[10:]), 11)
		r.processPacket(first, now)
		r.processPacket(last, now.Add(time.Millisecond))
		if go365DiameterRecorded(r, first) || go365DiameterRecorded(r, last) {
			t.Fatalf("fragments with different verification tags were combined: %#v", r.entries)
		}
	})

	t.Run("stream identity isolates message", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_100_368, 0)
		first := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, 400, 1, 5, sctpPPIDDiameter, message[:10]), 12)
		last := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagEnd, 401, 2, 5, sctpPPIDDiameter, message[10:]), 12)
		r.processPacket(first, now)
		r.processPacket(last, now.Add(time.Millisecond))
		if go365DiameterRecorded(r, first) || go365DiameterRecorded(r, last) {
			t.Fatal("fragments from different SCTP streams were combined")
		}
		if len(r.sctpMessages) != 0 {
			t.Fatalf("stream mismatch retained partial state: %d", len(r.sctpMessages))
		}
	})
}

func TestGo365SCTPReassemblyValidatesPPIDAndUnorderedFlags(t *testing.T) {
	message := go364DiameterMessage()
	now := time.Unix(1_801_100_370, 0)

	t.Run("PPID must remain consistent across fragments", func(t *testing.T) {
		r := newNativeDPIReader("")
		first := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, 700, 1, 2, sctpPPIDDiameter, message[:10]), 15)
		last := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagEnd, 701, 1, 2, 0, message[10:]), 15)
		r.processPacket(first, now)
		r.processPacket(last, now.Add(time.Millisecond))
		if go365DiameterRecorded(r, last) {
			t.Fatal("fragments with mismatched PPID were combined")
		}
	})

	t.Run("unordered messages ignore stream sequence number", func(t *testing.T) {
		r := newNativeDPIReader("")
		first := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagUnorder, 800, 3, 10, sctpPPIDDiameter, message[:10]), 16)
		last := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagEnd|sctpDataFlagUnorder, 801, 3, 999, sctpPPIDDiameter, message[10:]), 16)
		r.processPacket(first, now)
		r.processPacket(last, now.Add(time.Millisecond))
		if !go365DiameterRecorded(r, last) {
			t.Fatal("unordered message was rejected because its unused SSN field differed")
		}
	})

	t.Run("immediate bit is accepted", func(t *testing.T) {
		r := newNativeDPIReader("")
		packet := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd|sctpDataFlagImmediate, 900, 1, 1, sctpPPIDDiameter, message), 17)
		r.processPacket(packet, now)
		if !go365DiameterRecorded(r, packet) {
			t.Fatal("DATA chunk with valid I bit was not classified")
		}
	})
}

func TestGo365SCTPReassemblyHandlesBundledChunksAndTSNWrap(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_100_371, 0)
	message := go364DiameterMessage()
	first := go365SCTPDataChunk(sctpDataFlagBegin, ^uint32(0), 4, 8, sctpPPIDDiameter, message[:5])
	middle := go365SCTPDataChunk(0, 0, 4, 8, sctpPPIDDiameter, message[5:12])
	last := go365SCTPDataChunk(sctpDataFlagEnd, 1, 4, 8, sctpPPIDDiameter, message[12:])
	packet := go365SCTPPacket(append(append(first, middle...), last...), 18)
	r.processPacket(packet, now)
	if !go365DiameterRecorded(r, packet) {
		t.Fatal("bundled fragments with wrapped sequential TSNs were not reassembled")
	}
}

func TestGo365SCTPRejectsNonZeroChunkPadding(t *testing.T) {
	chunk := go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 10, 1, 1, sctpPPIDDiameter, []byte{1, 2})
	chunk[len(chunk)-1] = 0x7f
	if _, ok := parseNativeSCTPDataChunks(chunk); ok {
		t.Fatal("non-zero SCTP DATA padding was accepted")
	}
	r := newNativeDPIReader("")
	packet := go365SCTPPacket(chunk, 19)
	r.processPacket(packet, time.Unix(1_801_100_372, 0))
	if go365DiameterRecorded(r, packet) {
		t.Fatal("non-zero DATA padding was classified as Diameter")
	}
}

func TestGo365SCTPReassemblyStateIsGloballyBounded(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_100_373, 0)
	for i := 0; i < nativeDPIMaxSCTPMessages+1; i++ {
		packet := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, uint32(i+1), 1, 1, sctpPPIDDiameter, []byte{1}), uint32(i+1))
		r.processPacket(packet, now.Add(time.Duration(i)*time.Millisecond))
	}
	if got := len(r.sctpMessages); got != nativeDPIMaxSCTPMessages {
		t.Fatalf("SCTP partial-message state count=%d, want bound %d", got, nativeDPIMaxSCTPMessages)
	}
}

func TestGo365SCTPReassemblyExpiresAndEnforcesSizeLimit(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_100_369, 0)
	partial := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, 500, 1, 1, sctpPPIDDiameter, []byte{1, 2, 3}), 13)
	r.processPacket(partial, now)
	if len(r.sctpMessages) != 1 || go365DiameterRecorded(r, partial) {
		t.Fatal("expected bounded partial SCTP state without Diameter classification")
	}
	r.clean(now.Add(nativeDPISCTPMessageTTL + time.Millisecond))
	if len(r.sctpMessages) != 0 {
		t.Fatalf("expired SCTP state was retained: %d", len(r.sctpMessages))
	}

	oversized := make([]byte, nativeDPIMaxSCTPBytes+1)
	packet := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin, 600, 1, 1, sctpPPIDDiameter, oversized), 14)
	r.processPacket(packet, now) // Generic SCTP classification is still valid.
	if go365DiameterRecorded(r, packet) {
		t.Fatal("oversized first fragment was classified as Diameter")
	}
	if len(r.sctpMessages) != 0 {
		t.Fatalf("oversized SCTP message retained state: %d", len(r.sctpMessages))
	}
}

func TestGo365SCTPTransportParserRetainsVerificationTag(t *testing.T) {
	common := make([]byte, 12)
	binary.BigEndian.PutUint16(common[0:2], 3868)
	binary.BigEndian.PutUint16(common[2:4], 3869)
	binary.BigEndian.PutUint32(common[4:8], 0xaabbccdd)
	binary.BigEndian.PutUint32(common[8:12], 0x01020304)
	packet, ok := parseTransportPayload(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), ipProtoSCTP, common)
	if !ok || packet.srcPort != 3868 || packet.dstPort != 3869 || packet.sctpVTag != 0xaabbccdd {
		t.Fatalf("parsed SCTP packet=%#v ok=%v", packet, ok)
	}
}
