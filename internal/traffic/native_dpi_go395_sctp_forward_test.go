package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go395ForwardTSNChunk(chunkType byte, newCumTSN uint32, entries []nativeSCTPForwardTSNEntry) []byte {
	entrySize := 4
	if chunkType == sctpChunkIForwardTSN {
		entrySize = 8
	}
	chunkLength := 8 + len(entries)*entrySize
	paddedLength := (chunkLength + 3) &^ 3
	chunk := make([]byte, paddedLength)
	chunk[0] = chunkType
	binary.BigEndian.PutUint16(chunk[2:4], uint16(chunkLength))
	binary.BigEndian.PutUint32(chunk[4:8], newCumTSN)
	for i, entry := range entries {
		offset := 8 + i*entrySize
		binary.BigEndian.PutUint16(chunk[offset:offset+2], entry.streamID)
		if chunkType == sctpChunkIForwardTSN {
			if entry.unordered {
				binary.BigEndian.PutUint16(chunk[offset+2:offset+4], 1)
			}
			binary.BigEndian.PutUint32(chunk[offset+4:offset+8], entry.messageID)
		} else {
			binary.BigEndian.PutUint16(chunk[offset+2:offset+4], entry.streamSeq)
		}
	}
	return chunk
}

func go395SendControl(r *nativeDPIReader, now time.Time, vtag uint32, chunk []byte) networkPacket {
	p := go365SCTPPacket(chunk, vtag)
	r.processPacket(p, now)
	return p
}

func TestGo395SCTPForwardTSNDiscardsSkippedDATAAndHonorsStreamSequence(t *testing.T) {
	b, _, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_500_000, 0)

	// A FORWARD-TSN entry for a different stream must not discard this state.
	first := go391Send(r, now, 51, sctpDataFlagBegin, 100, b)
	p := go365SCTPPacket(go395ForwardTSNChunk(sctpChunkForwardTSN, 100, []nativeSCTPForwardTSNEntry{{streamID: 2, streamSeq: 7}}), 51)
	r.processPacket(p, now.Add(time.Millisecond))
	if len(r.sctpMessages) != 1 {
		t.Fatalf("unrelated stream skip removed DATA state: %d", len(r.sctpMessages))
	}

	// SSNs are 16-bit serial numbers, so 65534 is before 2 across wrap.
	p = go365SCTPPacket(go395ForwardTSNChunk(sctpChunkForwardTSN, 100, []nativeSCTPForwardTSNEntry{{streamID: 1, streamSeq: 2}}), 51)
	state := r.sctpMessages[nativeSCTPMessageKey(first)]
	state.streamSeq = 65534
	r.processPacket(p, now.Add(2*time.Millisecond))
	if len(r.sctpMessages) != 0 {
		t.Fatalf("wrapped skipped SSN retained DATA state: %d", len(r.sctpMessages))
	}
	go391Send(r, now.Add(3*time.Millisecond), 51, sctpDataFlagEnd, 102, e)
	if go365DiameterRecorded(r, first) {
		t.Fatal("DATA message was classified after its SSN had been abandoned")
	}
}

func TestGo395SCTPForwardTSNCumulativePointDropsMissingUnorderedDATA(t *testing.T) {
	b, _, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_500_100, 0)
	first := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagUnorder, 200, 1, 0, sctpPPIDDiameter, b), 52)
	r.processPacket(first, now)
	middleGap := go365SCTPPacket(go365SCTPDataChunk(sctpDataFlagEnd|sctpDataFlagUnorder, 202, 1, 0, sctpPPIDDiameter, e), 52)
	r.processPacket(middleGap, now.Add(time.Millisecond))
	if len(r.sctpMessages) != 1 {
		t.Fatalf("expected an incomplete DATA state before FORWARD-TSN, got %d", len(r.sctpMessages))
	}
	go395SendControl(r, now.Add(2*time.Millisecond), 52, go395ForwardTSNChunk(sctpChunkForwardTSN, 201, nil))
	if len(r.sctpMessages) != 0 {
		t.Fatalf("cumulative TSN did not discard the skipped unordered DATA gap: %d", len(r.sctpMessages))
	}
	if go365DiameterRecorded(r, first) {
		t.Fatal("unordered DATA was classified despite a skipped TSN gap")
	}
}

func TestGo395SCTPIForwardTSNMatchesStreamMIDAndUnorderedBit(t *testing.T) {
	message := go364DiameterMessage()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_500_200, 0)
	go394Send(r, now, 53, sctpDataFlagBegin, 300, 4, 0xFFFFFFF0, sctpPPIDDiameter, message[:6])
	go394Send(r, now, 53, sctpDataFlagBegin|sctpDataFlagUnorder, 400, 5, 30, sctpPPIDDiameter, message[:6])
	if len(r.sctpIDataMessages) != 2 {
		t.Fatalf("initial I-DATA contexts=%d, want 2", len(r.sctpIDataMessages))
	}

	// Skip ordered MID 0xFFFFFFF0 on SID 4 using a wrapped upper MID;
	// unordered MID 30 on SID 5 remains independent.
	go395SendControl(r, now.Add(time.Millisecond), 53, go395ForwardTSNChunk(sctpChunkIForwardTSN, 500, []nativeSCTPForwardTSNEntry{{streamID: 4, messageID: 2}}))
	if len(r.sctpIDataMessages) != 1 {
		t.Fatalf("I-FORWARD-TSN did not remove only the indicated stream/MID: %d", len(r.sctpIDataMessages))
	}
	for _, state := range r.sctpIDataMessages {
		if state.streamID != 5 || !state.unordered || state.messageID != 30 {
			t.Fatalf("unexpected surviving I-DATA state: %#v", state)
		}
	}

	// The U bit is part of the skip identity; ordered and unordered MIDs differ.
	go395SendControl(r, now.Add(2*time.Millisecond), 53, go395ForwardTSNChunk(sctpChunkIForwardTSN, 501, []nativeSCTPForwardTSNEntry{{streamID: 5, messageID: 30}}))
	if len(r.sctpIDataMessages) != 1 {
		t.Fatal("ordered I-FORWARD-TSN entry incorrectly removed an unordered MID")
	}
	go395SendControl(r, now.Add(3*time.Millisecond), 53, go395ForwardTSNChunk(sctpChunkIForwardTSN, 502, []nativeSCTPForwardTSNEntry{{streamID: 5, messageID: 30, unordered: true}}))
	if len(r.sctpIDataMessages) != 0 {
		t.Fatalf("unordered I-FORWARD-TSN did not remove its MID: %d", len(r.sctpIDataMessages))
	}
}

func TestGo395SCTPForwardTSNParserValidatesEntryWidthsAndSerialWrap(t *testing.T) {
	classic := go395ForwardTSNChunk(sctpChunkForwardTSN, 99, []nativeSCTPForwardTSNEntry{{streamID: 3, streamSeq: 4}})
	parsed, ok := parseNativeSCTPDataChunks(classic)
	if !ok || len(parsed) != 1 || parsed[0].forwardTSN == nil || parsed[0].forwardTSN.chunkType != sctpChunkForwardTSN || len(parsed[0].forwardTSN.entries) != 1 {
		t.Fatalf("FORWARD-TSN parse failed: ok=%v chunks=%#v", ok, parsed)
	}

	interleaved := go395ForwardTSNChunk(sctpChunkIForwardTSN, 100, []nativeSCTPForwardTSNEntry{{streamID: 7, messageID: 0xFFFFFFFF, unordered: true}})
	parsed, ok = parseNativeSCTPDataChunks(interleaved)
	if !ok || len(parsed) != 1 || parsed[0].forwardTSN == nil || parsed[0].forwardTSN.chunkType != sctpChunkIForwardTSN || !parsed[0].forwardTSN.entries[0].unordered {
		t.Fatalf("I-FORWARD-TSN parse failed: ok=%v chunks=%#v", ok, parsed)
	}
	if !sctpSerial32AtOrBefore(0xFFFFFFFE, 1) || !sctpSerial16AtOrBefore(65534, 2) {
		t.Fatal("SCTP serial comparisons did not handle wraparound")
	}

	if _, ok := parseNativeSCTPDataChunks([]byte{sctpChunkForwardTSN, 0, 0, 9, 0, 0, 0, 1, 0}); ok {
		t.Fatal("malformed FORWARD-TSN entry width was accepted")
	}
	if _, ok := parseNativeSCTPDataChunks([]byte{sctpChunkIForwardTSN, 0, 0, 12, 0, 0, 0, 1, 0, 1, 0, 0}); ok {
		t.Fatal("malformed I-FORWARD-TSN entry width was accepted")
	}
}
