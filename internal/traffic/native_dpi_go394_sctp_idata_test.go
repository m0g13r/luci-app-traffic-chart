package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go394SCTPIDataChunk(flags byte, tsn uint32, streamID uint16, messageID uint32, ppidOrFSN uint32, data []byte) []byte {
	chunkLength := 20 + len(data)
	paddedLength := (chunkLength + 3) &^ 3
	chunk := make([]byte, paddedLength)
	chunk[0], chunk[1] = sctpChunkIData, flags
	binary.BigEndian.PutUint16(chunk[2:4], uint16(chunkLength))
	binary.BigEndian.PutUint32(chunk[4:8], tsn)
	binary.BigEndian.PutUint16(chunk[8:10], streamID)
	binary.BigEndian.PutUint32(chunk[12:16], messageID)
	binary.BigEndian.PutUint32(chunk[16:20], ppidOrFSN)
	copy(chunk[20:chunkLength], data)
	return chunk
}

func go394Send(r *nativeDPIReader, now time.Time, vtag uint32, flags byte, tsn uint32, streamID uint16, messageID uint32, ppidOrFSN uint32, data []byte) networkPacket {
	packet := go365SCTPPacket(go394SCTPIDataChunk(flags, tsn, streamID, messageID, ppidOrFSN, data), vtag)
	r.processPacket(packet, now)
	return packet
}

func TestGo394SCTPIDataReassemblesByFSNAcrossInterleavedTSNs(t *testing.T) {
	b, m, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_400_000, 0)
	first := go394Send(r, now, 41, sctpDataFlagBegin, 100, 1, 7, sctpPPIDDiameter, b)
	go394Send(r, now.Add(time.Millisecond), 41, sctpDataFlagEnd, 900, 1, 7, 2, e)
	if go365DiameterRecorded(r, first) {
		t.Fatal("I-DATA classified before the missing FSN arrived")
	}
	// FSN, not TSN, determines message order for I-DATA. This fragment has
	// a TSN unrelated to the two neighbouring message fragments.
	go394Send(r, now.Add(2*time.Millisecond), 41, 0, 500, 1, 7, 1, m)
	if !go365DiameterRecorded(r, first) {
		t.Fatal("I-DATA fragments were not reassembled in FSN order")
	}
	if len(r.sctpIDataMessages) != 0 {
		t.Fatalf("completed I-DATA state was retained: %d", len(r.sctpIDataMessages))
	}
}

func TestGo394SCTPIDataSupportsLateBeginAndIndependentStreams(t *testing.T) {
	b, m, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_400_100, 0)
	first := go394Send(r, now, 42, sctpDataFlagEnd, 302, 2, 8, 2, e)
	go394Send(r, now.Add(time.Millisecond), 42, 0, 301, 2, 8, 1, m)
	// A second fragmented message on another stream may be in flight at the
	// same time and must not overwrite the first stream's state.
	go394Send(r, now.Add(2*time.Millisecond), 42, sctpDataFlagBegin, 400, 3, 9, sctpPPIDDiameter, b)
	if go365DiameterRecorded(r, first) {
		t.Fatal("late-B I-DATA message was classified before B arrived")
	}
	go394Send(r, now.Add(3*time.Millisecond), 42, sctpDataFlagBegin, 300, 2, 8, sctpPPIDDiameter, b)
	if !go365DiameterRecorded(r, first) {
		t.Fatal("late-B I-DATA message was not reassembled")
	}
	if len(r.sctpIDataMessages) != 1 {
		t.Fatalf("independent stream context count=%d, want one", len(r.sctpIDataMessages))
	}
	go394Send(r, now.Add(4*time.Millisecond), 42, sctpDataFlagEnd, 402, 3, 9, 2, e)
	go394Send(r, now.Add(5*time.Millisecond), 42, 0, 401, 3, 9, 1, m)
	if len(r.sctpIDataMessages) != 0 {
		t.Fatalf("completed interleaved I-DATA contexts retained: %d", len(r.sctpIDataMessages))
	}
}

func TestGo394SCTPIDataSingleChunkAndBounds(t *testing.T) {
	message := go364DiameterMessage()
	t.Run("single chunk", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_400_200, 0)
		p := go394Send(r, now, 43, sctpDataFlagBegin|sctpDataFlagEnd, 10, 4, 12, sctpPPIDDiameter, message)
		if !go365DiameterRecorded(r, p) {
			t.Fatal("complete I-DATA chunk was not classified as Diameter")
		}
	})

	t.Run("FSN window", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_400_250, 0)
		go394Send(r, now, 45, sctpDataFlagBegin, 1, 5, 500, sctpPPIDDiameter, message[:4])
		go394Send(r, now.Add(time.Millisecond), 45, 0, 2, 5, 500, nativeDPIMaxSCTPPendingFragments+1, message[4:8])
		if len(r.sctpIDataMessages) != 0 {
			t.Fatalf("out-of-window FSN retained state: %d", len(r.sctpIDataMessages))
		}
	})

	t.Run("fragment sequence and resource bounds", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_400_300, 0)
		for i := 0; i < nativeDPIMaxSCTPMessages+1; i++ {
			go394Send(r, now.Add(time.Duration(i)*time.Millisecond), 44, sctpDataFlagBegin, uint32(i+1), uint16(i), uint32(i+1), sctpPPIDDiameter, message[:4])
		}
		if len(r.sctpIDataMessages) != nativeDPIMaxSCTPMessages {
			t.Fatalf("combined SCTP reassembly state count=%d, want %d", len(r.sctpIDataMessages), nativeDPIMaxSCTPMessages)
		}

		bad := go394SCTPIDataChunk(0, 700, 1, 99, 0, message[:4]) // FSN zero is the B position.
		p := go365SCTPPacket(bad, 44)
		associationKey := nativeSCTPMessageKey(p)
		r.processPacket(p, now.Add(time.Second))
		if _, exists := r.sctpIDataMessages[nativeSCTPIDataMessageKey(associationKey, 1)]; exists {
			t.Fatal("invalid FSN-zero continuation retained state")
		}
		r.clean(now.Add(time.Second + nativeDPISCTPMessageTTL))
		if len(r.sctpIDataMessages) != 0 {
			t.Fatalf("expired I-DATA state was retained: %d", len(r.sctpIDataMessages))
		}
	})
}

func TestGo394SCTPParserAcceptsIDataAndRejectsShortIData(t *testing.T) {
	message := go364DiameterMessage()
	chunk := go394SCTPIDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 1, 1, 1, sctpPPIDDiameter, message)
	parsed, ok := parseNativeSCTPDataChunks(chunk)
	if !ok || len(parsed) != 1 || parsed[0].chunkType != sctpChunkIData || parsed[0].ppid != sctpPPIDDiameter {
		t.Fatalf("valid I-DATA parse failed: ok=%v chunks=%#v", ok, parsed)
	}
	if _, ok := parseNativeSCTPDataChunks([]byte{sctpChunkIData, sctpDataFlagBegin, 0, 20, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 46}); ok {
		t.Fatal("short I-DATA chunk was accepted")
	}
}
