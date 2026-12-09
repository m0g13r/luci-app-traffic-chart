package traffic

import (
	"testing"
	"time"
)

// go391Fragments splits the 20-byte Diameter test message into three
// non-empty DATA fragments (RFC 9260 requires user data in every chunk).
func go391Fragments() (b, m, e []byte) {
	msg := go364DiameterMessage()
	return msg[:6], msg[6:13], msg[13:]
}

func go391Send(r *nativeDPIReader, now time.Time, vtag uint32, flags byte, tsn uint32, data []byte) networkPacket {
	p := go365SCTPPacket(go365SCTPDataChunk(flags, tsn, 1, 7, sctpPPIDDiameter, data), vtag)
	r.processPacket(p, now)
	return p
}

func TestGo391SCTPReassemblyToleratesReorderedFragments(t *testing.T) {
	b, m, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_200_000, 0)
	first := go391Send(r, now, 21, sctpDataFlagBegin, 100, b)
	go391Send(r, now.Add(1*time.Millisecond), 21, sctpDataFlagEnd, 102, e) // end before middle
	if go365DiameterRecorded(r, first) {
		t.Fatal("classified before the missing middle fragment arrived")
	}
	go391Send(r, now.Add(2*time.Millisecond), 21, 0, 101, m)
	if !go365DiameterRecorded(r, first) {
		t.Fatal("reordered fragments were not reassembled into Diameter")
	}
	if len(r.sctpMessages) != 0 {
		t.Fatalf("completed message left state: %d", len(r.sctpMessages))
	}
}

func TestGo391SCTPReassemblyIgnoresRetransmittedFragments(t *testing.T) {
	b, m, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_200_100, 0)
	first := go391Send(r, now, 22, sctpDataFlagBegin, 100, b)
	go391Send(r, now.Add(1*time.Millisecond), 22, sctpDataFlagBegin, 100, b) // retransmitted B
	go391Send(r, now.Add(2*time.Millisecond), 22, 0, 101, m)
	go391Send(r, now.Add(3*time.Millisecond), 22, 0, 101, m) // retransmitted middle
	if go365DiameterRecorded(r, first) {
		t.Fatal("classified before the end fragment")
	}
	go391Send(r, now.Add(4*time.Millisecond), 22, sctpDataFlagEnd, 102, e)
	if !go365DiameterRecorded(r, first) {
		t.Fatal("retransmissions broke reassembly")
	}
}

func TestGo391SCTPReassemblyReorderAcrossTSNWrap(t *testing.T) {
	b, m, e := go391Fragments()
	r := newNativeDPIReader("")
	now := time.Unix(1_801_200_200, 0)
	first := go391Send(r, now, 23, sctpDataFlagBegin, 0xFFFFFFFE, b)
	go391Send(r, now.Add(time.Millisecond), 23, sctpDataFlagEnd, 0, e)
	go391Send(r, now.Add(2*time.Millisecond), 23, 0, 0xFFFFFFFF, m)
	if !go365DiameterRecorded(r, first) {
		t.Fatal("reorder across the TSN wrap was not reassembled")
	}
}

func TestGo391SCTPReassemblyBoundsGapAndRejectsOlderFragments(t *testing.T) {
	b, m, e := go391Fragments()
	t.Run("gap beyond the hold window discards", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_200_300, 0)
		first := go391Send(r, now, 24, sctpDataFlagBegin, 100, b)
		go391Send(r, now.Add(time.Millisecond), 24, sctpDataFlagEnd, 100+nativeDPIMaxSCTPPendingFragments+2, e)
		if len(r.sctpMessages) != 0 || go365DiameterRecorded(r, first) {
			t.Fatalf("oversized gap kept state=%d", len(r.sctpMessages))
		}
	})
	t.Run("fragment older than begin discards", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_200_400, 0)
		first := go391Send(r, now, 25, sctpDataFlagBegin, 100, b)
		go391Send(r, now.Add(time.Millisecond), 25, 0, 99, m)
		if len(r.sctpMessages) != 0 || go365DiameterRecorded(r, first) {
			t.Fatalf("pre-begin fragment kept state=%d", len(r.sctpMessages))
		}
	})
	t.Run("held fragments obey the byte limit", func(t *testing.T) {
		r := newNativeDPIReader("")
		now := time.Unix(1_801_200_500, 0)
		go391Send(r, now, 26, sctpDataFlagBegin, 100, b)
		big := make([]byte, nativeDPIMaxSCTPBytes)
		go391Send(r, now.Add(time.Millisecond), 26, 0, 102, big)
		if len(r.sctpMessages) != 0 {
			t.Fatalf("over-limit held fragment kept state=%d", len(r.sctpMessages))
		}
	})
}
