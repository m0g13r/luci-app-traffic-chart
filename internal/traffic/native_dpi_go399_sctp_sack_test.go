package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go399SCTPSACKChunk(cumulativeTSNAck uint32, gaps [][2]uint16, duplicates []uint32) []byte {
	body := make([]byte, 12+len(gaps)*4+len(duplicates)*4)
	binary.BigEndian.PutUint32(body[0:4], cumulativeTSNAck)
	binary.BigEndian.PutUint32(body[4:8], 1<<20)
	binary.BigEndian.PutUint16(body[8:10], uint16(len(gaps)))
	binary.BigEndian.PutUint16(body[10:12], uint16(len(duplicates)))
	offset := 12
	for _, gap := range gaps {
		binary.BigEndian.PutUint16(body[offset:offset+2], gap[0])
		binary.BigEndian.PutUint16(body[offset+2:offset+4], gap[1])
		offset += 4
	}
	for _, duplicate := range duplicates {
		binary.BigEndian.PutUint32(body[offset:offset+4], duplicate)
		offset += 4
	}
	return go397SCTPControlChunk(sctpChunkSACK, 0, body)
}

func TestGo399SCTPSACKTracksDirectionalCumulativeTSNAck(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_700_499, 0)
	initiator := go365SCTPPacket(go397SCTPInitChunk(sctpChunkInit, 0x11112222), 0)
	if !go397SCTPObservation(r, initiator, now) {
		t.Fatal("valid INIT was rejected")
	}
	responder := go397SCTPReverse(initiator)
	responder.sctpVTag = 0x11112222
	responder.payload = go397SCTPInitChunk(sctpChunkInitAck, 0x33334444)
	if !go397SCTPObservation(r, responder, now.Add(time.Millisecond)) {
		t.Fatal("valid INIT-ACK was rejected")
	}

	initiatorDirection := nativeSCTPAssociationDirectionKey(initiator)
	baseKey := nativeSCTPAssociationBaseKey(initiator)
	request := nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigOutgoingReset, requestSeq: 1200, lastAssignedTSN: 0xfffffff0,
	}}}
	r.applyNativeSCTPReconfig(initiatorDirection, request, now.Add(2*time.Millisecond))
	pending := r.sctpReconfigRequests[initiatorDirection][1200]
	if pending == nil || pending.lastAssignedAcked {
		t.Fatalf("reset request should initially be beyond the observed cumulative ACK: %#v", pending)
	}

	// A SACK sent by the responder acknowledges the initiator's DATA TSNs.
	ack := responder
	ack.sctpVTag = 0x11112222
	ack.payload = go399SCTPSACKChunk(0xffffffe0, [][2]uint16{{2, 3}}, []uint32{7})
	if !go397SCTPObservation(r, ack, now.Add(3*time.Millisecond)) {
		t.Fatal("valid SACK was rejected")
	}
	state := r.sctpAssociations[baseKey]
	if state == nil || !state.cumulativeTSNAckSeen[0] || state.cumulativeTSNAck[0] != 0xffffffe0 {
		t.Fatalf("cumulative ACK was not stored in the initiator direction: %#v", state)
	}
	if pending.lastAssignedAcked {
		t.Fatal("SACK below Sender's Last Assigned TSN crossed the reset barrier")
	}

	ack.payload = go399SCTPSACKChunk(0xfffffff0, nil, nil)
	if !go397SCTPObservation(r, ack, now.Add(4*time.Millisecond)) {
		t.Fatal("advancing SACK was rejected")
	}
	if !pending.lastAssignedAcked {
		t.Fatal("SACK reaching Sender's Last Assigned TSN did not mark the reset barrier acknowledged")
	}

	// A delayed/out-of-order SACK must not move the cumulative ACK backwards.
	ack.payload = go399SCTPSACKChunk(0xffffffef, nil, nil)
	if !go397SCTPObservation(r, ack, now.Add(5*time.Millisecond)) {
		t.Fatal("older but structurally valid SACK was rejected")
	}
	if state.cumulativeTSNAck[0] != 0xfffffff0 {
		t.Fatalf("cumulative ACK regressed to %#x", state.cumulativeTSNAck[0])
	}
}

func TestGo399SCTPSACKParserChecksGapAndDuplicateBounds(t *testing.T) {
	valid := go399SCTPSACKChunk(10, [][2]uint16{{2, 4}, {7, 9}}, []uint32{3, 5})
	if _, ok := parseNativeSCTPDataChunks(valid); !ok {
		t.Fatal("valid SACK did not parse")
	}

	zeroStart := go399SCTPSACKChunk(10, [][2]uint16{{0, 1}}, nil)
	if _, ok := parseNativeSCTPDataChunks(zeroStart); ok {
		t.Fatal("SACK gap block with zero start offset was accepted")
	}
	badRange := go399SCTPSACKChunk(10, [][2]uint16{{5, 4}}, nil)
	if _, ok := parseNativeSCTPDataChunks(badRange); ok {
		t.Fatal("SACK gap block with end before start was accepted")
	}
	truncated := append([]byte(nil), valid...)
	truncated = truncated[:len(truncated)-4]
	if _, ok := parseNativeSCTPDataChunks(truncated); ok {
		t.Fatal("SACK with a truncated duplicate TSN was accepted")
	}
}

func TestGo399SCTPTSNSerialNumberArithmeticAcrossWrap(t *testing.T) {
	if !nativeSCTPTSNAtOrBefore(0xfffffff0, 0x00000005) {
		t.Fatal("TSN preceding a wrapped cumulative ACK was not considered acknowledged")
	}
	if nativeSCTPTSNAtOrBefore(0x00000006, 0x00000005) {
		t.Fatal("TSN beyond cumulative ACK was considered acknowledged")
	}
}
