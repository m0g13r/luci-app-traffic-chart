package traffic

import (
	"testing"
	"time"
)

func TestGo400SCTPDeferredOutgoingResetWaitsForCumulativeAck(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_800_000, 0)
	requester := go365SCTPPacket(nil, 0x11223344)
	direction := nativeSCTPAssociationDirectionKey(requester)
	baseKey := nativeSCTPAssociationBaseKey(requester)
	messageKey := nativeSCTPMessageKey(requester)

	r.sctpAssociations[baseKey] = &nativeSCTPAssociationState{last: now}
	r.sctpMessages[messageKey] = &nativeSCTPMessageState{streamID: 4, last: now}
	r.sctpIDataMessages[nativeSCTPIDataMessageKey(messageKey, 4)] = &nativeSCTPIDataMessageState{streamID: 4, last: now}
	r.sctpMessages[messageKey+"|other"] = &nativeSCTPMessageState{streamID: 5, last: now}

	request := nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigOutgoingReset, requestSeq: 33, lastAssignedTSN: 100,
		streamIDs: []uint16{4},
	}}}
	r.applyNativeSCTPReconfig(direction, request, now)
	pending := r.sctpReconfigRequests[direction][33]
	if pending == nil || pending.lastAssignedAcked {
		t.Fatalf("reset should initially be deferred: %#v", pending)
	}

	// A post-barrier message in the affected stream is held out of the DPI
	// parser, while an unaffected stream and an old TSN remain inspectable.
	if !r.deferNativeSCTPDataForReset(direction, nativeSCTPDataChunk{chunkType: sctpChunkData, tsn: 101, streamID: 4}) {
		t.Fatal("post-barrier DATA on the reset stream was not deferred")
	}
	if r.deferNativeSCTPDataForReset(direction, nativeSCTPDataChunk{chunkType: sctpChunkIData, tsn: 101, streamID: 5}) {
		t.Fatal("post-barrier data on an unrelated stream was deferred")
	}
	if r.deferNativeSCTPDataForReset(direction, nativeSCTPDataChunk{chunkType: sctpChunkData, tsn: 100, streamID: 4}) {
		t.Fatal("DATA at the last-assigned TSN was incorrectly deferred")
	}

	// A final positive response captured before the SACK is held, not applied.
	response := nativeSCTPReconfigParameter{requestSeq: 33, result: 1}
	r.completeNativeSCTPReconfig(direction, response, now.Add(time.Second))
	if !pending.responsePending || len(r.sctpMessages) != 2 || len(r.sctpIDataMessages) != 1 {
		t.Fatalf("successful response crossed the unacknowledged barrier: pending=%#v DATA=%d I-DATA=%d", pending, len(r.sctpMessages), len(r.sctpIDataMessages))
	}

	// A SACK sent by the peer acknowledges the requester's TSN 100. This is
	// the event that completes the deferred reset after the final response.
	directionIndex := nativeSCTPAssociationDirectionIndex(direction)
	sackDirection := 1 - directionIndex
	r.observeNativeSCTPSACK(baseKey, sackDirection, []nativeSCTPDataChunk{{
		chunkType: sctpChunkSACK,
		sack:      &nativeSCTPSack{cumulativeTSNAck: 100},
	}})
	if _, exists := r.sctpReconfigRequests[direction][33]; exists {
		t.Fatal("deferred reset request remained pending after SACK and final response")
	}
	if len(r.sctpMessages) != 1 || len(r.sctpIDataMessages) != 0 {
		t.Fatalf("deferred reset did not clear exactly the requested stream: DATA=%d I-DATA=%d", len(r.sctpMessages), len(r.sctpIDataMessages))
	}
	if _, exists := r.sctpMessages[messageKey+"|other"]; !exists {
		t.Fatal("deferred reset cleared an unrelated stream")
	}
	if r.deferNativeSCTPDataForReset(direction, nativeSCTPDataChunk{chunkType: sctpChunkData, tsn: 101, streamID: 4}) {
		t.Fatal("completed reset continued to defer post-barrier data")
	}
}

func TestGo400SCTPDeferredResetKeepsBarrierAfterInProgress(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_800_100, 0)
	requester := go365SCTPPacket(nil, 0x22334455)
	direction := nativeSCTPAssociationDirectionKey(requester)
	baseKey := nativeSCTPAssociationBaseKey(requester)
	r.sctpAssociations[baseKey] = &nativeSCTPAssociationState{last: now}

	request := nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigOutgoingReset, requestSeq: 44, lastAssignedTSN: 200,
	}}}
	r.applyNativeSCTPReconfig(direction, request, now)
	pending := r.sctpReconfigRequests[direction][44]
	r.completeNativeSCTPReconfig(direction, nativeSCTPReconfigParameter{requestSeq: 44, result: 6}, now.Add(time.Second))
	if pending == nil || pending.responsePending {
		t.Fatalf("In-progress response was incorrectly treated as final: %#v", pending)
	}

	// Once the ACK crosses the barrier, data remains suppressed until the
	// final successful response is captured.
	directionIndex := nativeSCTPAssociationDirectionIndex(direction)
	r.observeNativeSCTPSACK(baseKey, 1-directionIndex, []nativeSCTPDataChunk{{
		chunkType: sctpChunkSACK,
		sack:      &nativeSCTPSack{cumulativeTSNAck: 200},
	}})
	if !pending.lastAssignedAcked || r.deferNativeSCTPDataForReset(direction, nativeSCTPDataChunk{chunkType: sctpChunkData, tsn: 201, streamID: 1}) == false {
		t.Fatal("post-barrier DATA was not held while awaiting the final response")
	}

	r.completeNativeSCTPReconfig(direction, nativeSCTPReconfigParameter{requestSeq: 44, result: 1}, now.Add(2*time.Second))
	if _, exists := r.sctpReconfigRequests[direction][44]; exists {
		t.Fatal("final response did not complete the already-acknowledged deferred reset")
	}
	if r.deferNativeSCTPDataForReset(direction, nativeSCTPDataChunk{chunkType: sctpChunkData, tsn: 201, streamID: 1}) {
		t.Fatal("final reset response left post-barrier DATA suppressed")
	}
}

func TestGo400SCTPPostBarrierDataIsNotClassifiedDuringDeferredReset(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_800_200, 0)
	packet := go365SCTPPacket(nil, 0x33445566)
	direction := nativeSCTPAssociationDirectionKey(packet)
	r.rememberSCTPReconfigRequest(direction, &nativeSCTPReconfigResetRequest{
		requestSeq:         55,
		lastAssignedTSN:    500,
		requestType:        sctpReconfigOutgoingReset,
		resetAllStreams:    true,
		resetSenderStreams: true,
		last:               now,
	})

	message := go364DiameterMessage()
	packet.payload = go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 501, 2, 0, sctpPPIDDiameter, message)
	if got := r.nativeSCTPApplication(packet, now.Add(time.Millisecond)); got != "" {
		t.Fatalf("post-barrier DATA was classified before reset completion: %q", got)
	}

	// Once the request has been completed, a later complete DATA message can
	// be recognized normally again.
	delete(r.sctpReconfigRequests, direction)
	packet.payload = go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 502, 2, 0, sctpPPIDDiameter, message)
	if got := r.nativeSCTPApplication(packet, now.Add(2*time.Millisecond)); got != "Diameter" {
		t.Fatalf("post-reset DATA was not classified after completion: %q", got)
	}
}
