package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go396ReconfigParameter(kind uint16, value []byte) []byte {
	length := 4 + len(value)
	padded := (length + 3) &^ 3
	parameter := make([]byte, padded)
	binary.BigEndian.PutUint16(parameter[0:2], kind)
	binary.BigEndian.PutUint16(parameter[2:4], uint16(length))
	copy(parameter[4:length], value)
	return parameter
}

func go396ReconfigChunk(parameters ...[]byte) []byte {
	length := 4
	for _, parameter := range parameters {
		length += len(parameter)
	}
	chunk := make([]byte, length)
	chunk[0] = sctpChunkReConfig
	binary.BigEndian.PutUint16(chunk[2:4], uint16(length))
	offset := 4
	for _, parameter := range parameters {
		copy(chunk[offset:], parameter)
		offset += len(parameter)
	}
	return chunk
}

func go396OutgoingResetParameter(sequence, responseSequence, lastTSN uint32, streamIDs ...uint16) []byte {
	value := make([]byte, 12+len(streamIDs)*2)
	binary.BigEndian.PutUint32(value[0:4], sequence)
	binary.BigEndian.PutUint32(value[4:8], responseSequence)
	binary.BigEndian.PutUint32(value[8:12], lastTSN)
	for i, streamID := range streamIDs {
		binary.BigEndian.PutUint16(value[12+i*2:14+i*2], streamID)
	}
	return go396ReconfigParameter(sctpReconfigOutgoingReset, value)
}

func go396IncomingResetParameter(sequence uint32, streamIDs ...uint16) []byte {
	value := make([]byte, 4+len(streamIDs)*2)
	binary.BigEndian.PutUint32(value[0:4], sequence)
	for i, streamID := range streamIDs {
		binary.BigEndian.PutUint16(value[4+i*2:6+i*2], streamID)
	}
	return go396ReconfigParameter(sctpReconfigIncomingReset, value)
}

func go396ReconfigResponseParameter(sequence, result uint32) []byte {
	value := make([]byte, 8)
	binary.BigEndian.PutUint32(value[0:4], sequence)
	binary.BigEndian.PutUint32(value[4:8], result)
	return go396ReconfigParameter(sctpReconfigResponse, value)
}

func TestGo396SCTPReconfigParsesResetAndResponseParameters(t *testing.T) {
	chunk := go396ReconfigChunk(
		go396OutgoingResetParameter(12, 8, 900, 2, 5),
		go396ReconfigResponseParameter(7, 1),
	)
	parsed, ok := parseNativeSCTPDataChunks(chunk)
	if !ok || len(parsed) != 1 || parsed[0].reconfig == nil {
		t.Fatalf("RE-CONFIG parse failed: ok=%v chunks=%#v", ok, parsed)
	}
	parameters := parsed[0].reconfig.parameters
	if len(parameters) != 2 || parameters[0].requestSeq != 12 || parameters[0].responseSeq != 8 ||
		len(parameters[0].streamIDs) != 2 || parameters[0].streamIDs[1] != 5 ||
		parameters[0].lastAssignedTSN != 900 || parameters[1].requestSeq != 7 || parameters[1].result != 1 {
		t.Fatalf("unexpected RE-CONFIG parameters: %#v", parameters)
	}

	incoming := go396ReconfigChunk(go396IncomingResetParameter(99))
	parsed, ok = parseNativeSCTPDataChunks(incoming)
	if !ok || parsed[0].reconfig == nil || parsed[0].reconfig.parameters[0].requestSeq != 99 || len(parsed[0].reconfig.parameters[0].streamIDs) != 0 {
		t.Fatalf("all-stream Incoming Reset parse failed: ok=%v chunks=%#v", ok, parsed)
	}
}

func TestGo396SCTPStreamResetWaitsForSuccessfulResponseAndIsDirectional(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_600_000, 0)
	requester := go365SCTPPacket(nil, 0x11223344)
	requestKey := nativeSCTPMessageKey(requester)
	requestDirection := nativeSCTPAssociationDirectionKey(requester)
	baseKey := nativeSCTPAssociationBaseKey(requester)
	directionIndex := nativeSCTPAssociationDirectionIndex(requestDirection)
	association := &nativeSCTPAssociationState{last: now}
	association.cumulativeTSNAck[directionIndex] = 800
	association.cumulativeTSNAckSeen[directionIndex] = true
	r.sctpAssociations[baseKey] = association
	if reverseNativeSCTPAssociationDirectionKey(requestDirection) == "" {
		t.Fatal("could not derive reverse SCTP association direction")
	}

	// A targeted outgoing reset for SID 2 must wait until the peer reports
	// successful processing; unrelated streams in both DATA formats survive.
	otherVTag := requestKey[:len(requestKey)-8] + "55667788"
	r.sctpMessages[requestKey] = &nativeSCTPMessageState{streamID: 2, last: now}
	r.sctpMessages[otherVTag] = &nativeSCTPMessageState{streamID: 3, last: now}
	r.sctpIDataMessages[nativeSCTPIDataMessageKey(requestKey, 2)] = &nativeSCTPIDataMessageState{streamID: 2, last: now}
	r.sctpIDataMessages[nativeSCTPIDataMessageKey(requestKey, 3)] = &nativeSCTPIDataMessageState{streamID: 3, last: now}

	requester.payload = go396ReconfigChunk(go396OutgoingResetParameter(25, 24, 800, 2))
	r.nativeSCTPApplication(requester, now)
	if len(r.sctpMessages) != 2 || len(r.sctpIDataMessages) != 2 {
		t.Fatal("outgoing reset changed stream state before a response")
	}

	response := requester
	response.src, response.dst = requester.dst, requester.src
	response.srcPort, response.dstPort = requester.dstPort, requester.srcPort
	response.sctpVTag = 0x55667788
	response.payload = go396ReconfigChunk(go396AssocResetResponseParameter(25, 1, 100, 200))
	r.nativeSCTPApplication(response, now.Add(500*time.Millisecond))
	if len(r.sctpMessages) != 2 || len(r.sctpIDataMessages) != 2 {
		t.Fatal("response with association-reset TSNs was applied to a stream-reset request")
	}
	response.payload = go396ReconfigChunk(go396ReconfigResponseParameter(25, 6))
	r.nativeSCTPApplication(response, now.Add(time.Second))
	if len(r.sctpMessages) != 2 || len(r.sctpIDataMessages) != 2 {
		t.Fatal("in-progress response prematurely applied a stream reset")
	}

	response.payload = go396ReconfigChunk(go396ReconfigResponseParameter(25, 1))
	r.nativeSCTPApplication(response, now.Add(2*time.Second))
	if len(r.sctpMessages) != 1 || len(r.sctpIDataMessages) != 1 {
		t.Fatalf("successful reset left the selected stream: DATA=%d I-DATA=%d", len(r.sctpMessages), len(r.sctpIDataMessages))
	}
	for _, state := range r.sctpMessages {
		if state.streamID != 3 {
			t.Fatalf("unexpected DATA state after reset: %#v", state)
		}
	}
	for _, state := range r.sctpIDataMessages {
		if state.streamID != 3 {
			t.Fatalf("unexpected I-DATA state after reset: %#v", state)
		}
	}
}

func TestGo396SCTPIncomingResetUsesOutgoingRequestAsImplicitResponse(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_600_100, 0)
	peer := go365SCTPPacket(nil, 0x12345678)
	peerDirection := nativeSCTPAssociationDirectionKey(peer)
	local := peer
	local.src, local.dst = peer.dst, peer.src
	local.srcPort, local.dstPort = peer.dstPort, peer.srcPort
	local.sctpVTag = 0x87654321

	peerKey := nativeSCTPMessageKey(peer)
	localKey := nativeSCTPMessageKey(local)
	r.sctpMessages[localKey] = &nativeSCTPMessageState{streamID: 6, last: now}
	r.sctpMessages[peerKey] = &nativeSCTPMessageState{streamID: 6, last: now}

	peer.payload = go396ReconfigChunk(go396IncomingResetParameter(77, 6))
	r.nativeSCTPApplication(peer, now)
	if len(r.sctpMessages) != 2 {
		t.Fatal("Incoming Reset request applied before the peer's outgoing reset response")
	}
	localDirection := nativeSCTPAssociationDirectionKey(local)
	localDirectionIndex := nativeSCTPAssociationDirectionIndex(localDirection)
	association := &nativeSCTPAssociationState{last: now}
	association.cumulativeTSNAck[localDirectionIndex] = 900
	association.cumulativeTSNAckSeen[localDirectionIndex] = true
	r.sctpAssociations[nativeSCTPAssociationBaseKey(local)] = association
	local.payload = go396ReconfigChunk(go396OutgoingResetParameter(78, 77, 900, 6))
	r.nativeSCTPApplication(local, now.Add(time.Second))
	if len(r.sctpMessages) != 2 {
		t.Fatal("implicit acknowledgement reset stream state before the reciprocal request completed")
	}
	if _, ok := r.sctpReconfigRequests[peerDirection]; ok {
		t.Fatal("implicitly acknowledged incoming reset remained pending")
	}
	peer.payload = go396ReconfigChunk(go396ReconfigResponseParameter(78, 1))
	r.nativeSCTPApplication(peer, now.Add(2*time.Second))
	if len(r.sctpMessages) != 1 {
		t.Fatalf("successful reciprocal response did not reset the local outgoing direction: remaining=%d", len(r.sctpMessages))
	}
	if _, ok := r.sctpMessages[peerKey]; !ok {
		t.Fatal("reciprocal response incorrectly reset the requesting peer's outgoing direction")
	}
}

func TestGo396SCTPReconfigParserRejectsMalformedTLVAndLength(t *testing.T) {
	bad := []byte{sctpChunkReConfig, 0, 0, 8, 0, 13, 0, 3}
	if _, ok := parseNativeSCTPDataChunks(bad); ok {
		t.Fatal("malformed RE-CONFIG parameter length was accepted")
	}
	bad = []byte{sctpChunkReConfig, 0, 0, 8, 0, 13, 0, 4}
	if _, ok := parseNativeSCTPDataChunks(bad); ok {
		t.Fatal("short Outgoing Reset parameter was accepted")
	}
}

func go396AssocResetResponseParameter(sequence, result, senderNextTSN, receiverNextTSN uint32) []byte {
	value := make([]byte, 16)
	binary.BigEndian.PutUint32(value[0:4], sequence)
	binary.BigEndian.PutUint32(value[4:8], result)
	binary.BigEndian.PutUint32(value[8:12], senderNextTSN)
	binary.BigEndian.PutUint32(value[12:16], receiverNextTSN)
	return go396ReconfigParameter(sctpReconfigResponse, value)
}

func go396AddStreamsParameter(kind uint16, sequence uint32, count uint16) []byte {
	value := make([]byte, 8)
	binary.BigEndian.PutUint32(value[0:4], sequence)
	binary.BigEndian.PutUint16(value[4:6], count)
	return go396ReconfigParameter(kind, value)
}

func TestGo396SCTPReconfigValidatesParameterCombinations(t *testing.T) {
	validChunks := [][]byte{
		go396ReconfigChunk(go396OutgoingResetParameter(1, 0, 10), go396IncomingResetParameter(2)),
		go396ReconfigChunk(go396ReconfigResponseParameter(3, 1), go396OutgoingResetParameter(4, 3, 20)),
		go396ReconfigChunk(go396AddStreamsParameter(sctpReconfigAddOutgoing, 5, 2), go396AddStreamsParameter(sctpReconfigAddIncoming, 6, 3)),
		go396ReconfigChunk(go396ReconfigResponseParameter(7, 0), go396ReconfigResponseParameter(8, 1)),
	}
	for i, chunk := range validChunks {
		if _, ok := parseNativeSCTPDataChunks(chunk); !ok {
			t.Errorf("valid RE-CONFIG parameter combination %d rejected", i)
		}
	}

	invalidChunks := [][]byte{
		go396ReconfigChunk(go396OutgoingResetParameter(1, 0, 10), go396AddStreamsParameter(sctpReconfigAddOutgoing, 2, 1)),
		go396ReconfigChunk(go396AssocResetParameter(1), go396OutgoingResetParameter(2, 0, 20)),
		go396ReconfigChunk(go396OutgoingResetParameter(1, 0, 10), go396OutgoingResetParameter(2, 1, 20)),
	}
	for i, chunk := range invalidChunks {
		if _, ok := parseNativeSCTPDataChunks(chunk); ok {
			t.Errorf("invalid RE-CONFIG parameter combination %d accepted", i)
		}
	}
}

func go396AssocResetParameter(sequence uint32) []byte {
	value := make([]byte, 4)
	binary.BigEndian.PutUint32(value, sequence)
	return go396ReconfigParameter(sctpReconfigAssocReset, value)
}

func TestGo396SCTPAssocResetRequiresTSNResponsePairAndClearsBothDirections(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_600_200, 0)
	requester := go365SCTPPacket(nil, 0x11223344)
	direction := nativeSCTPAssociationDirectionKey(requester)
	reverse := reverseNativeSCTPAssociationDirectionKey(direction)
	requestKey := nativeSCTPMessageKey(requester)
	peer := requester
	peer.src, peer.dst = requester.dst, requester.src
	peer.srcPort, peer.dstPort = requester.dstPort, requester.srcPort
	peer.sctpVTag = 0x55667788
	peerKey := nativeSCTPMessageKey(peer)
	r.sctpMessages[requestKey] = &nativeSCTPMessageState{streamID: 1, last: now}
	r.sctpMessages[peerKey] = &nativeSCTPMessageState{streamID: 1, last: now}
	r.sctpIDataMessages[nativeSCTPIDataMessageKey(requestKey, 1)] = &nativeSCTPIDataMessageState{streamID: 1, last: now}
	r.sctpIDataMessages[nativeSCTPIDataMessageKey(peerKey, 1)] = &nativeSCTPIDataMessageState{streamID: 1, last: now}

	requester.payload = go396ReconfigChunk(go396AssocResetParameter(91))
	r.nativeSCTPApplication(requester, now)
	if len(r.sctpMessages) != 2 || len(r.sctpIDataMessages) != 2 {
		t.Fatal("association reset changed state before its response")
	}

	response := peer
	response.payload = go396ReconfigChunk(go396ReconfigResponseParameter(91, 1))
	r.nativeSCTPApplication(response, now.Add(time.Second))
	if len(r.sctpMessages) != 2 || len(r.sctpIDataMessages) != 2 {
		t.Fatal("association reset accepted a response without its TSN pair")
	}

	response.payload = go396ReconfigChunk(go396AssocResetResponseParameter(91, 1, 1000, 2000))
	r.nativeSCTPApplication(response, now.Add(2*time.Second))
	if len(r.sctpMessages) != 0 || len(r.sctpIDataMessages) != 0 {
		t.Fatalf("association reset did not clear both directions: DATA=%d I-DATA=%d", len(r.sctpMessages), len(r.sctpIDataMessages))
	}
	if _, ok := r.sctpReconfigRequests[direction]; ok {
		t.Fatal("association reset left requester pending")
	}
	if _, ok := r.sctpReconfigRequests[reverse]; ok {
		t.Fatal("association reset left reverse-direction requests pending")
	}
}

func TestGo396SCTPReconfigIgnoresParameterPaddingContents(t *testing.T) {
	parameter := go396IncomingResetParameter(99, 7) // 10-byte TLV + 2 bytes padding.
	parameter[len(parameter)-1] = 0xa5
	if _, ok := parseNativeSCTPDataChunks(go396ReconfigChunk(parameter)); !ok {
		t.Fatal("non-zero parameter padding was interpreted as TLV content")
	}

	// Unknown parameter action bits 10 mean skip and continue; a chunk that
	// contains only such parameters is valid and simply has no DPI effect.
	unknownOptional := go396ReconfigParameter(0x8001, []byte{1})
	parsed, ok := parseNativeSCTPDataChunks(go396ReconfigChunk(unknownOptional))
	if !ok || len(parsed) != 1 || parsed[0].reconfig == nil || len(parsed[0].reconfig.parameters) != 0 {
		t.Fatal("unknown skip-action parameter was not safely ignored")
	}

	bad := go396ReconfigChunk(go396ReconfigResponseParameter(1, 7))
	if _, ok := parseNativeSCTPDataChunks(bad); ok {
		t.Fatal("undefined RE-CONFIG response result was accepted")
	}
}
