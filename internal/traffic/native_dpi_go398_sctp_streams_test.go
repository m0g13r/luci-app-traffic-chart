package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestGo398SCTPNegotiatedStreamLimitsAndAddStreamsResponses(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_700_400, 0)
	initiator := go365SCTPPacket(go397SCTPInitChunkWithStreams(sctpChunkInit, 101, 2, 2), 0)
	if !go397SCTPObservation(r, initiator, now) {
		t.Fatal("valid INIT was rejected")
	}
	responder := go397SCTPReverse(initiator)
	responder.sctpVTag = 101
	responder.payload = go397SCTPInitChunkWithStreams(sctpChunkInitAck, 202, 2, 2)
	if !go397SCTPObservation(r, responder, now.Add(time.Millisecond)) {
		t.Fatal("valid INIT-ACK was rejected")
	}
	baseKey := nativeSCTPAssociationBaseKey(initiator)
	directionKey := nativeSCTPAssociationDirectionKey(initiator)
	state := r.sctpAssociations[baseKey]
	if state == nil || !state.streamCountsKnown[0] || !state.streamCountsKnown[1] {
		t.Fatalf("stream counts were not retained: %#v", state)
	}

	newAStream := initiator
	newAStream.sctpVTag = 202
	newAStream.payload = go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 10, 2, 0, sctpPPIDDiameter, go364DiameterMessage())
	chunks, ok := parseNativeSCTPDataChunks(newAStream.payload)
	if !ok || r.validateNativeSCTPStreamIDs(newAStream, chunks) {
		t.Fatal("stream outside the negotiated initial limit was accepted")
	}

	// Add two outgoing streams for the initiator. They become usable only
	// after the matching response succeeds.
	r.applyNativeSCTPReconfig(directionKey, nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigAddOutgoing, requestSeq: 900, streamCount: 2,
	}}}, now.Add(2*time.Millisecond))
	if r.validateNativeSCTPStreamIDs(newAStream, chunks) {
		t.Fatal("Add Outgoing request took effect before its response")
	}
	r.completeNativeSCTPReconfig(directionKey, nativeSCTPReconfigParameter{
		kind: sctpReconfigResponse, requestSeq: 900, result: 1,
	}, now.Add(3*time.Millisecond))
	if !r.validateNativeSCTPStreamIDs(newAStream, chunks) {
		t.Fatal("successful Add Outgoing response did not extend the initiator's stream range")
	}

	newBStream := responder
	newBStream.sctpVTag = 101
	newBStream.payload = go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 11, 2, 0, sctpPPIDDiameter, go364DiameterMessage())
	bChunks, ok := parseNativeSCTPDataChunks(newBStream.payload)
	if !ok || r.validateNativeSCTPStreamIDs(newBStream, bChunks) {
		t.Fatal("peer stream outside the negotiated initial limit was accepted")
	}

	// Type 18 asks the peer to extend its outgoing stream range. Per
	// RFC 6525 section 5.2.6, the peer follows with its own type-17 request;
	// the type-18 request itself does not complete via a type-16 success.
	r.applyNativeSCTPReconfig(directionKey, nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigAddIncoming, requestSeq: 901, streamCount: 2,
	}}}, now.Add(4*time.Millisecond))
	if r.validateNativeSCTPStreamIDs(newBStream, bChunks) {
		t.Fatal("Add Incoming request alone changed the peer's outgoing stream range")
	}
	responderDirectionKey := nativeSCTPAssociationDirectionKey(responder)
	r.applyNativeSCTPReconfig(responderDirectionKey, nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigAddOutgoing, requestSeq: 901, streamCount: 2,
	}}}, now.Add(5*time.Millisecond))
	r.completeNativeSCTPReconfig(responderDirectionKey, nativeSCTPReconfigParameter{
		kind: sctpReconfigResponse, requestSeq: 901, result: 1,
	}, now.Add(6*time.Millisecond))
	if !r.validateNativeSCTPStreamIDs(newBStream, bChunks) {
		t.Fatal("successful corresponding Add Outgoing request did not extend the peer's outgoing stream range")
	}

	// Result 0 means "Success - Nothing to do" and does not grow the
	// stream counts; a denied request likewise leaves the limits unchanged.
	deniedStream := initiator
	deniedStream.sctpVTag = 202
	deniedStream.payload = go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 12, 4, 0, sctpPPIDDiameter, go364DiameterMessage())
	deniedChunks, ok := parseNativeSCTPDataChunks(deniedStream.payload)
	if !ok {
		t.Fatal("test DATA chunk did not parse")
	}
	r.applyNativeSCTPReconfig(directionKey, nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigAddOutgoing, requestSeq: 902, streamCount: 1,
	}}}, now.Add(7*time.Millisecond))
	r.completeNativeSCTPReconfig(directionKey, nativeSCTPReconfigParameter{
		kind: sctpReconfigResponse, requestSeq: 902, result: 0,
	}, now.Add(8*time.Millisecond))
	if r.validateNativeSCTPStreamIDs(deniedStream, deniedChunks) {
		t.Fatal("Add Streams Result 0 changed the negotiated stream limit")
	}
	r.applyNativeSCTPReconfig(directionKey, nativeSCTPReconfig{parameters: []nativeSCTPReconfigParameter{{
		kind: sctpReconfigAddOutgoing, requestSeq: 903, streamCount: 1,
	}}}, now.Add(9*time.Millisecond))
	r.completeNativeSCTPReconfig(directionKey, nativeSCTPReconfigParameter{
		kind: sctpReconfigResponse, requestSeq: 903, result: 2,
	}, now.Add(10*time.Millisecond))
	if r.validateNativeSCTPStreamIDs(deniedStream, deniedChunks) {
		t.Fatal("denied Add Streams response changed the negotiated stream limit")
	}
}

func TestGo398SCTPInitParserRejectsSmallAdvertisedReceiverWindow(t *testing.T) {
	chunk := go397SCTPInitChunk(sctpChunkInit, 303)
	binary.BigEndian.PutUint32(chunk[8:12], 1499)
	if _, ok := parseNativeSCTPDataChunks(chunk); ok {
		t.Fatal("INIT with a_rwnd below 1500 was accepted")
	}
}

func TestGo398SCTPInitAckOutboundCannotExceedInitiatorInbound(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_700_401, 0)
	initiator := go365SCTPPacket(go397SCTPInitChunkWithStreams(sctpChunkInit, 404, 5, 2), 0)
	if !go397SCTPObservation(r, initiator, now) {
		t.Fatal("valid INIT was rejected")
	}
	responder := go397SCTPReverse(initiator)
	responder.sctpVTag = 404
	responder.payload = go397SCTPInitChunkWithStreams(sctpChunkInitAck, 505, 3, 5)
	if go397SCTPObservation(r, responder, now.Add(time.Millisecond)) {
		t.Fatal("INIT-ACK outbound stream count above initiator MIS was accepted")
	}
}

func go398SCTPAddStreamsParameter(kind uint16, requestSeq uint32, count uint16) []byte {
	parameter := make([]byte, 12)
	binary.BigEndian.PutUint16(parameter[0:2], kind)
	binary.BigEndian.PutUint16(parameter[2:4], uint16(len(parameter)))
	binary.BigEndian.PutUint32(parameter[4:8], requestSeq)
	binary.BigEndian.PutUint16(parameter[8:10], count)
	return go397SCTPControlChunk(sctpChunkReConfig, 0, parameter)
}

func TestGo398SCTPReconfigRequiresNegotiatedExtension(t *testing.T) {
	now := time.Unix(1_801_700_402, 0)
	for _, tc := range []struct {
		name       string
		extensions bool
		wantAccept bool
	}{
		{name: "mutually advertised", extensions: true, wantAccept: true},
		{name: "not advertised", extensions: false, wantAccept: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newNativeDPIReader("")
			var advertised []byte
			if tc.extensions {
				advertised = []byte{sctpChunkReConfig}
			}
			initiator := go365SCTPPacket(go397SCTPInitChunk(sctpChunkInit, 606, advertised...), 0)
			if !go397SCTPObservation(r, initiator, now) {
				t.Fatal("INIT was rejected")
			}
			responder := go397SCTPReverse(initiator)
			responder.sctpVTag = 606
			responder.payload = go397SCTPInitChunk(sctpChunkInitAck, 707, advertised...)
			if !go397SCTPObservation(r, responder, now.Add(time.Millisecond)) {
				t.Fatal("INIT-ACK was rejected")
			}
			reconfig := initiator
			reconfig.sctpVTag = 707
			reconfig.payload = go398SCTPAddStreamsParameter(sctpReconfigAddOutgoing, 1000, 1)
			if accepted := go397SCTPObservation(r, reconfig, now.Add(2*time.Millisecond)); accepted != tc.wantAccept {
				t.Fatalf("RE-CONFIG accepted=%t, want %t", accepted, tc.wantAccept)
			}
		})
	}
}
