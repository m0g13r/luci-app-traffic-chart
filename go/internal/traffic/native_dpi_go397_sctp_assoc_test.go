package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func go397SCTPInitChunk(chunkType byte, initiateTag uint32, extensions ...byte) []byte {
	return go397SCTPInitChunkWithStreams(chunkType, initiateTag, 16, 16, extensions...)
}

func go397SCTPInitChunkWithStreams(chunkType byte, initiateTag uint32, outbound, inbound uint16, extensions ...byte) []byte {
	var parameter []byte
	if chunkType == sctpChunkInitAck {
		cookie := make([]byte, 8)
		binary.BigEndian.PutUint16(cookie[0:2], sctpParamStateCookie)
		binary.BigEndian.PutUint16(cookie[2:4], uint16(len(cookie)))
		parameter = append(parameter, cookie...)
	}
	if len(extensions) > 0 {
		length := 4 + len(extensions)
		padded := (length + 3) &^ 3
		extensionParameter := make([]byte, padded)
		binary.BigEndian.PutUint16(extensionParameter[0:2], sctpParamSupportedExtensions)
		binary.BigEndian.PutUint16(extensionParameter[2:4], uint16(length))
		copy(extensionParameter[4:length], extensions)
		parameter = append(parameter, extensionParameter...)
	}
	chunkLength := 20 + len(parameter)
	chunk := make([]byte, (chunkLength+3)&^3)
	chunk[0] = chunkType
	binary.BigEndian.PutUint16(chunk[2:4], uint16(chunkLength))
	binary.BigEndian.PutUint32(chunk[4:8], initiateTag)
	binary.BigEndian.PutUint32(chunk[8:12], 1<<20)
	binary.BigEndian.PutUint16(chunk[12:14], outbound)
	binary.BigEndian.PutUint16(chunk[14:16], inbound)
	binary.BigEndian.PutUint32(chunk[16:20], 1000)
	copy(chunk[20:], parameter)
	return chunk
}

func go397SCTPControlChunk(chunkType, flags byte, body []byte) []byte {
	length := 4 + len(body)
	chunk := make([]byte, (length+3)&^3)
	chunk[0], chunk[1] = chunkType, flags
	binary.BigEndian.PutUint16(chunk[2:4], uint16(length))
	copy(chunk[4:length], body)
	return chunk
}

func go397SCTPObservation(r *nativeDPIReader, packet networkPacket, now time.Time) bool {
	chunks, ok := parseNativeSCTPDataChunks(packet.payload)
	if !ok || packet.sctpChecksumInvalid {
		return false
	}
	return r.observeNativeSCTPAssociation(packet, chunks, now)
}

func go397SCTPReverse(packet networkPacket) networkPacket {
	packet.src, packet.dst = packet.dst, packet.src
	packet.srcPort, packet.dstPort = packet.dstPort, packet.srcPort
	return packet
}

func TestGo397SCTPHandshakeTracksTagsAndCookieEstablishment(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_700_397, 0)
	initiator := go365SCTPPacket(go397SCTPInitChunk(sctpChunkInit, 0x11223344, sctpChunkIData, sctpChunkIForwardTSN), 0)
	if !go397SCTPObservation(r, initiator, now) {
		t.Fatal("valid INIT was rejected")
	}
	responder := go397SCTPReverse(initiator)
	responder.sctpVTag = 0x11223344
	responder.payload = go397SCTPInitChunk(sctpChunkInitAck, 0x55667788, sctpChunkIData, sctpChunkIForwardTSN)
	if !go397SCTPObservation(r, responder, now.Add(time.Millisecond)) {
		t.Fatal("INIT-ACK with the initiator's Verification Tag was rejected")
	}
	baseKey := nativeSCTPAssociationBaseKey(initiator)
	state := r.sctpAssociations[baseKey]
	if state == nil || state.tags[nativeSCTPAssociationDirectionIndex(nativeSCTPAssociationDirectionKey(initiator))] != 0x11223344 ||
		state.tags[nativeSCTPAssociationDirectionIndex(nativeSCTPAssociationDirectionKey(responder))] != 0x55667788 {
		t.Fatalf("INIT tags not retained by direction: %#v", state)
	}

	cookieEcho := initiator
	cookieEcho.sctpVTag = 0x55667788
	cookieEcho.payload = go397SCTPControlChunk(sctpChunkCookieEcho, 0, []byte{1, 2, 3, 4})
	if !go397SCTPObservation(r, cookieEcho, now.Add(2*time.Millisecond)) {
		t.Fatal("COOKIE-ECHO with the responder's Verification Tag was rejected")
	}
	cookieAck := go365SCTPPacket(go397SCTPControlChunk(sctpChunkCookieAck, 0, nil), 0x11223344)
	cookieAck = go397SCTPReverse(cookieAck)
	if !go397SCTPObservation(r, cookieAck, now.Add(3*time.Millisecond)) {
		t.Fatal("COOKIE-ACK with the initiator's Verification Tag was rejected")
	}
	state = r.sctpAssociations[baseKey]
	if state == nil || !state.established {
		t.Fatal("COOKIE-ECHO/COOKIE-ACK exchange did not mark the observed association established")
	}

	wrongTag := initiator
	wrongTag.sctpVTag = 0xdeadbeef
	wrongTag.payload = go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 1, 1, 1, sctpPPIDDiameter, go364DiameterMessage())
	if go397SCTPObservation(r, wrongTag, now.Add(4*time.Millisecond)) {
		t.Fatal("established association accepted a wrong Verification Tag")
	}
}

func TestGo397SCTPNegotiatedIDataAndForwardTSNChunkPairing(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_700_398, 0)
	initiator := go365SCTPPacket(go397SCTPInitChunk(sctpChunkInit, 11, sctpChunkIData, sctpChunkIForwardTSN), 0)
	if !go397SCTPObservation(r, initiator, now) {
		t.Fatal("INIT was rejected")
	}
	responder := go397SCTPReverse(initiator)
	responder.sctpVTag = 11
	responder.payload = go397SCTPInitChunk(sctpChunkInitAck, 22, sctpChunkIData, sctpChunkIForwardTSN)
	if !go397SCTPObservation(r, responder, now.Add(time.Millisecond)) {
		t.Fatal("INIT-ACK was rejected")
	}

	idata := initiator
	idata.sctpVTag = 22
	idata.payload = go394SCTPIDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 1, 1, 1, sctpPPIDDiameter, go364DiameterMessage())
	if !go397SCTPObservation(r, idata, now.Add(2*time.Millisecond)) {
		t.Fatal("negotiated I-DATA chunk was rejected")
	}
	data := initiator
	data.sctpVTag = 22
	data.payload = go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 2, 1, 1, sctpPPIDDiameter, go364DiameterMessage())
	if go397SCTPObservation(r, data, now.Add(3*time.Millisecond)) {
		t.Fatal("classic DATA was accepted after I-DATA was negotiated")
	}
	forward := initiator
	forward.sctpVTag = 22
	forward.payload = go397SCTPControlChunk(sctpChunkForwardTSN, 0, []byte{0, 0, 0, 1})
	if go397SCTPObservation(r, forward, now.Add(4*time.Millisecond)) {
		t.Fatal("FORWARD-TSN was accepted after I-DATA was negotiated")
	}
	iForward := initiator
	iForward.sctpVTag = 22
	iForward.payload = go397SCTPControlChunk(sctpChunkIForwardTSN, 0, []byte{0, 0, 0, 1})
	if !go397SCTPObservation(r, iForward, now.Add(5*time.Millisecond)) {
		t.Fatal("negotiated I-FORWARD-TSN was rejected")
	}
}

func TestGo397SCTPInitParserRejectsMalformedAndBundledInit(t *testing.T) {
	valid := go397SCTPInitChunk(sctpChunkInit, 99)
	if _, ok := parseNativeSCTPDataChunks(valid); !ok {
		t.Fatal("valid INIT did not parse")
	}
	badTag := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badTag[4:8], 0)
	if _, ok := parseNativeSCTPDataChunks(badTag); ok {
		t.Fatal("zero Initiate Tag was accepted")
	}
	badStreams := append([]byte(nil), valid...)
	binary.BigEndian.PutUint16(badStreams[12:14], 0)
	if _, ok := parseNativeSCTPDataChunks(badStreams); ok {
		t.Fatal("zero outbound stream count was accepted")
	}
	bundled := append(append([]byte(nil), valid...), go397SCTPControlChunk(63, 0, nil)...)
	if _, ok := parseNativeSCTPDataChunks(bundled); ok {
		t.Fatal("INIT bundled with another chunk was accepted")
	}
}

func TestGo397SCTPAbortClearsAssociationAndPartialMessages(t *testing.T) {
	r := newNativeDPIReader("")
	now := time.Unix(1_801_700_399, 0)
	initiator := go365SCTPPacket(go397SCTPInitChunk(sctpChunkInit, 31), 0)
	if !go397SCTPObservation(r, initiator, now) {
		t.Fatal("INIT was rejected")
	}
	responder := go397SCTPReverse(initiator)
	responder.sctpVTag = 31
	responder.payload = go397SCTPInitChunk(sctpChunkInitAck, 32)
	if !go397SCTPObservation(r, responder, now.Add(time.Millisecond)) {
		t.Fatal("INIT-ACK was rejected")
	}
	key := nativeSCTPMessageKey(initiator)
	r.sctpMessages[key] = &nativeSCTPMessageState{streamID: 1, last: now}
	abort := initiator
	abort.sctpVTag = 32
	abort.payload = go397SCTPControlChunk(sctpChunkAbort, 0, nil)
	if !go397SCTPObservation(r, abort, now.Add(2*time.Millisecond)) {
		t.Fatal("ABORT with receiver's Verification Tag was rejected")
	}
	if len(r.sctpAssociations) != 0 || len(r.sctpMessages) != 0 {
		t.Fatalf("ABORT did not clear association state: associations=%d messages=%d", len(r.sctpAssociations), len(r.sctpMessages))
	}
}
