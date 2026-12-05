package traffic

import (
	"bytes"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	sctpChunkData                = 0
	sctpChunkSACK                = 3
	sctpChunkInit                = 1
	sctpChunkInitAck             = 2
	sctpChunkAbort               = 6
	sctpChunkShutdown            = 7
	sctpChunkShutdownAck         = 8
	sctpChunkError               = 9
	sctpChunkCookieEcho          = 10
	sctpChunkCookieAck           = 11
	sctpChunkShutdownFinish      = 14
	sctpChunkIData               = 64
	sctpChunkReConfig            = 130
	sctpChunkForwardTSN          = 192
	sctpChunkIForwardTSN         = 194
	sctpParamStateCookie         = 7
	sctpParamSupportedExtensions = 0x8008

	sctpReconfigOutgoingReset = 13
	sctpReconfigIncomingReset = 14
	sctpReconfigAssocReset    = 15
	sctpReconfigResponse      = 16
	sctpReconfigAddOutgoing   = 17
	sctpReconfigAddIncoming   = 18
	sctpDataFlagEnd           = 0x01
	sctpDataFlagBegin         = 0x02
	sctpDataFlagUnorder       = 0x04
	sctpDataFlagImmediate     = 0x08
	sctpPPIDDiameter          = 46
	sctpPPIDDiameterTLS       = 47
)

type nativeSCTPDataChunk struct {
	chunkType  byte
	flags      byte
	tsn        uint32
	streamID   uint16
	streamSeq  uint16
	messageID  uint32
	fsn        uint32
	ppid       uint32
	data       []byte
	forwardTSN *nativeSCTPForwardTSN
	reconfig   *nativeSCTPReconfig
	init       *nativeSCTPInit
	sack       *nativeSCTPSack
}

type nativeSCTPSackGapBlock struct {
	start uint16
	end   uint16
}

type nativeSCTPSack struct {
	cumulativeTSNAck uint32
	aRwnd            uint32
	gapAckBlocks     []nativeSCTPSackGapBlock
	duplicateTSNs    []uint32
}

type nativeSCTPInit struct {
	initTag                    uint32
	aRwnd                      uint32
	outboundStreams            uint16
	inboundStreams             uint16
	initialTSN                 uint32
	supported                  map[byte]struct{}
	stateCookiePresent         bool
	supportedExtensionsPresent bool
}

type nativeSCTPAssociationState struct {
	// Tags are indexed by the packet direction that generated each tag.
	tags                 [2]uint32
	initSeen             [2]bool
	initAckSeen          [2]bool
	cookieEchoSeen       [2]bool
	cookieAckSeen        [2]bool
	extensionsKnown      [2]bool
	supportedExtensions  [2]map[byte]struct{}
	cumulativeTSNAck     [2]uint32
	cumulativeTSNAckSeen [2]bool
	established          bool
	// Stream counts are endpoint-local INIT/INIT-ACK advertisements. The
	// usable directional count is min(outboundStreams[dir],
	// inboundStreams[peerDir]); Add Streams updates both mirrored values
	// only after a successful RE-CONFIG response.
	outboundStreams   [2]uint32
	inboundStreams    [2]uint32
	streamCountsKnown [2]bool
	last              time.Time
}

const (
	nativeDPIMaxSCTPAssociations = 2048
	nativeDPISCTPAssociationTTL  = 10 * time.Minute
)

type nativeSCTPForwardTSNEntry struct {
	streamID  uint16
	streamSeq uint16
	messageID uint32
	unordered bool
}

type nativeSCTPForwardTSN struct {
	chunkType byte
	newCumTSN uint32
	entries   []nativeSCTPForwardTSNEntry
}

type nativeSCTPReconfigParameter struct {
	kind            uint16
	requestSeq      uint32
	responseSeq     uint32
	lastAssignedTSN uint32
	result          uint32
	streamCount     uint16
	senderNextTSN   uint32
	receiverNextTSN uint32
	responseHasTSNs bool
	streamIDs       []uint16
}

type nativeSCTPReconfig struct {
	parameters []nativeSCTPReconfigParameter
}

type nativeSCTPReconfigResetRequest struct {
	requestSeq         uint32
	lastAssignedTSN    uint32
	requestType        uint16
	resetSenderStreams bool
	resetPeerStreams   bool
	resetAllStreams    bool
	streamIDs          map[uint16]struct{}
	streamCount        uint16
	lastAssignedAcked  bool
	responsePending    bool
	responseResult     uint32
	last               time.Time
}

const (
	nativeDPIMaxSCTPReconfigRequests = 128
	nativeDPISCTPReconfigTTL         = 60 * time.Second
)

// Bounds for DATA fragments held while TSNs are reordered or B is not yet seen.
const nativeDPIMaxSCTPPendingFragments = 16

type nativeSCTPMessageState struct {
	hasBegin      bool
	beginTSN      uint32
	orphanBaseTSN uint32
	pending       map[uint32]nativeSCTPDataChunk
	nextTSN       uint32
	streamID      uint16
	streamSeq     uint16
	unordered     bool
	ppid          uint32
	data          []byte
	last          time.Time
}

type nativeSCTPIDataMessageState struct {
	hasBegin  bool
	hasEnd    bool
	beginTSN  uint32
	beginData []byte
	endFSN    uint32
	nextFSN   uint32
	streamID  uint16
	messageID uint32
	unordered bool
	ppid      uint32
	pending   map[uint32]nativeSCTPDataChunk
	data      []byte
	last      time.Time
}

// parseNativeSCTPInit parses the fixed INIT/INIT-ACK fields and the bounded
// parameter list. The Supported Extensions parameter (0x8008) is retained so
// extensions are only treated as negotiated when both peers advertised them.
func parseNativeSCTPInit(body []byte) (*nativeSCTPInit, bool) {
	if len(body) < 16 {
		return nil, false
	}
	init := &nativeSCTPInit{
		initTag:         binary.BigEndian.Uint32(body[0:4]),
		aRwnd:           binary.BigEndian.Uint32(body[4:8]),
		outboundStreams: binary.BigEndian.Uint16(body[8:10]),
		inboundStreams:  binary.BigEndian.Uint16(body[10:12]),
		initialTSN:      binary.BigEndian.Uint32(body[12:16]),
		supported:       make(map[byte]struct{}),
	}
	if init.initTag == 0 || init.aRwnd < 1500 || init.outboundStreams == 0 || init.inboundStreams == 0 {
		return nil, false
	}
	parameters := body[16:]
	for offset := 0; offset < len(parameters); {
		remaining := parameters[offset:]
		if len(remaining) < 4 {
			return nil, false
		}
		kind := binary.BigEndian.Uint16(remaining[0:2])
		length := int(binary.BigEndian.Uint16(remaining[2:4]))
		if length < 4 || length > len(remaining) {
			return nil, false
		}
		padded := (length + 3) &^ 3
		if padded > len(remaining) {
			return nil, false
		}
		switch kind {
		case sctpParamStateCookie:
			if length <= 4 || init.stateCookiePresent {
				return nil, false
			}
			init.stateCookiePresent = true
		case sctpParamSupportedExtensions:
			if length == 4 || init.supportedExtensionsPresent {
				return nil, false
			}
			init.supportedExtensionsPresent = true
			for _, chunkType := range remaining[4:length] {
				init.supported[chunkType] = struct{}{}
			}
		}
		offset += padded
	}
	return init, true
}

// parseNativeSCTPDataChunks validates the complete chunk walk before callers
// update flow state. It returns DATA/I-DATA payload chunks and the two
// Partial-Reliability skip chunks, while checking all chunk bounds and padding.
func parseNativeSCTPDataChunks(payload []byte) ([]nativeSCTPDataChunk, bool) {
	var chunks []nativeSCTPDataChunk
	wireChunkCount := 0
	for offset := 0; offset < len(payload); {
		remaining := payload[offset:]
		if len(remaining) < 4 {
			return nil, false
		}
		wireChunkCount++
		chunkType := remaining[0]
		flags := remaining[1]
		chunkLength := int(binary.BigEndian.Uint16(remaining[2:4]))
		if chunkLength < 4 || chunkLength > len(remaining) {
			return nil, false
		}
		paddedLength := (chunkLength + 3) &^ 3
		if paddedLength > len(remaining) {
			return nil, false
		}

		for _, pad := range remaining[chunkLength:paddedLength] {
			if pad != 0 {
				return nil, false
			}
		}

		switch chunkType {
		case sctpChunkInit, sctpChunkInitAck:
			if chunkLength < 20 {
				return nil, false
			}
			init, valid := parseNativeSCTPInit(remaining[4:chunkLength])
			if !valid || (chunkType == sctpChunkInit && init.stateCookiePresent) ||
				(chunkType == sctpChunkInitAck && !init.stateCookiePresent) {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType, init: init})
		case sctpChunkCookieEcho:
			if chunkLength <= 4 || offset != 0 {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType})
		case sctpChunkCookieAck, sctpChunkShutdownAck, sctpChunkShutdownFinish:
			if chunkLength != 4 || (chunkType == sctpChunkCookieAck && offset != 0) {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType, flags: flags})
		case sctpChunkSACK:
			sack, valid := parseNativeSCTPSACK(remaining[4:chunkLength])
			if !valid {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType, sack: sack})
		case sctpChunkAbort:
			if chunkLength < 4 {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType, flags: flags})
		case sctpChunkShutdown:
			if chunkLength != 8 {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType})
		case sctpChunkData:
			// DATA: TSN, stream ID, stream sequence, PPID and user data.
			// The I bit is valid; reserved high bits are ignored on receipt.
			if chunkLength < 17 {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{
				chunkType: chunkType,
				flags:     flags,
				tsn:       binary.BigEndian.Uint32(remaining[4:8]),
				streamID:  binary.BigEndian.Uint16(remaining[8:10]),
				streamSeq: binary.BigEndian.Uint16(remaining[10:12]),
				ppid:      binary.BigEndian.Uint32(remaining[12:16]),
				data:      remaining[16:chunkLength],
			})
		case sctpChunkIData:
			// I-DATA (RFC 8260): TSN, stream ID, reserved field, MID,
			// then PPID in a B chunk or FSN in a non-B chunk.
			if chunkLength < 21 {
				return nil, false
			}
			value := binary.BigEndian.Uint32(remaining[16:20])
			chunk := nativeSCTPDataChunk{
				chunkType: chunkType,
				flags:     flags,
				tsn:       binary.BigEndian.Uint32(remaining[4:8]),
				streamID:  binary.BigEndian.Uint16(remaining[8:10]),
				messageID: binary.BigEndian.Uint32(remaining[12:16]),
				data:      remaining[20:chunkLength],
			}
			if flags&sctpDataFlagBegin != 0 {
				chunk.ppid = value
			} else {
				chunk.fsn = value
			}
			chunks = append(chunks, chunk)
		case sctpChunkForwardTSN:
			// FORWARD-TSN (RFC 3758): cumulative TSN followed by 4-byte
			// (SID, SSN) entries. Ordered-stream skip entries only.
			if chunkLength < 8 || (chunkLength-8)%4 != 0 {
				return nil, false
			}
			forward := &nativeSCTPForwardTSN{
				chunkType: chunkType,
				newCumTSN: binary.BigEndian.Uint32(remaining[4:8]),
			}
			for entryOffset := 8; entryOffset < chunkLength; entryOffset += 4 {
				forward.entries = append(forward.entries, nativeSCTPForwardTSNEntry{
					streamID:  binary.BigEndian.Uint16(remaining[entryOffset : entryOffset+2]),
					streamSeq: binary.BigEndian.Uint16(remaining[entryOffset+2 : entryOffset+4]),
				})
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType, forwardTSN: forward})
		case sctpChunkIForwardTSN:
			// I-FORWARD-TSN (RFC 8260): cumulative TSN followed by
			// 8-byte (SID, reserved/U, MID) entries.
			if chunkLength < 8 || (chunkLength-8)%8 != 0 {
				return nil, false
			}
			forward := &nativeSCTPForwardTSN{
				chunkType: chunkType,
				newCumTSN: binary.BigEndian.Uint32(remaining[4:8]),
			}
			for entryOffset := 8; entryOffset < chunkLength; entryOffset += 8 {
				streamFlags := binary.BigEndian.Uint16(remaining[entryOffset+2 : entryOffset+4])
				forward.entries = append(forward.entries, nativeSCTPForwardTSNEntry{
					streamID:  binary.BigEndian.Uint16(remaining[entryOffset : entryOffset+2]),
					unordered: streamFlags&1 != 0,
					messageID: binary.BigEndian.Uint32(remaining[entryOffset+4 : entryOffset+8]),
				})
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType, forwardTSN: forward})
		case sctpChunkReConfig:
			reconfig, valid := parseNativeSCTPReconfig(remaining[4:chunkLength])
			if !valid {
				return nil, false
			}
			chunks = append(chunks, nativeSCTPDataChunk{chunkType: chunkType, reconfig: reconfig})
		}
		offset += paddedLength
	}
	for _, chunk := range chunks {
		if (chunk.chunkType == sctpChunkInit || chunk.chunkType == sctpChunkInitAck) && wireChunkCount != 1 {
			return nil, false
		}
	}
	return chunks, true
}

// parseNativeSCTPSACK validates the fixed SACK fields and all declared
// Gap Ack Block and Duplicate TSN entries. The receive-window value is
// retained as metadata only; this DPI path does not model sender queues.
func parseNativeSCTPSACK(data []byte) (*nativeSCTPSack, bool) {
	if len(data) < 12 {
		return nil, false
	}
	numGapBlocks := int(binary.BigEndian.Uint16(data[8:10]))
	numDuplicateTSNs := int(binary.BigEndian.Uint16(data[10:12]))
	expectedLength := 12 + numGapBlocks*4 + numDuplicateTSNs*4
	if expectedLength != len(data) {
		return nil, false
	}
	sack := &nativeSCTPSack{
		cumulativeTSNAck: binary.BigEndian.Uint32(data[0:4]),
		aRwnd:            binary.BigEndian.Uint32(data[4:8]),
		gapAckBlocks:     make([]nativeSCTPSackGapBlock, 0, numGapBlocks),
		duplicateTSNs:    make([]uint32, 0, numDuplicateTSNs),
	}
	offset := 12
	for i := 0; i < numGapBlocks; i++ {
		start := binary.BigEndian.Uint16(data[offset : offset+2])
		end := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		if start == 0 || end < start {
			return nil, false
		}
		sack.gapAckBlocks = append(sack.gapAckBlocks, nativeSCTPSackGapBlock{start: start, end: end})
		offset += 4
	}
	for i := 0; i < numDuplicateTSNs; i++ {
		sack.duplicateTSNs = append(sack.duplicateTSNs, binary.BigEndian.Uint32(data[offset:offset+4]))
		offset += 4
	}
	return sack, true
}

// parseNativeSCTPReconfig decodes the bounded RFC 6525 RE-CONFIG parameter
// list. A chunk carries one or two TLVs; unknown optional parameters are
// skipped, while unknown stop-action parameters terminate this chunk's list.
func parseNativeSCTPReconfig(data []byte) (*nativeSCTPReconfig, bool) {
	if len(data) < 4 {
		return nil, false
	}
	reconfig := &nativeSCTPReconfig{}
	parameterCount := 0
	for offset := 0; offset < len(data); {
		remaining := data[offset:]
		if len(remaining) < 4 || parameterCount >= 2 {
			return nil, false
		}
		parameterCount++
		kind := binary.BigEndian.Uint16(remaining[:2])
		length := int(binary.BigEndian.Uint16(remaining[2:4]))
		if length < 4 || length > len(remaining) {
			return nil, false
		}
		padded := (length + 3) &^ 3
		if padded > len(remaining) {
			return nil, false
		}
		// Parameter padding is outside the declared TLV length. Receivers
		// advance over it but must not interpret its contents.
		value := remaining[4:length]
		parameter := nativeSCTPReconfigParameter{kind: kind}
		switch kind {
		case sctpReconfigOutgoingReset:
			if length < 16 || (length-16)%2 != 0 {
				return nil, false
			}
			parameter.requestSeq = binary.BigEndian.Uint32(value[0:4])
			parameter.responseSeq = binary.BigEndian.Uint32(value[4:8])
			parameter.lastAssignedTSN = binary.BigEndian.Uint32(value[8:12])
			for pos := 12; pos < len(value); pos += 2 {
				parameter.streamIDs = append(parameter.streamIDs, binary.BigEndian.Uint16(value[pos:pos+2]))
			}
		case sctpReconfigIncomingReset:
			if length < 8 || (length-8)%2 != 0 {
				return nil, false
			}
			parameter.requestSeq = binary.BigEndian.Uint32(value[0:4])
			for pos := 4; pos < len(value); pos += 2 {
				parameter.streamIDs = append(parameter.streamIDs, binary.BigEndian.Uint16(value[pos:pos+2]))
			}
		case sctpReconfigAssocReset:
			if length != 8 {
				return nil, false
			}
			parameter.requestSeq = binary.BigEndian.Uint32(value[0:4])
		case sctpReconfigResponse:
			if length != 12 && length != 20 {
				return nil, false
			}
			parameter.requestSeq = binary.BigEndian.Uint32(value[0:4])
			parameter.result = binary.BigEndian.Uint32(value[4:8])
			if parameter.result > 6 {
				return nil, false
			}
			if length == 20 {
				parameter.responseHasTSNs = true
				parameter.senderNextTSN = binary.BigEndian.Uint32(value[8:12])
				parameter.receiverNextTSN = binary.BigEndian.Uint32(value[12:16])
			}
		case sctpReconfigAddOutgoing, sctpReconfigAddIncoming:
			if length != 12 {
				return nil, false
			}
			parameter.requestSeq = binary.BigEndian.Uint32(value[0:4])
			parameter.streamCount = binary.BigEndian.Uint16(value[4:6])
		default:
			// RFC 4960 parameter action bits: 10/11 skip and continue;
			// 00/01 stop processing parameters in this chunk. Keep already
			// parsed parameters, but do not inspect anything after this TLV.
			if kind&0xc000 < 0x8000 {
				return reconfig, true
			}
			offset += padded
			continue
		}
		reconfig.parameters = append(reconfig.parameters, parameter)
		offset += padded
	}
	if !validNativeSCTPReconfigParameterCombination(reconfig.parameters) {
		return nil, false
	}
	return reconfig, true
}

// validNativeSCTPReconfigParameterCombination enforces the parameter sets
// permitted by RFC 6525 section 3.1. A response may be bundled with an
// outgoing reset request, or two independent responses may share a chunk.
func validNativeSCTPReconfigParameterCombination(parameters []nativeSCTPReconfigParameter) bool {
	// An all-unknown chunk can be ignored after action-bit processing.
	if len(parameters) == 0 {
		return true
	}
	if len(parameters) > 2 {
		return false
	}
	if len(parameters) == 1 {
		switch parameters[0].kind {
		case sctpReconfigOutgoingReset, sctpReconfigIncomingReset, sctpReconfigAssocReset,
			sctpReconfigResponse, sctpReconfigAddOutgoing, sctpReconfigAddIncoming:
			return true
		default:
			return false
		}
	}
	first, second := parameters[0].kind, parameters[1].kind
	if first > second {
		first, second = second, first
	}
	return (first == sctpReconfigOutgoingReset && second == sctpReconfigIncomingReset) ||
		(first == sctpReconfigOutgoingReset && second == sctpReconfigResponse) ||
		(first == sctpReconfigAddOutgoing && second == sctpReconfigAddIncoming) ||
		(first == sctpReconfigResponse && second == sctpReconfigResponse)
}

// nativeSCTPAssociationBaseKey identifies the endpoint pair without the
// packet direction. The two directional indexes are stable for both sides of
// the same 4-tuple and keep multi-association state separate from message keys.
func nativeSCTPAssociationBaseKey(packet networkPacket) string {
	direction := nativeSCTPAssociationDirectionKey(packet)
	if len(direction) < 2 {
		return ""
	}
	return direction[:len(direction)-2]
}

func nativeSCTPAssociationDirectionIndex(directionKey string) int {
	if len(directionKey) < 2 {
		return -1
	}
	switch directionKey[len(directionKey)-1] {
	case '0':
		return 0
	case '1':
		return 1
	default:
		return -1
	}
}

func nativeSCTPExtensionSetContains(set map[byte]struct{}, chunkType byte) bool {
	_, ok := set[chunkType]
	return ok
}

func nativeSCTPHasChunk(chunks []nativeSCTPDataChunk, chunkType byte) bool {
	for _, chunk := range chunks {
		if chunk.chunkType == chunkType {
			return true
		}
	}
	return false
}

func (r *nativeDPIReader) rememberNativeSCTPAssociation(key string, state *nativeSCTPAssociationState) {
	if r == nil || key == "" || state == nil {
		return
	}
	if r.sctpAssociations == nil {
		r.sctpAssociations = make(map[string]*nativeSCTPAssociationState)
	}
	if _, exists := r.sctpAssociations[key]; !exists && len(r.sctpAssociations) >= nativeDPIMaxSCTPAssociations {
		oldestKey := ""
		var oldest time.Time
		for candidate, existing := range r.sctpAssociations {
			if existing == nil || oldestKey == "" || existing.last.Before(oldest) {
				oldestKey = candidate
				if existing != nil {
					oldest = existing.last
				} else {
					oldest = time.Time{}
				}
			}
		}
		if oldestKey != "" {
			r.discardNativeSCTPAssociation(oldestKey)
		}
	}
	r.sctpAssociations[key] = state
}

func (r *nativeDPIReader) discardNativeSCTPAssociation(baseKey string) {
	if r == nil || baseKey == "" {
		return
	}
	prefix := baseKey + "|"
	for key := range r.sctpMessages {
		if strings.HasPrefix(key, prefix) {
			delete(r.sctpMessages, key)
		}
	}
	for key := range r.sctpIDataMessages {
		if strings.HasPrefix(key, prefix) {
			delete(r.sctpIDataMessages, key)
		}
	}
	for key := range r.sctpReconfigRequests {
		if strings.HasPrefix(key, prefix) {
			delete(r.sctpReconfigRequests, key)
		}
	}
	delete(r.sctpAssociations, baseKey)
}

// nativeSCTPTSNAtOrBefore uses SCTP's 32-bit serial-number arithmetic.
// A zero difference is equal; a positive signed difference means the first
// TSN is at or behind the cumulative acknowledgement point.
func nativeSCTPTSNAtOrBefore(tsn, cumulativeAck uint32) bool {
	return int32(cumulativeAck-tsn) >= 0
}

// observeNativeSCTPSACK stores the cumulative TSN acknowledgement sent by
// this packet's receiver for the opposite data direction. SACK state is
// monotonic and also releases a captured Type-13 deferred-reset barrier when
// its final positive response has already been observed. No sender
// retransmission queue, rwnd accounting, or congestion control is simulated.
func (r *nativeDPIReader) observeNativeSCTPSACK(baseKey string, sackDirection int, chunks []nativeSCTPDataChunk) {
	if r == nil || baseKey == "" || sackDirection < 0 || sackDirection > 1 {
		return
	}
	state := r.sctpAssociations[baseKey]
	if state == nil {
		return
	}
	dataDirection := 1 - sackDirection
	for _, chunk := range chunks {
		if chunk.sack == nil {
			continue
		}
		ack := chunk.sack.cumulativeTSNAck
		if !state.cumulativeTSNAckSeen[dataDirection] || int32(ack-state.cumulativeTSNAck[dataDirection]) > 0 {
			state.cumulativeTSNAck[dataDirection] = ack
			state.cumulativeTSNAckSeen[dataDirection] = true
			if pending := r.sctpReconfigRequests[nativeSCTPAssociationDirectionKeyFromBase(baseKey, dataDirection)]; len(pending) > 0 {
				for sequence, request := range pending {
					if request == nil || request.requestType != sctpReconfigOutgoingReset || request.lastAssignedAcked ||
						!nativeSCTPTSNAtOrBefore(request.lastAssignedTSN, ack) {
						continue
					}
					request.lastAssignedAcked = true
					// A passive DPI observer cannot generate the RFC 6525 final
					// response, but it can honor the receiver-side deferred-reset
					// barrier. If the final success response was already captured,
					// apply the reset now; otherwise keep the request pending.
					if request.responsePending && (request.responseResult == 0 || request.responseResult == 1) {
						r.finishNativeSCTPReset(nativeSCTPAssociationDirectionKeyFromBase(baseKey, dataDirection), sequence, request)
					}
				}
			}
		}
	}
}

func nativeSCTPAssociationDirectionKeyFromBase(baseKey string, direction int) string {
	if baseKey == "" || (direction != 0 && direction != 1) {
		return ""
	}
	return baseKey + "|" + strconv.Itoa(direction)
}

// observeNativeSCTPAssociation validates verification tags once either half
// of an association handshake has been observed. Captures that begin midstream
// remain useful: an unseen association is not rejected solely because its
// INIT exchange was missed. Extension use is enforced only when both INIT
// directions were observed, avoiding false negotiation from one-sided data.
func (r *nativeDPIReader) observeNativeSCTPAssociation(packet networkPacket, chunks []nativeSCTPDataChunk, now time.Time) bool {
	if r == nil {
		return true
	}
	directionKey := nativeSCTPAssociationDirectionKey(packet)
	baseKey := nativeSCTPAssociationBaseKey(packet)
	direction := nativeSCTPAssociationDirectionIndex(directionKey)
	if directionKey == "" || baseKey == "" || direction < 0 {
		return true
	}
	peerDirection := 1 - direction
	state := r.sctpAssociations[baseKey]
	if state != nil && (now.Sub(state.last) > nativeDPISCTPAssociationTTL || state.last.After(now.Add(time.Minute))) {
		r.discardNativeSCTPAssociation(baseKey)
		state = nil
	}
	initChunk := (*nativeSCTPInit)(nil)
	initAck := false
	for _, chunk := range chunks {
		if chunk.chunkType == sctpChunkInit {
			initChunk = chunk.init
			initAck = false
			break
		}
		if chunk.chunkType == sctpChunkInitAck {
			initChunk = chunk.init
			initAck = true
			break
		}
	}
	if initChunk != nil {
		if !initAck {
			if packet.sctpVTag != 0 {
				return false
			}
			if state == nil {
				state = &nativeSCTPAssociationState{}
			} else if state.tags[direction] != 0 && state.tags[direction] != initChunk.initTag {
				// A new Initiate Tag on the same captured tuple denotes a restart
				// or a tuple reuse. Do not mix the old partial message state.
				r.discardNativeSCTPAssociation(baseKey)
				state = &nativeSCTPAssociationState{}
			}
			state.tags[direction] = initChunk.initTag
			state.initSeen[direction] = true
		} else {
			if packet.sctpVTag == 0 || (state != nil && state.tags[peerDirection] != 0 && packet.sctpVTag != state.tags[peerDirection]) {
				return false
			}
			if state != nil && state.streamCountsKnown[peerDirection] && uint32(initChunk.outboundStreams) > state.inboundStreams[peerDirection] {
				return false
			}
			if state == nil {
				state = &nativeSCTPAssociationState{}
			} else if state.tags[direction] != 0 && state.tags[direction] != initChunk.initTag {
				// A changed local tag on INIT-ACK indicates a restarted/reused
				// association tuple; discard partial state before learning it.
				r.discardNativeSCTPAssociation(baseKey)
				state = &nativeSCTPAssociationState{}
			}
			// The INIT-ACK packet's Verification Tag is the peer's Initiate Tag.
			// Seed it when the capture did not include the original INIT.
			if state.tags[peerDirection] == 0 {
				state.tags[peerDirection] = packet.sctpVTag
			}
			state.tags[direction] = initChunk.initTag
			state.initAckSeen[direction] = true
		}
		state.extensionsKnown[direction] = true
		state.supportedExtensions[direction] = initChunk.supported
		state.outboundStreams[direction] = uint32(initChunk.outboundStreams)
		state.inboundStreams[direction] = uint32(initChunk.inboundStreams)
		state.streamCountsKnown[direction] = true
		state.last = now
		r.rememberNativeSCTPAssociation(baseKey, state)
		return true
	}
	if state == nil {
		return true
	}
	if packet.sctpVTag == 0 {
		return false
	}

	// COOKIE-ECHO uses the responder's Initiate Tag; COOKIE-ACK uses the
	// initiator's. Both are also allowed in midstream captures if the
	// corresponding tag was not seen, but a known mismatched tag is rejected.
	if nativeSCTPHasChunk(chunks, sctpChunkCookieEcho) && state.tags[peerDirection] != 0 && packet.sctpVTag != state.tags[peerDirection] {
		return false
	}
	if nativeSCTPHasChunk(chunks, sctpChunkCookieEcho) {
		state.cookieEchoSeen[direction] = true
	}
	if nativeSCTPHasChunk(chunks, sctpChunkCookieAck) && state.tags[peerDirection] != 0 && packet.sctpVTag != state.tags[peerDirection] {
		return false
	}
	if nativeSCTPHasChunk(chunks, sctpChunkCookieAck) {
		state.cookieAckSeen[direction] = true
	}
	state.established = (state.cookieEchoSeen[0] && state.cookieAckSeen[1]) ||
		(state.cookieEchoSeen[1] && state.cookieAckSeen[0])

	// Once handshake tags are known, RFC 9260 requires the common-header
	// Verification Tag to equal the peer's Initiate Tag for ordinary chunks.
	if state.tags[peerDirection] != 0 && packet.sctpVTag != state.tags[peerDirection] {
		return false
	}

	// RFC 8260 negotiates I-DATA by both endpoints advertising chunk type 64
	// in Supported Extensions. When both parameter lists were observed, DATA
	// and I-DATA are mutually exclusive for this association.
	if state.extensionsKnown[0] && state.extensionsKnown[1] {
		peerSupportsIData := nativeSCTPExtensionSetContains(state.supportedExtensions[0], sctpChunkIData) &&
			nativeSCTPExtensionSetContains(state.supportedExtensions[1], sctpChunkIData)
		peerSupportsReconfig := nativeSCTPExtensionSetContains(state.supportedExtensions[0], sctpChunkReConfig) &&
			nativeSCTPExtensionSetContains(state.supportedExtensions[1], sctpChunkReConfig)
		for _, chunk := range chunks {
			if chunk.reconfig != nil && !peerSupportsReconfig {
				return false
			}
			if chunk.chunkType == sctpChunkIData && !peerSupportsIData {
				return false
			}
			if chunk.chunkType == sctpChunkData && peerSupportsIData {
				return false
			}
			if chunk.chunkType == sctpChunkIForwardTSN {
				peerSupportsIForward := peerSupportsIData &&
					nativeSCTPExtensionSetContains(state.supportedExtensions[0], sctpChunkIForwardTSN) &&
					nativeSCTPExtensionSetContains(state.supportedExtensions[1], sctpChunkIForwardTSN)
				if !peerSupportsIForward {
					return false
				}
			}
			if chunk.chunkType == sctpChunkForwardTSN && peerSupportsIData {
				return false
			}
		}
	}

	r.observeNativeSCTPSACK(baseKey, direction, chunks)

	// ABORT and SHUTDOWN-COMPLETE terminate observed partial state. For ABORT,
	// the T bit selects the peer tag instead of the receiver's own tag.
	for _, chunk := range chunks {
		switch chunk.chunkType {
		case sctpChunkAbort, sctpChunkShutdownFinish:
			expected := state.tags[peerDirection]
			if chunk.flags&0x01 != 0 {
				expected = state.tags[direction]
			}
			if expected != 0 && packet.sctpVTag != expected {
				return false
			}
			r.discardNativeSCTPAssociation(baseKey)
			return true
		}
	}
	state.last = now
	return true
}

// validateNativeSCTPStreamIDs checks DATA stream IDs against the direction's
// negotiated stream count. Counts are endpoint-local INIT/INIT-ACK values;
// the usable limit is min(sender OS, receiver MIS). It runs after RE-CONFIG
// parameters in the same packet have been correlated with their responses.
func (r *nativeDPIReader) validateNativeSCTPStreamIDs(packet networkPacket, chunks []nativeSCTPDataChunk) bool {
	if r == nil {
		return true
	}
	directionKey := nativeSCTPAssociationDirectionKey(packet)
	baseKey := nativeSCTPAssociationBaseKey(packet)
	direction := nativeSCTPAssociationDirectionIndex(directionKey)
	if baseKey == "" || direction < 0 {
		return true
	}
	state := r.sctpAssociations[baseKey]
	if state == nil || !state.streamCountsKnown[direction] || !state.streamCountsKnown[1-direction] {
		return true
	}
	usable := state.outboundStreams[direction]
	if peerLimit := state.inboundStreams[1-direction]; peerLimit < usable {
		usable = peerLimit
	}
	for _, chunk := range chunks {
		if (chunk.chunkType == sctpChunkData || chunk.chunkType == sctpChunkIData) && uint32(chunk.streamID) >= usable {
			return false
		}
	}
	return true
}

// nativeSCTPApplication is the stateless compatibility helper used by parser
// tests. It recognizes complete, unfragmented DATA or I-DATA messages.
func nativeSCTPApplication(packet networkPacket) string {
	if packet.protocol != ipProtoSCTP || packet.sctpChecksumInvalid {
		return ""
	}
	chunks, ok := parseNativeSCTPDataChunks(packet.payload)
	if !ok {
		return ""
	}
	for _, chunk := range chunks {
		if (chunk.flags & (sctpDataFlagBegin | sctpDataFlagEnd)) != (sctpDataFlagBegin | sctpDataFlagEnd) {
			continue
		}
		if (chunk.chunkType == sctpChunkData || chunk.chunkType == sctpChunkIData) &&
			chunk.ppid == sctpPPIDDiameter && isDiameterSCTPPayload(chunk.data) {
			return "Diameter"
		}
	}
	return ""
}

// nativeSCTPApplication adds bounded directional DATA- and I-DATA-fragment
// reassembly to the explicit-PPID recognizer. RFC 9260 DATA messages carry one first chunk
// (B), zero or more middle chunks, and one last chunk (E), with consecutive
// TSNs. A small pre-B holding area also tolerates capture reordering in which
// middle/end fragments are observed before the B fragment. No message is
// classified until a B fragment has established its beginning and all TSNs
// through E have been assembled.
func (r *nativeDPIReader) nativeSCTPApplication(packet networkPacket, now time.Time) string {
	if r == nil || packet.protocol != ipProtoSCTP {
		return ""
	}
	// RFC 9260 section 8.4: a packet with an invalid CRC32c is silently
	// discarded, so it must neither start nor continue a message.
	chunks, ok := parseNativeSCTPDataChunks(packet.payload)
	if !ok || packet.sctpChecksumInvalid {
		r.discardSCTPMessage(packet)
		return ""
	}
	if !r.observeNativeSCTPAssociation(packet, chunks, now) {
		r.discardSCTPMessage(packet)
		return ""
	}
	key := nativeSCTPMessageKey(packet)
	associationKey := nativeSCTPAssociationDirectionKey(packet)
	if key == "" || associationKey == "" {
		// Without a complete SCTP tuple there is no safe association key.
		return nativeSCTPApplication(packet)
	}
	if r.sctpMessages == nil {
		r.sctpMessages = make(map[string]*nativeSCTPMessageState)
	}
	// Apply response-gated stream additions/resets before validating DATA in
	// the same SCTP packet. This preserves wire-order-independent recognition
	// when a successful RE-CONFIG response is bundled with new-stream DATA.
	for _, chunk := range chunks {
		if chunk.reconfig != nil {
			r.applyNativeSCTPReconfig(associationKey, *chunk.reconfig, now)
		}
	}
	if !r.validateNativeSCTPStreamIDs(packet, chunks) {
		r.discardSCTPMessage(packet)
		return ""
	}
	for _, chunk := range chunks {
		if chunk.init != nil || chunk.chunkType == sctpChunkCookieEcho || chunk.chunkType == sctpChunkCookieAck ||
			chunk.chunkType == sctpChunkAbort || chunk.chunkType == sctpChunkShutdown ||
			chunk.chunkType == sctpChunkShutdownAck || chunk.chunkType == sctpChunkShutdownFinish ||
			chunk.chunkType == sctpChunkError {
			continue
		}
		if chunk.reconfig != nil {
			continue
		}
		if chunk.forwardTSN != nil {
			r.applyNativeSCTPForwardTSN(key, *chunk.forwardTSN)
			continue
		}
		if (chunk.chunkType == sctpChunkData || chunk.chunkType == sctpChunkIData) &&
			r.deferNativeSCTPDataForReset(associationKey, chunk) {
			// The peer is in RFC 6525 deferred-reset processing. This passive
			// observer does not queue endpoint data for later delivery; it
			// conservatively suppresses post-barrier chunks until the reset
			// completes, avoiding classification across the SSN reset boundary.
			continue
		}
		if chunk.chunkType == sctpChunkIData {
			if result := r.nativeSCTPIDataApplication(key, chunk, now); result != "" {
				return result
			}
			continue
		}
		begin := chunk.flags&sctpDataFlagBegin != 0
		end := chunk.flags&sctpDataFlagEnd != 0
		unordered := chunk.flags&sctpDataFlagUnorder != 0
		state := r.sctpMessages[key]

		if begin {
			// A new beginning replaces an abandoned/incomplete message on this
			// DATA stream. It also bounds memory if capture starts mid-message.
			if state != nil && state.hasBegin && !end && chunk.tsn == state.beginTSN &&
				nativeSCTPChunkMatchesState(state, chunk) {
				// Retransmitted B fragment of the message already in progress.
				continue
			}
			if end {
				// A complete, single-chunk message supersedes any incomplete
				// message/orphan state for this directional association.
				delete(r.sctpMessages, key)
				if chunk.ppid == sctpPPIDDiameter && isDiameterSCTPPayload(chunk.data) {
					return "Diameter"
				}
				continue
			}
			if len(chunk.data) == 0 || len(chunk.data) > nativeDPIMaxSCTPBytes {
				delete(r.sctpMessages, key)
				continue
			}
			message := &nativeSCTPMessageState{
				hasBegin:  true,
				beginTSN:  chunk.tsn,
				nextTSN:   chunk.tsn + 1,
				streamID:  chunk.streamID,
				streamSeq: chunk.streamSeq,
				unordered: unordered,
				ppid:      chunk.ppid,
				data:      append([]byte(nil), chunk.data...),
				last:      now,
			}
			if state != nil && !state.hasBegin && nativeSCTPChunkMatchesState(state, chunk) {
				// The B fragment arrived after already observed M/E fragments.
				// Adopt only TSNs in the bounded forward window after B; stale
				// fragments and fragments beyond the window are not part of this
				// logical message.
				for distance := uint32(1); distance <= nativeDPIMaxSCTPPendingFragments; distance++ {
					tsn := chunk.tsn + distance
					pending, exists := state.pending[tsn]
					if !exists {
						continue
					}
					if len(message.data)+sctpPendingBytes(message.pending) > nativeDPIMaxSCTPBytes-len(pending.data) {
						break
					}
					if message.pending == nil {
						message.pending = make(map[uint32]nativeSCTPDataChunk)
					}
					message.pending[tsn] = pending
				}
			}
			r.rememberSCTPMessage(key, message)
			if pending, exists := message.pending[message.nextTSN]; exists {
				delete(message.pending, message.nextTSN)
				if result := r.sctpAppendFragment(key, message, pending, now); result != "" {
					return result
				}
			}
			continue
		}

		if state == nil {
			r.holdSCTPOrphan(key, chunk, now)
			continue
		}
		if !nativeSCTPChunkMatchesState(state, chunk) {
			delete(r.sctpMessages, key)
			continue
		}
		if !state.hasBegin {
			r.holdSCTPOrphan(key, chunk, now)
			continue
		}
		// RFC 9260 TSNs use serial-number arithmetic (wrap at 2^32).
		switch gap := int32(chunk.tsn - state.nextTSN); {
		case int32(chunk.tsn-state.beginTSN) < 0:
			// Older than the message's first fragment: not part of it.
			delete(r.sctpMessages, key)
		case gap < 0:
			// Retransmission of a fragment that was already consumed.
		case gap == 0:
			if len(chunk.data) > nativeDPIMaxSCTPBytes-len(state.data) {
				delete(r.sctpMessages, key)
				continue
			}
			if result := r.sctpAppendFragment(key, state, chunk, now); result != "" {
				return result
			}
		default:
			// A gap: hold the fragment briefly instead of dropping the message,
			// so reordered (or captured-out-of-order) packets still complete.
			if gap > nativeDPIMaxSCTPPendingFragments || len(state.pending) >= nativeDPIMaxSCTPPendingFragments {
				delete(r.sctpMessages, key)
				continue
			}
			if _, dup := state.pending[chunk.tsn]; dup {
				continue
			}
			held := len(state.data)
			for _, p := range state.pending {
				held += len(p.data)
			}
			if len(chunk.data) > nativeDPIMaxSCTPBytes-held {
				delete(r.sctpMessages, key)
				continue
			}
			if state.pending == nil {
				state.pending = make(map[uint32]nativeSCTPDataChunk)
			}
			chunk.data = append([]byte(nil), chunk.data...)
			state.pending[chunk.tsn] = chunk
			state.last = now
		}
	}
	return ""
}

// deferNativeSCTPDataForReset suppresses DATA beyond an unacknowledged
// Outgoing SSN Reset Request's Sender's Last Assigned TSN. RFC 6525 requires
// the receiver to queue such data until the cumulative ACK crosses the
// barrier. A passive DPI process cannot deliver that queue back into SCTP, so
// it drops only those post-barrier chunks from recognition until the final
// reset response is observed.
func (r *nativeDPIReader) deferNativeSCTPDataForReset(directionKey string, chunk nativeSCTPDataChunk) bool {
	if r == nil || directionKey == "" || (chunk.chunkType != sctpChunkData && chunk.chunkType != sctpChunkIData) {
		return false
	}
	for _, request := range r.sctpReconfigRequests[directionKey] {
		if request == nil || request.requestType != sctpReconfigOutgoingReset {
			continue
		}
		if nativeSCTPTSNAtOrBefore(chunk.tsn, request.lastAssignedTSN) {
			continue
		}
		if request.resetAllStreams {
			return true
		}
		if _, selected := request.streamIDs[chunk.streamID]; selected {
			return true
		}
	}
	return false
}

// applyNativeSCTPReconfig records stream-reset requests and applies them only
// after a successful matching response and, for Type 13, acknowledgement of
// Sender's Last Assigned TSN. This avoids dropping live DPI state merely
// because an in-flight reset is later denied, deferred, or still pending.
func (r *nativeDPIReader) applyNativeSCTPReconfig(associationKey string, reconfig nativeSCTPReconfig, now time.Time) {
	if r == nil || associationKey == "" {
		return
	}
	for _, parameter := range reconfig.parameters {
		switch parameter.kind {
		case sctpReconfigOutgoingReset, sctpReconfigIncomingReset, sctpReconfigAssocReset:
			request := &nativeSCTPReconfigResetRequest{
				requestSeq:      parameter.requestSeq,
				lastAssignedTSN: parameter.lastAssignedTSN,
				requestType:     parameter.kind,
				last:            now,
			}
			if parameter.kind == sctpReconfigOutgoingReset {
				baseKey := associationKey[:len(associationKey)-2]
				direction := nativeSCTPAssociationDirectionIndex(associationKey)
				if state := r.sctpAssociations[baseKey]; state != nil && direction >= 0 && state.cumulativeTSNAckSeen[direction] {
					request.lastAssignedAcked = nativeSCTPTSNAtOrBefore(parameter.lastAssignedTSN, state.cumulativeTSNAck[direction])
				}
			}
			switch parameter.kind {
			case sctpReconfigOutgoingReset:
				request.resetSenderStreams = true
			case sctpReconfigIncomingReset:
				request.resetPeerStreams = true
			case sctpReconfigAssocReset:
				request.resetSenderStreams = true
				request.resetPeerStreams = true
				request.resetAllStreams = true
			}
			if parameter.kind != sctpReconfigAssocReset && len(parameter.streamIDs) == 0 {
				request.resetAllStreams = true
			}
			if len(parameter.streamIDs) > 0 {
				request.streamIDs = make(map[uint16]struct{}, len(parameter.streamIDs))
				for _, streamID := range parameter.streamIDs {
					request.streamIDs[streamID] = struct{}{}
				}
			}
			r.rememberSCTPReconfigRequest(associationKey, request)

			// An Outgoing SSN Reset Request can implicitly acknowledge a
			// peer's earlier Incoming SSN Reset Request through its response
			// sequence field. Only a matching pending type-14 request counts.
			if parameter.kind == sctpReconfigOutgoingReset {
				// This acknowledges the peer's Incoming Reset request, but the
				// actual stream reset still waits for this Outgoing Reset request
				// to receive its own successful response.
				r.acknowledgeNativeSCTPReconfig(reverseNativeSCTPAssociationDirectionKey(associationKey), parameter.responseSeq, sctpReconfigIncomingReset)
			}
		case sctpReconfigAddOutgoing:
			request := &nativeSCTPReconfigResetRequest{
				requestSeq:  parameter.requestSeq,
				requestType: parameter.kind,
				streamCount: parameter.streamCount,
				last:        now,
			}
			r.rememberSCTPReconfigRequest(associationKey, request)
		case sctpReconfigAddIncoming:
			// RFC 6525 section 5.2.6 does not complete this request with a
			// positive type-16 response. The receiver either denies it or sends
			// its own Add Outgoing Streams request; only that type-17 request,
			// once positively acknowledged, changes the two stream limits.
		case sctpReconfigResponse:
			r.completeNativeSCTPReconfig(reverseNativeSCTPAssociationDirectionKey(associationKey), parameter, now)
		}
	}
}

func (r *nativeDPIReader) rememberSCTPReconfigRequest(associationKey string, request *nativeSCTPReconfigResetRequest) {
	if r == nil || associationKey == "" || request == nil {
		return
	}
	if r.sctpReconfigRequests == nil {
		r.sctpReconfigRequests = make(map[string]map[uint32]*nativeSCTPReconfigResetRequest)
	}
	if _, ok := r.sctpReconfigRequests[associationKey]; !ok {
		r.sctpReconfigRequests[associationKey] = make(map[uint32]*nativeSCTPReconfigResetRequest)
	}
	if _, exists := r.sctpReconfigRequests[associationKey][request.requestSeq]; !exists && nativeSCTPReconfigRequestCount(r.sctpReconfigRequests) >= nativeDPIMaxSCTPReconfigRequests {
		r.evictOldestSCTPReconfigRequest()
	}
	r.sctpReconfigRequests[associationKey][request.requestSeq] = request
}

func nativeSCTPReconfigRequestCount(requests map[string]map[uint32]*nativeSCTPReconfigResetRequest) int {
	count := 0
	for _, pending := range requests {
		count += len(pending)
	}
	return count
}

func (r *nativeDPIReader) evictOldestSCTPReconfigRequest() {
	if r == nil {
		return
	}
	var oldest time.Time
	oldestAssociation := ""
	var oldestSequence uint32
	found := false
	for association, pending := range r.sctpReconfigRequests {
		for sequence, request := range pending {
			if request == nil {
				oldestAssociation, oldestSequence, found = association, sequence, true
				oldest = time.Time{}
				break
			}
			if !found || request.last.Before(oldest) {
				oldestAssociation, oldestSequence, oldest = association, sequence, request.last
				found = true
			}
		}
	}
	if found {
		delete(r.sctpReconfigRequests[oldestAssociation], oldestSequence)
		if len(r.sctpReconfigRequests[oldestAssociation]) == 0 {
			delete(r.sctpReconfigRequests, oldestAssociation)
		}
	}
}

func (r *nativeDPIReader) acknowledgeNativeSCTPReconfig(requesterDirection string, sequence uint32, expectedRequestType uint16) {
	if r == nil || requesterDirection == "" {
		return
	}
	pending := r.sctpReconfigRequests[requesterDirection]
	request := pending[sequence]
	if request == nil || request.requestType != expectedRequestType {
		return
	}
	delete(pending, sequence)
	if len(pending) == 0 {
		delete(r.sctpReconfigRequests, requesterDirection)
	}
}

func (r *nativeDPIReader) completeNativeSCTPReconfig(requesterDirection string, response nativeSCTPReconfigParameter, now time.Time) {
	if r == nil || requesterDirection == "" {
		return
	}
	pending := r.sctpReconfigRequests[requesterDirection]
	request := pending[response.requestSeq]
	if request == nil {
		return
	}
	// RFC 6525 permits the optional TSN pair only in responses to a global
	// SSN/TSN reset request. Do not apply a reset from a mismatched response.
	if (request.requestType == sctpReconfigAssocReset) != response.responseHasTSNs {
		return
	}
	if response.result == 6 { // RFC 6525: In progress; await a final response.
		request.last = now
		return
	}
	if response.result != 0 && response.result != 1 {
		r.deleteNativeSCTPReconfigRequest(requesterDirection, response.requestSeq)
		return
	}
	if request.requestType == sctpReconfigOutgoingReset && !request.lastAssignedAcked {
		// A final success observed before the cumulative TSN ACK reaches the
		// request's Sender's Last Assigned TSN is held. When the matching SACK
		// arrives, observeNativeSCTPSACK completes the deferred reset.
		request.responsePending = true
		request.responseResult = response.result
		request.last = now
		return
	}
	r.finishNativeSCTPReset(requesterDirection, response.requestSeq, request)
	if request.requestType == sctpReconfigAddOutgoing && response.result == 1 {
		r.applyNativeSCTPAddStreams(requesterDirection, request.streamCount)
	}
}

func (r *nativeDPIReader) deleteNativeSCTPReconfigRequest(requesterDirection string, sequence uint32) {
	if r == nil || requesterDirection == "" {
		return
	}
	pending := r.sctpReconfigRequests[requesterDirection]
	delete(pending, sequence)
	if len(pending) == 0 {
		delete(r.sctpReconfigRequests, requesterDirection)
	}
}

func (r *nativeDPIReader) finishNativeSCTPReset(requesterDirection string, sequence uint32, request *nativeSCTPReconfigResetRequest) {
	if r == nil || request == nil {
		return
	}
	r.deleteNativeSCTPReconfigRequest(requesterDirection, sequence)
	if request.requestType == sctpReconfigAddOutgoing {
		return
	}
	if request.resetSenderStreams {
		r.resetNativeSCTPStreams(requesterDirection, request.resetAllStreams, request.streamIDs)
	}
	if request.resetPeerStreams {
		r.resetNativeSCTPStreams(reverseNativeSCTPAssociationDirectionKey(requesterDirection), request.resetAllStreams, request.streamIDs)
	}
	if request.requestType == sctpReconfigAssocReset {
		reverse := reverseNativeSCTPAssociationDirectionKey(requesterDirection)
		delete(r.sctpReconfigRequests, requesterDirection)
		delete(r.sctpReconfigRequests, reverse)
	}
}

// applyNativeSCTPAddStreams mirrors a positively acknowledged type-17
// request into the endpoint-local stream limits: the requester's outbound
// streams and the peer's inbound streams both grow by the requested count.
// Type-18 Add Incoming requests are fulfilled by a corresponding type-17
// request from the peer (RFC 6525 section 5.2.6), not by a type-16 success
// response of their own. The 16-bit Stream Identifier space contains 65536 IDs.
func (r *nativeDPIReader) applyNativeSCTPAddStreams(requesterDirection string, streamCount uint16) {
	if r == nil || streamCount == 0 || len(requesterDirection) < 3 {
		return
	}
	baseKey := requesterDirection[:len(requesterDirection)-2]
	direction := nativeSCTPAssociationDirectionIndex(requesterDirection)
	if direction < 0 {
		return
	}
	state := r.sctpAssociations[baseKey]
	if state == nil || !state.streamCountsKnown[direction] || !state.streamCountsKnown[1-direction] {
		return
	}
	peerDirection := 1 - direction
	add := uint32(streamCount)
	const maxSCTPStreamCount = uint32(1 << 16)
	state.outboundStreams[direction] += add
	state.inboundStreams[peerDirection] += add
	if state.outboundStreams[direction] > maxSCTPStreamCount {
		state.outboundStreams[direction] = maxSCTPStreamCount
	}
	if state.inboundStreams[direction] > maxSCTPStreamCount {
		state.inboundStreams[direction] = maxSCTPStreamCount
	}
	if state.outboundStreams[peerDirection] > maxSCTPStreamCount {
		state.outboundStreams[peerDirection] = maxSCTPStreamCount
	}
	if state.inboundStreams[peerDirection] > maxSCTPStreamCount {
		state.inboundStreams[peerDirection] = maxSCTPStreamCount
	}
}

func (r *nativeDPIReader) resetNativeSCTPStreams(directionKey string, resetAll bool, streamIDs map[uint16]struct{}) {
	if r == nil || directionKey == "" {
		return
	}
	prefix := directionKey + "|"
	for key, state := range r.sctpMessages {
		if !strings.HasPrefix(key, prefix) || state == nil {
			continue
		}
		if resetAll {
			delete(r.sctpMessages, key)
			continue
		}
		if _, selected := streamIDs[state.streamID]; selected {
			delete(r.sctpMessages, key)
		}
	}
	for key, state := range r.sctpIDataMessages {
		if !strings.HasPrefix(key, prefix) || state == nil {
			continue
		}
		if resetAll {
			delete(r.sctpIDataMessages, key)
			continue
		}
		if _, selected := streamIDs[state.streamID]; selected {
			delete(r.sctpIDataMessages, key)
		}
	}
}

// applyNativeSCTPForwardTSN drops only incomplete reassembly state that the
// sender has explicitly abandoned. FORWARD-TSN is paired with classic DATA
// and I-FORWARD-TSN with I-DATA; the association negotiation that enforces
// that pairing is tracked separately and is not inferred here.
func (r *nativeDPIReader) applyNativeSCTPForwardTSN(associationKey string, forward nativeSCTPForwardTSN) {
	if r == nil || associationKey == "" {
		return
	}
	switch forward.chunkType {
	case sctpChunkForwardTSN:
		state := r.sctpMessages[associationKey]
		if state == nil {
			return
		}
		// A missing expected TSN covered by the new cumulative point means
		// the current fragmented DATA message can no longer be completed.
		if state.hasBegin && sctpSerial32AtOrBefore(state.nextTSN, forward.newCumTSN) {
			delete(r.sctpMessages, associationKey)
			return
		}
		if !state.hasBegin && sctpSerial32AtOrBefore(state.orphanBaseTSN, forward.newCumTSN) {
			delete(r.sctpMessages, associationKey)
			return
		}
		// FORWARD-TSN entries carry SSNs only for ordered DATA messages.
		if !state.unordered {
			for _, entry := range forward.entries {
				if entry.streamID == state.streamID && sctpSerial16AtOrBefore(state.streamSeq, entry.streamSeq) {
					delete(r.sctpMessages, associationKey)
					return
				}
			}
		}
	case sctpChunkIForwardTSN:
		prefix := associationKey + "|idata|"
		for key, state := range r.sctpIDataMessages {
			if !strings.HasPrefix(key, prefix) || state == nil {
				continue
			}
			for _, entry := range forward.entries {
				if entry.streamID == state.streamID && entry.unordered == state.unordered &&
					sctpSerial32AtOrBefore(state.messageID, entry.messageID) {
					delete(r.sctpIDataMessages, key)
					break
				}
			}
		}
	}
}

func sctpSerial32AtOrBefore(value, limit uint32) bool {
	return int32(value-limit) <= 0
}

func sctpSerial16AtOrBefore(value, limit uint16) bool {
	return int16(value-limit) <= 0
}

func nativeSCTPChunkMatchesState(state *nativeSCTPMessageState, chunk nativeSCTPDataChunk) bool {
	if state == nil {
		return false
	}
	unordered := chunk.flags&sctpDataFlagUnorder != 0
	return chunk.streamID == state.streamID &&
		(unordered || chunk.streamSeq == state.streamSeq) &&
		unordered == state.unordered && chunk.ppid == state.ppid
}

// holdSCTPOrphan retains DATA fragments observed before their B fragment. The
// first observed TSN is only an anchor for the bounded +/-16 serial-number
// window; it is not treated as the beginning of a user message.
func (r *nativeDPIReader) holdSCTPOrphan(key string, chunk nativeSCTPDataChunk, now time.Time) {
	if r == nil || key == "" || len(chunk.data) == 0 || len(chunk.data) > nativeDPIMaxSCTPBytes {
		return
	}
	state := r.sctpMessages[key]
	if state == nil || state.hasBegin {
		state = &nativeSCTPMessageState{
			orphanBaseTSN: chunk.tsn,
			streamID:      chunk.streamID,
			streamSeq:     chunk.streamSeq,
			unordered:     chunk.flags&sctpDataFlagUnorder != 0,
			ppid:          chunk.ppid,
			pending:       make(map[uint32]nativeSCTPDataChunk),
			last:          now,
		}
		r.rememberSCTPMessage(key, state)
	}
	if !nativeSCTPChunkMatchesState(state, chunk) {
		delete(r.sctpMessages, key)
		return
	}
	// An orphan buffer can grow in either direction until B establishes the
	// actual start TSN, but it may span no more than the same 16-fragment window.
	distance := int32(chunk.tsn - state.orphanBaseTSN)
	if distance < -nativeDPIMaxSCTPPendingFragments || distance > nativeDPIMaxSCTPPendingFragments {
		delete(r.sctpMessages, key)
		return
	}
	if _, duplicate := state.pending[chunk.tsn]; duplicate {
		return
	}
	if len(state.pending) >= nativeDPIMaxSCTPPendingFragments ||
		sctpPendingBytes(state.pending) > nativeDPIMaxSCTPBytes-len(chunk.data) {
		delete(r.sctpMessages, key)
		return
	}
	chunk.data = append([]byte(nil), chunk.data...)
	state.pending[chunk.tsn] = chunk
	state.last = now
}

func sctpPendingBytes(pending map[uint32]nativeSCTPDataChunk) int {
	total := 0
	for _, chunk := range pending {
		total += len(chunk.data)
	}
	return total
}

// sctpAppendFragment appends the in-order fragment and then drains any held
// fragments that became contiguous. It returns "Diameter" when the message
// completes and matches; the message state is removed on completion.
func (r *nativeDPIReader) sctpAppendFragment(key string, state *nativeSCTPMessageState, chunk nativeSCTPDataChunk, now time.Time) string {
	for {
		state.data = append(state.data, chunk.data...)
		state.nextTSN++
		state.last = now
		if chunk.flags&sctpDataFlagEnd != 0 {
			delete(r.sctpMessages, key)
			if state.ppid == sctpPPIDDiameter && isDiameterSCTPPayload(state.data) {
				return "Diameter"
			}
			return ""
		}
		next, ok := state.pending[state.nextTSN]
		if !ok {
			return ""
		}
		delete(state.pending, state.nextTSN)
		chunk = next
	}
}

// nativeSCTPIDataApplication reassembles RFC 8260 I-DATA user messages.
// Unlike DATA, I-DATA fragments are ordered by FSN within (SID, MID, U), not
// by TSN; independent streams can therefore be reassembled concurrently.
func (r *nativeDPIReader) nativeSCTPIDataApplication(associationKey string, chunk nativeSCTPDataChunk, now time.Time) string {
	if r == nil || associationKey == "" || chunk.chunkType != sctpChunkIData || len(chunk.data) == 0 {
		return ""
	}
	unordered := chunk.flags&sctpDataFlagUnorder != 0
	key := nativeSCTPIDataMessageKey(associationKey, chunk.streamID)
	state := r.sctpIDataMessages[key]
	begin := chunk.flags&sctpDataFlagBegin != 0
	end := chunk.flags&sctpDataFlagEnd != 0

	if begin {
		if end {
			delete(r.sctpIDataMessages, key)
			if chunk.ppid == sctpPPIDDiameter && len(chunk.data) <= nativeDPIMaxSCTPBytes && isDiameterSCTPPayload(chunk.data) {
				return "Diameter"
			}
			return ""
		}
		if len(chunk.data) > nativeDPIMaxSCTPBytes {
			delete(r.sctpIDataMessages, key)
			return ""
		}
		if state != nil && state.hasBegin {
			if state.beginTSN == chunk.tsn && state.ppid == chunk.ppid && state.messageID == chunk.messageID &&
				state.unordered == unordered && bytes.Equal(state.beginData, chunk.data) {
				// Exact retransmission of the beginning fragment.
				return r.drainSCTPIDataFragments(key, state, now)
			}
			// A new B chunk for this SID/MID replaces an abandoned context.
			state = nil
		}
		if state == nil || state.hasBegin || state.streamID != chunk.streamID ||
			state.messageID != chunk.messageID || state.unordered != unordered {
			state = &nativeSCTPIDataMessageState{
				streamID: chunk.streamID, messageID: chunk.messageID, unordered: unordered,
				pending: make(map[uint32]nativeSCTPDataChunk), last: now,
			}
		}
		if len(chunk.data) > nativeDPIMaxSCTPBytes-sctpPendingBytes(state.pending) {
			delete(r.sctpIDataMessages, key)
			return ""
		}
		state.hasBegin = true
		state.beginTSN = chunk.tsn
		state.beginData = append(state.beginData[:0], chunk.data...)
		state.ppid = chunk.ppid
		state.data = append(state.data[:0], chunk.data...)
		state.nextFSN = 1 // The B fragment has the implicit FSN 0.
		state.last = now
		if state.hasEnd && state.endFSN == 0 {
			delete(r.sctpIDataMessages, key)
			return ""
		}
		r.rememberSCTPIDataMessage(key, state)
		return r.drainSCTPIDataFragments(key, state, now)
	}

	// A non-B I-DATA chunk carries FSN, not PPID. FSN zero is reserved for
	// the implicit B-fragment position and cannot identify a continuation.
	if chunk.fsn == 0 || chunk.fsn > nativeDPIMaxSCTPPendingFragments || len(chunk.data) > nativeDPIMaxSCTPBytes {
		delete(r.sctpIDataMessages, key)
		return ""
	}
	if state == nil {
		state = &nativeSCTPIDataMessageState{
			streamID: chunk.streamID, messageID: chunk.messageID, unordered: unordered,
			pending: make(map[uint32]nativeSCTPDataChunk), last: now,
		}
	}
	if state.streamID != chunk.streamID || state.messageID != chunk.messageID || state.unordered != unordered {
		delete(r.sctpIDataMessages, key)
		return ""
	}
	if state.hasBegin && chunk.fsn < state.nextFSN {
		// Already-consumed FSN: tolerate a retransmission.
		return ""
	}
	if state.hasBegin && chunk.fsn-state.nextFSN > nativeDPIMaxSCTPPendingFragments {
		delete(r.sctpIDataMessages, key)
		return ""
	}
	if state.hasEnd && chunk.fsn > state.endFSN {
		delete(r.sctpIDataMessages, key)
		return ""
	}
	if end {
		if state.hasEnd && state.endFSN != chunk.fsn {
			delete(r.sctpIDataMessages, key)
			return ""
		}
		state.hasEnd = true
		state.endFSN = chunk.fsn
		for fsn := range state.pending {
			if fsn > state.endFSN {
				delete(r.sctpIDataMessages, key)
				return ""
			}
		}
	} else if state.hasEnd && chunk.fsn == state.endFSN {
		delete(r.sctpIDataMessages, key)
		return ""
	}
	if _, duplicate := state.pending[chunk.fsn]; duplicate {
		return ""
	}
	if len(state.pending) >= nativeDPIMaxSCTPPendingFragments {
		delete(r.sctpIDataMessages, key)
		return ""
	}
	held := len(state.data) + sctpPendingBytes(state.pending)
	if len(chunk.data) > nativeDPIMaxSCTPBytes-held {
		delete(r.sctpIDataMessages, key)
		return ""
	}
	chunk.data = append([]byte(nil), chunk.data...)
	state.pending[chunk.fsn] = chunk
	state.last = now
	r.rememberSCTPIDataMessage(key, state)
	if !state.hasBegin {
		return ""
	}
	return r.drainSCTPIDataFragments(key, state, now)
}

func (r *nativeDPIReader) drainSCTPIDataFragments(key string, state *nativeSCTPIDataMessageState, now time.Time) string {
	for state != nil && state.hasBegin {
		chunk, ok := state.pending[state.nextFSN]
		if !ok {
			return ""
		}
		delete(state.pending, state.nextFSN)
		state.data = append(state.data, chunk.data...)
		state.nextFSN++
		state.last = now
		if chunk.flags&sctpDataFlagEnd != 0 {
			if !state.hasEnd || state.endFSN != chunk.fsn {
				delete(r.sctpIDataMessages, key)
				return ""
			}
			delete(r.sctpIDataMessages, key)
			if state.ppid == sctpPPIDDiameter && isDiameterSCTPPayload(state.data) {
				return "Diameter"
			}
			return ""
		}
		if state.hasEnd && state.nextFSN > state.endFSN {
			delete(r.sctpIDataMessages, key)
			return ""
		}
	}
	return ""
}

func nativeSCTPIDataMessageKey(associationKey string, streamID uint16) string {
	// RFC 8260 permits message interleaving across streams, but not multiple
	// messages within one stream. Keep one bounded context per SID.
	return associationKey + "|idata|" + strconv.FormatUint(uint64(streamID), 10)
}

func nativeSCTPAssociationDirectionKey(packet networkPacket) string {
	if !packet.src.IsValid() || !packet.dst.IsValid() || packet.srcPort == 0 || packet.dstPort == 0 {
		return ""
	}
	left := net.JoinHostPort(packet.src.String(), strconv.Itoa(int(packet.srcPort)))
	right := net.JoinHostPort(packet.dst.String(), strconv.Itoa(int(packet.dstPort)))
	direction := "0"
	if right < left {
		left, right = right, left
		direction = "1"
	}
	return left + "|" + right + "|" + direction
}

func reverseNativeSCTPAssociationDirectionKey(key string) string {
	if len(key) == 0 {
		return ""
	}
	separator := strings.LastIndexByte(key, '|')
	if separator < 0 || separator != len(key)-2 {
		return ""
	}
	switch key[separator+1:] {
	case "0":
		return key[:separator+1] + "1"
	case "1":
		return key[:separator+1] + "0"
	default:
		return ""
	}
}

func nativeSCTPMessageKey(packet networkPacket) string {
	directionKey := nativeSCTPAssociationDirectionKey(packet)
	if directionKey == "" {
		return ""
	}
	return directionKey + "|" + strconv.FormatUint(uint64(packet.sctpVTag), 16)
}

func (r *nativeDPIReader) rememberSCTPMessage(key string, state *nativeSCTPMessageState) {
	if r == nil || key == "" || state == nil {
		return
	}
	if r.sctpMessages == nil {
		r.sctpMessages = make(map[string]*nativeSCTPMessageState)
	}
	if _, exists := r.sctpMessages[key]; !exists && len(r.sctpMessages)+len(r.sctpIDataMessages) >= nativeDPIMaxSCTPMessages {
		r.evictOldestSCTPMessage()
	}
	r.sctpMessages[key] = state
}

func (r *nativeDPIReader) rememberSCTPIDataMessage(key string, state *nativeSCTPIDataMessageState) {
	if r == nil || key == "" || state == nil {
		return
	}
	if r.sctpIDataMessages == nil {
		r.sctpIDataMessages = make(map[string]*nativeSCTPIDataMessageState)
	}
	if _, exists := r.sctpIDataMessages[key]; !exists && len(r.sctpMessages)+len(r.sctpIDataMessages) >= nativeDPIMaxSCTPMessages {
		r.evictOldestSCTPMessage()
	}
	r.sctpIDataMessages[key] = state
}

func (r *nativeDPIReader) evictOldestSCTPMessage() {
	if r == nil {
		return
	}
	var oldest time.Time
	victim := ""
	victimIData := false
	for key, state := range r.sctpMessages {
		if state == nil || victim == "" || state.last.Before(oldest) {
			victim, victimIData = key, false
			if state != nil {
				oldest = state.last
			} else {
				oldest = time.Time{}
			}
		}
	}
	for key, state := range r.sctpIDataMessages {
		if state == nil || victim == "" || state.last.Before(oldest) {
			victim, victimIData = key, true
			if state != nil {
				oldest = state.last
			} else {
				oldest = time.Time{}
			}
		}
	}
	if victim == "" {
		return
	}
	if victimIData {
		delete(r.sctpIDataMessages, victim)
	} else {
		delete(r.sctpMessages, victim)
	}
}

func (r *nativeDPIReader) discardSCTPMessage(packet networkPacket) {
	if r == nil {
		return
	}
	if key := nativeSCTPMessageKey(packet); key != "" {
		delete(r.sctpMessages, key)
		prefix := key + "|idata|"
		for candidate := range r.sctpIDataMessages {
			if strings.HasPrefix(candidate, prefix) {
				delete(r.sctpIDataMessages, candidate)
			}
		}
	}
}

// isDiameterSCTPPayload validates the SCTP message boundary before applying
// the same Diameter command/header signature as the TCP dissector.
func isDiameterSCTPPayload(payload []byte) bool {
	if len(payload) < 20 || payload[0] != 1 {
		return false
	}
	messageLength := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if messageLength != len(payload) {
		return false
	}
	return isDiameterMessage(networkPacket{protocol: ipProtoTCP, payload: payload})
}
