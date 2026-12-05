package traffic

import "encoding/binary"

const (
	nativeDCERPCVersion           = 5
	nativeDCERPCMinPDUBytes       = 16
	nativeDCERPCMaxFragments      = 256
	nativeDCERPCMaxMessageBytes   = 1 << 20
	nativeDCERPCMaxActiveCalls    = 16
	nativeDCERPCFlagFirstFragment = 0x01
	nativeDCERPCFlagLastFragment  = 0x02
)

type nativeDCERPCByteOrder uint8

const (
	nativeDCERPCBigEndian nativeDCERPCByteOrder = iota
	nativeDCERPCLittleEndian
)

type nativeDCERPCPDUHeader struct {
	fragmentLength int
	authLength     int
	packetType     byte
	flags          byte
	dataRep        [4]byte
	byteOrder      nativeDCERPCByteOrder
	callID         uint32
	contextID      uint16
	hasContextID   bool
	opnum          uint16
	hasOpnum       bool
}

type nativeDCERPCFragmentState struct {
	packetType    byte
	dataRep       [4]byte
	byteOrder     nativeDCERPCByteOrder
	contextID     uint16
	hasContextID  bool
	opnum         uint16
	hasOpnum      bool
	fragments     uint16
	totalBytes    int
	assembledBody []byte
}

func nativeDCERPCOrder(dataRep [4]byte, fragmentLengthBytes []byte) nativeDCERPCByteOrder {
	if dataRep[0]&0x10 != 0 {
		return nativeDCERPCLittleEndian
	}
	// An all-zero data representation is reserved/legacy input. Preserve the
	// older Go385 fixture when only the little-endian interpretation yields a
	// plausible bounded PDU length; otherwise use the protocol's big-endian
	// default. This avoids misreading a real big-endian PDU as little-endian.
	if dataRep == [4]byte{} && len(fragmentLengthBytes) >= 2 {
		little := int(binary.LittleEndian.Uint16(fragmentLengthBytes[:2]))
		big := int(binary.BigEndian.Uint16(fragmentLengthBytes[:2]))
		littleOK := little >= 64 && little <= nativeDPIMaxTCPBytes
		bigOK := big >= 64 && big <= nativeDPIMaxTCPBytes
		if littleOK && !bigOK {
			return nativeDCERPCLittleEndian
		}
	}
	return nativeDCERPCBigEndian
}

func nativeDCERPCUint16(order nativeDCERPCByteOrder, raw []byte) uint16 {
	if order == nativeDCERPCLittleEndian {
		return binary.LittleEndian.Uint16(raw)
	}
	return binary.BigEndian.Uint16(raw)
}

func nativeDCERPCUint32(order nativeDCERPCByteOrder, raw []byte) uint32 {
	if order == nativeDCERPCLittleEndian {
		return binary.LittleEndian.Uint32(raw)
	}
	return binary.BigEndian.Uint32(raw)
}

// nativeDCERPCFragmentLength reads the common-header length once all of the
// data-representation and length bytes have arrived. It accepts both RPC byte
// orders and retains the older compact Go385 fixture representation.
func nativeDCERPCFragmentLength(payload []byte) (int, bool) {
	if len(payload) < 10 || payload[0] != nativeDCERPCVersion || payload[1] != 0 {
		return 0, false
	}
	if payload[2] >= 16 {
		return 0, false
	}
	var dataRep [4]byte
	copy(dataRep[:], payload[4:8])
	order := nativeDCERPCOrder(dataRep, payload[8:10])
	length := int(nativeDCERPCUint16(order, payload[8:10]))
	if length < 64 || length > nativeDPIMaxTCPBytes {
		return 0, false
	}
	return length, true
}

// parseNativeDCERPCPDUHeader distinguishes an incomplete TCP prefix from an
// invalid PDU. The caller must retain incomplete bytes and discard malformed
// stream state instead of resynchronizing on an arbitrary byte.
func parseNativeDCERPCPDUHeader(payload []byte) (header nativeDCERPCPDUHeader, incomplete, valid bool) {
	if len(payload) < 10 {
		return header, true, true
	}
	if payload[0] != nativeDCERPCVersion || payload[1] != 0 || payload[2] >= 16 {
		return header, false, false
	}
	copy(header.dataRep[:], payload[4:8])
	header.packetType = payload[2]
	header.flags = payload[3]
	header.byteOrder = nativeDCERPCOrder(header.dataRep, payload[8:10])
	header.fragmentLength = int(nativeDCERPCUint16(header.byteOrder, payload[8:10]))
	if header.fragmentLength < 64 || header.fragmentLength > nativeDPIMaxTCPBytes {
		return header, false, false
	}
	if len(payload) < nativeDCERPCMinPDUBytes {
		return header, true, true
	}
	header.authLength = int(nativeDCERPCUint16(header.byteOrder, payload[10:12]))
	header.callID = nativeDCERPCUint32(header.byteOrder, payload[12:16])
	// auth_length counts only the authentication value. The common auth
	// verifier adds its fixed eight-byte security trailer as well.
	if header.authLength+8 > header.fragmentLength-nativeDCERPCMinPDUBytes {
		return header, false, false
	}
	// REQUEST, RESPONSE and FAULT all carry a context identifier at offset 20.
	// Requests additionally carry an opnum at offset 22. These values must not
	// change while a call is split over multiple RPC fragments.
	if header.packetType == 0 || header.packetType == 2 || header.packetType == 3 {
		if header.fragmentLength < 24 {
			return header, false, false
		}
		if len(payload) >= 22 {
			header.contextID = nativeDCERPCUint16(header.byteOrder, payload[20:22])
			header.hasContextID = true
		}
		if header.packetType == 0 && len(payload) >= 24 {
			header.opnum = nativeDCERPCUint16(header.byteOrder, payload[22:24])
			header.hasOpnum = true
		}
	}
	if len(payload) < header.fragmentLength {
		return header, true, true
	}
	return header, false, true
}

// nativeDCERPCStubFragment extracts the request/response/fault stub bytes
// from one complete PDU. Authentication padding and the authentication
// verifier are excluded before the fragment is appended to the logical call.
func nativeDCERPCStubFragment(pdu []byte, header nativeDCERPCPDUHeader) ([]byte, bool) {
	bodyStart := nativeDCERPCMinPDUBytes
	switch header.packetType {
	case 0: // REQUEST: alloc_hint, context_id and opnum
		bodyStart += 8
		if header.flags&0x80 != 0 { // PFC_OBJECT_UUID
			bodyStart += 16
		}
	case 2: // RESPONSE: alloc_hint, context_id, cancel_count and reserved
		bodyStart += 8
	case 3: // FAULT: response header plus status and reserved fields
		bodyStart += 16
	default:
		return nil, false
	}
	if len(pdu) < header.fragmentLength || bodyStart > header.fragmentLength {
		return nil, false
	}
	bodyEnd := header.fragmentLength
	if header.authLength > 0 {
		authTrailerStart := header.fragmentLength - (header.authLength + 8)
		if authTrailerStart < bodyStart || authTrailerStart+8 > len(pdu) {
			return nil, false
		}
		authPaddingLength := int(pdu[authTrailerStart+2])
		if authPaddingLength > authTrailerStart-bodyStart {
			return nil, false
		}
		bodyEnd = authTrailerStart - authPaddingLength
	}
	return append([]byte(nil), pdu[bodyStart:bodyEnd]...), true
}

// consumeDCERPCMessages processes complete v5 PDUs from an already
// directionally reassembled TCP stream. It validates PDU boundaries, keeps
// bounded RPC-call state across FIRST/MIDDLE/LAST fragments, and handles
// multiple complete PDUs concatenated in the same TCP byte stream. A message
// is committed only on a valid single-fragment PDU or its matching LAST fragment.
func (stream *nativeDPITCPStream) consumeDCERPCMessages() (matched, malformed bool) {
	if stream == nil {
		return false, false
	}
	matchedAny := false
	for len(stream.data) > 0 {
		header, incomplete, valid := parseNativeDCERPCPDUHeader(stream.data)
		if !valid {
			stream.dcerpcFragments = nil
			stream.dcerpcActive = false
			return matchedAny, true
		}
		if incomplete {
			return matchedAny, false
		}
		pdu := stream.data[:header.fragmentLength]
		first := header.flags&nativeDCERPCFlagFirstFragment != 0
		last := header.flags&nativeDCERPCFlagLastFragment != 0
		if stream.dcerpcFragments == nil {
			stream.dcerpcFragments = make(map[uint32]*nativeDCERPCFragmentState)
		}
		state := stream.dcerpcFragments[header.callID]
		if !first && !last && state == nil && header.packetType != 0 && header.packetType != 2 && header.packetType != 3 {
			// Control PDUs such as BIND/BIND_ACK are standalone and may not
			// carry the request/response FIRST/LAST flag pair in older captures.
			stream.data = stream.data[header.fragmentLength:]
			matchedAny = true
			continue
		}
		if first {
			// A call ID cannot start a second message while an earlier
			// fragmented message with that ID is still outstanding.
			if state != nil {
				stream.dcerpcFragments = nil
				stream.dcerpcActive = false
				return matchedAny, true
			}
			if last {
				stream.data = stream.data[header.fragmentLength:]
				matchedAny = true
				continue
			}
			if header.packetType != 0 && header.packetType != 2 && header.packetType != 3 {
				stream.dcerpcFragments = nil
				stream.dcerpcActive = false
				return matchedAny, true
			}
			fragmentBody, ok := nativeDCERPCStubFragment(pdu, header)
			if !ok || len(fragmentBody) > nativeDCERPCMaxMessageBytes || len(stream.dcerpcFragments) >= nativeDCERPCMaxActiveCalls {
				stream.dcerpcFragments = nil
				stream.dcerpcActive = false
				return matchedAny, true
			}
			stream.dcerpcFragments[header.callID] = &nativeDCERPCFragmentState{
				packetType: header.packetType, dataRep: header.dataRep,
				byteOrder: header.byteOrder, contextID: header.contextID,
				hasContextID: header.hasContextID, opnum: header.opnum,
				hasOpnum: header.hasOpnum, fragments: 1,
				totalBytes: header.fragmentLength, assembledBody: fragmentBody,
			}
			stream.data = stream.data[header.fragmentLength:]
			stream.dcerpcActive = true
			continue
		}
		if state == nil || state.packetType != header.packetType || state.dataRep != header.dataRep ||
			state.byteOrder != header.byteOrder || state.fragments >= nativeDCERPCMaxFragments ||
			header.fragmentLength > nativeDCERPCMaxMessageBytes-state.totalBytes ||
			(state.hasContextID && (!header.hasContextID || state.contextID != header.contextID)) ||
			(state.hasOpnum && (!header.hasOpnum || state.opnum != header.opnum)) {
			delete(stream.dcerpcFragments, header.callID)
			stream.dcerpcFragments = nil
			stream.dcerpcActive = false
			return matchedAny, true
		}
		fragmentBody, ok := nativeDCERPCStubFragment(pdu, header)
		if !ok || len(fragmentBody) > nativeDCERPCMaxMessageBytes-len(state.assembledBody) {
			delete(stream.dcerpcFragments, header.callID)
			stream.dcerpcFragments = nil
			stream.dcerpcActive = false
			return matchedAny, true
		}
		state.fragments++
		state.totalBytes += header.fragmentLength
		state.assembledBody = append(state.assembledBody, fragmentBody...)
		stream.data = stream.data[header.fragmentLength:]
		if last {
			// The bounded logical stub is now fully reassembled. RPC operation
			// decoding is not part of this protocol-identification dissector.
			delete(stream.dcerpcFragments, header.callID)
			matchedAny = true
		}
		stream.dcerpcActive = len(stream.dcerpcFragments) != 0
	}
	stream.dcerpcActive = len(stream.dcerpcFragments) != 0
	return matchedAny, false
}
