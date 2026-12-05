package traffic

import (
	"encoding/binary"
)

// isZ3950Packet implements the bounded Z39.50 PDU/sequence shape used by
// nDPI: a valid PDU tag, at least six decodable sequences, and no sequence
// length that crosses the visible packet boundary.
func isZ3950Packet(payload []byte) bool {
	if len(payload) < 6 {
		return false
	}
	pduType := payload[0] & 0x1f
	if pduType < 20 || pduType > 36 && (pduType < 43 || pduType > 48) {
		return false
	}
	offset := 2
	sequences := 0
	for sequences < 6 {
		if offset+2 >= len(payload) {
			return false
		}
		tagByte := payload[offset]
		if tagByte&0x1f == 0x1f {
			return sequences >= 1
		}
		seqType := tagByte & 0x1f
		if seqType > 51 &&
			(seqType < 100 || seqType > 105) &&
			(seqType < 110 || seqType > 112) &&
			(seqType < 120 || seqType > 121) &&
			(seqType < 201 || seqType > 221) {
			return false
		}
		seqLength := int(payload[offset+1])
		if seqLength >= len(payload)-offset+1 {
			return false
		}
		offset += seqLength + 2
		sequences++
		if offset == len(payload) {
			return sequences >= 6
		}
	}
	return sequences >= 6
}

// isFastCGIMessage validates a complete FastCGI record: version, known record
// type, content length and padding. It does not infer a protocol from a port
// alone.
func isFastCGIMessage(payload []byte) bool {
	_, _, ok := fastCGIRecord(payload)
	return ok
}

func fastCGIRecord(payload []byte) (recordType byte, content []byte, ok bool) {
	if len(payload) < 8 || payload[0] != 1 {
		return 0, nil, false
	}
	recordType = payload[1]
	if recordType < 1 || recordType > 11 {
		return 0, nil, false
	}
	contentLength := int(binary.BigEndian.Uint16(payload[4:6]))
	paddingLength := int(payload[6])
	if len(payload) != 8+contentLength+paddingLength {
		return 0, nil, false
	}
	return recordType, payload[8 : 8+contentLength], true
}
