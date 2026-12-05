package traffic

import (
	"encoding/binary"
)

// LDAP uses BER-framed LDAPMessage values over TCP and CLDAP/LDAP datagrams
// over UDP. The recognizer deliberately validates only the outer protocol
// envelope and operation TLVs; it does not attempt to decode directory
// filters, schemas, credentials, or attribute values.
func isLDAPMessage(message []byte) bool {
	if len(message) < 7 || len(message) > nativeDPIMaxTCPBytes {
		return false
	}
	outerTag, body, next, ok := readBERElement(message, 0)
	if !ok || outerTag != 0x30 || next != len(message) {
		return false
	}

	idTag, messageID, offset, ok := readBERElement(body, 0)
	if !ok || idTag != 0x02 || len(messageID) == 0 || len(messageID) > 4 {
		return false
	}
	// LDAP message IDs are non-negative INTEGERs. Reject negative and
	// non-minimal BER encodings rather than treating arbitrary BER as LDAP.
	if messageID[0]&0x80 != 0 || (len(messageID) > 1 && messageID[0] == 0 && messageID[1]&0x80 == 0) {
		return false
	}

	opTag, operation, afterOperation, ok := readBERElement(body, offset)
	if !ok || !validLDAPOperationTag(opTag, len(operation)) {
		return false
	}
	if opTag == 0x42 || opTag == 0x4a || opTag == 0x50 {
		// UnbindRequest, DelRequest and AbandonRequest are primitive
		// application values rather than constructed BER sequences.
		if opTag == 0x42 && len(operation) != 0 {
			return false
		}
		if opTag == 0x4a && len(operation) == 0 {
			return false
		}
		if opTag == 0x50 && (len(operation) == 0 || len(operation) > 4 || operation[0]&0x80 != 0) {
			return false
		}
	} else if !validLDAPOperationFields(operation) {
		return false
	}

	if afterOperation == len(body) {
		return true
	}
	controlsTag, controls, afterControls, ok := readBERElement(body, afterOperation)
	if !ok || controlsTag != 0xa0 || afterControls != len(body) {
		return false
	}
	return validLDAPControls(controls)
}

func validLDAPOperationTag(tag byte, length int) bool {
	if length == 0 && tag != 0x42 {
		return false
	}
	switch tag {
	case 0x60, // BindRequest
		0x61,             // BindResponse
		0x42,             // UnbindRequest
		0x63, 0x64, 0x65, // SearchRequest / Entry / Done
		0x66, 0x67, // ModifyRequest / Response
		0x68, 0x69, // AddRequest / Response
		0x4a, 0x6b, // DelRequest / Response
		0x6c, 0x6d, // ModifyDNRequest / Response
		0x6e, 0x6f, // CompareRequest / Response
		0x50,             // AbandonRequest
		0x73,             // SearchResultReference
		0x77, 0x78, 0x79: // ExtendedRequest / Response / IntermediateResponse
		return true
	default:
		return false
	}
}

// Constructed LDAP operations contain a sequence of BER elements. Validating
// every top-level child catches truncation and malformed length encodings
// without imposing operation-specific schema assumptions.
func validLDAPOperationFields(operation []byte) bool {
	if len(operation) == 0 {
		return false
	}
	for offset := 0; offset < len(operation); {
		_, _, next, ok := readBERElement(operation, offset)
		if !ok || next <= offset {
			return false
		}
		offset = next
	}
	return true
}

func validLDAPControls(controls []byte) bool {
	if len(controls) == 0 {
		return false
	}
	for offset := 0; offset < len(controls); {
		tag, control, next, ok := readBERElement(controls, offset)
		if !ok || tag != 0x30 || next <= offset {
			return false
		}
		fieldTag, oid, fieldOffset, ok := readBERElement(control, 0)
		if !ok || fieldTag != 0x04 || !validLDAPOID(oid) {
			return false // controlType LDAPOID is encoded as a dotted-decimal OCTET STRING
		}
		if fieldOffset < len(control) {
			nextTag, value, after, ok := readBERElement(control, fieldOffset)
			if !ok {
				return false
			}
			switch nextTag {
			case 0x01: // criticality BOOLEAN
				if len(value) != 1 {
					return false
				}
				if after < len(control) {
					valueTag, _, final, valid := readBERElement(control, after)
					if !valid || valueTag != 0x04 || final != len(control) {
						return false
					}
				}
			case 0x04: // controlValue OCTET STRING (criticality omitted)
				if after != len(control) {
					return false
				}
			default:
				return false
			}
		}
		offset = next
	}
	return true
}

func validLDAPOID(value []byte) bool {
	if len(value) < 3 || len(value) > 1024 {
		return false
	}
	const maxArc = uint64(^uint32(0))
	arcs := make([]uint64, 0, 8)
	var current uint64
	arcStart := 0
	for index := 0; index <= len(value); index++ {
		if index < len(value) && value[index] != '.' {
			char := value[index]
			if char < '0' || char > '9' {
				return false
			}
			digit := uint64(char - '0')
			if current > (maxArc-digit)/10 {
				return false
			}
			current = current*10 + digit
			continue
		}
		arcLength := index - arcStart
		if arcLength == 0 || (arcLength > 1 && value[arcStart] == '0') {
			return false
		}
		arcs = append(arcs, current)
		current = 0
		arcStart = index + 1
	}
	if len(arcs) < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
		return false
	}
	return true
}

// isRADIUSMessage validates an RFC 2865 packet and its attribute chain. The
// declared packet length must be present in the datagram; bytes after that
// length are treated as padding, as required by RFC 2865 section 3.
func isRADIUSMessage(message []byte) bool {
	if len(message) < 20 || !validRADIUSCode(message[0]) {
		return false
	}
	packetLength := int(binary.BigEndian.Uint16(message[2:4]))
	if packetLength < 20 || packetLength > 4096 || packetLength > len(message) {
		return false
	}
	for offset := 20; offset < packetLength; {
		if packetLength-offset < 2 {
			return false
		}
		attributeLength := int(message[offset+1])
		if message[offset] == 0 || attributeLength < 2 || attributeLength > packetLength-offset {
			return false
		}
		offset += attributeLength
	}
	return true
}

func validRADIUSCode(code byte) bool {
	switch code {
	case 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
		40, 41, 42, 43, 44, 45, 52:
		return true
	default:
		return false
	}
}
