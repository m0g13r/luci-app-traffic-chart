package traffic

import "encoding/binary"

// Native TLS application identification is deliberately a separate layer
// from passive fingerprinting: fingerprints describe the TLS client, while
// Netify's nDPI adapter maps the detected TLS protocol to a service protocol
// (HTTPS, DoT, SMTPS, ...). All service labels require a valid ClientHello.
var nativeTLSCandidatePorts = []uint16{
	53, 143, 443, 465, 563, 585, 587, 853, 989, 990, 993, 995,
	1883, 2053, 2083, 2087, 2096, 4443, 5061, 6514, 6697,
	7443, 8443, 8883, 9443,
}

// netifyTLSCandidatePortList is kept in stable order for the BPF builder.
var netifyTLSCandidatePortList = []uint16{
	53, 443, 465, 563, 585, 587, 853, 989, 990, 993, 995,
	1883, 5061, 6514, 6697, 8883,
}

func isNativeTLSCandidatePort(port uint16) bool {
	if _, ok := netifyTLSServicePorts[port]; ok {
		return true
	}
	for _, candidate := range nativeTLSCandidatePorts {
		if candidate == port {
			return true
		}
	}
	return false
}

func looksLikeTLSRecordPrefix(payload []byte) bool {
	// Permit the first byte of a segmented TLS record so the bounded TCP
	// reassembler can complete the discriminator on the next segment.
	return len(payload) == 1 && payload[0] == 22 || len(payload) >= 2 && payload[0] == 22 && payload[1] == 3
}

// parseTLSClientHelloStream reconstructs the first ClientHello from one or
// more TLS Handshake records. TCP segmentation and TLS record fragmentation
// are independent; both must be handled before the nDPI-compatible protocol
// mapper can classify a service. The stream and each record are bounded by
// nativeDPIMaxTCPBytes, matching the native DPI stream budget.
func parseTLSClientHelloStream(stream []byte) (tlsClientHelloFingerprint, bool) {
	if len(stream) < 9 || len(stream) > nativeDPIMaxTCPBytes {
		return tlsClientHelloFingerprint{}, false
	}
	handshake := make([]byte, 0, len(stream))
	for offset := 0; offset < len(stream); {
		if len(stream)-offset < 5 || stream[offset] != 22 || stream[offset+1] != 3 {
			return tlsClientHelloFingerprint{}, false
		}
		// TLS 1.0 through TLS 1.3 record-layer legacy versions. A ClientHello
		// record may still carry 0x0301 for compatibility, regardless of the
		// higher protocol version offered in supported_versions.
		if stream[offset+2] < 1 || stream[offset+2] > 4 {
			return tlsClientHelloFingerprint{}, false
		}
		recordLen := int(binary.BigEndian.Uint16(stream[offset+3 : offset+5]))
		if recordLen == 0 || recordLen > nativeDPIMaxTCPBytes-5 || recordLen > len(stream)-offset-5 {
			return tlsClientHelloFingerprint{}, false
		}
		handshake = append(handshake, stream[offset+5:offset+5+recordLen]...)
		if len(handshake) > nativeDPIMaxTCPBytes || len(handshake) < 4 {
			return tlsClientHelloFingerprint{}, false
		}
		if handshake[0] != 1 { // ClientHello must be the first handshake message.
			return tlsClientHelloFingerprint{}, false
		}
		handshakeLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if handshakeLen < 38 || handshakeLen > nativeDPIMaxTCPBytes-4 {
			return tlsClientHelloFingerprint{}, false
		}
		if len(handshake) >= handshakeLen+4 {
			return parseTLSClientHelloHandshake(handshake[:handshakeLen+4], 't')
		}
		offset += 5 + recordLen
	}
	return tlsClientHelloFingerprint{}, false
}

// parseTLSServerHelloStream reconstructs the first ServerHello from a TCP
// stream containing one or more TLS Handshake records. It mirrors the
// ClientHello stream parser's bounds while preserving the server-selected
// ALPN extension for Netify's post-detection protocol refinement.
func parseTLSServerHelloStream(stream []byte) (tlsServerHelloFingerprints, bool) {
	if len(stream) < 9 || len(stream) > nativeDPIMaxTCPBytes {
		return tlsServerHelloFingerprints{}, false
	}
	handshake := make([]byte, 0, len(stream))
	var recordVersion uint16
	for offset := 0; offset < len(stream); {
		if len(stream)-offset < 5 || stream[offset] != 22 || stream[offset+1] != 3 {
			return tlsServerHelloFingerprints{}, false
		}
		if stream[offset+2] < 1 || stream[offset+2] > 4 {
			return tlsServerHelloFingerprints{}, false
		}
		recordLen := int(binary.BigEndian.Uint16(stream[offset+3 : offset+5]))
		if recordLen == 0 || recordLen > nativeDPIMaxTCPBytes-5 || recordLen > len(stream)-offset-5 {
			return tlsServerHelloFingerprints{}, false
		}
		if recordVersion == 0 {
			recordVersion = binary.BigEndian.Uint16(stream[offset+1 : offset+3])
		}
		handshake = append(handshake, stream[offset+5:offset+5+recordLen]...)
		if len(handshake) > nativeDPIMaxTCPBytes || len(handshake) < 4 || handshake[0] != 2 {
			return tlsServerHelloFingerprints{}, false
		}
		handshakeLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if handshakeLen < 38 || handshakeLen > nativeDPIMaxTCPBytes-4 {
			return tlsServerHelloFingerprints{}, false
		}
		if len(handshake) >= handshakeLen+4 {
			message := handshake[:handshakeLen+4]
			if len(message)-4 > 0xffff {
				return tlsServerHelloFingerprints{}, false
			}
			record := make([]byte, 5+len(message))
			record[0] = 22
			record[1] = byte(recordVersion >> 8)
			record[2] = byte(recordVersion)
			binary.BigEndian.PutUint16(record[3:5], uint16(len(message)))
			copy(record[5:], message)
			return parseTLSServerHelloFingerprints(record, 't')
		}
		offset += 5 + recordLen
	}
	return tlsServerHelloFingerprints{}, false
}
