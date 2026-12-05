package traffic

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// tlsClientHelloFingerprint contains passive, client-side TLS metadata. JA3 and
// JA4 identify a ClientHello implementation/profile; they do not by themselves
// prove which user-facing application generated the traffic.
type tlsClientHelloFingerprint struct {
	Host              string
	JA3               string
	JA3Raw            string
	JA4               string
	JA3S              string
	JA4S              string
	ALPN              string
	LegacyVersion     uint16
	HasSNI            bool
	HasESNI           bool
	HasALPN           bool // An ALPN extension was present, even if its protocol list was empty.
	HasHTTPALPN       bool // nDPI tests the comma-tokenized advertised ALPN string for a leading lowercase 'h'.
	Transport         byte // 't' for TLS over TCP, 'q' for QUIC Initial.
	NegotiatedVersion uint16
	Cipher            uint16
	ServerHelloSeen   bool
	ECHVersion        uint16
}

type tlsFingerprintMapEntry struct {
	Key         sniKey
	Fingerprint tlsClientHelloFingerprint
	Expiry      time.Time
	ExpiryUnix  float64
	LearnedAt   int64
}

func isTLSGREASE(value uint16) bool {
	return value&0x0f0f == 0x0a0a
}

// tlsServerHelloFingerprints contains passive fingerprints from a visible
// ServerHello. JA3S retains the Salesforce field vector; JA4S uses the FoxIO
// server-response format (transport/version/extension-count/ALPN, cipher,
// ordered-extension hash). JA4S keeps GREASE extension IDs, as the FoxIO
// reference implementation specifies.
type tlsServerHelloFingerprints struct {
	JA3S              string
	JA3SRaw           string
	JA4S              string
	SelectedALPN      string
	Version           uint16
	Cipher            uint16
	KeyShareGroup     uint16
	HasKeyShare       bool
	HelloRetryRequest bool
}

// RFC 8446 section 4.1.3 assigns this fixed Random value to HelloRetryRequest.
var tlsHelloRetryRequestRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// parseTLSServerHelloRecord keeps the historical JA3S-only API used by tests
// and older call sites. New capture code uses parseTLSServerHelloFingerprints.
func parseTLSServerHelloRecord(data []byte) (ja3s, raw string, ok bool) {
	fingerprints, ok := parseTLSServerHelloFingerprints(data, 't')
	if !ok {
		return "", "", false
	}
	return fingerprints.JA3S, fingerprints.JA3SRaw, true
}

// parseTLSServerHelloHandshake parses a QUIC CRYPTO ServerHello message. QUIC
// carries TLS handshake messages directly (without TLS record framing), so
// this helper validates the four-byte Handshake header and adds a synthetic
// TLS record only for reuse of the bounded ServerHello body parser.
func parseTLSServerHelloHandshake(handshake []byte, transport byte) (tlsServerHelloFingerprints, bool) {
	if transport != 'q' || len(handshake) < 4 || handshake[0] != 2 || len(handshake) > 0xffff {
		return tlsServerHelloFingerprints{}, false
	}
	handshakeLength := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if handshakeLength != len(handshake)-4 {
		return tlsServerHelloFingerprints{}, false
	}
	record := make([]byte, 5+len(handshake))
	record[0], record[1], record[2] = 22, 3, 3
	binary.BigEndian.PutUint16(record[3:5], uint16(len(handshake)))
	copy(record[5:], handshake)
	return parseTLSServerHelloFingerprints(record, transport)
}

// parseTLSServerHelloFingerprints parses a complete visible TLS ServerHello
// record. It computes JA3S from legacy_version, selected cipher and non-GREASE
// extensions, and JA4S from the negotiated version, selected ALPN, cipher and
// all extension IDs in their original wire order. TLS 1.3 ServerHello remains
// visible; later handshake messages (including EncryptedExtensions) do not.
func parseTLSServerHelloFingerprints(data []byte, transport byte) (tlsServerHelloFingerprints, bool) {
	if len(data) < 9 || data[0] != 22 || data[1] != 3 || data[5] != 2 || transport != 't' && transport != 'q' {
		return tlsServerHelloFingerprints{}, false
	}
	recordLen := int(data[3])<<8 | int(data[4])
	if recordLen < 4 || recordLen+5 > len(data) {
		return tlsServerHelloFingerprints{}, false
	}
	hsLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	if hsLen < 38 || hsLen+4 > recordLen || 9+hsLen > len(data) {
		return tlsServerHelloFingerprints{}, false
	}
	body := data[9 : 9+hsLen]
	if len(body) < 2+32+1 {
		return tlsServerHelloFingerprints{}, false
	}
	legacyVersion := binary.BigEndian.Uint16(body[:2])
	p := 2 + 32
	sessionIDLen := int(body[p])
	p++
	if sessionIDLen > 32 || p+sessionIDLen+3 > len(body) {
		return tlsServerHelloFingerprints{}, false
	}
	p += sessionIDLen
	cipher := binary.BigEndian.Uint16(body[p : p+2])
	p += 2
	// The compression method is one octet and is present even in TLS 1.3,
	// where the only valid value is zero.
	p++
	if p > len(body) {
		return tlsServerHelloFingerprints{}, false
	}

	var ja3Extensions []uint16
	var ja4sExtensions []uint16
	var negotiatedVersion uint16
	var selectedALPN []byte
	var keyShareGroup uint16
	var hasKeyShare bool
	helloRetryRequest := bytes.Equal(body[2:2+len(tlsHelloRetryRequestRandom)], tlsHelloRetryRequestRandom[:])
	if p < len(body) {
		if p+2 > len(body) {
			return tlsServerHelloFingerprints{}, false
		}
		extLen := int(binary.BigEndian.Uint16(body[p : p+2]))
		p += 2
		if p+extLen != len(body) {
			return tlsServerHelloFingerprints{}, false
		}
		end := p + extLen
		for p < end {
			if p+4 > end {
				return tlsServerHelloFingerprints{}, false
			}
			typ := binary.BigEndian.Uint16(body[p : p+2])
			length := int(binary.BigEndian.Uint16(body[p+2 : p+4]))
			p += 4
			if p+length > end {
				return tlsServerHelloFingerprints{}, false
			}
			value := body[p : p+length]
			// JA4S deliberately retains GREASE in its count and ordered
			// extension hash; JA3S continues to omit GREASE.
			ja4sExtensions = append(ja4sExtensions, typ)
			if !isTLSGREASE(typ) {
				ja3Extensions = append(ja3Extensions, typ)
			}
			switch typ {
			case 16: // ALPN: ServerHello returns a ProtocolNameList with one selection.
				if len(value) < 4 || int(binary.BigEndian.Uint16(value[:2])) != len(value)-2 {
					return tlsServerHelloFingerprints{}, false
				}
				nameLen := int(value[2])
				if nameLen == 0 || nameLen+3 != len(value) {
					return tlsServerHelloFingerprints{}, false
				}
				selectedALPN = append([]byte(nil), value[3:]...)
			case 43: // supported_versions: ServerHello carries one selected version.
				if len(value) != 2 {
					return tlsServerHelloFingerprints{}, false
				}
				negotiatedVersion = binary.BigEndian.Uint16(value)
			case 51: // key_share: HRR carries only selected_group; ServerHello carries KeyShareEntry.
				if helloRetryRequest {
					// The two-byte HRR selected_group is not a negotiated key share.
					if len(value) == 2 {
						keyShareGroup = binary.BigEndian.Uint16(value)
					}
				} else if len(value) >= 5 {
					shareLen := int(binary.BigEndian.Uint16(value[2:4]))
					if shareLen > 0 && shareLen == len(value)-4 {
						keyShareGroup = binary.BigEndian.Uint16(value[:2])
						hasKeyShare = true
					}
				}
			}
			p += length
		}
	}

	ja3Raw := strconv.Itoa(int(legacyVersion)) + "," + strconv.Itoa(int(cipher)) + "," + joinDecimal16(ja3Extensions)
	ja3Sum := md5.Sum([]byte(ja3Raw))

	version := legacyVersion
	if negotiatedVersion != 0 {
		version = negotiatedVersion
	}
	versionText := ja4Version(version)
	alpnToken := ja4ServerALPNToken(selectedALPN)
	extensionHash := hashJA4ServerExtensions(ja4sExtensions)
	ja4s := fmt.Sprintf("%c%s%02d%s_%04x_%s", transport, versionText, cappedCount(len(ja4sExtensions)), alpnToken, cipher, extensionHash)

	return tlsServerHelloFingerprints{
		JA3S:              hex.EncodeToString(ja3Sum[:]),
		JA3SRaw:           ja3Raw,
		JA4S:              ja4s,
		SelectedALPN:      string(selectedALPN),
		Version:           version,
		Cipher:            cipher,
		KeyShareGroup:     keyShareGroup,
		HasKeyShare:       hasKeyShare,
		HelloRetryRequest: helloRetryRequest,
	}, true
}

func ja4ServerALPNToken(raw []byte) string {
	if len(raw) == 0 {
		return "00"
	}
	first, last := raw[0], raw[len(raw)-1]
	if first >= 0x80 {
		first = '9'
	}
	if last >= 0x80 {
		last = '9'
	}
	return string([]byte{first, last})
}

func hashJA4ServerExtensions(extensions []uint16) string {
	if len(extensions) == 0 {
		return "000000000000"
	}
	parts := make([]string, len(extensions))
	for i, extension := range extensions {
		parts[i] = fmt.Sprintf("%04x", extension)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:])[:12]
}

func parseTLSClientHelloRecord(data []byte, transport byte) (tlsClientHelloFingerprint, bool) {
	if len(data) < 9 || data[0] != 22 || data[1] != 3 {
		return tlsClientHelloFingerprint{}, false
	}
	recordLen := int(data[3])<<8 | int(data[4])
	if recordLen < 4 || recordLen+5 > len(data) || data[5] != 1 {
		return tlsClientHelloFingerprint{}, false
	}
	hsLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	if hsLen < 38 || hsLen+4 > recordLen || 9+hsLen > len(data) {
		return tlsClientHelloFingerprint{}, false
	}
	return parseTLSClientHelloHandshake(data[5:9+hsLen], transport)
}

// parseTLSClientHelloHandshake parses a complete TLS Handshake ClientHello
// message (including its 4-byte handshake header). QUIC carries this message
// directly in CRYPTO frames, while TCP carries it inside a TLS record.
func parseTLSClientHelloHandshake(handshake []byte, transport byte) (tlsClientHelloFingerprint, bool) {
	if len(handshake) < 4 || handshake[0] != 1 || transport != 't' && transport != 'q' {
		return tlsClientHelloFingerprint{}, false
	}
	hsLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if hsLen < 38 || hsLen != len(handshake)-4 {
		return tlsClientHelloFingerprint{}, false
	}
	body := handshake[4:]
	if len(body) < 2+32+1 {
		return tlsClientHelloFingerprint{}, false
	}
	legacyVersion := uint16(body[0])<<8 | uint16(body[1])
	p := 2 + 32
	sessionIDLen := int(body[p])
	p++
	if p+sessionIDLen+2 > len(body) {
		return tlsClientHelloFingerprint{}, false
	}
	p += sessionIDLen
	cipherLen := int(body[p])<<8 | int(body[p+1])
	p += 2
	if cipherLen == 0 || cipherLen&1 != 0 || p+cipherLen+1 > len(body) {
		return tlsClientHelloFingerprint{}, false
	}
	ciphers := make([]uint16, 0, cipherLen/2)
	for end := p + cipherLen; p < end; p += 2 {
		value := uint16(body[p])<<8 | uint16(body[p+1])
		if !isTLSGREASE(value) {
			ciphers = append(ciphers, value)
		}
	}
	compressionLen := int(body[p])
	p++
	if compressionLen == 0 || p+compressionLen > len(body) {
		return tlsClientHelloFingerprint{}, false
	}
	p += compressionLen
	if p == len(body) {
		// TLS ClientHello may omit the extensions vector. JA3/JA4 still have
		// a well-defined empty-extension representation.
		fp := buildTLSClientHelloFingerprint(legacyVersion, ciphers, nil, nil, nil, nil, nil, nil, transport)
		fp.LegacyVersion = legacyVersion
		return fp, true
	}
	if p+2 > len(body) {
		return tlsClientHelloFingerprint{}, false
	}
	extLen := int(body[p])<<8 | int(body[p+1])
	p += 2
	if p+extLen != len(body) {
		return tlsClientHelloFingerprint{}, false
	}
	endExt := p + extLen
	extensions := make([]uint16, 0, 16)
	var groups, pointFormats, signatureAlgorithms []uint16
	var supportedVersions []uint16
	var firstALPN []byte
	hasHTTPALPN := false
	host := ""
	hasSNI := false
	hasESNI := false
	hasALPNExtension := false
	var echVersion uint16
	seenALPN := false
	for p < endExt {
		if p+4 > endExt {
			return tlsClientHelloFingerprint{}, false
		}
		typ := uint16(body[p])<<8 | uint16(body[p+1])
		length := int(body[p+2])<<8 | int(body[p+3])
		p += 4
		if p+length > endExt {
			return tlsClientHelloFingerprint{}, false
		}
		value := body[p : p+length]
		p += length
		if !isTLSGREASE(typ) {
			extensions = append(extensions, typ)
		}
		switch typ {
		case 0: // server_name
			host = parseTLSHostNameExtension(value)
			hasSNI = host != ""
		case 65486: // draft-ietf-tls-esni-06 encrypted_server_name (nDPI 4.6)
			hasESNI = validTLSLegacyESNIExtension(value)
		case 0xfe0d: // encrypted_client_hello (ECH)
			if validTLSECHExtension(value) {
				echVersion = typ
			}
		case 10: // supported_groups / elliptic_curves
			if len(value) < 2 {
				return tlsClientHelloFingerprint{}, false
			}
			listLen := int(value[0])<<8 | int(value[1])
			if listLen&1 != 0 || listLen+2 != len(value) {
				return tlsClientHelloFingerprint{}, false
			}
			for i := 2; i < len(value); i += 2 {
				v := uint16(value[i])<<8 | uint16(value[i+1])
				if !isTLSGREASE(v) {
					groups = append(groups, v)
				}
			}
		case 11: // ec_point_formats
			if len(value) < 1 || int(value[0])+1 != len(value) {
				return tlsClientHelloFingerprint{}, false
			}
			for _, v := range value[1:] {
				pointFormats = append(pointFormats, uint16(v))
			}
		case 13: // signature_algorithms
			if len(value) < 2 {
				return tlsClientHelloFingerprint{}, false
			}
			listLen := int(value[0])<<8 | int(value[1])
			if listLen&1 != 0 || listLen+2 != len(value) {
				return tlsClientHelloFingerprint{}, false
			}
			for i := 2; i < len(value); i += 2 {
				v := uint16(value[i])<<8 | uint16(value[i+1])
				if !isTLSGREASE(v) {
					signatureAlgorithms = append(signatureAlgorithms, v)
				}
			}
		case 16: // ALPN
			if !hasALPNExtension {
				hasALPNExtension = true
			}
			if len(value) < 2 {
				return tlsClientHelloFingerprint{}, false
			}
			listLen := int(value[0])<<8 | int(value[1])
			if listLen+2 != len(value) {
				return tlsClientHelloFingerprint{}, false
			}
			q := 2
			var joinedALPN strings.Builder
			alpnJoinLen := 0
			acceptingALPN := true
			for q < len(value) {
				n := int(value[q])
				q++
				if n == 0 || q+n > len(value) {
					return tlsClientHelloFingerprint{}, false
				}
				if firstALPN == nil {
					firstALPN = append([]byte(nil), value[q:q+n]...)
				}
				// nDPI uses a bounded comma-joined ALPN buffer when checking
				// whether the advertised protocols begin with an HTTP token.
				if acceptingALPN {
					if alpnJoinLen+n+1 < 255 {
						if alpnJoinLen > 0 {
							alpnJoinLen++ // comma separator
							joinedALPN.WriteByte(',')
						}
						alpnJoinLen += n
						joinedALPN.Write(value[q : q+n])
					} else {
						acceptingALPN = false
					}
				}
				q += n
			}
			// nDPI evaluates only the first ALPN extension of a ClientHello.
			if !seenALPN {
				seenALPN = true
				// A comma inside an ALPN token also acts as a delimiter in
				// the comma-joined string used by the HTTP protocol heuristic.
				for _, token := range strings.Split(joinedALPN.String(), ",") {
					if len(token) > 0 && token[0] == 'h' {
						hasHTTPALPN = true
						break
					}
				}
			}
		case 43: // supported_versions
			if len(value) < 3 || int(value[0])+1 != len(value) || value[0]&1 != 0 {
				return tlsClientHelloFingerprint{}, false
			}
			for i := 1; i < len(value); i += 2 {
				v := uint16(value[i])<<8 | uint16(value[i+1])
				if !isTLSGREASE(v) {
					supportedVersions = append(supportedVersions, v)
				}
			}
		}
	}
	fp := buildTLSClientHelloFingerprint(legacyVersion, ciphers, extensions, groups, pointFormats, signatureAlgorithms, supportedVersions, firstALPN, transport)
	fp.LegacyVersion = legacyVersion
	fp.HasSNI = hasSNI
	fp.HasESNI = hasESNI
	fp.HasALPN = hasALPNExtension
	fp.HasHTTPALPN = hasHTTPALPN
	fp.ECHVersion = echVersion
	if hasSNI {
		fp.Host = host
	}
	if len(firstALPN) > 0 {
		fp.ALPN = string(firstALPN)
	}
	return fp, true
}

// validTLSECHExtension validates a TLS Encrypted Client Hello (0xfe0d)
// extension payload (outer type 0 or inner type 1).
func validTLSECHExtension(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	switch value[0] {
	case 1: // inner ECHClientHello
		return len(value) == 1
	case 0: // outer ECHClientHello: type(1) + cipher_suite(4) + config_id(1) + enc_len(2) + enc + payload_len(2) + payload
		if len(value) < 10 {
			return false
		}
		p := 6
		encLen := int(value[p])<<8 | int(value[p+1])
		p += 2
		if p+encLen+2 > len(value) {
			return false
		}
		p += encLen
		payloadLen := int(value[p])<<8 | int(value[p+1])
		p += 2
		return payloadLen > 0 && p+payloadLen == len(value)
	default:
		return false
	}
}

// validTLSLegacyESNIExtension validates the legacy ESNI extension shape
// consumed by the nDPI 4.6 TLS dissector (extension type 65486). Merely seeing
// the extension ID is insufficient: nDPI only sets encrypted_sni.esni after
// parsing the cipher suite, group/key share, record digest, and encrypted SNI
// length fields successfully. ECH (0xfe0d) is intentionally not treated as
// this legacy ESNI signal by the 4.6 compatibility path.
func validTLSLegacyESNIExtension(value []byte) bool {
	if len(value) < 10 {
		return false
	}
	p := 4 // cipher suite and group
	keyShareLen := int(value[p])<<8 | int(value[p+1])
	p += 2
	if keyShareLen == 0 || p+keyShareLen+2 > len(value) {
		return false
	}
	p += keyShareLen
	digestLen := int(value[p])<<8 | int(value[p+1])
	p += 2
	if digestLen == 0 || p+digestLen+2 > len(value) {
		return false
	}
	p += digestLen
	if p+2 > len(value) {
		return false
	}
	sniLen := int(value[p])<<8 | int(value[p+1])
	p += 2
	return sniLen > 0 && p+sniLen == len(value)
}

func parseTLSHostNameExtension(value []byte) string {
	if len(value) < 2 {
		return ""
	}
	listLen := int(value[0])<<8 | int(value[1])
	if listLen+2 != len(value) {
		return ""
	}
	p := 2
	for p < len(value) {
		if p+3 > len(value) {
			return ""
		}
		nameType := value[p]
		nameLen := int(value[p+1])<<8 | int(value[p+2])
		p += 3
		if nameLen == 0 || p+nameLen > len(value) {
			return ""
		}
		if nameType == 0 {
			nameBytes := value[p : p+nameLen]
			for _, c := range nameBytes {
				if c < 33 || c > 126 {
					return ""
				}
			}
			return cleanSNIName(string(nameBytes))
		}
		p += nameLen
	}
	return ""
}

func buildTLSClientHelloFingerprint(legacyVersion uint16, ciphers, extensions, groups, pointFormats, signatureAlgorithms, supportedVersions []uint16, firstALPN []byte, transport byte) tlsClientHelloFingerprint {
	var ja3 strings.Builder
	ja3.WriteString(strconv.Itoa(int(legacyVersion)))
	ja3.WriteByte(',')
	ja3.WriteString(joinDecimal16(ciphers))
	ja3.WriteByte(',')
	ja3.WriteString(joinDecimal16(extensions))
	ja3.WriteByte(',')
	ja3.WriteString(joinDecimal16(groups))
	ja3.WriteByte(',')
	ja3.WriteString(joinDecimal16(pointFormats))
	ja3Raw := ja3.String()
	ja3Hash := md5.Sum([]byte(ja3Raw))

	version := legacyVersion
	if len(supportedVersions) > 0 {
		version = supportedVersions[0]
		for _, candidate := range supportedVersions[1:] {
			if candidate > version {
				version = candidate
			}
		}
	}
	versionText := ja4Version(version)
	transportText := transport
	if transportText != 'q' {
		transportText = 't'
	}
	sniFlag := byte('i')
	for _, extension := range extensions {
		if extension == 0 {
			sniFlag = 'd'
			break
		}
	}
	alpnToken := ja4ALPNToken(firstALPN)
	ja4A := fmt.Sprintf("%c%s%c%02d%02d%s", transportText, versionText, sniFlag, cappedCount(len(ciphers)), cappedCount(len(extensions)), alpnToken)
	cipherValues := make([]string, 0, len(ciphers))
	for _, cipher := range ciphers {
		cipherValues = append(cipherValues, fmt.Sprintf("%04x", cipher))
	}
	sort.Strings(cipherValues)
	cipherHash := hashJA4Values(cipherValues, false)
	extValues := make([]string, 0, len(extensions))
	for _, extension := range extensions {
		if extension == 0 || extension == 16 {
			continue
		}
		extValues = append(extValues, fmt.Sprintf("%04x", extension))
	}
	sort.Strings(extValues)
	sigValues := make([]string, 0, len(signatureAlgorithms))
	for _, algorithm := range signatureAlgorithms {
		sigValues = append(sigValues, fmt.Sprintf("%04x", algorithm))
	}
	extHash := hashJA4Values(extValues, len(extValues) > 0, sigValues)
	return tlsClientHelloFingerprint{
		JA3: hex.EncodeToString(ja3Hash[:]), JA3Raw: ja3Raw,
		JA4:       ja4A + "_" + cipherHash + "_" + extHash,
		Transport: transportText,
	}
}

func joinDecimal16(values []uint16) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = strconv.Itoa(int(value))
	}
	return strings.Join(parts, "-")
}

func ja4Version(version uint16) string {
	switch version {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	default:
		return "00"
	}
}

func cappedCount(value int) int {
	if value > 99 {
		return 99
	}
	if value < 0 {
		return 0
	}
	return value
}

func hashJA4Values(values []string, allowEmpty bool, suffix ...[]string) string {
	if len(values) == 0 && !allowEmpty {
		return "000000000000"
	}
	parts := []string{strings.Join(values, ",")}
	if len(suffix) > 0 && len(suffix[0]) > 0 {
		parts[0] += "_" + strings.Join(suffix[0], ",")
	}
	sum := sha256.Sum256([]byte(parts[0]))
	return hex.EncodeToString(sum[:])[:12]
}

func ja4ALPNToken(raw []byte) string {
	if len(raw) == 0 {
		return "00"
	}
	isAlphaNum := func(value byte) bool {
		return value >= '0' && value <= '9' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
	}
	if isAlphaNum(raw[0]) && isAlphaNum(raw[len(raw)-1]) {
		return string([]byte{raw[0], raw[len(raw)-1]})
	}
	encoded := hex.EncodeToString(raw)
	return encoded[:1] + encoded[len(encoded)-1:]
}

// tlsFingerprintRules maps explicitly curated JA3/JA4/JA3S/JA4S values to application
// labels. It intentionally ships empty: a TLS client/server stack fingerprint
// is not necessarily a user-facing application and must not be guessed.
type tlsFingerprintRules struct {
	path       string
	ja3        map[string]string
	ja4        map[string]string
	ja3s       map[string]string
	ja3sPair   map[string]string
	ja4s       map[string]string
	ja4sPair   map[string]string
	loaded     bool
	modTime    time.Time
	size       int64
	fileInfo   os.FileInfo
	nextCheck  time.Time
	generation uint64
}

func (r *tlsFingerprintRules) refresh(path string, now time.Time) {
	if r == nil {
		return
	}
	pathChanged := path != r.path
	if !pathChanged && now.Before(r.nextCheck) {
		return
	}
	r.path = path
	r.nextCheck = now.Add(3 * time.Second)
	if path == "" {
		if !r.loaded || len(r.ja3) != 0 || len(r.ja4) != 0 || len(r.ja3s) != 0 || len(r.ja3sPair) != 0 || len(r.ja4s) != 0 || len(r.ja4sPair) != 0 || pathChanged {
			r.ja3, r.ja4, r.ja3s, r.ja3sPair, r.ja4s, r.ja4sPair = map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}
			r.loaded, r.fileInfo = true, nil
			r.modTime, r.size = time.Time{}, 0
			r.generation++
		}
		return
	}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		// Removing or disabling the rule file is an intentional request to
		// remove those app labels. Do not retain stale classifications.
		if !r.loaded || len(r.ja3) != 0 || len(r.ja4) != 0 || len(r.ja3s) != 0 || len(r.ja3sPair) != 0 || len(r.ja4s) != 0 || len(r.ja4sPair) != 0 || pathChanged {
			r.ja3, r.ja4, r.ja3s, r.ja3sPair, r.ja4s, r.ja4sPair = map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}
			r.loaded, r.fileInfo = true, nil
			r.modTime, r.size = time.Time{}, 0
			r.generation++
		}
		return
	}
	if err != nil {
		return // retain last complete generation across a transient file failure
	}
	if !pathChanged && r.loaded && r.fileInfo != nil && os.SameFile(info, r.fileInfo) && info.Size() == r.size && info.ModTime().Equal(r.modTime) {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	ja3 := make(map[string]string)
	ja4 := make(map[string]string)
	ja3s := make(map[string]string)
	ja3sPair := make(map[string]string)
	ja4s := make(map[string]string)
	ja4sPair := make(map[string]string)
	readErr := forEachAWKLine(f, func(line string) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 3 {
			return
		}
		kind, value, app := strings.ToLower(strings.TrimSpace(fields[0])), strings.TrimSpace(fields[1]), strings.TrimSpace(fields[2])
		switch kind {
		case "ja3", "ja3s", "ja3s-pair":
			value = strings.ToLower(value)
		case "ja4":
			value = normalizeJA4FingerprintRule(value)
		case "ja4s":
			value = normalizeJA4SFingerprintRule(value)
		case "ja4s-pair":
			value = normalizeJA4SPairRule(value)
		}
		if app == "" || len(app) > 128 {
			return
		}
		for _, char := range app {
			if char < 0x20 || char == 0x7f {
				return
			}
		}
		switch kind {
		case "ja3":
			if len(value) == 32 && isLowerHex(value) {
				if _, exists := ja3[value]; exists || len(ja3)+len(ja4)+len(ja3s)+len(ja3sPair)+len(ja4s)+len(ja4sPair) < tlsFingerprintMaxRules {
					ja3[value] = app
				}
			}
		case "ja4":
			if len(value) >= 36 && len(value) <= 64 && validJA4Fingerprint(value) {
				if _, exists := ja4[value]; exists || len(ja3)+len(ja4)+len(ja3s)+len(ja3sPair)+len(ja4s)+len(ja4sPair) < tlsFingerprintMaxRules {
					ja4[value] = app
				}
			}
		case "ja3s":
			if len(value) == 32 && isLowerHex(value) {
				if _, exists := ja3s[value]; exists || len(ja3)+len(ja4)+len(ja3s)+len(ja3sPair)+len(ja4s)+len(ja4sPair) < tlsFingerprintMaxRules {
					ja3s[value] = app
				}
			}
		case "ja3s-pair":
			if validJA3SPairRule(value) {
				if _, exists := ja3sPair[value]; exists || len(ja3)+len(ja4)+len(ja3s)+len(ja3sPair)+len(ja4s)+len(ja4sPair) < tlsFingerprintMaxRules {
					ja3sPair[value] = app
				}
			}
		case "ja4s":
			if validJA4SFingerprint(value) {
				if _, exists := ja4s[value]; exists || len(ja3)+len(ja4)+len(ja3s)+len(ja3sPair)+len(ja4s)+len(ja4sPair) < tlsFingerprintMaxRules {
					ja4s[value] = app
				}
			}
		case "ja4s-pair":
			if validJA4SPairRule(value) {
				if _, exists := ja4sPair[value]; exists || len(ja3)+len(ja4)+len(ja3s)+len(ja3sPair)+len(ja4s)+len(ja4sPair) < tlsFingerprintMaxRules {
					ja4sPair[value] = app
				}
			}
		}
	})
	closeErr := f.Close()
	if readErr != nil || closeErr != nil {
		return
	}
	after, statErr := os.Stat(path)
	if statErr != nil || !os.SameFile(info, after) {
		return
	}
	r.ja3, r.ja4, r.ja3s, r.ja3sPair, r.ja4s, r.ja4sPair = ja3, ja4, ja3s, ja3sPair, ja4s, ja4sPair
	r.loaded, r.fileInfo = true, after
	r.modTime, r.size = after.ModTime(), after.Size()
	r.generation++
}

// JA4/JA4S include two literal ALPN endpoint characters in part A. Those
// characters are case-sensitive and must not be lower-cased with the hashes.
// Normalize only the protocol/version/count prefix and hexadecimal fields.
func normalizeJA4FingerprintRule(value string) string {
	parts := strings.Split(value, "_")
	if len(parts) != 3 || len(parts[0]) != 10 {
		return value
	}
	parts[0] = strings.ToLower(parts[0][:8]) + parts[0][8:]
	parts[1], parts[2] = strings.ToLower(parts[1]), strings.ToLower(parts[2])
	return strings.Join(parts, "_")
}

func normalizeJA4SFingerprintRule(value string) string {
	parts := strings.Split(value, "_")
	if len(parts) != 3 || len(parts[0]) != 7 {
		return value
	}
	parts[0] = strings.ToLower(parts[0][:5]) + parts[0][5:]
	parts[1], parts[2] = strings.ToLower(parts[1]), strings.ToLower(parts[2])
	return strings.Join(parts, "_")
}

func normalizeJA4SPairRule(value string) string {
	ja4, ja4s, ok := strings.Cut(value, ":")
	if !ok {
		return value
	}
	return normalizeJA4FingerprintRule(ja4) + ":" + normalizeJA4SFingerprintRule(ja4s)
}

func (r *tlsFingerprintRules) classify(fp tlsClientHelloFingerprint) string {
	if r == nil || !r.loaded {
		return ""
	}
	if fp.JA4 != "" && fp.JA4S != "" {
		if app := r.ja4sPair[fp.JA4+":"+fp.JA4S]; app != "" {
			return app
		}
	}
	if fp.JA3 != "" && fp.JA3S != "" {
		if app := r.ja3sPair[fp.JA3+":"+fp.JA3S]; app != "" {
			return app
		}
	}
	if fp.JA4 != "" {
		if app := r.ja4[fp.JA4]; app != "" {
			return app
		}
	}
	if fp.JA3 != "" {
		if app := r.ja3[fp.JA3]; app != "" {
			return app
		}
	}
	if fp.JA4S != "" {
		if app := r.ja4s[fp.JA4S]; app != "" {
			return app
		}
	}
	if fp.JA3S != "" {
		return r.ja3s[fp.JA3S]
	}
	return ""
}

func validJA3SPairRule(value string) bool {
	if len(value) != 65 || value[32] != ':' {
		return false
	}
	return isLowerHex(value[:32]) && isLowerHex(value[33:])
}

func validJA4SFingerprint(value string) bool {
	parts := strings.Split(value, "_")
	if len(parts) != 3 || len(parts[0]) != 7 || len(parts[1]) != 4 || len(parts[2]) != 12 || !isLowerHex(parts[1]) || !isLowerHex(parts[2]) {
		return false
	}
	a := parts[0]
	if a[0] != 't' && a[0] != 'q' {
		return false
	}
	for i := 1; i < 3; i++ {
		if !(a[i] >= '0' && a[i] <= '9' || a[i] >= 'a' && a[i] <= 'z') {
			return false
		}
	}
	for i := 3; i < 5; i++ {
		if a[i] < '0' || a[i] > '9' {
			return false
		}
	}
	for i := 5; i < 7; i++ {
		if a[i] < 0x21 || a[i] > 0x7e || a[i] == '_' {
			return false
		}
	}
	return true
}

func validJA4SPairRule(value string) bool {
	separator := strings.IndexByte(value, ':')
	return separator > 0 && separator < len(value)-1 && validJA4Fingerprint(value[:separator]) && validJA4SFingerprint(value[separator+1:])
}

func isLowerHex(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return value != ""
}

func validJA4Fingerprint(value string) bool {
	parts := strings.Split(value, "_")
	if len(parts) != 3 || len(parts[0]) != 10 || len(parts[1]) != 12 || len(parts[2]) != 12 || !isLowerHex(parts[1]) || !isLowerHex(parts[2]) {
		return false
	}
	a := parts[0]
	if a[0] != 't' && a[0] != 'q' && a[0] != 'd' {
		return false
	}
	for i := 1; i < 4; i++ {
		if !(a[i] >= '0' && a[i] <= '9' || a[i] >= 'a' && a[i] <= 'z') {
			return false
		}
	}
	for i := 4; i < 8; i++ {
		if a[i] < '0' || a[i] > '9' {
			return false
		}
	}
	for i := 8; i < 10; i++ {
		if a[i] < 0x21 || a[i] > 0x7e || a[i] == '_' {
			return false
		}
	}
	return true
}

func formatTLSFingerprintMapEntry(entry tlsFingerprintMapEntry) string {
	key := entry.Key
	alpnHex := hex.EncodeToString([]byte(entry.Fingerprint.ALPN))
	if entry.Fingerprint.NegotiatedVersion == 0 && !entry.Fingerprint.ServerHelloSeen && entry.Fingerprint.Cipher == 0 && entry.Fingerprint.ECHVersion == 0 {
		return fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%c\t%s\t%d\t%s\t%s\n",
			key.client, key.server, formatAWKMapPort(key.sportText()), formatAWKMapPort(key.dportText()),
			entry.Fingerprint.JA3, entry.Fingerprint.JA4, alpnHex, entry.Fingerprint.Transport,
			formatAWKMapExpiry(entry.ExpiryUnix), entry.LearnedAt, entry.Fingerprint.JA3S, entry.Fingerprint.JA4S)
	}
	versionText := ""
	if entry.Fingerprint.NegotiatedVersion != 0 {
		versionText = fmt.Sprintf("%04x", entry.Fingerprint.NegotiatedVersion)
	}
	cipherText := ""
	if entry.Fingerprint.ServerHelloSeen || entry.Fingerprint.Cipher != 0 {
		cipherText = fmt.Sprintf("%04x", entry.Fingerprint.Cipher)
	}
	echText := ""
	if entry.Fingerprint.ECHVersion != 0 {
		echText = fmt.Sprintf("%04x", entry.Fingerprint.ECHVersion)
	}
	return fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%c\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n",
		key.client, key.server, formatAWKMapPort(key.sportText()), formatAWKMapPort(key.dportText()),
		entry.Fingerprint.JA3, entry.Fingerprint.JA4, alpnHex, entry.Fingerprint.Transport,
		formatAWKMapExpiry(entry.ExpiryUnix), entry.LearnedAt, entry.Fingerprint.JA3S, entry.Fingerprint.JA4S,
		versionText, cipherText, echText)
}

func parseTLSFingerprintMapUint16Hex(raw string) (uint16, bool, bool) {
	if raw == "" {
		return 0, false, true
	}
	if len(raw) != 4 || !isLowerHex(raw) {
		return 0, false, false
	}
	v, err := strconv.ParseUint(raw, 16, 16)
	if err != nil {
		return 0, false, false
	}
	return uint16(v), true, true
}

func parseTLSFingerprintMapLine(line string, now time.Time) (tlsFingerprintMapEntry, bool) {
	fields := strings.Split(line, "\t")
	if len(fields) < 10 || fields[0] == "" || fields[1] == "" || !asciiDecimalDigits(fields[2]) || !asciiDecimalDigits(fields[3]) {
		return tlsFingerprintMapEntry{}, false
	}
	sport, err1 := strconv.ParseUint(fields[2], 10, 16)
	dport, err2 := strconv.ParseUint(fields[3], 10, 16)
	if err1 != nil || err2 != nil || sport == 0 || dport == 0 || len(fields[4]) != 32 || !isLowerHex(fields[4]) || !validJA4Fingerprint(fields[5]) || fields[7] != "t" && fields[7] != "q" {
		return tlsFingerprintMapEntry{}, false
	}
	alpn, err := hex.DecodeString(fields[6])
	if err != nil || len(alpn) > 255 {
		return tlsFingerprintMapEntry{}, false
	}
	expiry := busyBoxAWKNumericValue(fields[8])
	if !(expiry > float64(now.Unix())) {
		return tlsFingerprintMapEntry{}, false
	}
	learnedAt, err := strconv.ParseInt(fields[9], 10, 64)
	if err != nil {
		return tlsFingerprintMapEntry{}, false
	}
	ja3s := ""
	if len(fields) >= 11 && fields[10] != "" {
		if len(fields[10]) != 32 || !isLowerHex(fields[10]) {
			return tlsFingerprintMapEntry{}, false
		}
		ja3s = fields[10]
	}
	ja4s := ""
	if len(fields) >= 12 && fields[11] != "" {
		if !validJA4SFingerprint(fields[11]) {
			return tlsFingerprintMapEntry{}, false
		}
		ja4s = fields[11]
	}
	var negotiatedVersion, cipher, echVersion uint16
	var serverHelloSeen bool
	if len(fields) >= 13 {
		v, _, ok := parseTLSFingerprintMapUint16Hex(fields[12])
		if !ok {
			return tlsFingerprintMapEntry{}, false
		}
		negotiatedVersion = v
	}
	if len(fields) >= 14 {
		c, present, ok := parseTLSFingerprintMapUint16Hex(fields[13])
		if !ok {
			return tlsFingerprintMapEntry{}, false
		}
		cipher = c
		serverHelloSeen = present
	}
	if len(fields) >= 15 {
		e, _, ok := parseTLSFingerprintMapUint16Hex(fields[14])
		if !ok {
			return tlsFingerprintMapEntry{}, false
		}
		echVersion = e
	}
	if negotiatedVersion != 0 || ja3s != "" || ja4s != "" {
		serverHelloSeen = true
	}
	return tlsFingerprintMapEntry{
		Key: sniKey{client: fields[0], server: fields[1], sport: uint16(sport), dport: uint16(dport)},
		Fingerprint: tlsClientHelloFingerprint{
			JA3: fields[4], JA4: fields[5], JA3S: ja3s, JA4S: ja4s,
			ALPN: string(alpn), Transport: fields[7][0],
			NegotiatedVersion: negotiatedVersion, Cipher: cipher,
			ServerHelloSeen: serverHelloSeen, ECHVersion: echVersion,
		},
		Expiry: time.Unix(int64(expiry), 0), ExpiryUnix: expiry, LearnedAt: learnedAt,
	}, true
}

const (
	tlsFingerprintMapFile  = "tlsfp.map"
	tlsFingerprintMaxRows  = 4096
	tlsFingerprintMaxRules = 8192
)

func (r *sniReader) loadTLSFingerprintMap(now time.Time) error {
	if r == nil || r.outDir == "" {
		return nil
	}
	path := filepath.Join(r.outDir, tlsFingerprintMapFile)
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	loaded := make(map[sniKey]tlsFingerprintMapEntry)
	readErr := forEachAWKLine(f, func(line string) {
		entry, ok := parseTLSFingerprintMapLine(line, now)
		if !ok {
			return
		}
		if len(loaded) >= tlsFingerprintMaxRows {
			return
		}
		loaded[entry.Key] = entry
	})
	closeErr := f.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	r.tlsFingerprints = loaded
	r.tlsFingerprintIndex = nil
	r.tlsFingerprintRows = 0
	r.tlsFingerprintDirty = false
	return nil
}

func (r *sniReader) learnTLSFingerprint(key sniKey, fingerprint tlsClientHelloFingerprint, now time.Time) {
	if r == nil || fingerprint.JA3 == "" || fingerprint.JA4 == "" || fingerprint.Transport != 't' && fingerprint.Transport != 'q' {
		return
	}
	if len(fingerprint.ALPN) > 255 {
		fingerprint.ALPN = fingerprint.ALPN[:255]
	}
	if r.tlsFingerprints == nil {
		r.tlsFingerprints = make(map[sniKey]tlsFingerprintMapEntry)
	}
	old, exists := r.tlsFingerprints[key]
	if exists && old.Fingerprint.JA3 == fingerprint.JA3 && old.Fingerprint.JA4 == fingerprint.JA4 && old.Fingerprint.Transport == fingerprint.Transport {
		// A retransmitted ClientHello may arrive after the corresponding
		// ServerHello. Keep the already learned response fingerprint when the
		// client fingerprint still describes the same TLS negotiation.
		fingerprint.JA3S = old.Fingerprint.JA3S
		fingerprint.JA4S = old.Fingerprint.JA4S
		fingerprint.NegotiatedVersion = old.Fingerprint.NegotiatedVersion
		fingerprint.Cipher = old.Fingerprint.Cipher
		fingerprint.ServerHelloSeen = old.Fingerprint.ServerHelloSeen
		if fingerprint.ECHVersion == 0 {
			fingerprint.ECHVersion = old.Fingerprint.ECHVersion
		}
	}
	if !exists && len(r.tlsFingerprints) >= tlsFingerprintMaxRows {
		var victim sniKey
		oldest := time.Time{}
		for candidate, entry := range r.tlsFingerprints {
			at := entry.Expiry
			if oldest.IsZero() || at.Before(oldest) {
				victim, oldest = candidate, at
			}
		}
		if !oldest.IsZero() {
			delete(r.tlsFingerprints, victim)
			r.unindexTLSFingerprintTuple(victim)
		}
	}
	expiry := now.Add(r.ttl)
	entry := tlsFingerprintMapEntry{
		Key: key, Fingerprint: fingerprint, Expiry: expiry,
		ExpiryUnix: float64(expiry.UnixNano()) / 1e9, LearnedAt: now.UnixNano(),
	}
	if !exists || old.Fingerprint.JA3 != fingerprint.JA3 || old.Fingerprint.JA4 != fingerprint.JA4 || old.Fingerprint.ALPN != fingerprint.ALPN || old.Fingerprint.Transport != fingerprint.Transport || old.Fingerprint.JA3S != fingerprint.JA3S || old.Fingerprint.JA4S != fingerprint.JA4S || old.Fingerprint.NegotiatedVersion != fingerprint.NegotiatedVersion || old.Fingerprint.Cipher != fingerprint.Cipher || old.Fingerprint.ServerHelloSeen != fingerprint.ServerHelloSeen || old.Fingerprint.ECHVersion != fingerprint.ECHVersion || old.Expiry.Before(expiry.Add(-10*time.Second)) {
		r.tlsFingerprintDirty = true
	}
	r.tlsFingerprints[key] = entry
	r.indexTLSFingerprintTuple(key)
}

func (r *sniReader) learnTLSServerFingerprint(key sniKey, ja3s string, now time.Time) {
	r.learnTLSServerFingerprints(key, ja3s, "", now)
}

func (r *sniReader) learnTLSServerFingerprints(key sniKey, ja3s, ja4s string, now time.Time) {
	r.learnTLSServerFingerprintsForTransport(key, ja3s, ja4s, 't', now)
}

func (r *sniReader) learnTLSServerFingerprintsForTransport(key sniKey, ja3s, ja4s string, transport byte, now time.Time) {
	r.learnTLSServerHello(key, tlsServerHelloFingerprints{JA3S: ja3s, JA4S: ja4s}, transport, now)
}

func (r *sniReader) learnTLSServerHello(key sniKey, hello tlsServerHelloFingerprints, transport byte, now time.Time) {
	if r == nil || transport != 't' && transport != 'q' {
		return
	}
	ja3s := hello.JA3S
	ja4s := hello.JA4S
	if len(ja3s) != 32 || !isLowerHex(ja3s) {
		ja3s = ""
	}
	if !validJA4SFingerprint(ja4s) {
		ja4s = ""
	}
	if ja3s == "" && ja4s == "" && hello.Version == 0 {
		return
	}
	entry, exists := r.tlsFingerprints[key]
	if !exists || entry.Fingerprint.Transport != transport || entry.ExpiryUnix <= float64(now.UnixNano())/1e9 {
		return // never attach a response to an unobserved/expired ClientHello tuple
	}
	changed := false
	if ja3s != "" && entry.Fingerprint.JA3S != ja3s {
		entry.Fingerprint.JA3S = ja3s
		changed = true
	}
	if ja4s != "" && entry.Fingerprint.JA4S != ja4s {
		entry.Fingerprint.JA4S = ja4s
		changed = true
	}
	if hello.Version != 0 && entry.Fingerprint.NegotiatedVersion != hello.Version {
		entry.Fingerprint.NegotiatedVersion = hello.Version
		changed = true
	}
	if hello.Version != 0 && (!entry.Fingerprint.ServerHelloSeen || entry.Fingerprint.Cipher != hello.Cipher) {
		entry.Fingerprint.Cipher = hello.Cipher
		entry.Fingerprint.ServerHelloSeen = true
		changed = true
	}
	if !changed {
		return
	}
	entry.Expiry = now.Add(r.ttl)
	entry.ExpiryUnix = float64(entry.Expiry.UnixNano()) / 1e9
	entry.LearnedAt = now.UnixNano()
	r.tlsFingerprints[key] = entry
	r.tlsFingerprintDirty = true
}

func (r *sniReader) cleanTLSFingerprints(now time.Time) {
	if r == nil || len(r.tlsFingerprints) == 0 {
		return
	}
	nowUnix := float64(now.UnixNano()) / 1e9
	for key, entry := range r.tlsFingerprints {
		if !(entry.ExpiryUnix > nowUnix) {
			delete(r.tlsFingerprints, key)
			r.unindexTLSFingerprintTuple(key)
			r.tlsFingerprintDirty = true
		}
	}
}

func (r *sniReader) flushTLSFingerprintMap(now time.Time) error {
	if r == nil || r.outDir == "" {
		return nil
	}
	if !captureGenerationCurrent(r.outDir, r.captureGeneration) {
		return nil
	}
	keys := make([]sniKey, 0, len(r.tlsFingerprints))
	for key := range r.tlsFingerprints {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].StringKey() < keys[j].StringKey() })
	var b strings.Builder
	for _, key := range keys {
		entry := r.tlsFingerprints[key]
		if entry.ExpiryUnix <= float64(now.UnixNano())/1e9 {
			continue
		}
		b.WriteString(formatTLSFingerprintMapEntry(entry))
	}
	path := filepath.Join(r.outDir, tlsFingerprintMapFile)
	if err := atomicWrite(path, []byte(b.String()), 0600); err != nil {
		return err
	}
	r.tlsFingerprintVersion++
	ver := filepath.Join(r.outDir, tlsFingerprintMapFile+".ver")
	if err := atomicWrite(ver, []byte(formatCaptureMapVersion(r.captureGeneration, now.Unix(), r.tlsFingerprintVersion)), 0600); err != nil {
		return err
	}
	r.tlsFingerprintDirty = false
	return nil
}
