package traffic

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

const sshHASSHVersion = "1.0"

// sshKEXInit carries the ten RFC 4253 name-list fields from SSH_MSG_KEXINIT.
// HASSH deliberately selects a subset of these fields and preserves their
// original order and spelling.
type sshKEXInit struct {
	KEXAlgorithms             string
	ServerHostKeyAlgorithms   string
	EncryptionClientToServer  string
	EncryptionServerToClient  string
	MACClientToServer         string
	MACServerToClient         string
	CompressionClientToServer string
	CompressionServerToClient string
	LanguagesClientToServer   string
	LanguagesServerToClient   string
}

type sshObservation struct {
	ClientKEX          bool
	ServerKEX          bool
	ClientHASSH        string
	ServerHASSH        string
	ClientAlgorithms   string
	ServerAlgorithms   string
	HostKeyType        string
	HostKeySHA256      string
	SignatureAlgorithm string
}

// parseSSHKeyExchangeInitDetails validates SSH binary packet framing and all
// ten name-list strings before returning one KEXINIT. A complete packet can
// follow unrelated complete SSH messages; incomplete or malformed framing is
// never fingerprinted. The KEXINIT packet may be followed by arbitrary bytes.
func parseSSHKeyExchangeInitDetails(data []byte) (sshKEXInit, bool) {
	for offset, packets := 0, 0; packets < 8 && offset+5 <= len(data); packets++ {
		packetLength := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		if packetLength < 22 || packetLength > nativeDPIMaxTCPBytes-4 {
			return sshKEXInit{}, false
		}
		totalLength := 4 + packetLength
		if offset+totalLength > len(data) {
			return sshKEXInit{}, false
		}
		paddingLength := int(data[offset+4])
		payloadStart := offset + 5
		payloadEnd := offset + totalLength - paddingLength
		if paddingLength < 4 || payloadEnd <= payloadStart || payloadEnd > offset+totalLength {
			return sshKEXInit{}, false
		}
		if data[payloadStart] == 20 { // SSH_MSG_KEXINIT
			cursor := payloadStart + 1 + 16 // message code and cookie
			fields := [10]string{}
			for index := range fields {
				if cursor+4 > payloadEnd {
					return sshKEXInit{}, false
				}
				length := uint64(binary.BigEndian.Uint32(data[cursor : cursor+4]))
				cursor += 4
				if length > uint64(payloadEnd-cursor) {
					return sshKEXInit{}, false
				}
				value := data[cursor : cursor+int(length)]
				if !validSSHNameListBytes(value) {
					return sshKEXInit{}, false
				}
				fields[index] = string(value)
				cursor += int(length)
			}
			if cursor+5 != payloadEnd { // first_kex_packet_follows and reserved uint32 end the payload
				return sshKEXInit{}, false
			}
			if data[cursor] > 1 || binary.BigEndian.Uint32(data[cursor+1:cursor+5]) != 0 {
				return sshKEXInit{}, false
			}
			return sshKEXInit{
				KEXAlgorithms:             fields[0],
				ServerHostKeyAlgorithms:   fields[1],
				EncryptionClientToServer:  fields[2],
				EncryptionServerToClient:  fields[3],
				MACClientToServer:         fields[4],
				MACServerToClient:         fields[5],
				CompressionClientToServer: fields[6],
				CompressionServerToClient: fields[7],
				LanguagesClientToServer:   fields[8],
				LanguagesServerToClient:   fields[9],
			}, true
		}
		offset += totalLength
	}
	return sshKEXInit{}, false
}

// sshHostKeyObservation is derived from the server's KEX reply. The SHA-256
// value uses OpenSSH's human-readable fingerprint form (unpadded base64).
type sshHostKeyObservation struct {
	KeyType            string
	SHA256             string
	SignatureAlgorithm string
}

// parseSSHKeyExchangeReplyDetails scans complete SSH binary packets until it
// finds a DH/ECDH key-exchange reply (message 31) or group-exchange reply
// (message 33). It validates the packet framing and nested SSH strings before
// hashing the exact host-key blob. No key material or signature bytes are
// retained.
func parseSSHKeyExchangeReplyDetails(data []byte) (sshHostKeyObservation, bool) {
	for offset, packets := 0, 0; packets < 16 && offset+5 <= len(data); packets++ {
		packetLength := int(binary.BigEndian.Uint32(data[offset : offset+4]))
		if packetLength < 6 || packetLength > nativeDPIMaxTCPBytes-4 {
			return sshHostKeyObservation{}, false
		}
		totalLength := 4 + packetLength
		if offset+totalLength > len(data) {
			return sshHostKeyObservation{}, false
		}
		paddingLength := int(data[offset+4])
		payloadStart := offset + 5
		payloadEnd := offset + totalLength - paddingLength
		if paddingLength < 4 || payloadEnd <= payloadStart || payloadEnd > offset+totalLength {
			return sshHostKeyObservation{}, false
		}

		message := data[payloadStart]
		if message == 31 || message == 33 { // KEXDH_REPLY / KEX_DH_GEX_REPLY
			cursor := payloadStart + 1
			hostKeyBlob, ok := readSSHString(data, &cursor, payloadEnd)
			if !ok || len(hostKeyBlob) < 4 {
				return sshHostKeyObservation{}, false
			}
			keyCursor := 0
			keyTypeBytes, ok := readSSHString(hostKeyBlob, &keyCursor, len(hostKeyBlob))
			if !ok || !validSSHAlgorithmName(keyTypeBytes) {
				return sshHostKeyObservation{}, false
			}
			// The second field is an mpint for DH or an SSH string for ECDH.
			// Both use the RFC 4251 uint32-length encoding.
			if _, ok := readSSHString(data, &cursor, payloadEnd); !ok {
				return sshHostKeyObservation{}, false
			}
			signatureBlob, ok := readSSHString(data, &cursor, payloadEnd)
			if !ok || cursor != payloadEnd {
				return sshHostKeyObservation{}, false
			}
			signatureCursor := 0
			signatureAlgorithm, ok := readSSHString(signatureBlob, &signatureCursor, len(signatureBlob))
			if !ok || !validSSHAlgorithmName(signatureAlgorithm) {
				return sshHostKeyObservation{}, false
			}
			signature, ok := readSSHString(signatureBlob, &signatureCursor, len(signatureBlob))
			if !ok || len(signature) == 0 || signatureCursor != len(signatureBlob) {
				return sshHostKeyObservation{}, false
			}
			sum := sha256.Sum256(hostKeyBlob)
			return sshHostKeyObservation{
				KeyType:            string(keyTypeBytes),
				SHA256:             "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
				SignatureAlgorithm: string(signatureAlgorithm),
			}, true
		}
		offset += totalLength
	}
	return sshHostKeyObservation{}, false
}

// readSSHString reads one RFC 4251 string/mpint from data without allocating.
func readSSHString(data []byte, cursor *int, limit int) ([]byte, bool) {
	if cursor == nil || limit < 0 || limit > len(data) || *cursor < 0 || *cursor+4 > limit {
		return nil, false
	}
	length := uint64(binary.BigEndian.Uint32(data[*cursor : *cursor+4]))
	*cursor += 4
	if length > uint64(limit-*cursor) {
		return nil, false
	}
	value := data[*cursor : *cursor+int(length)]
	*cursor += int(length)
	return value, true
}

func validSSHAlgorithmName(value []byte) bool {
	if len(value) == 0 || len(value) > 255 {
		return false
	}
	for _, c := range value {
		if c < 0x21 || c > 0x7e || c == ',' || c == ';' {
			return false
		}
	}
	return true
}

func validSSHHostKeyFingerprint(value string) bool {
	const prefix = "SHA256:"
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+43 {
		return false
	}
	decoded, err := base64.RawStdEncoding.DecodeString(value[len(prefix):])
	return err == nil && len(decoded) == sha256.Size
}

// validSSHNameListBytes requires printable ASCII, as required for SSH
// algorithm names. The empty name-list is valid and must hash as an empty
// string rather than being silently replaced with a default algorithm.
func validSSHNameListBytes(value []byte) bool {
	if len(value) == 0 {
		return true
	}
	itemLength := 0
	for _, c := range value {
		if c == ',' {
			if itemLength == 0 {
				return false
			}
			itemLength = 0
			continue
		}
		if c < 0x21 || c > 0x7e || c == ';' {
			return false
		}
		itemLength++
	}
	return itemLength != 0
}

// HASSH uses KEX, client-to-server encryption, client-to-server MAC and
// client-to-server compression name-lists, joined with semicolons. The
// server fingerprint selects the corresponding server-to-client lists.
// Ordering and exact name-list text are significant.
func sshHASSHClientAlgorithms(kex sshKEXInit) string {
	return strings.Join([]string{kex.KEXAlgorithms, kex.EncryptionClientToServer, kex.MACClientToServer, kex.CompressionClientToServer}, ";")
}

func sshHASSHServerAlgorithms(kex sshKEXInit) string {
	return strings.Join([]string{kex.KEXAlgorithms, kex.EncryptionServerToClient, kex.MACServerToClient, kex.CompressionServerToClient}, ";")
}

func sshHASSHHash(algorithms string) string {
	sum := md5.Sum([]byte(algorithms))
	return hex.EncodeToString(sum[:])
}

func encodeSSHMapField(value string) string {
	return hex.EncodeToString([]byte(value))
}

func decodeSSHMapField(value string) (string, bool) {
	if value == "" {
		return "", true
	}
	if len(value) > nativeDPIMaxTCPBytes*2 {
		return "", false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) > nativeDPIMaxTCPBytes {
		return "", false
	}
	return string(decoded), true
}

func validSSHStoredHASSH(fingerprint, algorithms string) bool {
	if fingerprint == "" {
		return algorithms == ""
	}
	if len(fingerprint) != 32 {
		return false
	}
	for i := 0; i < len(fingerprint); i++ {
		c := fingerprint[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	parts := strings.Split(algorithms, ";")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if !validSSHNameListBytes([]byte(part)) {
			return false
		}
	}
	return sshHASSHHash(algorithms) == fingerprint
}
