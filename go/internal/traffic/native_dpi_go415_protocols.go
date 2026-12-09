package traffic

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// nativeTLSApplicationFromOfferedALPN mirrors the nDPI TLS subclassification
// rules that are safe to apply to the first advertised ALPN. These are
// application hints from a validated ClientHello, not port-based guesses.
func nativeTLSApplicationFromOfferedALPN(alpn string) string {
	if strings.HasPrefix(alpn, "anydesk/") && len(alpn) > len("anydesk/") {
		return "AnyDesk"
	}
	if (strings.HasPrefix(alpn, "/yamux/") && len(alpn) > len("/yamux/")) ||
		(strings.HasPrefix(alpn, "libp2p") && len(alpn) >= len("libp2p")) {
		return "Libp2p"
	}
	return ""
}

var nativeTLSHostApplicationSuffixes = map[string]string{
	"mavenregistryv2prod.blob.core.windows.net":        "GithubPackages",
	"npmregistryv2prod.blob.core.windows.net":          "GithubPackages",
	"nugetregistryv2prod.blob.core.windows.net":        "GithubPackages",
	"productionresultssa0.blob.core.windows.net":       "GithubActions",
	"productionresultssa1.blob.core.windows.net":       "GithubActions",
	"productionresultssa10.blob.core.windows.net":      "GithubActions",
	"productionresultssa11.blob.core.windows.net":      "GithubActions",
	"productionresultssa12.blob.core.windows.net":      "GithubActions",
	"productionresultssa13.blob.core.windows.net":      "GithubActions",
	"productionresultssa14.blob.core.windows.net":      "GithubActions",
	"productionresultssa15.blob.core.windows.net":      "GithubActions",
	"productionresultssa16.blob.core.windows.net":      "GithubActions",
	"productionresultssa17.blob.core.windows.net":      "GithubActions",
	"productionresultssa18.blob.core.windows.net":      "GithubActions",
	"productionresultssa19.blob.core.windows.net":      "GithubActions",
	"productionresultssa2.blob.core.windows.net":       "GithubActions",
	"productionresultssa3.blob.core.windows.net":       "GithubActions",
	"productionresultssa4.blob.core.windows.net":       "GithubActions",
	"productionresultssa5.blob.core.windows.net":       "GithubActions",
	"productionresultssa6.blob.core.windows.net":       "GithubActions",
	"productionresultssa7.blob.core.windows.net":       "GithubActions",
	"productionresultssa8.blob.core.windows.net":       "GithubActions",
	"productionresultssa9.blob.core.windows.net":       "GithubActions",
	"rubygemsregistryv2prod.blob.core.windows.net":     "GithubPackages",
	"containers.pkg.github.com":                        "GithubPackages",
	"docker-proxy.pkg.github.com":                      "GithubPackages",
	"docker.pkg.github.com":                            "GithubPackages",
	"maven.pkg.github.com":                             "GithubPackages",
	"mpsghub.actions.githubusercontent.com":            "GithubActions",
	"npm-beta-proxy.pkg.github.com":                    "GithubPackages",
	"npm-beta.pkg.github.com":                          "GithubPackages",
	"npm-proxy.pkg.github.com":                         "GithubPackages",
	"npm.pkg.github.com":                               "GithubPackages",
	"nuget.pkg.github.com":                             "GithubPackages",
	"pipelinesghubeus1.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus10.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus11.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus12.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus13.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus14.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus15.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus2.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus20.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus21.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus22.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus23.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus24.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus25.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus26.actions.githubusercontent.com": "GithubActions",
	"pipelinesghubeus3.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus4.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus5.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus6.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus7.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus8.actions.githubusercontent.com":  "GithubActions",
	"pipelinesghubeus9.actions.githubusercontent.com":  "GithubActions",
	"pipelinesproxcnc1.actions.githubusercontent.com":  "GithubActions",
	"pipelinesproxcus1.actions.githubusercontent.com":  "GithubActions",
	"pipelinesproxeau1.actions.githubusercontent.com":  "GithubActions",
	"pipelinesproxjpw1.actions.githubusercontent.com":  "GithubActions",
	"pipelinesproxsdc1.actions.githubusercontent.com":  "GithubActions",
	"pipelinesproxweu1.actions.githubusercontent.com":  "GithubActions",
	"pipelinesproxwus31.actions.githubusercontent.com": "GithubActions",
	"pipelinesproxwus32.actions.githubusercontent.com": "GithubActions",
	"rubygems.pkg.github.com":                          "GithubPackages",
	"runnerghubeus1.actions.githubusercontent.com":     "GithubActions",
	"runnerghubeus20.actions.githubusercontent.com":    "GithubActions",
	"runnerghubeus21.actions.githubusercontent.com":    "GithubActions",
	"runnerghubwus31.actions.githubusercontent.com":    "GithubActions",
	"runnerproxcnc1.actions.githubusercontent.com":     "GithubActions",
	"runnerproxcus1.actions.githubusercontent.com":     "GithubActions",
	"runnerproxeau1.actions.githubusercontent.com":     "GithubActions",
	"runnerproxjpw1.actions.githubusercontent.com":     "GithubActions",
	"runnerproxsdc1.actions.githubusercontent.com":     "GithubActions",
	"runnerproxweu1.actions.githubusercontent.com":     "GithubActions",
	"tokenghub.actions.githubusercontent.com":          "GithubActions",
	"actions.githubusercontent.com":                    "GithubActions",
	"bootstrap.libp2p.io":                              "Libp2p",
	"calendar-api.proton.me":                           "ProtonCalendar",
	"calendar.proton.me":                               "ProtonCalendar",
	"default.exp-tas.com":                              "GithubCopilot",
	"docs.proton.me":                                   "ProtonDocs",
	"discord.gg":                                       "Discord",
	"discord.media":                                    "Discord",
	"github.io":                                        "Github",
	"githubusercontent.com":                            "Github",
	"github.dev":                                       "Github",
	"githubassets.com":                                 "Github",
	"github.com":                                       "Github",
	"drive-api.proton.me":                              "ProtonDrive",
	"drive.proton.me":                                  "ProtonDrive",
	"github-registry-files.githubusercontent.com":      "GithubActions",
	"github-releases.githubusercontent.com":            "GithubActions",
	"kids.youtube.com":                                 "YouTubeKids",
	"lumo.proton.me":                                   "ProtonLumo",
	"mail-api.proton.me":                               "ProtonMail",
	"mail.proton.me":                                   "ProtonMail",
	"meet.proton.me":                                   "ProtonMeet",
	"objects-origin.githubusercontent.com":             "GithubActions",
	"objects.githubusercontent.com":                    "GithubActions",
	"pass-api.proton.me":                               "ProtonPass",
	"pass.proton.me":                                   "ProtonPass",
	"pkg.github.com":                                   "GithubPackages",
	"release-assets.githubusercontent.com":             "GithubActions",
	"vpn-api.proton.me":                                "ProtonVPN",
	"wallet.proton.me":                                 "ProtonWallet",
	"ghcr.io":                                          "GithubPackages",
	"githubapp.com":                                    "GithubActions",
	"githubcopilot.com":                                "GithubCopilot",
	"pm.me":                                            "ProtonMail",
	"proton.black":                                     "Proton",
	"proton.me":                                        "Proton",
	"protonmail.ch":                                    "ProtonMail",
	"protonmail.com":                                   "ProtonMail",
	"protonvpn.com":                                    "ProtonVPN",
	"protonvpn.net":                                    "ProtonVPN",
}

// nativeTLSApplicationForHost applies a bounded subset of current nDPI 6.0
// SNI/content matches. Matching is exact or on a DNS label boundary; it never
// treats an arbitrary substring as a domain match. Iterating label suffixes
// avoids a per-packet rules-slice allocation on the capture hot path.
func nativeTLSApplicationForHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for candidate := host; candidate != ""; {
		if app := nativeTLSHostApplicationSuffixes[candidate]; app != "" {
			return app
		}
		dot := strings.IndexByte(candidate, '.')
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
	}
	return ""
}

const (
	maxNativeJSONBytes        = 64 * 1024
	maxNativeMessagePackSize  = 64 * 1024
	maxNativeMessagePackNode  = 512
	maxNativeMessagePackDepth = 16
	maxNativeMeshtasticProto  = 512
)

// isNativeJSONMessage recognises complete JSON objects and arrays. Requiring a
// valid single JSON document is deliberately stricter than a leading-brace
// heuristic and avoids labelling arbitrary text or partial HTTP bodies JSON.
func isNativeJSONMessage(payload []byte) bool {
	if len(payload) < 2 || len(payload) > maxNativeJSONBytes || !json.Valid(payload) {
		return false
	}
	start, end := 0, len(payload)-1
	for start < len(payload) && isJSONWhitespace(payload[start]) {
		start++
	}
	for end >= start && isJSONWhitespace(payload[end]) {
		end--
	}
	if start >= end {
		return false
	}
	return (payload[start] == '{' && payload[end] == '}') ||
		(payload[start] == '[' && payload[end] == ']')
}

func isJSONWhitespace(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }

type nativeMessagePackParser struct {
	data       []byte
	nodes      int
	strings    int
	binaryData int
}

func (p *nativeMessagePackParser) take(offset *int, count uint64) ([]byte, bool) {
	if count > uint64(len(p.data)) || uint64(*offset) > uint64(len(p.data)) || count > uint64(len(p.data)-*offset) {
		return nil, false
	}
	start := *offset
	*offset += int(count)
	return p.data[start:*offset], true
}

func (p *nativeMessagePackParser) readLength(offset *int, width int) (uint64, bool) {
	b, ok := p.take(offset, uint64(width))
	if !ok {
		return 0, false
	}
	switch width {
	case 1:
		return uint64(b[0]), true
	case 2:
		return uint64(binary.BigEndian.Uint16(b)), true
	case 4:
		return uint64(binary.BigEndian.Uint32(b)), true
	default:
		return 0, false
	}
}

func (p *nativeMessagePackParser) parseValue(offset *int, depth int) (byte, bool) {
	if depth > maxNativeMessagePackDepth || p.nodes >= maxNativeMessagePackNode {
		return 0, false
	}
	p.nodes++
	firstBytes, ok := p.take(offset, 1)
	if !ok {
		return 0, false
	}
	code := firstBytes[0]

	// Positive and negative fixints, nil, and booleans.
	if code <= 0x7f || code >= 0xe0 || code == 0xc0 || code == 0xc2 || code == 0xc3 {
		return code, true
	}
	if code == 0xc1 { // reserved / invalid MessagePack marker
		return 0, false
	}

	if code >= 0xa0 && code <= 0xbf { // fixstr
		return code, p.parseString(offset, uint64(code&0x1f))
	}
	if code >= 0x90 && code <= 0x9f { // fixarray
		return code, p.parseContainer(offset, uint64(code&0x0f), false, depth)
	}
	if code >= 0x80 && code <= 0x8f { // fixmap
		return code, p.parseContainer(offset, uint64(code&0x0f), true, depth)
	}

	switch code {
	case 0xc4, 0xd9: // bin8 / str8
		length, ok := p.readLength(offset, 1)
		if !ok {
			return 0, false
		}
		return code, p.parseBytes(offset, length, code == 0xd9)
	case 0xc5, 0xda: // bin16 / str16
		length, ok := p.readLength(offset, 2)
		if !ok {
			return 0, false
		}
		return code, p.parseBytes(offset, length, code == 0xda)
	case 0xc6, 0xdb: // bin32 / str32
		length, ok := p.readLength(offset, 4)
		if !ok {
			return 0, false
		}
		return code, p.parseBytes(offset, length, code == 0xdb)
	case 0xc7, 0xc8, 0xc9: // ext8 / ext16 / ext32 (length, type, data)
		width := map[byte]int{0xc7: 1, 0xc8: 2, 0xc9: 4}[code]
		length, ok := p.readLength(offset, width)
		if !ok || length > uint64(len(p.data)) {
			return 0, false
		}
		if _, ok := p.take(offset, 1); !ok {
			return 0, false
		}
		if _, ok := p.take(offset, length); !ok {
			return 0, false
		}
		if length > 0 {
			p.binaryData++
		}
		return code, true
	case 0xca: // float32
		_, ok := p.take(offset, 4)
		return code, ok
	case 0xcb: // float64
		_, ok := p.take(offset, 8)
		return code, ok
	case 0xcc, 0xd0: // uint8 / int8
		_, ok := p.take(offset, 1)
		return code, ok
	case 0xcd, 0xd1: // uint16 / int16
		_, ok := p.take(offset, 2)
		return code, ok
	case 0xce, 0xd2: // uint32 / int32
		_, ok := p.take(offset, 4)
		return code, ok
	case 0xcf, 0xd3: // uint64 / int64
		_, ok := p.take(offset, 8)
		return code, ok
	case 0xd4, 0xd5, 0xd6, 0xd7, 0xd8: // fixext1/2/4/8/16
		size := uint64(0)
		switch code {
		case 0xd4:
			size = 1
		case 0xd5:
			size = 2
		case 0xd6:
			size = 4
		case 0xd7:
			size = 8
		case 0xd8:
			size = 16
		}
		if _, ok := p.take(offset, 1+size); !ok {
			return 0, false
		}
		p.binaryData++
		return code, true
	case 0xdc, 0xdd: // array16 / array32
		width := 2
		if code == 0xdd {
			width = 4
		}
		count, ok := p.readLength(offset, width)
		if !ok || count > maxNativeMessagePackNode {
			return 0, false
		}
		return code, p.parseContainer(offset, count, false, depth)
	case 0xde, 0xdf: // map16 / map32
		width := 2
		if code == 0xdf {
			width = 4
		}
		count, ok := p.readLength(offset, width)
		if !ok || count > maxNativeMessagePackNode/2 {
			return 0, false
		}
		return code, p.parseContainer(offset, count, true, depth)
	default:
		return 0, false
	}
}

func (p *nativeMessagePackParser) parseString(offset *int, length uint64) bool {
	b, ok := p.take(offset, length)
	if !ok || !utf8.Valid(b) {
		return false
	}
	if len(b) > 0 {
		p.strings++
	}
	return true
}

func (p *nativeMessagePackParser) parseBytes(offset *int, length uint64, isString bool) bool {
	b, ok := p.take(offset, length)
	if !ok {
		return false
	}
	if isString {
		if !utf8.Valid(b) {
			return false
		}
		if len(b) > 0 {
			p.strings++
		}
	} else if len(b) > 0 {
		p.binaryData++
	}
	return true
}

func (p *nativeMessagePackParser) parseContainer(offset *int, count uint64, isMap bool, depth int) bool {
	if isMap && count > uint64(maxNativeMessagePackNode-p.nodes)/2 {
		return false
	}
	if !isMap && count > uint64(maxNativeMessagePackNode-p.nodes) {
		return false
	}
	items := count
	if isMap {
		items *= 2
	}
	for i := uint64(0); i < items; i++ {
		if _, ok := p.parseValue(offset, depth+1); !ok {
			return false
		}
	}
	return true
}

// isNativeMessagePackMessage validates one complete top-level map or array.
// A textual or binary field is required to reduce false positives from random
// integer-heavy binary payloads that happen to form legal MessagePack values.
func isNativeMessagePackMessage(payload []byte) bool {
	if len(payload) < 4 || len(payload) > maxNativeMessagePackSize {
		return false
	}
	parser := nativeMessagePackParser{data: payload}
	offset := 0
	root, ok := parser.parseValue(&offset, 0)
	if !ok || offset != len(payload) || parser.nodes < 3 || (parser.strings == 0 && parser.binaryData == 0) {
		return false
	}
	return (root >= 0x80 && root <= 0x8f) || (root >= 0x90 && root <= 0x9f) || root == 0xde || root == 0xdf || root == 0xdc || root == 0xdd
}

// isNativeProtobufMessage validates a bounded protobuf wire message. Groups
// (wire types 3 and 4) are rejected because Meshtastic's API frames use the
// modern varint/fixed/length-delimited wire types.
func isNativeProtobufMessage(payload []byte) bool {
	if len(payload) == 0 || len(payload) > maxNativeMeshtasticProto {
		return false
	}
	offset, fields := 0, 0
	for offset < len(payload) {
		key, ok := readNativeProtoVarint(payload, &offset)
		if !ok || key>>3 == 0 {
			return false
		}
		wire := byte(key & 7)
		switch wire {
		case 0:
			if _, ok := readNativeProtoVarint(payload, &offset); !ok {
				return false
			}
		case 1:
			if len(payload)-offset < 8 {
				return false
			}
			offset += 8
		case 2:
			length, ok := readNativeProtoVarint(payload, &offset)
			if !ok || length > uint64(len(payload)-offset) {
				return false
			}
			offset += int(length)
		case 5:
			if len(payload)-offset < 4 {
				return false
			}
			offset += 4
		default:
			return false
		}
		fields++
		if fields > 128 {
			return false
		}
	}
	return fields > 0
}

func readNativeProtoVarint(payload []byte, offset *int) (uint64, bool) {
	var value uint64
	for shift := uint(0); shift < 70; shift += 7 {
		if *offset >= len(payload) {
			return 0, false
		}
		b := payload[*offset]
		*offset++
		if shift == 63 && b > 1 {
			return 0, false
		}
		value |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return value, true
		}
	}
	return 0, false
}

func isNativeMeshtasticMessage(payload []byte) bool {
	if len(payload) < 5 || len(payload) > 4+maxNativeMeshtasticProto || payload[0] != 0x94 || payload[1] != 0xc3 {
		return false
	}
	length := int(binary.BigEndian.Uint16(payload[2:4]))
	return length > 0 && length == len(payload)-4 && isNativeProtobufMessage(payload[4:])
}

// isNativeSBEMessage checks the Simple Open Framing Header and the SBE message
// header. TCP may carry a partial frame; UDP must contain exactly one frame.
func isNativeSBEMessage(payload []byte, isTCP bool) bool {
	const sofhLen, sbeHeaderLen = 6, 8
	if len(payload) < sofhLen+sbeHeaderLen {
		return false
	}
	messageLength := uint64(binary.BigEndian.Uint32(payload[:4]))
	if messageLength < sofhLen+sbeHeaderLen || messageLength > 16*1024*1024 {
		return false
	}
	if (!isTCP && messageLength != uint64(len(payload))) || (isTCP && uint64(len(payload)) > messageLength) {
		return false
	}
	littleEndian := false
	switch {
	case payload[4] == 0xeb && payload[5] == 0x50:
		littleEndian = true
	case payload[4] == 0x50 && payload[5] == 0xeb:
		littleEndian = false
	default:
		return false
	}
	blockLength := uint64(binary.BigEndian.Uint16(payload[6:8]))
	if littleEndian {
		blockLength = uint64(binary.LittleEndian.Uint16(payload[6:8]))
	}
	return blockLength <= uint64(len(payload)-sofhLen-sbeHeaderLen)
}

// NetMotion's encrypted IMP framing can be identified without decrypting the
// tunnel, but its per-direction connection ID and session token must remain
// stable and differ between directions. The third valid datagram confirms it.
func observeNativeNetMotion(payload []byte, direction int, state *nativeDPIDetectionFlowState) bool {
	if state == nil || state.netMotionExcluded {
		return false
	}
	if direction < 0 || direction > 1 || len(payload) < 16 || len(payload) > 65535 {
		state.netMotionExcluded = true
		return false
	}
	length := int(binary.BigEndian.Uint16(payload[:2]))
	if payload[2] != 0x4c || payload[3] > 1 || length < 16 || length > len(payload) {
		state.netMotionExcluded = true
		return false
	}
	connectionID := binary.BigEndian.Uint16(payload[4:6])
	token := binary.BigEndian.Uint32(payload[12:16])
	switch state.netMotionStage {
	case 0:
		state.netMotionConnection[direction] = connectionID
		state.netMotionToken[direction] = token
		state.netMotionSeen[direction] = true
		state.netMotionStage = uint8(direction + 1)
		return false
	case 1, 2:
		storedDirection := int(state.netMotionStage - 1)
		if direction == storedDirection {
			if state.netMotionSeen[direction] && connectionID == state.netMotionConnection[direction] && token == state.netMotionToken[direction] {
				return false
			}
			state.netMotionExcluded = true
			return false
		}
		if state.netMotionConnection[storedDirection] == connectionID || state.netMotionToken[storedDirection] == token {
			state.netMotionExcluded = true
			return false
		}
		state.netMotionConnection[direction] = connectionID
		state.netMotionToken[direction] = token
		state.netMotionSeen[direction] = true
		state.netMotionStage = 3
		return false
	case 3:
		if state.netMotionSeen[direction] && connectionID == state.netMotionConnection[direction] && token == state.netMotionToken[direction] {
			return true
		}
		state.netMotionExcluded = true
		return false
	default:
		return false
	}
}

func isNativeNebulaMessage(payload []byte, packetCounter uint32) bool {
	if len(payload) < 16 || packetCounter == 0 {
		return false
	}
	version := payload[0] & 0x0f
	messageType := payload[0] >> 4
	subtype := payload[1]
	if version != 1 || messageType > 6 || subtype > 1 || binary.BigEndian.Uint16(payload[2:4]) != 0 {
		return false
	}
	switch messageType {
	case 2, 3, 5, 6:
		if subtype != 0 {
			return false
		}
	}
	remoteIndex := binary.BigEndian.Uint32(payload[4:8])
	messageCounter := binary.BigEndian.Uint64(payload[8:16])
	if remoteIndex != 0 && messageCounter == 1 {
		return false
	}
	return messageCounter == uint64(packetCounter)
}

func isNativeYggdrasilMessage(payload []byte) bool {
	if bytes.HasPrefix(payload, []byte{'m', 'e', 't', 'a', 0}) {
		return true
	}
	// Yggdrasil's WebSocket mode is selected by an exact ygg-ws subprotocol.
	// Bound the header scan and require an HTTP Upgrade request, not an
	// arbitrary body containing the same token.
	if len(payload) > 16*1024 || !bytes.Contains(payload, []byte("HTTP/1.")) || !bytes.Contains(payload, []byte("Upgrade: websocket")) {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(payload), "\r\n", "\n"), "\n") {
		name, value, found := strings.Cut(line, ":")
		if found && strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Protocol") && strings.EqualFold(strings.TrimSpace(value), "ygg-ws") {
			return true
		}
	}
	return false
}

func observeNativeDiscordCallMessage(payload []byte, packetCounter uint32, direction int, state *nativeDPIDetectionFlowState) bool {
	// nDPI's Discord UDP call detector accepts the short discovery marker or
	// a 74-byte request/response exchange. The response is meaningful only
	// after the corresponding request was observed in the opposite direction.
	if packetCounter == 0 || packetCounter > 4 {
		return false
	}
	if len(payload) == 8 && binary.BigEndian.Uint32(payload[:4]) == 0x1337cafe {
		return true
	}
	if len(payload) != 74 || state == nil || direction < 0 || direction > 1 {
		return false
	}
	switch binary.BigEndian.Uint32(payload[:4]) {
	case 0x00010046: // client request: remember which direction initiated discovery
		if !state.discordCallRequestSeen {
			state.discordCallRequestSeen = true
			state.discordCallRequestDirection = uint8(direction)
		}
		return false
	case 0x00020046: // server response must follow a request in the reverse direction
		return state.discordCallRequestSeen && direction != int(state.discordCallRequestDirection)
	default:
		return false
	}
}

func isNativeIrisMessage(payload []byte) bool {
	if len(payload) <= 14 || len(payload) > 1024*1024 || binary.LittleEndian.Uint32(payload[:4]) != uint32(len(payload)-14) {
		return false
	}
	messageType := binary.LittleEndian.Uint16(payload[12:14])
	// InterSystems IRIS/JDBC message IDs taken from the nDPI 6.0 public
	// dissector's whitelist. Port 1972 and the frame-length invariant are also
	// required by the dispatcher before this helper is called.
	switch messageType {
	case 21320, 20035, 17220, 20560, 21828, 20804, 21316, 17488, 17476,
		21840, 20816, 17478, 17219, 20563, 21843, 20819, 18003, 21325,
		17485, 21069, 21331, 21322, 16979, 19795, 16967, 23123, 22611,
		20551, 21315, 21075, 20051, 21062, 17236, 21076, 19529, 17985,
		20033, 18247, 21577, 21058, 16707, 20547, 20291, 21059, 19269,
		19273, 18761, 19280, 17232, 21072, 17235, 20564, 16724, 21588,
		18772, 17238, 21589, 22867, 19539, 21569, 17222, 20038, 17987,
		18243, 18499, 21319, 22597, 22596, 22598, 17237, 17743, 16965,
		16976, 18757, 18755, 18256, 12880, 17970, 17714, 18759, 14681,
		21827, 22083, 21332, 21842, 17234, 20050, 21327:
		return true
	default:
		return false
	}
}
