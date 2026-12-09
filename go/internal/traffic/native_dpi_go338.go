package traffic

import (
	"bytes"
	"encoding/binary"
	"strings"
)

const (
	nativeRTPMinHeader  = 12
	nativeRTCPMinHeader = 8
)

// nativeRTPPacketKind mirrors nDPI 4.14's is_rtp_or_rtcp() return values.
// A zero kind is not a valid RTP/RTCP packet.
type nativeRTPPacketKind uint8

const (
	nativeRTPNone nativeRTPPacketKind = iota
	nativeRTPPacket
	nativeRTCPPacket
)

func parseNativeRTPOrRTCP(payload []byte) (nativeRTPPacketKind, uint16) {
	if len(payload) < 2 || payload[0]&0xc0 != 0x80 {
		return nativeRTPNone, 0
	}

	payloadType := payload[1] & 0x7f
	validRTPPayloadType := payloadType <= 34 || (payloadType >= 96 && payloadType <= 127)
	if validRTPPayloadType && len(payload) >= nativeRTPMinHeader {
		csrcCount := int(payload[0] & 0x0f)
		extension := payload[0]&0x10 != 0
		minLength := nativeRTPMinHeader + 4*csrcCount
		if extension {
			minLength += 4
		}
		if minLength > len(payload) {
			return nativeRTPNone, 0
		}
		if extension {
			extensionWords := int(binary.BigEndian.Uint16(payload[minLength-2 : minLength]))
			minLength += extensionWords * 4
		}
		if minLength > len(payload) {
			return nativeRTPNone, 0
		}
		return nativeRTPPacket, binary.BigEndian.Uint16(payload[2:4])
	}

	if payload[1] >= 192 && payload[1] <= 213 && len(payload) >= nativeRTCPMinHeader {
		minimumLength := (int(binary.BigEndian.Uint16(payload[2:4])) + 1) * 4
		if minimumLength <= len(payload) {
			return nativeRTCPPacket, 0
		}
	}
	return nativeRTPNone, 0
}

func observeNativeRTPInfo(payload []byte, state *nativeDPIDetectionFlowState, direction int) {
	if state == nil || direction < 0 || direction >= len(state.rtpPayloadType) || len(payload) < 2 {
		return
	}
	if !state.rtpPayloadDetected[direction] {
		payloadType := payload[1] & 0x7f
		state.rtpPayloadType[direction] = payloadType
		state.rtpPayloadDetected[direction] = true
		if (payloadType == 126 || payloadType == 127) && len(payload) > nativeRTPMinHeader {
			evs := payload[nativeRTPMinHeader:]
			numBits := len(evs) * 8
			state.rtpAudioFlow = true
			switch numBits {
			case 56:
				if evs[0]&0x80 == 0 {
					state.rtpEVSSubtype[direction] = uint16(evs[0] & 0x0f)
				} else {
					state.rtpEVSSubtype[direction] = uint16(evs[1] & 0x0f)
				}
				state.rtpEVSSubtypeSet[direction] = true
			case 48, 136, 144, 160, 184, 192, 256, 264, 288, 320, 328,
				368, 400, 464, 480, 488, 640, 960, 1280, 1920, 2560:
				state.rtpEVSSubtype[direction] = uint16(numBits)
				state.rtpEVSSubtypeSet[direction] = true
			default:
				if evs[0]&0x80 != 0 {
					state.rtpEVSSubtype[direction] = uint16(evs[0]&0x0f) + 30
					state.rtpEVSSubtypeSet[direction] = true
				}
			}
		}
	}
	switch state.rtpPayloadType[direction] {
	case 0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18:
		state.rtpAudioFlow = true
	case 25, 26, 28, 31, 32, 34:
		state.rtpVideoFlow = true
	default:
		state.rtpUnknownMediaFlow = true
	}
}

func (r *nativeDPIReader) processRTPExtraPacket(packet networkPacket, state *nativeDPIDetectionFlowState) bool {
	if len(packet.payload) == 0 {
		return true
	}
	if state.rtpExtraPacketsSeen < nativeDPIRTPExtraPacketLimit {
		state.rtpExtraPacketsSeen++
		observeNativeRTP(packet, state)
	}
	if state.rtpPayloadDetected[0] && state.rtpPayloadDetected[1] ||
		state.rtpExtraPacketsSeen >= nativeDPIRTPExtraPacketLimit {
		state.extraPacketsPending = false
		state.detectionComplete = true
	}
	return true
}

func observeNativeLineCall(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || packet.protocol != ipProtoUDP || state.lineExcluded {
		return ""
	}
	payload := packet.payload
	if nativeLineIPv4Address(packet.src) || nativeLineIPv4Address(packet.dst) {
		if isNativeLineIPv4CallSignature(payload) {
			return "LineCall"
		}
	}
	direction := nativeDPITCPDirection(packet)
	if len(payload) > 10 {
		if state.linePackets[direction] == 0 {
			state.lineBaseCount[direction] = payload[3]
			state.linePackets[direction]++
			return ""
		}
		if kind, _ := parseNativeRTPOrRTCP(payload); kind != nativeRTPNone {
			if state.packets < 10 {
				return ""
			}
		} else if byte(state.lineBaseCount[direction]+state.linePackets[direction]) == payload[3] {
			state.linePackets[direction]++
			if state.linePackets[0] >= 4 && state.linePackets[1] >= 4 {
				if state.lineBaseCount[0] != state.lineBaseCount[1] {
					return "LineCall"
				}
				state.lineExcluded = true
			}
			return ""
		}
	}
	state.lineExcluded = true
	return ""
}

// observeNativeRTP ports nDPI 4.14's staged RTP/RTCP flow detector. It keeps
// the original 3-RTP/4-RTCP packet thresholds, direction-local first sequence
// number check, TCP RFC4571 exact-length check, and UDP destination exclusions.
// It intentionally does not reassemble RFC4571 frames or add an RTP port gate.
func observeNativeRTP(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || state.rtpExcluded {
		return ""
	}

	payload := packet.payload
	switch packet.protocol {
	case ipProtoTCP:
		if len(payload) < 4 {
			state.rtpExcluded = true
			state.rtpStage, state.rtcpStage = 0, 0
			return ""
		}
		frameLength := int(binary.BigEndian.Uint16(payload[:2]))
		if frameLength+2 != len(payload) {
			state.rtpExcluded = true
			state.rtpStage, state.rtcpStage = 0, 0
			return ""
		}
		payload = payload[2:]
	case ipProtoUDP:
		if packet.srcPort == 30303 || packet.dstPort == 30303 || packet.dstPort == 5355 ||
			packet.dstPort == 5353 || packet.dstPort == 9600 || packet.dstPort <= 1023 {
			state.rtpExcluded = true
			state.rtpStage, state.rtcpStage = 0, 0
			return ""
		}
	default:
		return ""
	}

	// nDPI gives the flow at most four payload packets to produce its first
	// RTP/RTCP candidate. This is flow packet count, not time or byte budget.
	if state.packets > 3 && state.rtpStage == 0 && state.rtcpStage == 0 {
		state.rtpExcluded = true
		return ""
	}

	kind, sequence := parseNativeRTPOrRTCP(payload)
	direction := nativeDPITCPDirection(packet)
	switch kind {
	case nativeRTPPacket:
		if state.rtpStage == 2 {
			if packet.protocol == ipProtoUDP &&
				((state.linePackets[0] >= 2 && state.linePackets[1] >= 2) ||
					state.epicGamesStage > 0) {
				return ""
			}
			// nDPI rejects a repeated sequence number in the same direction
			// as the first RTP packet; it does not use a global sequence set.
			if state.rtpSequenceSet[direction] && state.rtpSequence[direction] == sequence {
				state.rtpStage, state.rtcpStage = 0, 0
				state.rtpExcluded = true
				return ""
			}
			observeNativeRTPInfo(payload, state, direction)
			return "RTP"
		}
		if state.rtpStage == 0 {
			state.rtpSequence[direction] = sequence
			state.rtpSequenceSet[direction] = true
		}
		state.rtpStage++
	case nativeRTCPPacket:
		if state.rtpStage > 0 {
			// RTCP after initial RTP packets does not increment the RTCP-only
			// stage; nDPI keeps searching for the RTP confirmation packet.
			return ""
		}
		if state.rtcpStage == 3 {
			return "RTCP"
		}
		state.rtcpStage++
	default:
		if state.rtpStage != 0 || state.rtcpStage != 0 {
			// nDPI excludes RTP/RTCP when is_stun() is nonzero, except for
			// valid DTLS records; a zero result keeps the search active.
			if nativeSTUNDetectionResult(packet) != 0 && !isNativeDTLSRecord(packet.payload) {
				state.rtpStage, state.rtcpStage = 0, 0
				state.rtpSequenceSet = [2]bool{}
				state.rtpExcluded = true
			}
		}
	}
	return ""
}

func isIPPHTTPRequest(method, requestURL string) bool {
	return method == "POST" && strings.HasPrefix(requestURL, "/ipp/")
}

func ippRequestMethodAndTarget(message []byte) (method, target string, ok bool) {
	headerEnd := bytes.Index(message, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return "", "", false
	}
	lineEnd := bytes.Index(message[:headerEnd], []byte("\r\n"))
	if lineEnd < 0 {
		return "", "", false
	}
	parts := strings.Fields(string(message[:lineEnd]))
	if len(parts) != 3 || (parts[2] != "HTTP/1.0" && parts[2] != "HTTP/1.1") {
		return "", "", false
	}
	return ndpi46HTTPMethod(parts[0]), parts[1], true
}
