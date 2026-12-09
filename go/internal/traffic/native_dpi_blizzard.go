package traffic

import (
	"bytes"
	"encoding/binary"
)

// The bounded Go recognizers below port the packet predicates from nDPI 4.14
// src/lib/protocols/blizzard.c. The current Netify catalog assigns
// WorldOfWarcraft (76) and Blizzard (433) distinct output IDs; nDPI selects
// both through detector 213.
// This implementation does not link or embed the nDPI C runtime.
const go406ExcludeBlizzard uint16 = 1 << 8

var (
	blizzardWorldOfWarcraftSignature = []byte("WORLD OF WARCRAFT CONNECTION")
	blizzardOverwatchClientSignature = []byte("HELLO PRO CLIENT\x00")
	blizzardOverwatchServerSignature = []byte("HELLO PRO SERVER\x00")
	blizzardWarcraftRumbleSignature  = []byte("\xff\xff\xff\xff\xa3\x1f\xb6\x1e\x00\x00\x40\x01\x00\x00\x00\x00\x00\x00\x00\x04\x03\x02\x01")
)

// isBlizzardTCPMessage mirrors the payload-only TCP predicates from the
// nDPI 4.14 Blizzard dissector. A failed eligible payload excludes this
// detector for the flow, matching NDPI_EXCLUDE_PROTO.
func isBlizzardTCPMessage(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || packet.protocol != ipProtoTCP || state.application != "" || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeBlizzard) {
		return ""
	}
	p := packet.payload
	if len(p) >= 8 && binary.LittleEndian.Uint32(p[4:8]) == uint32(len(p)-8) {
		return "Blizzard" // Hearthstone framing predicate
	}
	if bytes.HasPrefix(p, blizzardWorldOfWarcraftSignature) {
		return "WorldOfWarcraft"
	}
	if bytes.Equal(p, blizzardOverwatchClientSignature) || bytes.Equal(p, blizzardOverwatchServerSignature) {
		return "Blizzard"
	}
	state.go406Exclude(go406ExcludeBlizzard)
	return ""
}

// isBlizzardUDPMessage mirrors the unconditionally payload-identifiable
// Warcraft Rumble predicates from nDPI 4.14. The Overwatch2 UDP branches in
// nDPI require a prior Blizzard IP guess, which this port deliberately does
// not synthesize from an unverified address list.
func isBlizzardUDPMessage(packet networkPacket, state *nativeDPIDetectionFlowState) string {
	if state == nil || packet.protocol != ipProtoUDP || state.application != "" || len(packet.payload) == 0 ||
		state.go406IsExcluded(go406ExcludeBlizzard) {
		return ""
	}
	p := packet.payload
	if (len(p) == 18 && binary.LittleEndian.Uint32(p[14:18]) == 1) ||
		(len(p) == 15 && p[14] == 1) ||
		(len(p) == len(blizzardWarcraftRumbleSignature) && bytes.Equal(p, blizzardWarcraftRumbleSignature)) {
		return "Blizzard"
	}
	state.go406Exclude(go406ExcludeBlizzard)
	return ""
}
