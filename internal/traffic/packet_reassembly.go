package traffic

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sort"
	"time"
)

const (
	ipFragmentTTL          = 30 * time.Second
	ipFragmentMaxDatagrams = 128
	ipFragmentMaxPieces    = 128
	ipFragmentMaxBuffered  = 4 << 20
)

type ipFragment struct {
	version  uint8
	src      netip.Addr
	dst      netip.Addr
	id       uint32
	protocol uint8
	offset   int
	more     bool
	payload  []byte
	maxSize  int
	atomic   bool
}

type ipFragmentKey struct {
	iface     string
	version   uint8
	src       netip.Addr
	dst       netip.Addr
	id        uint32
	protocol  uint8 // IPv4 reassembly keys include the protocol; IPv6 uses source/destination/ID.
	vlanID    uint16
	vlanKnown bool
}

type ipFragmentPiece struct {
	offset  int
	payload []byte
	more    bool
}

type ipFragmentDatagram struct {
	protocol uint8
	pieces   []ipFragmentPiece
	bytes    int
	finalLen int
	maxSize  int
	last     time.Time
}

type ipFragmentReassembler struct {
	datagrams   map[ipFragmentKey]*ipFragmentDatagram
	buffered    int
	evicted     uint64
	overlapped  uint64
	expired     uint64
	invalidated uint64
}

func newIPFragmentReassembler() *ipFragmentReassembler {
	return &ipFragmentReassembler{datagrams: make(map[ipFragmentKey]*ipFragmentDatagram)}
}

// process decodes ordinary packets directly and reassembles fragmented IP
// datagrams before transport parsing. The interface is part of the key so
// fragments observed on separate capture interfaces cannot be combined.
func (r *ipFragmentReassembler) process(iface string, raw []byte, now time.Time) (networkPacket, bool) {
	return r.processVLAN(iface, raw, now, 0, false)
}

// processVLAN keeps VLAN identity in the fragment cache key and restores it
// after direct decoding, atomic-fragment handling, or full IP reassembly.
func (r *ipFragmentReassembler) processVLAN(iface string, raw []byte, now time.Time, vlanID uint16, vlanKnown bool) (networkPacket, bool) {
	withVLAN := func(packet networkPacket, ok bool) (networkPacket, bool) {
		if ok {
			packet.vlanID, packet.vlanKnown = vlanID, vlanKnown
		}
		return packet, ok
	}
	fragment, candidate, valid := inspectIPFragment(raw)
	if !candidate {
		return withVLAN(parseNetworkPacket(raw))
	}
	if !valid {
		return networkPacket{}, false
	}
	if fragment.atomic {
		return withVLAN(parseNetworkPacket(raw))
	}
	if r == nil {
		return networkPacket{}, false
	}
	if r.datagrams == nil {
		r.datagrams = make(map[ipFragmentKey]*ipFragmentDatagram)
	}
	r.clean(now)

	payloadLen := len(fragment.payload)
	end := fragment.offset + payloadLen
	if payloadLen == 0 || fragment.offset < 0 || end > fragment.maxSize {
		return networkPacket{}, false
	}
	if fragment.more && payloadLen%8 != 0 {
		return networkPacket{}, false
	}

	protocolKey := uint8(0)
	if fragment.version == 4 {
		protocolKey = fragment.protocol
	}
	key := ipFragmentKey{
		iface: iface, version: fragment.version, src: fragment.src, dst: fragment.dst,
		id: fragment.id, protocol: protocolKey, vlanID: vlanID, vlanKnown: vlanKnown,
	}
	state := r.datagrams[key]
	if state == nil {
		for len(r.datagrams) >= ipFragmentMaxDatagrams {
			r.evictOldest()
		}
		state = &ipFragmentDatagram{protocol: fragment.protocol, finalLen: -1, maxSize: fragment.maxSize, last: now}
		r.datagrams[key] = state
	} else if state.protocol != fragment.protocol {
		r.remove(key)
		r.invalidated++
		return networkPacket{}, false
	}
	state.last = now
	if fragment.maxSize < state.maxSize {
		state.maxSize = fragment.maxSize
	}
	if state.finalLen > state.maxSize || state.bytes > state.maxSize {
		r.remove(key)
		r.invalidated++
		return networkPacket{}, false
	}
	for _, piece := range state.pieces {
		if piece.offset+len(piece.payload) > state.maxSize {
			r.remove(key)
			r.invalidated++
			return networkPacket{}, false
		}
	}

	if state.finalLen >= 0 {
		if end > state.finalLen || (fragment.more && end >= state.finalLen) || (!fragment.more && end != state.finalLen) {
			r.remove(key)
			r.invalidated++
			return networkPacket{}, false
		}
	}
	if !fragment.more {
		if state.finalLen >= 0 && state.finalLen != end {
			r.remove(key)
			r.invalidated++
			return networkPacket{}, false
		}
		state.finalLen = end
		for _, piece := range state.pieces {
			if piece.offset+len(piece.payload) > end {
				r.remove(key)
				r.invalidated++
				return networkPacket{}, false
			}
		}
	}

	for _, piece := range state.pieces {
		pieceEnd := piece.offset + len(piece.payload)
		if fragment.offset == piece.offset && end == pieceEnd && fragment.more == piece.more && bytes.Equal(fragment.payload, piece.payload) {
			return networkPacket{}, false // Exact retransmission; keep waiting for uncovered bytes.
		}
		if fragment.offset < pieceEnd && end > piece.offset {
			r.remove(key)
			r.overlapped++
			return networkPacket{}, false
		}
	}
	if len(state.pieces) >= ipFragmentMaxPieces || state.bytes+payloadLen > state.maxSize || r.buffered+payloadLen > ipFragmentMaxBuffered {
		r.remove(key)
		r.evicted++
		return networkPacket{}, false
	}
	copyOfPayload := append([]byte(nil), fragment.payload...)
	state.pieces = append(state.pieces, ipFragmentPiece{offset: fragment.offset, payload: copyOfPayload, more: fragment.more})
	state.bytes += payloadLen
	r.buffered += payloadLen

	if state.finalLen < 0 {
		return networkPacket{}, false
	}
	sort.Slice(state.pieces, func(i, j int) bool { return state.pieces[i].offset < state.pieces[j].offset })
	covered := 0
	for _, piece := range state.pieces {
		if piece.offset != covered {
			return networkPacket{}, false
		}
		covered += len(piece.payload)
	}
	if covered != state.finalLen {
		return networkPacket{}, false
	}

	reassembled := make([]byte, 0, state.finalLen)
	for _, piece := range state.pieces {
		reassembled = append(reassembled, piece.payload...)
	}
	protocol := state.protocol
	r.remove(key)
	packet, ok := decodeReassembledIPPayload(fragment.version, fragment.src, fragment.dst, protocol, reassembled)
	if ok {
		packet.vlanID, packet.vlanKnown = vlanID, vlanKnown
	}
	return packet, ok
}

func (r *ipFragmentReassembler) clean(now time.Time) {
	if r == nil || len(r.datagrams) == 0 {
		return
	}
	for key, state := range r.datagrams {
		if now.Sub(state.last) >= ipFragmentTTL || now.Before(state.last) && now.Sub(state.last) <= -ipFragmentTTL {
			r.remove(key)
			r.expired++
		}
	}
}

func (r *ipFragmentReassembler) remove(key ipFragmentKey) {
	if state := r.datagrams[key]; state != nil {
		r.buffered -= state.bytes
		if r.buffered < 0 {
			r.buffered = 0
		}
		delete(r.datagrams, key)
	}
}

func (r *ipFragmentReassembler) evictOldest() {
	var oldestKey ipFragmentKey
	var oldest time.Time
	first := true
	for key, state := range r.datagrams {
		if first || state.last.Before(oldest) {
			oldestKey, oldest, first = key, state.last, false
		}
	}
	if !first {
		r.remove(oldestKey)
		r.evicted++
	}
}

func inspectIPFragment(raw []byte) (ipFragment, bool, bool) {
	if len(raw) == 0 {
		return ipFragment{}, false, false
	}
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 20 {
			return ipFragment{}, false, false
		}
		field := binary.BigEndian.Uint16(raw[6:8])
		candidate := field&(0x2000|0x1fff) != 0 || field&0x8000 != 0
		if !candidate {
			return ipFragment{}, false, true
		}
		headerLen := int(raw[0]&0x0f) * 4
		totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if headerLen < 20 || headerLen > len(raw) || totalLen < headerLen || totalLen > len(raw) || field&0x8000 != 0 || field&0x4000 != 0 {
			return ipFragment{}, true, false
		}
		payload := raw[headerLen:totalLen]
		offset := int(field&0x1fff) * 8
		more := field&0x2000 != 0
		maxSize := 65535 - headerLen
		if len(payload) == 0 || more && len(payload)%8 != 0 || offset+len(payload) > maxSize {
			return ipFragment{}, true, false
		}
		var src, dst [4]byte
		copy(src[:], raw[12:16])
		copy(dst[:], raw[16:20])
		return ipFragment{version: 4, src: netip.AddrFrom4(src), dst: netip.AddrFrom4(dst), id: uint32(binary.BigEndian.Uint16(raw[4:6])), protocol: raw[9], offset: offset, more: more, payload: payload, maxSize: maxSize}, true, true
	case 6:
		if len(raw) < 40 {
			return ipFragment{}, false, false
		}
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		if payloadLen == 0 || 40+payloadLen > len(raw) {
			return ipFragment{}, false, false
		}
		var src, dst [16]byte
		copy(src[:], raw[8:24])
		copy(dst[:], raw[24:40])
		protocol := raw[6]
		offset, end := 40, 40+payloadLen
		for extensions := 0; extensions < 8; extensions++ {
			switch protocol {
			case 0, 43, 60, 135:
				if offset+2 > end {
					return ipFragment{}, false, false
				}
				next := raw[offset]
				extLen := (int(raw[offset+1]) + 1) * 8
				if extLen < 8 || offset+extLen > end {
					return ipFragment{}, false, false
				}
				protocol, offset = next, offset+extLen
			case 51:
				if offset+2 > end {
					return ipFragment{}, false, false
				}
				next := raw[offset]
				extLen := (int(raw[offset+1]) + 2) * 4
				if extLen < 8 || offset+extLen > end {
					return ipFragment{}, false, false
				}
				protocol, offset = next, offset+extLen
			case 44:
				if offset+8 > end {
					return ipFragment{}, true, false
				}
				field := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
				if raw[offset+1] != 0 || field&0x0006 != 0 {
					return ipFragment{}, true, false
				}
				fragmentOffset := int(field & 0xfff8)
				more := field&1 != 0
				fragmentPayload := raw[offset+8 : end]
				if fragmentOffset == 0 && !more {
					return ipFragment{atomic: true}, true, true
				}
				maxSize := 65535 - (offset - 40) - 8
				if len(fragmentPayload) == 0 || more && len(fragmentPayload)%8 != 0 || fragmentOffset+len(fragmentPayload) > maxSize {
					return ipFragment{}, true, false
				}
				return ipFragment{version: 6, src: netip.AddrFrom16(src), dst: netip.AddrFrom16(dst), id: binary.BigEndian.Uint32(raw[offset+4 : offset+8]), protocol: raw[offset], offset: fragmentOffset, more: more, payload: fragmentPayload, maxSize: maxSize}, true, true
			default:
				return ipFragment{}, false, true
			}
		}
		return ipFragment{}, false, true
	default:
		return ipFragment{}, false, false
	}
}

func decodeReassembledIPPayload(version uint8, src, dst netip.Addr, protocol uint8, payload []byte) (networkPacket, bool) {
	if version == 6 {
		var ok bool
		protocol, payload, ok = stripIPv6ExtensionHeaders(protocol, payload)
		if !ok {
			return networkPacket{}, false
		}
	}
	return parseTransportPayload(src, dst, protocol, payload)
}
