package traffic

import (
	"net/netip"
)

// Flow is one nf_conntrack entry. The first tuple/counter set is the original
// direction; the second set is the reply direction.
type Flow struct {
	Protocol string
	State    string
	Src      netip.Addr
	Dst      netip.Addr
	// SrcMAC/DstMAC are optional layer-2 endpoints supplied by capture paths
	// that can associate Ethernet addresses with the conntrack tuple.
	SrcMAC         string
	DstMAC         string
	ReplySrc       netip.Addr
	ReplyDst       netip.Addr
	SrcPort        uint16
	DstPort        uint16
	ReplySPort     uint16
	ReplyDPort     uint16
	Bytes          [2]uint64
	Packets        [2]uint64
	ConntrackID    uint32
	HasConntrackID bool
	Fwmark         uint32
	Zone           string
	ExtraID        string
	// VLANID is populated from AF_PACKET auxiliary metadata joined by tuple.
	// HasVLANID distinguishes an observed untagged VLAN 0 flow from missing
	// capture metadata.
	VLANID    uint16
	HasVLANID bool
	// snapshotUnchanged is set only when the current complete ctnetlink dump
	// contains byte-identical attributes (apart from CTA_TIMEOUT) to the prior
	// complete dump. It is an internal FASTPATH hint, never part of Flow.Key.
	snapshotUnchanged bool
}

func (f Flow) Key() string {
	// Byte-identical to the previous
	//   fmt.Sprintf("%s|%s|%s|%d|%d|zone=%s|%s", ...) [+ "|vlan=%d"]
	// but built in one stack buffer from cached address text: this runs for
	// every conntrack flow on every poll.
	var buf [192]byte
	b := append(buf[:0], f.Protocol...)
	b = append(b, '|')
	b = append(b, addrString(f.Src)...)
	b = append(b, '|')
	b = append(b, addrString(f.Dst)...)
	b = append(b, '|')
	b = appendUint16(b, f.SrcPort)
	b = append(b, '|')
	b = appendUint16(b, f.DstPort)
	b = append(b, "|zone="...)
	b = append(b, f.Zone...)
	b = append(b, '|')
	b = append(b, f.ExtraID...)
	if f.HasVLANID {
		b = append(b, "|vlan="...)
		b = appendUint16(b, f.VLANID)
	}
	return string(b)
}
