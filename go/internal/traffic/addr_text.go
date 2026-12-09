package traffic

import (
	"net/netip"
	"strconv"
	"sync"
)

// addrTextCacheMax bounds each address-text cache. A router sees a limited set
// of LAN clients plus a long tail of remote servers; when the bound is reached
// the cache is simply restarted, so memory stays small (a few hundred KiB at
// most) and a scan with thousands of one-shot addresses cannot grow it.
const addrTextCacheMax = 4096

// addrTextCache memoizes a pure netip.Addr -> string conversion. The aggregator
// formats the same few hundred addresses on every poll (flow key, tuple keys,
// SNI keys, label keys); caching removes those per-poll heap allocations and the
// GC work they cause without changing any produced text.
type addrTextCache struct {
	mu sync.RWMutex
	m  map[netip.Addr]string
}

func (c *addrTextCache) load(ip netip.Addr) (string, bool) {
	c.mu.RLock()
	s, ok := c.m[ip]
	c.mu.RUnlock()
	return s, ok
}

func (c *addrTextCache) store(ip netip.Addr, s string) {
	c.mu.Lock()
	if c.m == nil || len(c.m) >= addrTextCacheMax {
		c.m = make(map[netip.Addr]string, 256)
	}
	c.m[ip] = s
	c.mu.Unlock()
}

var (
	addrStringCache   addrTextCache // netip.Addr.String()
	addrExpandedCache addrTextCache // expandIPv6 (eight zero-padded groups)
)

// addrString returns ip.String() without re-formatting known addresses.
func addrString(ip netip.Addr) string {
	if s, ok := addrStringCache.load(ip); ok {
		return s
	}
	s := ip.String()
	addrStringCache.store(ip, s)
	return s
}

const hexDigits = "0123456789abcdef"

// expandIPv6Uncached formats the eight 16-bit groups of an IPv6 address as
// fixed-width lowercase hex separated by colons (the AWK v6full form). It is
// byte-for-byte identical to the previous Sprintf("%04x")+Join implementation
// but needs a single 39-byte allocation instead of about a dozen.
func expandIPv6Uncached(ip netip.Addr) string {
	if !ip.Is6() {
		return ip.String()
	}
	b := ip.As16()
	var out [39]byte
	o := 0
	for i := 0; i < 8; i++ {
		if i > 0 {
			out[o] = ':'
			o++
		}
		hi, lo := b[2*i], b[2*i+1]
		out[o+0] = hexDigits[hi>>4]
		out[o+1] = hexDigits[hi&0x0f]
		out[o+2] = hexDigits[lo>>4]
		out[o+3] = hexDigits[lo&0x0f]
		o += 4
	}
	return string(out[:])
}

// appendUint16 appends the decimal form of v (what fmt's %d produced).
func appendUint16(dst []byte, v uint16) []byte {
	return strconv.AppendUint(dst, uint64(v), 10)
}

// appendAppTupleAddr formats ip using the exact appTupleAddrKey representation
// into dst without allocating.
func appendAppTupleAddr(dst []byte, ip netip.Addr) []byte {
	if ip.Is4() {
		b := ip.As4()
		dst = strconv.AppendUint(dst, uint64(b[0]), 10)
		dst = append(dst, '.')
		dst = strconv.AppendUint(dst, uint64(b[1]), 10)
		dst = append(dst, '.')
		dst = strconv.AppendUint(dst, uint64(b[2]), 10)
		dst = append(dst, '.')
		return strconv.AppendUint(dst, uint64(b[3]), 10)
	}
	if ip.Is6() && ip.Zone() == "" {
		b := ip.As16()
		for i := 0; i < 8; i++ {
			if i > 0 {
				dst = append(dst, ':')
			}
			hi, lo := b[2*i], b[2*i+1]
			dst = append(dst, hexDigits[hi>>4], hexDigits[hi&0x0f], hexDigits[lo>>4], hexDigits[lo&0x0f])
		}
		return dst
	}
	return append(dst, appTupleAddrKey(ip)...)
}

func appendFlowTupleAddrKey(dst []byte, proto string, src, dstIP netip.Addr, sport, dport uint16) []byte {
	dst = append(dst, proto...)
	dst = append(dst, '|')
	dst = appendAppTupleAddr(dst, src)
	dst = append(dst, '|')
	dst = appendAppTupleAddr(dst, dstIP)
	dst = append(dst, '|')
	dst = appendUint16(dst, sport)
	dst = append(dst, '|')
	return appendUint16(dst, dport)
}

func appendSNITupleAddrKey(dst []byte, client, server netip.Addr, sport, dport uint16) []byte {
	dst = appendAppTupleAddr(dst, client)
	dst = append(dst, '|')
	dst = appendAppTupleAddr(dst, server)
	dst = append(dst, '|')
	dst = appendUint16(dst, sport)
	dst = append(dst, '|')
	return appendUint16(dst, dport)
}

func appendSNIPairAddrKey(dst []byte, client, server netip.Addr) []byte {
	dst = appendAppTupleAddr(dst, client)
	dst = append(dst, '|')
	return appendAppTupleAddr(dst, server)
}
