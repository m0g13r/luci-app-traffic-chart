package traffic

import (
	"net/netip"
	"sort"
	"strings"
)

// netifyApplicationMetadata is deliberately separate from netifyProtocolInfo:
// an application catalog ID is not a Netify protocol ID. The IDs and tags
// below are from the Netify Agent application catalog (checked 2026-12-01).
type netifyApplicationMetadata struct {
	ID                    uint32
	Tag                   string
	ApplicationCategoryID uint32
}

func netifyApplicationMetadataForLabel(app string) (netifyApplicationMetadata, bool) {
	app = strings.TrimSuffix(strings.TrimSpace(app), warningMarker)
	switch strings.ToLower(app) {
	case "digitalocean":
		return netifyApplicationMetadata{ID: 10316, Tag: "netify.digitalocean", ApplicationCategoryID: 36}, true // Hosting
	case "mozilla":
		return netifyApplicationMetadata{ID: 12023, Tag: "netify.mozilla", ApplicationCategoryID: 5}, true // Business
	case "discord":
		return netifyApplicationMetadata{ID: 10287, Tag: "netify.discord", ApplicationCategoryID: 17}, true // Messaging
	case "github":
		return netifyApplicationMetadata{ID: 10002, Tag: "netify.github", ApplicationCategoryID: 27}, true // Technology
	case "free fire":
		return netifyApplicationMetadata{ID: 12213, Tag: "netify.free-fire", ApplicationCategoryID: 12}, true // Games
	default:
		return netifyApplicationMetadata{}, false
	}
}

type ndpiContentMatch struct {
	DetectorID  ndpiProtocolID
	Application string
}

func ndpi414ContentMatch(host string, remote netip.Addr) (ndpiContentMatch, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	switch {
	// Facebook's services use several first-party and CDN hostnames. These
	// are application/content matches only: do not fabricate an nDPI or
	// Netify protocol ID for a hostname classification.
	case ndpiHostSuffixMatch(host, "facebook.com"),
		ndpiHostSuffixMatch(host, "fb.com"),
		ndpiHostSuffixMatch(host, "fbcdn.net"),
		ndpiHostSuffixMatch(host, "fbsbx.com"),
		ndpiHostSuffixMatch(host, "fbsbx.net"),
		ndpiHostSuffixMatch(host, "messenger.com"):
		return ndpiContentMatch{Application: "Facebook"}, true
	case ndpiHostSuffixMatch(host, "digitalocean.com"):
		return ndpiContentMatch{DetectorID: ndpiProtoDigitalOcean, Application: "DigitalOcean"}, true
	case ndpiHostSuffixMatch(host, "mozilla.com"),
		ndpiHostSuffixMatch(host, "mozilla.net"),
		ndpiHostSuffixMatch(host, "mozilla.org"),
		ndpiHostSuffixMatch(host, "mozgcp.net"):
		return ndpiContentMatch{DetectorID: ndpiProtoMozilla, Application: "Mozilla"}, true
	case ndpiHostSuffixMatch(host, "vivox.com"):
		return ndpiContentMatch{DetectorID: ndpiProtoVivox, Application: "Vivox"}, true
	case ndpiHostSuffixMatch(host, "rutube.ru"):
		return ndpiContentMatch{DetectorID: ndpiProtoRUTUBE, Application: "RUTUBE"}, true
	}

	if ndpi414DigitalOceanIPv4(remote) {
		return ndpiContentMatch{DetectorID: ndpiProtoDigitalOcean, Application: "DigitalOcean"}, true
	}
	if ndpi414VivoxIPv4(remote) {
		return ndpiContentMatch{DetectorID: ndpiProtoVivox, Application: "Vivox"}, true
	}
	return ndpiContentMatch{}, false
}

func ndpiHostSuffixMatch(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

type ndpiIPv4Range struct {
	first uint32
	last  uint32
}

func ndpiIPv4Value(address netip.Addr) (uint32, bool) {
	if !address.IsValid() {
		return 0, false
	}
	address = address.Unmap()
	if !address.Is4() {
		return 0, false
	}
	bytes := address.As4()
	return uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3]), true
}

func ndpiIPv4RangeContains(ranges []ndpiIPv4Range, address netip.Addr) bool {
	value, ok := ndpiIPv4Value(address)
	if !ok {
		return false
	}
	index := sort.Search(len(ranges), func(i int) bool { return ranges[i].last >= value })
	return index < len(ranges) && ranges[index].first <= value
}

// These 94 adjacent/overlapping ranges are an exact lossless coalescing of
// the 1,025 IPv4 CIDRs in nDPI 4.14's generated
// src/lib/inc_generated/ndpi_digitalocean_match.c.inc. The source table is
// pinned to nDPI 4.14; no current public IP feed is substituted at runtime.
var ndpi414DigitalOceanIPv4Ranges = []ndpiIPv4Range{
	{0x05656000, 0x05656bff},
	{0x18904000, 0x189047ff},
	{0x18904a00, 0x18907fff},
	{0x18c74000, 0x18c77fff},
	{0x258b0000, 0x258b1fff},
	{0x2d370000, 0x2d37ffff},
	{0x2e650000, 0x2e65ffff},
	{0x40178000, 0x4017ffff},
	{0x40e10000, 0x40e17fff},
	{0x40e24000, 0x40e27fff},
	{0x40e30000, 0x40e3bfff},
	{0x43cd8000, 0x43cdbfff},
	{0x43cf4400, 0x43cf5fff},
	{0x44b70000, 0x44b7ffff},
	{0x45373000, 0x453733ff},
	{0x45373600, 0x453737ff},
	{0x45373a00, 0x45373fff},
	{0x50f08000, 0x50f08fff},
	{0x52c40000, 0x52c40fff},
	{0x5f550100, 0x5f553fff},
	{0x67fd9100, 0x67fd93ff},
	{0x68830000, 0x6883ffff},
	{0x68ec0000, 0x68ecffff},
	{0x68f80000, 0x68f8ffff},
	{0x6baa0000, 0x6baaffff},
	{0x80c70000, 0x80c7ffff},
	{0x867a0000, 0x867a7fff},
	{0x86c78200, 0x86c7ffff},
	{0x86d10000, 0x86d1ffff},
	{0x89b80000, 0x89b8fbff},
	{0x89b8fe00, 0x89b8ffff},
	{0x8a440000, 0x8a441fff},
	{0x8a442400, 0x8a44ffff},
	{0x8ac50000, 0x8ac5f3ff},
	{0x8ac5fc00, 0x8ac5ffff},
	{0x8b3b0000, 0x8b3bffff},
	{0x8d00a900, 0x8d00aaff},
	{0x8e5d0000, 0x8e5dffff},
	{0x8f6e8000, 0x8f6effff},
	{0x8fc60000, 0x8fc6fbff},
	{0x8ff48000, 0x8ff4bfff},
	{0x8ff4c400, 0x8ff4d7ff},
	{0x8ff4da00, 0x8ff4daff},
	{0x8ff4dc00, 0x8ff4dfff},
	{0x907ec000, 0x907effff},
	{0x92b98000, 0x92b9bfff},
	{0x92be0000, 0x92beb3ff},
	{0x92beb800, 0x92beffff},
	{0x93b68000, 0x93b6ffff},
	{0x982a8000, 0x982affff},
	{0x9de60000, 0x9de6ffff},
	{0x9df50000, 0x9df5ffff},
	{0x9f410000, 0x9f41ffff},
	{0x9f590000, 0x9f5937ff},
	{0x9f594000, 0x9f59ffff},
	{0x9fcb0000, 0x9fcbffff},
	{0x9fdf0000, 0x9fdffbff},
	{0xa1230000, 0xa123ffff},
	{0xa2f30000, 0xa2f3afff},
	{0xa2f3b100, 0xa2f3b1ff},
	{0xa2f3b800, 0xa2f3bbff},
	{0xa2f3c000, 0xa2f3ffff},
	{0xa32f0800, 0xa32f0bff},
	{0xa45a8000, 0xa45af7ff},
	{0xa45afc00, 0xa45affff},
	{0xa45c4000, 0xa45cffff},
	{0xa5160000, 0xa516ffff},
	{0xa5e30000, 0xa5e3ffff},
	{0xa5e82000, 0xa5e8bfff},
	{0xa7470000, 0xa747ffff},
	{0xa7630000, 0xa763ffff},
	{0xa7ac0000, 0xa7acffff},
	{0xaa408000, 0xaa40ffff},
	{0xae8a0000, 0xae8a7fff},
	{0xb23e0000, 0xb23effff},
	{0xb2800000, 0xb280ffff},
	{0xb90eb800, 0xb90ebbff},
	{0xbca60000, 0xbca6ffff},
	{0xbce28000, 0xbce2ffff},
	{0xc0223800, 0xc0223fff},
	{0xc051d000, 0xc051dfff},
	{0xc0f18000, 0xc0f1a3ff},
	{0xc0f1a500, 0xc0f1ffff},
	{0xc6c74000, 0xc6c762ff},
	{0xc6c76400, 0xc6c77fff},
	{0xc6d36000, 0xc6d36eff},
	{0xc6d37000, 0xc6d37fff},
	{0xcc301000, 0xcc301fff},
	{0xce510000, 0xce511fff},
	{0xcebd0000, 0xcebdffff},
	{0xcf9ac000, 0xcf9affff},
	{0xd0442400, 0xd04427ff},
	{0xd1260000, 0xd126ffff},
	{0xd1618000, 0xd161bfff},
}

var ndpi414VivoxIPv4Ranges = []ndpiIPv4Range{
	{0x55ec6000, 0x55ec67ff}, // 85.236.96.0/21
	{0xbc2a5f00, 0xbc2a5fff}, // 188.42.95.0/24
	{0xbc2a9300, 0xbc2a93ff}, // 188.42.147.0/24
}

func ndpi414DigitalOceanIPv4(address netip.Addr) bool {
	return ndpiIPv4RangeContains(ndpi414DigitalOceanIPv4Ranges, address)
}

func ndpi414VivoxIPv4(address netip.Addr) bool {
	return ndpiIPv4RangeContains(ndpi414VivoxIPv4Ranges, address)
}
