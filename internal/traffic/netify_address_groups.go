package traffic

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// netifyAddressGroups is the in-memory address-group index used by Netify
// flow expressions such as `local_ip == @staff`. Groups can mix IPv4, IPv6,
// CIDR prefixes, and 48-bit MAC addresses. Loading the Agent's external JSON
// configuration format is intentionally separate from this matcher.
type netifyAddressGroups struct {
	groups map[string]*netifyAddressGroup
}

type netifyAddressGroup struct {
	ips  []netip.Prefix
	macs map[string]struct{}
}

func newNetifyAddressGroups() *netifyAddressGroups {
	return &netifyAddressGroups{groups: make(map[string]*netifyAddressGroup)}
}

// Add inserts one address or prefix into a tagged group. The tag is stored
// case-insensitively and may be passed with or without the expression's '@'.
func (groups *netifyAddressGroups) Add(tag, rawAddress string) error {
	if groups == nil {
		return fmt.Errorf("address-group set is nil")
	}
	tag = strings.TrimPrefix(strings.TrimSpace(tag), "@")
	tag = strings.ToLower(tag)
	if tag == "" {
		return fmt.Errorf("address-group tag is empty")
	}
	rawAddress = strings.TrimSpace(rawAddress)
	if rawAddress == "" {
		return fmt.Errorf("address-group %q has an empty address", tag)
	}

	// Validate the member before mutating the set. This also keeps direct
	// Add callers from leaving an empty group behind on malformed input.
	var prefix netip.Prefix
	var macAddress string
	if parsedPrefix, err := netip.ParsePrefix(rawAddress); err == nil {
		prefix = normalizeSoftPrefix(parsedPrefix)
	} else if addr, addrErr := netip.ParseAddr(rawAddress); addrErr == nil {
		addr = addr.Unmap()
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	} else {
		mac, macErr := net.ParseMAC(rawAddress)
		if macErr != nil || len(mac) != 6 {
			if macErr == nil {
				macErr = fmt.Errorf("expected a 48-bit MAC address")
			}
			return fmt.Errorf("address-group %q: invalid address %q: %w", tag, rawAddress, macErr)
		}
		macAddress = strings.ToLower(mac.String())
	}

	group := groups.groups[tag]
	if group == nil {
		group = &netifyAddressGroup{macs: make(map[string]struct{})}
		groups.groups[tag] = group
	}
	if prefix.IsValid() {
		group.ips = append(group.ips, prefix)
	} else {
		group.macs[macAddress] = struct{}{}
	}
	return nil
}

func (groups *netifyAddressGroups) ContainsIP(tag string, addr netip.Addr) bool {
	if groups == nil || !addr.IsValid() {
		return false
	}
	group := groups.groups[strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tag), "@"))]
	if group == nil {
		return false
	}
	for _, prefix := range group.ips {
		if softPrefixContains(prefix, addr) {
			return true
		}
	}
	return false
}

func (groups *netifyAddressGroups) ContainsMAC(tag, rawMAC string) bool {
	if groups == nil || rawMAC == "" {
		return false
	}
	group := groups.groups[strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tag), "@"))]
	if group == nil {
		return false
	}
	mac, err := normalizeSoftMAC(rawMAC)
	if err != nil {
		return false
	}
	_, ok := group.macs[mac]
	return ok
}

// SetNetifyAddressGroups atomically replaces runtime-populated (stateless)
// address groups. Callers provide a tag-to-address-list map; each group may
// mix MAC, IPv4, IPv6, and CIDR entries. Stateful groups loaded from the
// address-groups.d directory are retained and merged into the published view.
// Invalid input rejects the complete runtime generation and leaves the prior
// stateful/stateless union active.
func (a *Aggregator) SetNetifyAddressGroups(entries map[string][]string) error {
	if a == nil {
		return fmt.Errorf("aggregator is nil")
	}
	next := newNetifyAddressGroups()
	for tag, addresses := range entries {
		for _, address := range addresses {
			if err := next.Add(tag, address); err != nil {
				return err
			}
		}
	}
	a.netifyConfigurationMu.Lock()
	defer a.netifyConfigurationMu.Unlock()
	a.netifyAddressGroupsMu.Lock()
	a.netifyAddressGroupsStateless = next
	a.netifyAddressGroups = mergeNetifyAddressGroups(a.netifyAddressGroupsStateful, a.netifyAddressGroupsStateless)
	a.netifyAddressGroupsMu.Unlock()
	return nil
}

func mergeNetifyAddressGroups(stateful, stateless *netifyAddressGroups) *netifyAddressGroups {
	merged := newNetifyAddressGroups()
	for _, source := range []*netifyAddressGroups{stateful, stateless} {
		if source == nil {
			continue
		}
		for tag, group := range source.groups {
			if group == nil {
				continue
			}
			copyGroup := merged.groups[tag]
			if copyGroup == nil {
				copyGroup = &netifyAddressGroup{macs: make(map[string]struct{})}
				merged.groups[tag] = copyGroup
			}
			copyGroup.ips = append(copyGroup.ips, group.ips...)
			for mac := range group.macs {
				copyGroup.macs[mac] = struct{}{}
			}
		}
	}
	return merged
}

func (a *Aggregator) netifyAddressGroupsSnapshot() *netifyAddressGroups {
	if a == nil {
		return nil
	}
	a.netifyAddressGroupsMu.RLock()
	groups := a.netifyAddressGroups
	a.netifyAddressGroupsMu.RUnlock()
	return groups
}
