//go:build !linux

package traffic

import "net/netip"

func sendIPv6EchoProbes([]netip.Addr) {}
