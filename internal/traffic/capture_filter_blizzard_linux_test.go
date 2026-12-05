//go:build linux

package traffic

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestNativeCaptureBPFIncludesGo408BlizzardUDPServiceCandidates(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		raw  []byte
		want bool
	}{
		{"IPv4 Rumble UDP 1119", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 1119, []byte{1}), true},
		{"IPv4 WoW UDP 3724", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 3724, []byte{1}), true},
		{"IPv4 Blizzard UDP 8085", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 8085, []byte{1}), true},
		{"IPv6 Rumble UDP 1119", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 1119, []byte{1}), true},
		{"IPv6 WoW UDP 3724", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 3724, []byte{1}), true},
		{"IPv6 Blizzard UDP 8085", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 8085, []byte{1}), true},
		{"unrelated UDP", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 65000, []byte{1}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeFilterAccepts(filter, tc.raw); got != tc.want {
				t.Fatalf("filter accept=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestGo408BlizzardCaptureToDPIFlowMapEndToEnd(t *testing.T) {
	filter, err := buildIPTransportFilter()
	if err != nil {
		t.Fatal(err)
	}

	rumble := make([]byte, 18)
	binary.LittleEndian.PutUint32(rumble[14:18], 1)
	wowTCP := append(append([]byte(nil), blizzardWorldOfWarcraftSignature...), 0x00, 0x01)

	cases := []struct {
		name    string
		raw     []byte
		wantApp string
		wantID  uint16
	}{
		{"IPv4 WoW TCP 3724", makeIPv4TCP("192.0.2.10", "198.51.100.20", 50000, 3724, 1, wowTCP), "WorldOfWarcraft", 76},
		{"IPv6 WoW TCP 3724", makeIPv6TCP("2001:db8::10", "2001:db8::20", 50000, 3724, 1, wowTCP), "WorldOfWarcraft", 76},
		{"IPv4 Rumble UDP 1119", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 1119, rumble), "Blizzard", 433},
		{"IPv4 Rumble UDP 3724", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 3724, rumble), "Blizzard", 433},
		{"IPv4 Rumble UDP 8085", makeIPv4UDP("192.0.2.10", "198.51.100.20", 50000, 8085, rumble), "Blizzard", 433},
		{"IPv6 Rumble UDP 1119", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 1119, rumble), "Blizzard", 433},
		{"IPv6 Rumble UDP 3724", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 3724, rumble), "Blizzard", 433},
		{"IPv6 Rumble UDP 8085", makeIPv6UDP("2001:db8::10", "2001:db8::20", 50000, 8085, rumble), "Blizzard", 433},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Stage 1: the actual generated classic-BPF program must admit it.
			if !nativeFilterAccepts(filter, tc.raw) {
				t.Fatal("capture BPF rejected the packet before userspace")
			}
			// Stage 2: the AF_PACKET SOCK_DGRAM payload must parse as a transport packet.
			packet, ok := parseNetworkPacket(tc.raw)
			if !ok {
				t.Fatal("capture packet parser rejected BPF-admitted packet")
			}
			// Stage 3: native DPI processes the parsed packet and publishes a bidirectional flow entry.
			reader := newNativeDPIReader("")
			now := time.Unix(1_801_400_000, 0)
			if !reader.processPacket(packet, now) {
				t.Fatal("native DPI did not report a classification")
			}
			key := tupleKey(protocolName(packet.protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
			entry, ok := reader.entries[key]
			if !ok {
				t.Fatal("classified flow missing from native DPI flow map")
			}
			if entry.App != tc.wantApp || entry.ProtocolID != tc.wantID || entry.MasterID != tc.wantID {
				t.Fatalf("flow map app/ID/master = %q/%d/%d, want %q/%d/%d",
					entry.App, entry.ProtocolID, entry.MasterID, tc.wantApp, tc.wantID, tc.wantID)
			}
		})
	}
}
