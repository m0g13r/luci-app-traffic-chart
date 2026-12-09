package traffic

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeepAuditVLANDualVLANActivityRefreshesAmbiguousTupleTTL(t *testing.T) {
	out := t.TempDir()
	tracker := newNativeVLANTracker(out, "")
	base := time.Unix(1_800_000_100, 0)
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 50000, dstPort: 443, vlanKnown: true,
	}

	packet.vlanID = 10
	tracker.observe(packet, base)
	packet.vlanID = 20
	tracker.observe(packet, base.Add(time.Second))
	tracker.observe(packet, base.Add(60*time.Second)) // live traffic continues only on VLAN 20

	if err := tracker.flush(base.Add(91*time.Second), true); err != nil {
		t.Fatalf("flush active ambiguous tuple: %v", err)
	}
	if len(tracker.flows) != 2 {
		t.Fatalf("active ambiguous tuple expired after traffic on its secondary VLAN: rows=%d, want forward+reverse retained", len(tracker.flows))
	}
	for key, state := range tracker.flows {
		if state == nil || !state.ambiguous {
			t.Fatalf("tuple %q lost ambiguity while its secondary VLAN was still active: %#v", key.stringKey(), state)
		}
		if want := base.Add(150 * time.Second); !state.expires.Equal(want) {
			t.Fatalf("tuple %q expiry=%s, want refreshed expiry %s", key.stringKey(), state.expires, want)
		}
	}
	data, err := os.ReadFile(filepath.Join(out, nativeVLANMapFile))
	if err != nil {
		t.Fatalf("read VLAN map: %v", err)
	}
	if strings.TrimSpace(string(data)) != "" {
		t.Fatalf("ambiguous tuple was exported as a VLAN mapping: %q", data)
	}
}
