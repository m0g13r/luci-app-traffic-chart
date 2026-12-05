package traffic

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadCaptureMACMapValidatesAndReloads(t *testing.T) {
	outDir := t.TempDir()
	path := filepath.Join(outDir, captureMACMapFile)
	content := "192.0.2.10\t02:00:00:00:00:10\n" +
		"2001:db8::10\t02-00-00-00-00-11\n" +
		"not-an-ip\t02:00:00:00:00:12\n" +
		"192.0.2.12\t01:00:00:00:00:12\n" +
		"192.0.2.13\t00:00:00:00:00:00\n" +
		"192.0.2.14\t02:00:00:00:00:14\textra\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	a := &Aggregator{cfg: Config{OutputDir: outDir}}
	a.loadCaptureMACMap()
	want := map[string]string{
		hostIdentityAddrKey(netip.MustParseAddr("192.0.2.10")):   "02:00:00:00:00:10",
		hostIdentityAddrKey(netip.MustParseAddr("2001:db8::10")): "02:00:00:00:00:11",
	}
	if len(a.captureMACs) != len(want) {
		t.Fatalf("capture MAC map=%v, want %v", a.captureMACs, want)
	}
	for key, value := range want {
		if got := a.captureMACs[key]; got != value {
			t.Errorf("captureMACs[%q]=%q, want %q", key, got, value)
		}
	}

	if err := os.WriteFile(path, []byte("192.0.2.20\t02:00:00:00:00:20\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Set a clearly newer mtime to exercise the modification-time reload guard.
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	a.loadCaptureMACMap()
	if got := a.captureMACs[hostIdentityAddrKey(netip.MustParseAddr("192.0.2.20"))]; got != "02:00:00:00:00:20" {
		t.Fatalf("reloaded MAC=%q, want 02:00:00:00:00:20", got)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.loadCaptureMACMap()
	if len(a.captureMACs) != 0 {
		t.Fatalf("removed map file left stale entries: %v", a.captureMACs)
	}
}

func TestCaptureMACMapKeepsSameIPSeparatedByVLAN(t *testing.T) {
	outDir := t.TempDir()
	path := filepath.Join(outDir, captureMACMapFile)
	content := "192.0.2.30\t02:00:00:00:00:30\t10\n" +
		"192.0.2.30\t02:00:00:00:00:31\t20\n" +
		"192.0.2.30\t02:00:00:00:00:32\n" +
		"192.0.2.31\t02:00:00:00:00:33\t4096\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	a := &Aggregator{cfg: Config{OutputDir: outDir}}
	a.loadCaptureMACMap()
	ip := netip.MustParseAddr("192.0.2.30")
	checks := []struct {
		vlanID uint16
		known  bool
		want   string
	}{
		{vlanID: 10, known: true, want: "02:00:00:00:00:30"},
		{vlanID: 20, known: true, want: "02:00:00:00:00:31"},
		{vlanID: 30, known: true, want: "02:00:00:00:00:32"},
		{vlanID: 0, known: true, want: "02:00:00:00:00:32"},
		{known: false, want: "02:00:00:00:00:32"},
	}
	for _, check := range checks {
		if got := a.captureMACForFlow(ip, check.vlanID, check.known); got != check.want {
			t.Errorf("captureMACForFlow(%s, vlan=%d, known=%v)=%q, want %q", ip, check.vlanID, check.known, got, check.want)
		}
	}
	if got := len(a.captureMACs); got != 3 {
		t.Fatalf("loaded entries=%d, want 3 (invalid VLAN row must be rejected)", got)
	}
}

func TestCaptureMACTrackerWritesVLANScopedEntries(t *testing.T) {
	outDir := t.TempDir()
	tracker := newCaptureMACTracker(outDir)
	when := time.Unix(1_800_000_000, 0)
	ip := netip.MustParseAddr("192.0.2.40")
	tracker.observe(networkPacket{src: ip, vlanID: 10, vlanKnown: true}, [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x40}, true, when)
	tracker.observe(networkPacket{src: ip, vlanID: 20, vlanKnown: true}, [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x41}, true, when)
	if err := tracker.flush(when, true); err != nil {
		t.Fatal(err)
	}

	a := &Aggregator{cfg: Config{OutputDir: outDir}}
	a.loadCaptureMACMap()
	if got := a.captureMACForFlow(ip, 10, true); got != "02:00:00:00:00:40" {
		t.Fatalf("VLAN 10 MAC=%q, want 02:00:00:00:00:40", got)
	}
	if got := a.captureMACForFlow(ip, 20, true); got != "02:00:00:00:00:41" {
		t.Fatalf("VLAN 20 MAC=%q, want 02:00:00:00:00:41", got)
	}
}
