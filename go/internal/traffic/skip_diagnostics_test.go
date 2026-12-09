package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func publicFlow(src, dst string, bytes [2]uint64) Flow {
	return Flow{
		Protocol: "tcp",
		State:    "ESTABLISHED",
		Src:      netip.MustParseAddr(src),
		Dst:      netip.MustParseAddr(dst),
		SrcPort:  51000,
		DstPort:  443,
		Bytes:    bytes,
		Packets:  [2]uint64{10, 10},
	}
}

func TestSkipDiagnosticsWarmBaselineDeltaResetAndTop(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	f := publicFlow("198.51.100.8", "203.0.113.9", [2]uint64{300, 200})
	t0 := time.Unix(1800000000, 0)

	a.Poll([]Flow{f}, t0) // Warm pass: establish baseline, do not count old bytes.
	if a.skipBytes != 0 {
		t.Fatalf("warm skip bytes=%d, want 0", a.skipBytes)
	}

	f.Bytes = [2]uint64{400, 250}
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if a.skipBytes != 150 {
		t.Fatalf("skip bytes=%d, want 150", a.skipBytes)
	}
	rows := a.skipTopRows()
	if len(rows) != 1 || rows[0][0] != "198.51.100.8" || rows[0][1] != uint64(150) {
		t.Fatalf("skip top=%#v, want one source with 150 bytes", rows)
	}

	// A counter decrease is treated as a reset; the new total is the delta.
	f.Bytes = [2]uint64{60, 40}
	a.Poll([]Flow{f}, t0.Add(2*time.Second))
	if a.skipBytes != 250 {
		t.Fatalf("skip bytes after counter reset=%d, want 250", a.skipBytes)
	}

	snapshot := a.BuildSnapshot(t0.Add(2*time.Second), 0)
	if snapshot.Rate.SkipBytes != 250 || len(snapshot.Rate.SkipTop) != 1 {
		t.Fatalf("snapshot skip diagnostics=%#v", snapshot.Rate)
	}
}

func TestSkipDiagnosticsFirstSeenAfterWarmAndStaleBaseline(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	t0 := time.Unix(1800000100, 0)
	a.Poll(nil, t0)

	f := publicFlow("198.51.100.10", "203.0.113.10", [2]uint64{40, 60})
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if a.skipBytes != 100 {
		t.Fatalf("first-seen skip bytes=%d, want 100", a.skipBytes)
	}

	for i := 0; i < 4; i++ {
		a.Poll(nil, t0.Add(time.Duration(i+2)*time.Second))
	}
	if _, ok := a.skipBaselines[skipFlowKey(f)]; ok {
		t.Fatal("skip baseline survived more than three absent polls")
	}
	f.Bytes = [2]uint64{20, 30}
	a.Poll([]Flow{f}, t0.Add(7*time.Second))
	if a.skipBytes != 150 {
		t.Fatalf("reappearing stale flow bytes=%d, want 150", a.skipBytes)
	}
}

func TestNoCountTracksEstablishedIdleClassifiedFlowsPerPoll(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	f := Flow{
		Protocol: "tcp", State: "ESTABLISHED",
		Src: netip.MustParseAddr("192.168.1.22"), Dst: netip.MustParseAddr("8.8.8.8"),
		SrcPort: 53000, DstPort: 443,
	}
	t0 := time.Unix(1800000200, 0)
	a.Poll([]Flow{f}, t0)
	if a.noCount != 1 {
		t.Fatalf("noCount=%d, want 1", a.noCount)
	}
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if a.noCount != 1 {
		t.Fatalf("next-poll noCount=%d, want 1", a.noCount)
	}
	f.Bytes[0] = 1
	a.Poll([]Flow{f}, t0.Add(2*time.Second))
	if a.noCount != 0 {
		t.Fatalf("active-flow noCount=%d, want 0", a.noCount)
	}
}

func TestLegacyLocalAddressRangesAndNonHostFilter(t *testing.T) {
	a := NewAggregator(Config{LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}})
	for _, raw := range []string{"10.9.0.1", "172.20.0.1", "192.168.2.1", "169.254.1.1", "224.0.0.1", "fd00::1", "fe80::1"} {
		ip := netip.MustParseAddr(raw)
		if !a.isLAN(ip) {
			t.Errorf("isLAN(%s)=false, want true under legacy islocal() semantics", raw)
		}
	}
	for _, raw := range []string{"0.1.2.3", "127.0.0.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "ff02::1"} {
		ip := netip.MustParseAddr(raw)
		if !isNonHost(ip) {
			t.Errorf("isNonHost(%s)=false, want true under legacy nonhost() semantics", raw)
		}
	}
}

func TestResetClearsSkipTotalsButKeepsCounterBaselines(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	})
	t0 := time.Unix(1800000300, 0)
	f := publicFlow("198.51.100.20", "203.0.113.20", [2]uint64{100, 100})
	a.Poll([]Flow{f}, t0) // Warm baseline.
	f.Bytes = [2]uint64{140, 120}
	a.Poll([]Flow{f}, t0.Add(time.Second))
	if a.skipBytes != 60 {
		t.Fatalf("pre-reset skip bytes=%d, want 60", a.skipBytes)
	}

	a.Reset(t0.Add(2 * time.Second))
	if a.skipBytes != 0 || len(a.skipByIP) != 0 {
		t.Fatalf("reset did not clear skip diagnostics: bytes=%d byIP=%#v", a.skipBytes, a.skipByIP)
	}
	if _, ok := a.skipBaselines[skipFlowKey(f)]; !ok {
		t.Fatal("reset discarded legacy skip counter baseline")
	}
	f.Bytes = [2]uint64{160, 130}
	a.Poll([]Flow{f}, t0.Add(3*time.Second))
	if a.skipBytes != 30 {
		t.Fatalf("post-reset skip delta=%d, want 30", a.skipBytes)
	}
}

func TestSkipTopRowsUsesLegacyExpandedIPv6Display(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: time.Second})
	ip := netip.MustParseAddr("2001:db8::1")
	a.skipByIP[addrKey(ip)] = 123
	rows := a.skipTopRows()
	if len(rows) != 1 || rows[0][0] != "2001:db8:0:0:0:0:0:1" {
		t.Fatalf("skip_top IPv6 display=%v, want AWK short form", rows)
	}
}
