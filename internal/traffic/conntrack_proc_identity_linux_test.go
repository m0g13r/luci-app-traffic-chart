//go:build linux

package traffic

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

func TestParseProcSecurityAssociationMatchesBusyBoxAWKExplicitSpaceSemantics(t *testing.T) {
	cases := []struct {
		name      string
		line      string
		wantProto string
		wantSPI   string
		wantOK    bool
	}{
		{
			name:      "ordinary row",
			line:      "ipv4 2 esp 50 60 src=192.0.2.1 dst=198.51.100.1 spi=0xA src=198.51.100.1 dst=192.0.2.1 spi=0xB packets=1 bytes=2 packets=3 bytes=4",
			wantProto: "esp", wantSPI: "spi=0xA", wantOK: true,
		},
		{
			name:      "NBSP remains in SPI token",
			line:      "ipv4 2 esp 50 60 src=192.0.2.1 dst=198.51.100.1 spi=0xA\u00a0suffix src=198.51.100.1 dst=192.0.2.1 spi=0xB packets=1 bytes=2 packets=3 bytes=4",
			wantProto: "esp", wantSPI: "spi=0xA\u00a0suffix", wantOK: true,
		},
		{
			name:      "tab remains in SPI token",
			line:      "ipv4 2 esp 50 60 src=192.0.2.1 dst=198.51.100.1 spi=0xA\tsuffix src=198.51.100.1 dst=192.0.2.1 spi=0xB packets=1 bytes=2 packets=3 bytes=4",
			wantProto: "esp", wantSPI: "spi=0xA\tsuffix", wantOK: true,
		},
		{
			name:      "repeated spaces collapse in AWK fields",
			line:      "ipv4  2 esp 50 60 src=192.0.2.1 dst=198.51.100.1 spi=0xA src=198.51.100.1 dst=192.0.2.1 spi=0xB packets=1 bytes=2 packets=3 bytes=4",
			wantProto: "esp", wantSPI: "spi=0xA", wantOK: true,
		},
		{
			name:      "tab delimits AWK protocol fields",
			line:      "ipv4\t2 esp 50 60 src=192.0.2.1 dst=198.51.100.1 spi=0xA src=198.51.100.1 dst=192.0.2.1 spi=0xB packets=1 bytes=2 packets=3 bytes=4",
			wantProto: "esp", wantSPI: "spi=0xA", wantOK: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// This is the exact extraction shape in trafficchart-agg: explicit
			// split(..., " ") for h[3], then match(/spi=[^ ]+/) for the first SPI.
			awk := exec.Command("busybox", "awk", `{
				n = split(substr($0, 1, 48), h, " ")
				proto = h[3]
				spi = ""
				if (match($0, /spi=[^ ]+/)) spi = substr($0, RSTART, RLENGTH)
				printf "%s\t%s\n", proto, spi
			}`)
			awk.Stdin = strings.NewReader(tc.line + "\n")
			output, err := awk.Output()
			if err != nil {
				t.Skipf("BusyBox awk unavailable: %v", err)
			}
			gotAWK := strings.TrimSuffix(string(output), "\n")
			wantAWK := tc.wantProto + "\t" + tc.wantSPI
			if gotAWK != wantAWK {
				t.Fatalf("test fixture mismatch: BusyBox awk=%q want=%q", gotAWK, wantAWK)
			}

			row, ok := parseProcSecurityAssociation(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("Go parser ok=%v want=%v row=%#v", ok, tc.wantOK, row)
			}
			if ok && (row.protocol != tc.wantProto || row.spi != tc.wantSPI) {
				t.Fatalf("Go parser protocol/SPI=%q/%q want %q/%q", row.protocol, row.spi, tc.wantProto, tc.wantSPI)
			}
		})
	}
}

func TestParseProcSecurityAssociationPreservesIPv4MappedIPv6Identity(t *testing.T) {
	const src = "0000:0000:0000:0000:0000:ffff:c0a8:010a"
	const dst = "0000:0000:0000:0000:0000:ffff:c633:6408"
	line := "ipv6 10 esp 50 60 src=" + src + " dst=" + dst + " spi=0xA " +
		"src=" + dst + " dst=" + src + " spi=0xB packets=1 bytes=2 packets=3 bytes=4"
	row, ok := parseProcSecurityAssociation(line)
	if !ok {
		t.Fatal("valid mapped IPv6 procfs ESP line was rejected")
	}
	for name, address := range map[string]netip.Addr{
		"source": row.src, "destination": row.dst,
		"reply source": row.replySrc, "reply destination": row.replyDst,
	} {
		if !address.Is4In6() {
			t.Errorf("%s lost mapped IPv6 identity: %s", name, address)
		}
	}
	flow := Flow{
		Protocol: "esp", Src: row.src, Dst: row.dst,
		ReplySrc: row.replySrc, ReplyDst: row.replyDst,
		Zone: row.zone, Bytes: row.bytes, Packets: row.packets,
	}
	flows := []Flow{flow}
	if err := annotateSecurityAssociationSPIs(flows, strings.NewReader(line)); err != nil {
		t.Fatalf("mapped IPv6 procfs row failed to match mapped ctnetlink flow: %v", err)
	}
	if flows[0].ExtraID != "spi=0xA" {
		t.Fatalf("matched mapped IPv6 SPI=%q, want spi=0xA", flows[0].ExtraID)
	}
}

func TestAnnotateSecurityAssociationSPIsMatchesLegacyAWKAndMultipleSAs(t *testing.T) {
	const tuple = "src=192.0.2.10 dst=203.0.113.20"
	lines := []string{
		"ipv4 2 esp 50 179 " + tuple + " spi=0x11111111 " +
			"src=203.0.113.20 dst=192.0.2.10 spi=0x22222222 " +
			"packets=4 bytes=400 packets=3 bytes=300 zone=5",
		"ipv4 2 esp 50 179 " + tuple + " spi=0x33333333 " +
			"src=203.0.113.20 dst=192.0.2.10 spi=0x44444444 " +
			"packets=9 bytes=900 packets=8 bytes=800 zone=5",
	}
	flows := []Flow{
		{
			Protocol: "esp", Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.20"),
			ReplySrc: netip.MustParseAddr("203.0.113.20"), ReplyDst: netip.MustParseAddr("192.0.2.10"),
			Bytes: [2]uint64{900, 800}, Packets: [2]uint64{9, 8}, Zone: "5", ExtraID: "ctid=00000002",
		},
		{
			Protocol: "esp", Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.20"),
			ReplySrc: netip.MustParseAddr("203.0.113.20"), ReplyDst: netip.MustParseAddr("192.0.2.10"),
			Bytes: [2]uint64{400, 300}, Packets: [2]uint64{4, 3}, Zone: "5", ExtraID: "ctid=00000001",
		},
	}
	if err := annotateSecurityAssociationSPIs(flows, strings.NewReader(strings.Join(lines, "\n"))); err != nil {
		t.Fatal(err)
	}
	if flows[0].ExtraID != "spi=0x33333333" || flows[1].ExtraID != "spi=0x11111111" {
		t.Fatalf("procfs SPI identity assignment = %q, %q", flows[0].ExtraID, flows[1].ExtraID)
	}
	if flows[0].Key() == flows[1].Key() {
		t.Fatal("distinct ESP SPI values collapsed to one Flow.Key")
	}

	// The shipped AWK uses match(line, /spi=[^ ]+/), i.e. the first SPI
	// token only. Check that the Go identity is byte-identical to BusyBox awk.
	awk := exec.Command("busybox", "awk", `match($0, /spi=[^ ]+/) { print substr($0, RSTART, RLENGTH) }`)
	awk.Stdin = strings.NewReader(lines[0] + "\n")
	output, err := awk.Output()
	if err != nil {
		t.Skipf("BusyBox awk unavailable: %v", err)
	}
	if got, want := strings.TrimSpace(string(output)), "spi=0x11111111"; got != want || flows[1].ExtraID != want {
		t.Fatalf("legacy AWK SPI=%q Go SPI=%q, want %q", got, flows[1].ExtraID, want)
	}
}

func TestAnnotateSecurityAssociationSPIsRejectsAmbiguousAndMissingMatches(t *testing.T) {
	base := Flow{
		Protocol: "ah", Src: netip.MustParseAddr("2001:db8::10"), Dst: netip.MustParseAddr("2001:db8::20"),
		ReplySrc: netip.MustParseAddr("2001:db8::20"), ReplyDst: netip.MustParseAddr("2001:db8::10"),
		Bytes: [2]uint64{100, 200}, Packets: [2]uint64{1, 2}, Zone: "0", ExtraID: "ctid=1",
	}
	row := "ipv6 10 ah 51 30 src=2001:db8::10 dst=2001:db8::20 spi=0xabcdef01 " +
		"src=2001:db8::20 dst=2001:db8::10 spi=0xabcdef02 packets=1 bytes=100 packets=2 bytes=200"
	if err := annotateSecurityAssociationSPIs([]Flow{base}, strings.NewReader(row)); err != nil {
		t.Fatalf("unique AH row should match: %v", err)
	}

	second := base
	second.ExtraID = "ctid=2"
	if err := annotateSecurityAssociationSPIs([]Flow{base, second}, strings.NewReader(row+"\n"+row)); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous duplicate identities accepted: %v", err)
	}
	if err := annotateSecurityAssociationSPIs([]Flow{base}, strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "no procfs") {
		t.Fatalf("missing procfs identity accepted: %v", err)
	}
}

func TestParseProcSecurityAssociationUsesFirstSPIAndDefaultZone(t *testing.T) {
	line := "ipv4 2 esp 50 60 src=192.0.2.1 dst=198.51.100.1 spi=0xA src=198.51.100.1 dst=192.0.2.1 spi=0xB packets=1 bytes=2 packets=3 bytes=4"
	row, ok := parseProcSecurityAssociation(line)
	if !ok {
		t.Fatal("valid procfs ESP line was rejected")
	}
	if row.spi != "spi=0xA" || row.zone != "0" || row.bytes != [2]uint64{2, 4} || row.packets != [2]uint64{1, 3} {
		t.Fatalf("parsed procfs identity = %#v", row)
	}
}

func TestConntrackProcFilePathMatchesShellDefaultExpansion(t *testing.T) {
	t.Setenv("CT_FILE", "")
	if got := conntrackProcFilePath(); got != defaultConntrackProcFile {
		t.Fatalf("empty CT_FILE path=%q, want %q", got, defaultConntrackProcFile)
	}
	t.Setenv("CT_FILE", " /tmp/custom conntrack ")
	if got := conntrackProcFilePath(); got != " /tmp/custom conntrack " {
		t.Fatalf("CT_FILE whitespace was changed: %q", got)
	}
}

func TestConntrackSPIKeySurvivesCTAIDChangeLikeLegacyTupleKey(t *testing.T) {
	base := Flow{
		Protocol: "esp", Src: netip.MustParseAddr("192.0.2.10"), Dst: netip.MustParseAddr("203.0.113.20"),
		ReplySrc: netip.MustParseAddr("203.0.113.20"), ReplyDst: netip.MustParseAddr("192.0.2.10"),
		Bytes: [2]uint64{100, 80}, Packets: [2]uint64{2, 1}, Zone: "5",
		ConntrackID: 100, HasConntrackID: true, ExtraID: "ctid=00000064",
	}
	row := func(bytes0, bytes1 uint64) string {
		return fmt.Sprintf("ipv4 2 esp 50 30 src=192.0.2.10 dst=203.0.113.20 spi=0x12345678 "+
			"src=203.0.113.20 dst=192.0.2.10 spi=0x87654321 packets=2 bytes=%d packets=1 bytes=%d zone=5", bytes0, bytes1)
	}
	first := []Flow{base}
	if err := annotateSecurityAssociationSPIs(first, strings.NewReader(row(100, 80))); err != nil {
		t.Fatal(err)
	}
	secondFlow := base
	secondFlow.ConntrackID = 200
	secondFlow.ExtraID = "ctid=000000c8"
	secondFlow.Bytes = [2]uint64{300, 180}
	second := []Flow{secondFlow}
	if err := annotateSecurityAssociationSPIs(second, strings.NewReader(row(300, 180))); err != nil {
		t.Fatal(err)
	}
	if first[0].Key() != second[0].Key() {
		t.Fatalf("CTA_ID change changed legacy SPI flow key: %q != %q", first[0].Key(), second[0].Key())
	}
}
