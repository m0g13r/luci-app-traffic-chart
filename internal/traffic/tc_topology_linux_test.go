//go:build linux

package traffic

import (
	"net"
	"strings"
	"testing"
)

func TestFormatTCClassMessageDecodesHTBRates(t *testing.T) {
	parms := make([]byte, 44)
	// tc_ratespec.rate and tc_ratespec.ceil are bytes per second at offset 8
	// in their respective 12-byte structures.
	hostNativeEndian.PutUint32(parms[8:12], 1_250_000)
	hostNativeEndian.PutUint32(parms[20:24], 12_500_000)
	options := tcTestAttr(tcaHTBParms, parms)
	attrs := append(tcTestAttr(tcaKindAttr, []byte("htb\x00")), tcTestAttr(tcaOptionsAttr, options)...)
	message := tcKernelMessage{IfIndex: 2, Handle: 0x10001, Parent: 0x10000, Attrs: map[uint16][]byte{}}
	parsed, err := parseRouteAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	message.Attrs = parsed
	got := formatTCClassMessage(message, "eth0")
	for _, want := range []string{"class htb 1:1 parent 1: dev eth0", "rate 10000000bit", "ceil 100000000bit"} {
		if !strings.Contains(got, want) {
			t.Errorf("class output %q missing %q", got, want)
		}
	}
}

func TestTCU32DestinationMAC(t *testing.T) {
	selector := make([]byte, tcU32SelectorLen+2*tcU32KeyLen)
	selector[2] = 2
	// Destination MAC 00:11:22:33:44:55 at byte offset -14 from the
	// network-header origin, represented by two adjacent u32 keys.
	selector[tcU32SelectorLen+0] = 0xff
	selector[tcU32SelectorLen+1] = 0xff
	selector[tcU32SelectorLen+2] = 0xff
	selector[tcU32SelectorLen+3] = 0xff
	selector[tcU32SelectorLen+4] = 0x00
	selector[tcU32SelectorLen+5] = 0x11
	selector[tcU32SelectorLen+6] = 0x22
	selector[tcU32SelectorLen+7] = 0x33
	offset14 := int32(-14)
	hostNativeEndian.PutUint32(selector[tcU32SelectorLen+8:tcU32SelectorLen+12], uint32(offset14))
	second := tcU32SelectorLen + tcU32KeyLen
	selector[second+0] = 0xff
	selector[second+1] = 0xff
	selector[second+4] = 0x44
	selector[second+5] = 0x55
	offset10 := int32(-10)
	hostNativeEndian.PutUint32(selector[second+8:second+12], uint32(offset10))
	if got := tcU32DestinationMAC(selector); got != "00:11:22:33:44:55" {
		t.Fatalf("destination MAC=%q", got)
	}
}

func TestTCU32ActionSummaryDecodesMirredAndSKBPriority(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		t.Skip("no network interface available for ifindex resolution")
	}
	iface := interfaces[0]
	mirredParms := make([]byte, 28)
	hostNativeEndian.PutUint32(mirredParms[20:24], tcMirredEgressRedirect)
	hostNativeEndian.PutUint32(mirredParms[24:28], uint32(iface.Index))
	mirredOptions := tcTestAttr(tcaMirredParms, mirredParms)
	mirredAction := append(tcTestAttr(tcaActKind, []byte("mirred\x00")), tcTestAttr(tcaActOptions, mirredOptions)...)

	skbeditOptions := tcTestAttr(tcaSkbeditPriority, tcTestU32(8))
	skbeditAction := append(tcTestAttr(tcaActKind, []byte("skbedit\x00")), tcTestAttr(tcaActOptions, skbeditOptions)...)

	actions := append(tcTestAttr(1, mirredAction), tcTestAttr(2, skbeditAction)...)
	got := tcU32ActionSummary(actions)
	for _, want := range []string{"mirred", "to device " + iface.Name, "skbedit priority 8"} {
		if !strings.Contains(got, want) {
			t.Errorf("action summary %q missing %q", got, want)
		}
	}
}

func TestFormatTCFilterMessage(t *testing.T) {
	selector := make([]byte, tcU32SelectorLen+2*tcU32KeyLen)
	selector[2] = 2
	copy(selector[tcU32SelectorLen:], []byte{
		0xff, 0xff, 0xff, 0xff, 0x00, 0xaa, 0xbb, 0xcc,
		0xf2, 0xff, 0xff, 0xff, 0, 0, 0, 0,
		0xff, 0xff, 0, 0, 0xdd, 0xee, 0, 0,
		0xf6, 0xff, 0xff, 0xff, 0, 0, 0, 0,
	})
	options := tcTestAttr(tcaU32Sel, selector)
	attrs := append(tcTestAttr(tcaKindAttr, []byte("u32\x00")), tcTestAttr(tcaOptionsAttr, options)...)
	parsed, err := parseRouteAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	message := tcKernelMessage{Info: 10 << 16, Attrs: parsed}
	got := formatTCFilterMessage(message, "eth0", "ingress")
	if !strings.Contains(got, "pref 10") || !strings.Contains(got, "dev eth0") || !strings.Contains(got, "ingress") || !strings.Contains(got, "dst_mac 00:aa:bb:cc:dd:ee") {
		t.Fatalf("filter output=%q", got)
	}
}

func TestKernelTCClassAndFilterDumps(t *testing.T) {
	classes, err := kernelTCDump(rtmGetTClass, rtmNewTClass)
	if err != nil {
		t.Fatalf("RTM_GETTCLASS: %v", err)
	}
	for i, class := range classes {
		if class.IfIndex <= 0 {
			t.Fatalf("invalid class record %d: %#v", i, class)
		}
	}
	filters, err := kernelTCDump(rtmGetTFilter, rtmNewTFilter)
	if err != nil {
		t.Fatalf("RTM_GETTFILTER: %v", err)
	}
	for i, filter := range filters {
		if filter.IfIndex <= 0 {
			t.Fatalf("invalid filter record %d: %#v", i, filter)
		}
	}
}

func TestTCTextFixtureFiltersUseAWKFieldSeparators(t *testing.T) {
	classInput := []byte("class htb 1:1 root rate 10mbit dev eth0\n" +
		"class htb 1:2 root rate 10mbit\u00a0dev eth0\n" +
		"class htb 1:3 root rate 10mbit\tdev eth0\n")
	got := string(filterTCTextByDevice(classInput, "eth0", "class "))
	want := "class htb 1:1 root rate 10mbit dev eth0\nclass htb 1:3 root rate 10mbit\tdev eth0\n"
	if got != want {
		t.Fatalf("class fixture filter mismatch\ngot:  %q\nwant: %q", got, want)
	}

	filterInput := []byte("filter protocol ip pref 1 u32 dev eth0 ingress action mirred egress redirect dev ifb0\n" +
		"filter protocol ip pref 2 u32 dev eth0\u00a0ingress action mirred egress redirect dev ifb0\n" +
		"filter protocol ip pref 3 u32 dev eth0\tingress action mirred egress redirect dev ifb0\n")
	got = string(filterTCTextByDeviceAndDirection(filterInput, "eth0", "ingress"))
	want = "filter protocol ip pref 1 u32 dev eth0 ingress action mirred egress redirect dev ifb0\n" +
		"filter protocol ip pref 3 u32 dev eth0\tingress action mirred egress redirect dev ifb0\n"
	if got != want {
		t.Fatalf("filter fixture filter mismatch\ngot:  %q\nwant: %q", got, want)
	}
}
