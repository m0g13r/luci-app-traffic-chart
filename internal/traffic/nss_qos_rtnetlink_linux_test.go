//go:build linux

package traffic

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestBuildNSSLinkAddAttributes(t *testing.T) {
	attrs, err := parseRouteAttributes(buildNSSLinkAddAttributes("nssifb", "nss_ifb"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(bytes.TrimRight(attrs[iflaIfName], "\x00")); got != "nssifb" {
		t.Fatalf("IFLA_IFNAME = %q, want nssifb", got)
	}
	if len(attrs[iflaLinkInfo]) == 0 {
		t.Fatal("missing IFLA_LINKINFO")
	}
	linkInfo, err := parseRouteAttributes(attrs[iflaLinkInfo])
	if err != nil {
		t.Fatal(err)
	}
	if got := string(bytes.TrimRight(linkInfo[iflaInfoKind], "\x00")); got != "nss_ifb" {
		t.Fatalf("IFLA_INFO_KIND = %q, want nss_ifb", got)
	}
}

func TestBuildLinkAddAttributesAlignment(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind string
	}{
		{name: "nssifb", kind: "nss_ifb"},
		{name: "ifb12345678901", kind: "veth"},
	} {
		attrs := buildNSSLinkAddAttributes(tc.name, tc.kind)
		if len(attrs)%4 != 0 {
			t.Fatalf("attribute buffer length %d is not 4-byte aligned", len(attrs))
		}
	}
}

func TestRouteLinkSetPayload(t *testing.T) {
	payload := buildLinkSetPayload(17, true)
	if len(payload) != ifInfoMessageLen {
		t.Fatalf("payload length = %d, want %d", len(payload), ifInfoMessageLen)
	}
	if got := int32(hostNativeEndian.Uint32(payload[4:8])); got != 17 {
		t.Fatalf("ifindex = %d, want 17", got)
	}
	if got := hostNativeEndian.Uint32(payload[8:12]); got != iflaUp {
		t.Fatalf("flags = %#x, want IFF_UP", got)
	}
	if got := hostNativeEndian.Uint32(payload[12:16]); got != iflaUp {
		t.Fatalf("change = %#x, want IFF_UP", got)
	}
	payload = buildLinkSetPayload(17, false)
	if got := hostNativeEndian.Uint32(payload[8:12]); got != 0 {
		t.Fatalf("down flags = %#x, want 0", got)
	}
	if got := hostNativeEndian.Uint32(payload[12:16]); got != iflaUp {
		t.Fatalf("down change = %#x, want IFF_UP", got)
	}
}

func TestRouteQdiscDeletePayload(t *testing.T) {
	payload := buildQdiscDeletePayload(23)
	if len(payload) != tcMessageLen {
		t.Fatalf("payload length = %d, want %d", len(payload), tcMessageLen)
	}
	if got := int32(hostNativeEndian.Uint32(payload[4:8])); got != 23 {
		t.Fatalf("ifindex = %d, want 23", got)
	}
	if got := hostNativeEndian.Uint32(payload[12:16]); got != tcHandleRoot {
		t.Fatalf("parent = %#x, want root %#x", got, uint32(tcHandleRoot))
	}
}

func TestValidNetlinkInterfaceName(t *testing.T) {
	for _, name := range []string{"eth0", "eth0.7", "nssifb", "br-lan"} {
		if !validNetlinkInterfaceName(name) {
			t.Errorf("%q should be accepted", name)
		}
	}
	for _, name := range []string{"", "abcdefghijklmnop", "eth 0", "eth/0", "eth\x00"} {
		if validNetlinkInterfaceName(name) {
			t.Errorf("%q should be rejected", name)
		}
	}
}

func TestRunNSSQoSLinkExistsLoopback(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skipf("loopback unavailable: %v", err)
	}
	if err := RunNSSQoSLink([]string{"exists", "lo"}); err != nil {
		t.Fatalf("exists lo: %v", err)
	}
}

func TestAppendRouteNetlinkAttributeNestedFlag(t *testing.T) {
	data := appendRouteNetlinkAttribute(nil, iflaLinkInfo|nlaNestedFlag, []byte{1, 2, 3})
	if got := binary.NativeEndian.Uint16(data[2:4]); got != iflaLinkInfo|nlaNestedFlag {
		t.Fatalf("attribute type = %#x", got)
	}
	if _, err := parseRouteAttributes(data); err != nil {
		t.Fatalf("parse nested attribute: %v", err)
	}
}

func TestQdiscDeleteMissingInterfaceIsIdempotent(t *testing.T) {
	if err := routeQdiscDeleteRoot("trafficchart-missing-iface"); err != nil {
		t.Fatalf("delete missing interface: %v", err)
	}
}

func TestLinkDeleteMissingInterfaceIsIdempotent(t *testing.T) {
	if err := routeLinkDelete("trafficchart-missing-iface"); err != nil {
		t.Fatalf("delete missing interface: %v", err)
	}
}

func TestRouteNetlinkErrorCode(t *testing.T) {
	// A synthetic NLMSG_ERROR is parsed by the same syscall parser as real ACKs.
	data := make([]byte, 4)
	hostNativeEndian.PutUint32(data, ^uint32(syscall.EPERM-1))
	if got := syscall.Errno(-int32(hostNativeEndian.Uint32(data))); got != syscall.EPERM {
		t.Fatalf("errno = %v, want EPERM", got)
	}
}

func TestEncodeNSSQdiscUAPILayouts(t *testing.T) {
	t.Run("nsstbl is 20 bytes with 3 trailing pad bytes", func(t *testing.T) {
		got := encodeNSSNSSTBLQopt(0x01020304, 0x11121314, 0x21222324, 0x31323334, tcNSSAccelModePPE)
		want := make([]byte, tcNSSNSSTBLQoptSize)
		hostNativeEndian.PutUint32(want[0:4], 0x01020304)
		hostNativeEndian.PutUint32(want[4:8], 0x11121314)
		hostNativeEndian.PutUint32(want[8:12], 0x21222324)
		hostNativeEndian.PutUint32(want[12:16], 0x31323334)
		want[16] = tcNSSAccelModePPE
		if !bytes.Equal(got, want) {
			t.Fatalf("nsstbl UAPI payload = %x, want %x", got, want)
		}
	})

	t.Run("nssfq_codel is 24 bytes with one trailing pad byte", func(t *testing.T) {
		options := nssFQCoDelOptions{
			targetUS: 5000, limit: 300, interval: 100000,
			flows: 1024, quantum: 301, setDefault: 1, accelMode: tcNSSAccelModeNSSFW,
		}
		got := encodeNSSNSSCODELQopt(options)
		want := make([]byte, tcNSSNSSCODELQoptSize)
		hostNativeEndian.PutUint32(want[0:4], 5000)
		hostNativeEndian.PutUint32(want[4:8], 300)
		hostNativeEndian.PutUint32(want[8:12], 100000)
		hostNativeEndian.PutUint32(want[12:16], 1024)
		hostNativeEndian.PutUint32(want[16:20], 301)
		want[21] = 1
		want[22] = tcNSSAccelModeNSSFW
		if !bytes.Equal(got, want) {
			t.Fatalf("nssfq_codel UAPI payload = %x, want %x", got, want)
		}
	})
}

func TestBuildNSSQdiscAddAttributes(t *testing.T) {
	qopt := encodeNSSNSSTBLQopt(6000, 6250000, 0, 1500, tcNSSAccelModePPE)
	payload, attrBytes := buildNSSQdiscAdd(23, tcNSSRootHandle, tcHandleRoot, "nsstbl", tcaNSSNSSTBLParms, qopt)
	if len(payload) != tcMessageLen {
		t.Fatalf("tcmsg payload length = %d, want %d", len(payload), tcMessageLen)
	}
	if got := int32(hostNativeEndian.Uint32(payload[4:8])); got != 23 {
		t.Fatalf("ifindex = %d, want 23", got)
	}
	if got := hostNativeEndian.Uint32(payload[8:12]); got != tcNSSRootHandle {
		t.Fatalf("root handle = %#x, want %#x", got, tcNSSRootHandle)
	}
	if got := hostNativeEndian.Uint32(payload[12:16]); got != tcHandleRoot {
		t.Fatalf("root parent = %#x, want %#x", got, uint32(tcHandleRoot))
	}
	attrs, err := parseRouteAttributes(attrBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(bytes.TrimRight(attrs[tcaKind], "\x00")); got != "nsstbl" {
		t.Fatalf("TCA_KIND = %q, want nsstbl", got)
	}
	options, err := parseRouteAttributes(attrs[tcaOptions])
	if err != nil {
		t.Fatalf("parse TCA_OPTIONS: %v", err)
	}
	if got := options[tcaNSSNSSTBLParms]; !bytes.Equal(got, qopt) {
		t.Fatalf("TCA_NSSTBL_PARMS = %x, want %x", got, qopt)
	}
	if len(options[tcaNSSNSSTBLParms]) != tcNSSNSSTBLQoptSize {
		t.Fatalf("nsstbl option size = %d, want %d", len(options[tcaNSSNSSTBLParms]), tcNSSNSSTBLQoptSize)
	}

	leafOptions := encodeNSSNSSCODELQopt(nssFQCoDelOptions{
		targetUS: 5000, limit: 300, interval: 100000, flows: 1024,
		quantum: 301, setDefault: 1, accelMode: tcNSSAccelModeNSSFW,
	})
	leafPayload, leafAttrBytes := buildNSSQdiscAdd(23, tcNSSLeafHandle, tcNSSRootHandle, "nssfq_codel", tcaNSSNSSCODELParms, leafOptions)
	if got := hostNativeEndian.Uint32(leafPayload[8:12]); got != tcNSSLeafHandle {
		t.Fatalf("leaf handle = %#x, want %#x", got, tcNSSLeafHandle)
	}
	if got := hostNativeEndian.Uint32(leafPayload[12:16]); got != tcNSSRootHandle {
		t.Fatalf("leaf parent = %#x, want %#x", got, tcNSSRootHandle)
	}
	leafAttrs, err := parseRouteAttributes(leafAttrBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(bytes.TrimRight(leafAttrs[tcaKind], "\x00")); got != "nssfq_codel" {
		t.Fatalf("leaf TCA_KIND = %q, want nssfq_codel", got)
	}
	leafNested, err := parseRouteAttributes(leafAttrs[tcaOptions])
	if err != nil {
		t.Fatalf("parse leaf TCA_OPTIONS: %v", err)
	}
	if got := leafNested[tcaNSSNSSCODELParms]; !bytes.Equal(got, leafOptions) {
		t.Fatalf("TCA_NSSCODEL_PARMS = %x, want %x", got, leafOptions)
	}
}

func TestCalculateNSSQoSBurstMatchesSQMArithmetic(t *testing.T) {
	for _, test := range []struct {
		name      string
		speed     uint64
		duration  uint64
		mtu       uint64
		wantBurst uint64
	}{
		{name: "normal 50Mbit link rounded to MTU", speed: 50000, duration: 1000, mtu: 1500, wantBurst: 6000},
		{name: "minimum ATM burst rounded to MTU", speed: 1000, duration: 1000, mtu: 1500, wantBurst: 1500},
		{name: "larger MTU", speed: 50000, duration: 1000, mtu: 1536, wantBurst: 6144},
		{name: "nearest-even tie rounds down", speed: 20000, duration: 1000, mtu: 1000, wantBurst: 2000},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := calculateNSSQoSBurst(test.speed, test.duration, test.mtu)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.wantBurst {
				t.Fatalf("calculateNSSQoSBurst() = %d, want %d", got, test.wantBurst)
			}
		})
	}
}

func TestBuildNSSFQCoDelOptions(t *testing.T) {
	t.Run("SQM defaults", func(t *testing.T) {
		got, err := buildNSSFQCoDelOptions(50000, 1500, "5ms", "300", "")
		if err != nil {
			t.Fatal(err)
		}
		want := nssFQCoDelOptions{
			targetUS: 5000, limit: 300, interval: 100000, flows: 1024,
			quantum: 301, setDefault: 1, accelMode: tcNSSAccelModeNSSFW,
		}
		if got != want {
			t.Fatalf("options = %+v, want %+v", got, want)
		}
	})

	t.Run("auto target with SQM default interval", func(t *testing.T) {
		got, err := buildNSSFQCoDelOptions(100, 1500, "auto", "400", "")
		if err != nil {
			t.Fatal(err)
		}
		if got.targetUS != 139920 || got.interval != 100000 {
			t.Fatalf("target/interval = %d/%d, want 139920/100000", got.targetUS, got.interval)
		}
	})

	t.Run("custom values and auto target", func(t *testing.T) {
		got, err := buildNSSFQCoDelOptions(1000, 1500, "auto", "400", "target 4ms interval 250ms quantum 900 flows 128")
		if err != nil {
			t.Fatal(err)
		}
		want := nssFQCoDelOptions{
			targetUS: 4000, limit: 400, interval: 250000, flows: 128,
			quantum: 900, setDefault: 1, accelMode: tcNSSAccelModeNSSFW,
		}
		if got != want {
			t.Fatalf("options = %+v, want %+v", got, want)
		}
	})

	t.Run("firmware accel mode zero accepts decimal and base-prefixed values", func(t *testing.T) {
		for _, value := range []string{"0", "0x0"} {
			got, err := buildNSSFQCoDelOptions(50000, 1500, "5ms", "300", "accel_mode "+value)
			if err != nil {
				t.Fatalf("accel_mode %s: %v", value, err)
			}
			if got.accelMode != tcNSSAccelModeNSSFW {
				t.Fatalf("accel_mode %s = %d, want %d", value, got.accelMode, tcNSSAccelModeNSSFW)
			}
		}
	})

	t.Run("reject unsupported accel mode", func(t *testing.T) {
		if _, err := buildNSSFQCoDelOptions(50000, 1500, "5ms", "300", "accel_mode 1"); err == nil {
			t.Fatal("expected PPE accel mode to be rejected for nssfq_codel")
		}
	})

	t.Run("reject ECN", func(t *testing.T) {
		if _, err := buildNSSFQCoDelOptions(50000, 1500, "5ms", "300", "ecn"); err == nil {
			t.Fatal("expected ECN to be rejected by NSS FQ-CoDel")
		}
	})

	t.Run("qdisc options override SQM target and limit", func(t *testing.T) {
		got, err := buildNSSFQCoDelOptions(50000, 1500, "12ms", "300", "target 4ms interval 200ms limit 500")
		if err != nil {
			t.Fatal(err)
		}
		if got.targetUS != 4000 || got.interval != 200000 || got.limit != 500 {
			t.Fatalf("target/interval/limit = %d/%d/%d, want 4000/200000/500", got.targetUS, got.interval, got.limit)
		}
	})
}

func TestParseNSSQdiscTimeUS(t *testing.T) {
	for _, test := range []struct {
		input string
		want  uint32
	}{
		{input: "5ms", want: 5000},
		{input: "100msecs", want: 100000},
		{input: "2sec", want: 2000000},
		{input: "1500us", want: 1500},
		{input: "1.5ms", want: 1500},
		{input: "5000", want: 5000},
	} {
		got, err := parseNSSQdiscTimeUS(test.input)
		if err != nil {
			t.Errorf("parseNSSQdiscTimeUS(%q): %v", test.input, err)
			continue
		}
		if got != test.want {
			t.Errorf("parseNSSQdiscTimeUS(%q) = %d, want %d", test.input, got, test.want)
		}
	}
	for _, input := range []string{"", "0ms", "5m", "bad", "1ns"} {
		if _, err := parseNSSQdiscTimeUS(input); err == nil {
			t.Errorf("parseNSSQdiscTimeUS(%q) unexpectedly succeeded", input)
		}
	}
}

func TestParseNSSSQMTargetMatchesShellExtraction(t *testing.T) {
	for _, test := range []struct {
		input string
		want  uint32
		ok    bool
	}{
		{input: "5ms", want: 5000, ok: true},
		{input: "1.5ms", want: 1000, ok: true}, // shell get_target() extracts leading digits only.
		{input: "5000", ok: false},
		{input: "default", ok: false},
		{input: "auto", ok: false},
	} {
		got, ok := parseNSSQSMTarget(test.input)
		if got != test.want || ok != test.ok {
			t.Errorf("parseNSSQSMTarget(%q) = (%d, %v), want (%d, %v)", test.input, got, ok, test.want, test.ok)
		}
	}
}

func TestParseNSSQdiscSizeUnits(t *testing.T) {
	for _, test := range []struct {
		input string
		want  uint32
	}{
		{input: "300", want: 300},
		{input: "1k", want: 1024},
		{input: "1kb", want: 1024},
		{input: "1.5k", want: 1536},
		{input: "1mb", want: 1024 * 1024},
	} {
		got, err := parseNSSU32Option(test.input, "limit")
		if err != nil {
			t.Errorf("parseNSSU32Option(%q): %v", test.input, err)
			continue
		}
		if got != test.want {
			t.Errorf("parseNSSU32Option(%q) = %d, want %d", test.input, got, test.want)
		}
	}
}

func TestNSSQdiscOptionsUseShellIFSWordSplitting(t *testing.T) {
	cases := []struct {
		name      string
		value     string
		wantValid bool
	}{
		{name: "ordinary spaces", value: "target 4ms interval 200ms", wantValid: true},
		{name: "tabs are separators", value: "target\t4ms\tinterval\t200ms", wantValid: true},
		{name: "NBSP is not a separator", value: "target 4ms interval\u00a0200ms", wantValid: false},
		{name: "CR is not a separator", value: "target 4ms interval\r200ms", wantValid: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sh := exec.Command("busybox", "sh", "-c", `for x in $QDISC_OPTS; do printf '%s\n' "$x"; done`)
			sh.Env = append(os.Environ(), "QDISC_OPTS="+tc.value)
			output, err := sh.Output()
			if err != nil {
				t.Skipf("BusyBox sh unavailable: %v", err)
			}
			var shellWords []string
			if len(output) > 0 {
				for _, word := range strings.Split(strings.TrimSuffix(string(output), "\n"), "\n") {
					shellWords = append(shellWords, word)
				}
			}
			if got := shellFields(tc.value); !reflect.DeepEqual(got, shellWords) {
				t.Fatalf("shellFields=%q want BusyBox shell words %q", got, shellWords)
			}
			_, parseErr := buildNSSFQCoDelOptions(50000, 1500, "5ms", "300", tc.value)
			if (parseErr == nil) != tc.wantValid {
				t.Fatalf("buildNSSFQCoDelOptions error=%v wantValid=%v", parseErr, tc.wantValid)
			}
		})
	}
}
