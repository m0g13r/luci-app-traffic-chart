//go:build linux

package traffic

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestNativeCaptureSourceInterfaceFiltersConfiguredDevices(t *testing.T) {
	capture := &nativePacketCapture{
		interfaceNames: map[int]string{
			7: "br-lan",
			8: "br-guest",
		},
		allowedInterfaces: map[string]struct{}{
			"br-lan": {},
		},
	}

	got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: 7})
	if !ok || got != "br-lan" {
		t.Fatalf("configured source interface = %q, %v; want br-lan, true", got, ok)
	}
	if got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: 8}); ok {
		t.Fatalf("unconfigured source interface %q was accepted", got)
	}
}

func TestNativeCaptureSourceInterfacePreservesAnyAndBoundDevice(t *testing.T) {
	capture := &nativePacketCapture{
		interfaceNames:      map[int]string{7: "eth0"},
		acceptAllInterfaces: true,
	}
	if got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: 7}); !ok || got != "eth0" {
		t.Fatalf("unrestricted source interface = %q, %v; want eth0, true", got, ok)
	}
	if got, ok := capture.sourceInterface("br-lan", nil); !ok || got != "br-lan" {
		t.Fatalf("bound source interface = %q, %v; want br-lan, true", got, ok)
	}
}

func TestNativeCaptureMixedAnyRetainsConfiguredInterfaceFilter(t *testing.T) {
	capture := &nativePacketCapture{
		interfaceNames: map[int]string{
			7: "br-lan",
			8: "br-guest",
		},
		allowedInterfaces: map[string]struct{}{
			"br-lan": {},
		},
		acceptAllInterfaces: captureAcceptsAllInterfaces([]string{"any", "br-lan"}),
	}
	if got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: 8}); ok {
		t.Fatalf("mixed any capture accepted unlisted interface %q; shell reader filters it", got)
	}
	if got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: 7}); !ok || got != "br-lan" {
		t.Fatalf("mixed any capture rejected configured interface: %q, %v; want br-lan, true", got, ok)
	}
}

func TestPacketSocketSourceMACReturnsBytesWithoutFormatting(t *testing.T) {
	from := &syscall.SockaddrLinklayer{
		Halen: 6,
		Addr:  [8]uint8{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
	}
	got, ok := packetSocketSourceMAC(from)
	if !ok || got != [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55} {
		t.Fatalf("source MAC=%x, %v; want 02:11:22:33:44:55, true", got, ok)
	}

	for name, invalid := range map[string]*syscall.SockaddrLinklayer{
		"missing hardware length": {Halen: 5, Addr: [8]uint8{0x02, 0x11, 0x22, 0x33, 0x44}},
		"zero address":            {Halen: 6},
		"multicast address":       {Halen: 6, Addr: [8]uint8{0x01, 0x11, 0x22, 0x33, 0x44, 0x55}},
	} {
		t.Run(name, func(t *testing.T) {
			if mac, ok := packetSocketSourceMAC(invalid); ok || mac != ([6]byte{}) {
				t.Fatalf("invalid source MAC=%x, %v; want zero, false", mac, ok)
			}
		})
	}
}

func TestPacketSocketTimestampUsesKernelTimespec(t *testing.T) {
	want := time.Unix(1_800_000_000, 123_456_789)
	stamp := syscall.Timespec{Sec: 1_800_000_000, Nsec: 123_456_789}
	size := int(unsafe.Sizeof(stamp))
	control := make([]byte, syscall.CmsgSpace(size))
	header := (*syscall.Cmsghdr)(unsafe.Pointer(&control[0]))
	header.SetLen(syscall.CmsgLen(size))
	header.Level = syscall.SOL_SOCKET
	header.Type = soTimestampNS
	start := syscall.CmsgLen(0)
	copy(control[start:start+size], unsafe.Slice((*byte)(unsafe.Pointer(&stamp)), size))

	got, ok := packetSocketTimestamp(control)
	if !ok || !got.Equal(want) {
		t.Fatalf("kernel packet timestamp = %v, %v; want %v", got, ok, want)
	}
	if _, ok := packetSocketTimestamp(nil); ok {
		t.Fatal("empty control data unexpectedly produced a kernel timestamp")
	}
}

func TestNativePacketCaptureLiveLoopbackDNSPacket(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skipf("loopback interface unavailable: %v", err)
	}
	capture, err := openNativePacketCapture([]string{"lo"})
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			t.Skipf("packet capture permission unavailable: %v", err)
		}
		t.Fatalf("open native loopback capture: %v", err)
	}
	defer capture.Close()

	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	if err != nil {
		t.Fatalf("open loopback UDP sender: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatalf("send loopback DNS candidate: %v", err)
	}

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case packet, ok := <-capture.Packets():
			if !ok {
				t.Fatal("packet capture closed before receiving loopback traffic")
			}
			decoded, valid := parseNetworkPacket(packet.data)
			if !valid || packet.iface != "lo" || decoded.protocol != ipProtoUDP ||
				decoded.src != netip.MustParseAddr("127.0.0.1") ||
				decoded.dst != netip.MustParseAddr("127.0.0.1") || decoded.dstPort != 53 {
				continue
			}
			return
		case captureErr := <-capture.Errors():
			t.Fatalf("native packet capture failed: %v", captureErr)
		case <-timer.C:
			t.Fatal("native packet capture did not receive loopback UDP/53")
		}
	}
}
