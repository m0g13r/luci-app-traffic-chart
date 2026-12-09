//go:build linux

package traffic

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestNativeCaptureSourceInterfaceAcceptsAllInterfacesForGlobalCapture(t *testing.T) {
	capture := &nativePacketCapture{
		interfaceNames: map[int]string{
			7: "br-lan",
			8: "br-guest",
		},
	}

	for index, want := range map[int]string{7: "br-lan", 8: "br-guest"} {
		got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: index})
		if !ok || got != want {
			t.Fatalf("global capture source interface for ifindex %d = %q, %v; want %q, true", index, got, ok, want)
		}
	}
}

func TestCaptureLinkDeleteForCachedIfindexRestartsGeneration(t *testing.T) {
	capture := &nativePacketCapture{
		interfaceNames: map[int]string{17: "br-lan"},
	}
	data := make([]byte, ifInfoMessageLength)
	hostNativeEndian.PutUint32(data[4:8], 17)
	message := syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: rtmDeleteLinkCapture},
		Data:   data,
	}

	err := capture.processLinkEventMessages([]syscall.NetlinkMessage{message})
	if err == nil || !strings.Contains(err.Error(), "ifindex 17") || !strings.Contains(err.Error(), "restarting") {
		t.Fatalf("cached interface deletion error = %v; want generation restart for ifindex 17", err)
	}
	if !capture.identityInvalidated.Load() {
		t.Fatal("deleted cached interface did not invalidate packet generation")
	}
}

func TestCaptureLinkDeleteForUntrackedIfindexDoesNotRestart(t *testing.T) {
	capture := &nativePacketCapture{
		interfaceNames: map[int]string{17: "br-lan"},
	}
	data := make([]byte, ifInfoMessageLength)
	hostNativeEndian.PutUint32(data[4:8], 18)
	message := syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: rtmDeleteLinkCapture},
		Data:   data,
	}
	if err := capture.captureLinkEventError([]syscall.NetlinkMessage{message}); err != nil {
		t.Fatalf("untracked interface deletion unexpectedly restarted capture: %v", err)
	}
}

func TestCaptureLinkMonitorOverrunRestartsToRefreshIdentity(t *testing.T) {
	capture := &nativePacketCapture{interfaceNames: map[int]string{17: "br-lan"}}
	message := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: netlinkOverrunCapture}}
	err := capture.captureLinkEventError([]syscall.NetlinkMessage{message})
	if err == nil || !strings.Contains(err.Error(), "overrun") {
		t.Fatalf("link monitor overrun error = %v; want restart error", err)
	}
}

func TestOpenCaptureLinkMonitor(t *testing.T) {
	fd, err := openCaptureLinkMonitor()
	if err != nil {
		t.Fatalf("open route link monitor: %v", err)
	}
	if err := syscall.Close(fd); err != nil {
		t.Fatalf("close route link monitor: %v", err)
	}
}

func TestNativeCaptureSourceInterfacePreservesAnyAndBoundDevice(t *testing.T) {
	capture := &nativePacketCapture{
		interfaceNames: map[int]string{7: "eth0"},
	}
	if got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: 7}); !ok || got != "eth0" {
		t.Fatalf("unrestricted source interface = %q, %v; want eth0, true", got, ok)
	}
	if got, ok := capture.sourceInterface("br-lan", nil); !ok || got != "br-lan" {
		t.Fatalf("bound source interface = %q, %v; want br-lan, true", got, ok)
	}
}

func TestNativeCaptureMixedAnyAcceptsInterfacesOutsideTheConfiguredList(t *testing.T) {
	// The original helper switches to tcpdump -i any for any multi-entry
	// DNS_IFACE list. It does not add an interface allow-list to the BPF filter.
	capture := &nativePacketCapture{
		interfaceNames: map[int]string{
			7: "br-lan",
			8: "eth0",
		},
	}
	if got, ok := capture.sourceInterface("any", &syscall.SockaddrLinklayer{Ifindex: 8}); !ok || got != "eth0" {
		t.Fatalf("multi-interface any capture rejected another interface: %q, %v; want eth0, true", got, ok)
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

func TestNativeCaptureReadLoopsKeepPerSocketTimestampModes(t *testing.T) {
	// AF_UNIX datagram socketpairs exercise the real Recvmsg/readLoop path
	// without requiring CAP_NET_RAW or opening AF_PACKET sockets.
	withTimestamp, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("timestamp socketpair: %v", err)
	}
	defer syscall.Close(withTimestamp[0])
	defer syscall.Close(withTimestamp[1])
	if err := syscall.SetsockoptInt(withTimestamp[1], syscall.SOL_SOCKET, soTimestampNS, 1); err != nil {
		t.Skipf("SO_TIMESTAMPNS unavailable on AF_UNIX test socket: %v", err)
	}
	timeout := syscall.Timeval{Usec: 100000}
	if err := syscall.SetsockoptTimeval(withTimestamp[1], syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		t.Fatalf("set timestamp socket timeout: %v", err)
	}

	withoutTimestamp, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("plain socketpair: %v", err)
	}
	defer syscall.Close(withoutTimestamp[0])
	defer syscall.Close(withoutTimestamp[1])
	if err := syscall.SetsockoptTimeval(withoutTimestamp[1], syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		t.Fatalf("set plain socket timeout: %v", err)
	}

	capture := &nativePacketCapture{
		packets: make(chan capturedNetworkPacket, 2),
		errors:  make(chan error, 2),
		done:    make(chan struct{}),
	}
	capture.wg.Add(2)
	go capture.readLoop(withTimestamp[1], "timestamped0", false, true)
	go capture.readLoop(withoutTimestamp[1], "plain0", false, false)

	if _, err := syscall.Write(withTimestamp[0], []byte("timestamped")); err != nil {
		t.Fatalf("send timestamped datagram: %v", err)
	}
	if _, err := syscall.Write(withoutTimestamp[0], []byte("plain")); err != nil {
		t.Fatalf("send plain datagram: %v", err)
	}

	seen := make(map[string]bool, 2)
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for len(seen) < 2 {
		select {
		case packet := <-capture.packets:
			if packet.at.IsZero() {
				t.Fatalf("reader %q returned a zero timestamp", packet.iface)
			}
			seen[packet.iface] = true
		case readErr := <-capture.errors:
			t.Fatalf("packet reader failed: %v", readErr)
		case <-deadline.C:
			t.Fatalf("did not receive both packets; got %v", seen)
		}
	}
	if !seen["timestamped0"] || !seen["plain0"] {
		t.Fatalf("reader/interface mapping = %v", seen)
	}

	close(capture.done)
	capture.wg.Wait()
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
