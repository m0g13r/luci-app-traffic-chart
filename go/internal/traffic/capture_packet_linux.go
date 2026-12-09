//go:build linux

package traffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	captureFilterBuildVersion = "Go429"
	ethPAll                   = 0x0003
	soAttachBPF               = 0x001a
	bpfLD                     = 0x00
	bpfLDX                    = 0x01
	bpfALU                    = 0x04
	bpfJMP                    = 0x05
	bpfRET                    = 0x06
	bpfB                      = 0x10
	bpfH                      = 0x08
	bpfABS                    = 0x20
	bpfIND                    = 0x40
	bpfMSH                    = 0xa0
	bpfAND                    = 0x50
	bpfJEQ                    = 0x10
	bpfJGT                    = 0x20
	bpfJA                     = 0x00
	bpfK                      = 0x00
	bpfW                      = 0x00
	bpfIMM                    = 0x00
	soTimestampNS             = 35
	// Linux packet-socket ancillary-data ABI constants.
	solPacket                 = 263
	packetAuxdata             = 8
	tpStatusVLANValid         = 1 << 4
	packetAuxdataStructLength = 20
	vlanIDMask                = 0x0fff
)

type capturedNetworkPacket struct {
	iface     string
	srcMAC    [6]byte
	hasSrcMAC bool
	data      []byte
	at        time.Time
	vlanID    uint16
	vlanKnown bool
}

type packetFilterFallbackMode uint8

const (
	packetFilterNoFallback packetFilterFallbackMode = iota
	packetFilterAllTCPUDP
	packetFilterIPOnly
)

type nativePacketCapture struct {
	packets              chan capturedNetworkPacket
	errors               chan error
	done                 chan struct{}
	fds                  []int
	filterMu             sync.Mutex
	dynamicUDPPorts      []uint16
	filterFallbackMode   packetFilterFallbackMode
	interfaceMu          sync.RWMutex
	interfaceNames       map[int]string
	linkMonitorFD        int
	hasLinkMonitor       bool
	identityInvalidated  atomic.Bool
	captureAllTransports bool
	wg                   sync.WaitGroup
	once                 sync.Once
}

func openNativePacketCapture(ifaces []string, allTCPUDP ...bool) (*nativePacketCapture, error) {
	if len(ifaces) == 0 {
		return nil, fmt.Errorf("no capture interfaces configured")
	}
	captureAllTransports := len(allTCPUDP) > 0 && allTCPUDP[0]
	capture := &nativePacketCapture{
		captureAllTransports: captureAllTransports,
		packets:              make(chan capturedNetworkPacket, 512),
		errors:               make(chan error, len(ifaces)),
		done:                 make(chan struct{}),
		interfaceNames:       make(map[int]string),
	}
	// Subscribe before resolving interfaces so a delete event cannot fall
	// into a gap between the initial ifindex snapshot and monitor startup.
	monitorFD, err := openCaptureLinkMonitor()
	if err != nil {
		return nil, fmt.Errorf("open capture link-event monitor: %w", err)
	}
	capture.linkMonitorFD = monitorFD
	capture.hasLinkMonitor = true
	allInterfaces := captureUsesAllInterfaces(ifaces)
	for _, name := range ifaces {
		if name == "any" {
			continue
		}
		if iface, err := net.InterfaceByName(name); err == nil {
			capture.interfaceNames[iface.Index] = iface.Name
		}
	}
	// Start consuming queued link events only after the initial map is ready.
	capture.wg.Add(1)
	go capture.monitorLinkEvents(monitorFD)
	captureNames := ifaces
	if allInterfaces {
		// trafficchart-capture uses tcpdump -i any for a multi-interface list.
		// Bind one AF_PACKET socket to ifindex 0 to preserve that behavior.
		captureNames = []string{"any"}
	}
	for _, name := range captureNames {
		ifindex := 0
		if !allInterfaces {
			iface, err := net.InterfaceByName(name)
			if err != nil {
				capture.Close()
				return nil, fmt.Errorf("resolve capture interface %q: %w", name, err)
			}
			ifindex = iface.Index
			capture.interfaceNames[ifindex] = iface.Name
		}
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(ethPAll)))
		if err != nil {
			capture.Close()
			return nil, fmt.Errorf("open packet socket on %s: %w", name, err)
		}
		// Keep the fd under the capture's cleanup ownership before applying
		// socket options. Attach the BPF program before allocating the large
		// receive queue: constrained router kernels can otherwise reject filter
		// installation under memory pressure despite a modest optmem_max value.
		capture.fds = append(capture.fds, fd)
		if err := attachCapturePacketFilter(capture, fd, name); err != nil {
			capture.Close()
			return nil, fmt.Errorf("attach packet filter on %s: %w", name, err)
		}
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20); err != nil {
			capture.Close()
			return nil, fmt.Errorf("set packet receive buffer on %s: %w", name, err)
		}
		// SOCK_DGRAM removes the Ethernet header. PACKET_AUXDATA preserves the
		// VLAN TCI when the NIC/kernel strips an 802.1Q header before delivery.
		// Capture remains operational on kernels that do not expose this option;
		// in that case vlanKnown stays false and no guessed VLAN is exported.
		vlanAuxdata := false
		if err := syscall.SetsockoptInt(fd, solPacket, packetAuxdata, 1); err != nil {
			log.Printf("trafficchartd capture: PACKET_AUXDATA unavailable on %s: %v; VLAN metadata disabled", name, err)
		} else {
			vlanAuxdata = true
		}
		timeout := syscall.Timeval{Usec: 250000}
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
			capture.Close()
			return nil, fmt.Errorf("set packet receive timeout on %s: %w", name, err)
		}
		timestampNS := false
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soTimestampNS, 1); err != nil {
			log.Printf("trafficchartd capture: kernel packet timestamps unavailable on %s: %v; using receive time", name, err)
		} else {
			timestampNS = true
		}
		address := &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifindex}
		if err := syscall.Bind(fd, address); err != nil {
			capture.Close()
			return nil, fmt.Errorf("bind packet socket to %s: %w", name, err)
		}
		capture.wg.Add(1)
		go capture.readLoop(fd, name, vlanAuxdata, timestampNS)
	}
	return capture, nil
}

// attachCapturePacketFilter tries the configured/known-port filter first,
// then a compact all-TCP/UDP filter, and only then the broad IP-only fallback.
// A selected fallback mode is reused for every subsequently opened socket.
func attachCapturePacketFilter(capture *nativePacketCapture, fd int, iface string) error {
	return attachCapturePacketFilterWith(capture, fd, iface, attachIPTransportFilterProgram)
}

func attachCapturePacketFilterWith(capture *nativePacketCapture, fd int, iface string, attach func(int, []syscall.SockFilter) error) error {
	if capture == nil {
		return fmt.Errorf("nil packet capture")
	}
	switch capture.filterFallbackMode {
	case packetFilterAllTCPUDP:
		allPorts, err := buildIPTransportFilterAllPorts()
		if err != nil {
			return fmt.Errorf("build all-TCP/UDP fallback: %w", err)
		}
		if err := attach(fd, allPorts); err == nil {
			log.Printf("trafficchartd capture: %s all-TCP/UDP fallback attached on %s: %d instructions/%d bytes", captureFilterBuildVersion, iface, len(allPorts), len(allPorts)*8)
			return nil
		} else {
			return attachIPOnlyFallbackWith(capture, fd, iface, fmt.Errorf("all-TCP/UDP fallback attach: %w", err), attach)
		}
	case packetFilterIPOnly:
		if err := attach(fd, buildIPOnlyFilter()); err != nil {
			return fmt.Errorf("attach IP-only fallback on %s: %w", iface, err)
		}
		return nil
	}

	optimized, err := buildIPTransportFilterMode(capture.captureAllTransports)
	if err != nil {
		return fmt.Errorf("build optimized filter: %w", err)
	}
	if err := attach(fd, optimized); err == nil {
		log.Printf("trafficchartd capture: %s optimized BPF attached on %s: %d instructions/%d bytes; optmem_max=%s", captureFilterBuildVersion, iface, len(optimized), len(optimized)*8, optmemMaxForLog())
		return nil
	} else {
		return attachFallbackCaptureFilterWith(capture, fd, iface, err, len(optimized), attach)
	}
}

func attachFallbackCaptureFilterWith(capture *nativePacketCapture, fd int, iface string, optimizedErr error, optimizedInstructions int, attach func(int, []syscall.SockFilter) error) error {
	fds := append([]int(nil), capture.fds...)
	if len(fds) == 0 || fds[len(fds)-1] != fd {
		fds = append(fds, fd)
	}
	if !capture.captureAllTransports {
		allPorts, buildErr := buildIPTransportFilterAllPorts()
		if buildErr != nil {
			return fmt.Errorf("build all-TCP/UDP fallback: %w", buildErr)
		}
		var attachErr error
		for _, targetFD := range fds {
			if err := attach(targetFD, allPorts); err != nil {
				attachErr = err
				break
			}
		}
		if attachErr == nil {
			capture.filterFallbackMode = packetFilterAllTCPUDP // all UDP ports already pass; no dynamic rewrite required
			log.Printf("trafficchartd capture: %s optimized BPF attach failed on %s: %v; known-port filter=%d instructions/%d bytes; attached compact all-TCP/UDP fallback=%d instructions/%d bytes; optmem_max=%s", captureFilterBuildVersion, iface, optimizedErr, optimizedInstructions, optimizedInstructions*8, len(allPorts), len(allPorts)*8, optmemMaxForLog())
			return nil
		}
		optimizedErr = fmt.Errorf("optimized filter: %v; all-TCP/UDP fallback: %w", optimizedErr, attachErr)
	}
	optimizedErr = fmt.Errorf("known-port/optimized filter %d instructions/%d bytes: %w", optimizedInstructions, optimizedInstructions*8, optimizedErr)
	return attachIPOnlyFallbackWith(capture, fd, iface, optimizedErr, attach)
}

func attachIPOnlyFallbackWith(capture *nativePacketCapture, fd int, iface string, priorErr error, attach func(int, []syscall.SockFilter) error) error {
	fds := append([]int(nil), capture.fds...)
	if len(fds) == 0 || fds[len(fds)-1] != fd {
		fds = append(fds, fd)
	}
	ipOnly := buildIPOnlyFilter()
	for _, targetFD := range fds {
		if err := attach(targetFD, ipOnly); err != nil {
			return fmt.Errorf("optimized/all-TCP-UDP filters failed (%v); IP-only fallback attach: %w", priorErr, err)
		}
	}
	capture.filterFallbackMode = packetFilterIPOnly
	log.Printf("trafficchartd capture: %s BPF attach failed on %s (%v); last-resort IP-only fallback attached (%d instructions/%d bytes); optmem_max=%s", captureFilterBuildVersion, iface, priorErr, len(ipOnly), len(ipOnly)*8, optmemMaxForLog())
	return nil
}

const (
	rtmDeleteLinkCapture  = 17
	rtmGroupLinkCapture   = 1
	ifInfoMessageLength   = 16
	netlinkOverrunCapture = 4
)

func openCaptureLinkMonitor() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRouteProtocol)
	if err != nil {
		return -1, err
	}
	closeOnError := func(err error) (int, error) {
		_ = syscall.Close(fd)
		return -1, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: rtmGroupLinkCapture}); err != nil {
		return closeOnError(err)
	}
	// A timeout lets Close() join the monitor even on kernels where closing a
	// netlink fd from another goroutine does not immediately interrupt recv.
	timeout := syscall.Timeval{Usec: 250000}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return closeOnError(err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256<<10); err != nil {
		return closeOnError(err)
	}
	return fd, nil
}

// captureLinkEventError returns an error when a link event invalidates an
// interface identity cached by this capture generation. RTM_DELLINK is a
// generation boundary: stop the packet sockets and reopen them so a newly
// created device cannot inherit the deleted device's cached ifindex/name.
func (c *nativePacketCapture) captureLinkEventError(messages []syscall.NetlinkMessage) error {
	for _, message := range messages {
		switch message.Header.Type {
		case netlinkOverrunCapture:
			return fmt.Errorf("capture link-event monitor overrun; restarting to refresh interface identities")
		case rtmDeleteLinkCapture:
			if len(message.Data) < ifInfoMessageLength {
				return fmt.Errorf("short RTM_DELLINK message (%d bytes); restarting capture", len(message.Data))
			}
			ifindex := int(int32(binary.NativeEndian.Uint32(message.Data[4:8])))
			if ifindex <= 0 {
				continue
			}
			c.interfaceMu.RLock()
			_, tracked := c.interfaceNames[ifindex]
			c.interfaceMu.RUnlock()
			if tracked {
				return fmt.Errorf("capture interface ifindex %d was deleted; restarting to refresh interface identity", ifindex)
			}
		}
	}
	return nil
}

func (c *nativePacketCapture) processLinkEventMessages(messages []syscall.NetlinkMessage) error {
	err := c.captureLinkEventError(messages)
	if err != nil {
		// Stop admitting packets from this generation immediately. The packet
		// consumer checks this before touching fragment/DPI state, so queued
		// frames cannot bridge a deleted interface into a reused ifindex.
		c.identityInvalidated.Store(true)
	}
	return err
}

func (c *nativePacketCapture) monitorLinkEvents(fd int) {
	defer c.wg.Done()
	buffer := make([]byte, 64<<10)
	for {
		n, from, err := syscall.Recvfrom(fd, buffer, 0)
		if err != nil {
			select {
			case <-c.done:
				return
			default:
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			c.reportLinkMonitorError(fmt.Errorf("receive capture link events: %w", err))
			return
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, parseErr := syscall.ParseNetlinkMessage(buffer[:n])
		if parseErr != nil {
			c.reportLinkMonitorError(fmt.Errorf("parse capture link events: %w", parseErr))
			return
		}
		if eventErr := c.processLinkEventMessages(messages); eventErr != nil {
			c.reportLinkMonitorError(eventErr)
			return
		}
	}
}

func (c *nativePacketCapture) reportLinkMonitorError(err error) {
	select {
	case c.errors <- err:
	case <-c.done:
	}
}

func (c *nativePacketCapture) sourceInterface(bound string, from syscall.Sockaddr) (string, bool) {
	if bound != "any" {
		return bound, true
	}
	link, ok := from.(*syscall.SockaddrLinklayer)
	if !ok || link.Ifindex <= 0 {
		return "", false
	}
	index := int(link.Ifindex)

	c.interfaceMu.RLock()
	name, known := c.interfaceNames[index]
	c.interfaceMu.RUnlock()
	if known {
		return name, true
	}

	// Serialize the first lookup/cache insert with RTM_DELLINK processing.
	// Otherwise the monitor could inspect the map between net.InterfaceByIndex
	// and the cache write, miss the newly cached index, and fail to restart the
	// generation after a delete/reuse race.
	c.interfaceMu.Lock()
	if name, known = c.interfaceNames[index]; known {
		c.interfaceMu.Unlock()
		return name, true
	}
	// A multi-entry DNS_IFACE list selects tcpdump's synthetic "any" device
	// in the legacy helper. That socket observes packets from every interface;
	// the list is used for availability and local-address discovery, not as a
	// second packet-level allow-list. Keep that behavior for the native socket.
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		c.interfaceMu.Unlock()
		// The packet was already delivered by the all-interface socket. Retain
		// its numeric ifindex as an isolation key when the device disappeared
		// before userspace could resolve its current name.
		return strconv.Itoa(index), true
	}
	c.interfaceNames[index] = iface.Name
	c.interfaceMu.Unlock()
	return iface.Name, true
}

const (
	nativePacketBufferSize    = 65536
	nativePacketBufferPoolCap = 64 // 4 MiB maximum retained packet storage.
)

// nativePacketBuffers holds a small, bounded set of receive buffers. A packet
// owns its buffer from Recvmsg until the capture consumer finishes processing
// it; this removes the previous full-packet copy without changing admission,
// packet contents, ordering, or any protocol timeout.
var nativePacketBuffers = make(chan []byte, nativePacketBufferPoolCap)

func acquireNativePacketBuffer() []byte {
	select {
	case buffer := <-nativePacketBuffers:
		return buffer[:nativePacketBufferSize]
	default:
		return make([]byte, nativePacketBufferSize)
	}
}

func releaseNativePacketBuffer(buffer []byte) {
	if cap(buffer) < nativePacketBufferSize {
		return
	}
	buffer = buffer[:nativePacketBufferSize]
	select {
	case nativePacketBuffers <- buffer:
	default:
		// Keep retained memory bounded. Excess buffers are left for the GC.
	}
}

func (c *nativePacketCapture) readLoop(fd int, iface string, vlanAuxdata, timestampNS bool) {
	defer c.wg.Done()
	defer func() {
		if recovered := recover(); recovered != nil {
			// A packet-reader panic must stop this capture generation through the
			// normal error path. In the integrated daemon it must not escape this
			// goroutine and take down conntrack aggregation as well.
			select {
			case c.errors <- fmt.Errorf("packet reader panic on %s: %v\n%s", iface, recovered, debug.Stack()):
			default:
			}
		}
	}()
	oob := make([]byte, syscall.CmsgSpace(int(unsafe.Sizeof(syscall.Timespec{})))+syscall.CmsgSpace(packetAuxdataStructLength))
	for {
		buffer := acquireNativePacketBuffer()
		n, oobn, _, from, err := syscall.Recvmsg(fd, buffer, oob, 0)
		if err != nil {
			releaseNativePacketBuffer(buffer)
			select {
			case <-c.done:
				return
			default:
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			select {
			case c.errors <- fmt.Errorf("read packet socket on %s: %w", iface, err):
			default:
			}
			return
		}
		if n == 0 {
			releaseNativePacketBuffer(buffer)
			continue
		}
		source, ok := c.sourceInterface(iface, from)
		if !ok {
			releaseNativePacketBuffer(buffer)
			continue
		}
		capturedAt, timestampPresent, vlanID, vlanTagPresent := packetSocketMetadata(oob[:oobn], timestampNS)
		var at time.Time
		if timestampNS && timestampPresent {
			at = capturedAt
		} else {
			at = time.Now()
		}
		srcMAC, hasSrcMAC := packetSocketSourceMAC(from)
		packet := capturedNetworkPacket{
			iface: source, srcMAC: srcMAC, hasSrcMAC: hasSrcMAC, data: buffer[:n], at: at,
			vlanID: vlanID, vlanKnown: vlanAuxdata && vlanTagPresent,
		}

		select {
		case c.packets <- packet:
			// Ownership transfers to the packet consumer, which returns the buffer.
		case <-c.done:
			releaseNativePacketBuffer(packet.data)
			return
		}
	}
}

func packetSocketSourceMAC(from syscall.Sockaddr) ([6]byte, bool) {
	link, ok := from.(*syscall.SockaddrLinklayer)
	if !ok || link.Halen != 6 {
		return [6]byte{}, false
	}
	var mac [6]byte
	copy(mac[:], link.Addr[:6])
	if mac[0]&0x01 != 0 || mac == ([6]byte{}) {
		return [6]byte{}, false
	}
	return mac, true
}

// packetSocketMetadata extracts the optional timestamp and VLAN data from
// Linux ancillary control messages. The tpacket_auxdata structure uses host
// byte order and its first six fields are fixed by linux/if_packet.h.
func packetSocketMetadata(control []byte, wantTimestamp bool) (time.Time, bool, uint16, bool) {
	// Parse the two known ancillary messages in place. syscall.ParseSocketControlMessage
	// builds a slice of message descriptors for every received packet, which
	// caused two heap allocations (128 bytes) in the AF_PACKET hot path.
	// Linux cmsghdr uses size_t alignment on both amd64 and 32-bit ARM.
	wordSize := int(unsafe.Sizeof(uintptr(0)))
	headerSize := int(unsafe.Sizeof(syscall.Cmsghdr{}))
	headerDataOffset := (headerSize + wordSize - 1) &^ (wordSize - 1)
	if len(control) < headerDataOffset {
		return time.Time{}, false, 0, false
	}

	var capturedAt time.Time
	var timestampPresent bool
	var vlanID uint16
	var vlanPresent bool
	for offset := 0; offset+headerDataOffset <= len(control); {
		remaining := len(control) - offset
		var messageLen uint64
		if wordSize == 8 {
			messageLen = binary.NativeEndian.Uint64(control[offset : offset+8])
		} else {
			messageLen = uint64(binary.NativeEndian.Uint32(control[offset : offset+4]))
		}
		if messageLen < uint64(headerDataOffset) || messageLen > uint64(remaining) {
			return time.Time{}, false, 0, false
		}
		level := int32(binary.NativeEndian.Uint32(control[offset+wordSize : offset+wordSize+4]))
		messageType := int32(binary.NativeEndian.Uint32(control[offset+wordSize+4 : offset+wordSize+8]))
		dataStart := offset + headerDataOffset
		dataEnd := offset + int(messageLen)
		dataLen := dataEnd - dataStart

		if wantTimestamp && !timestampPresent && level == syscall.SOL_SOCKET &&
			messageType == soTimestampNS && dataLen >= int(unsafe.Sizeof(syscall.Timespec{})) {
			// CMSG_DATA is aligned to sizeof(size_t), which is only four bytes
			// on 32-bit ARM. Copy into an aligned local Timespec before reading
			// its fields so this remains safe on architectures that require
			// naturally aligned 64-bit loads. The copy stays on the stack.
			var stamp syscall.Timespec
			stampBytes := unsafe.Slice((*byte)(unsafe.Pointer(&stamp)), int(unsafe.Sizeof(stamp)))
			copy(stampBytes, control[dataStart:dataStart+len(stampBytes)])
			capturedAt = time.Unix(int64(stamp.Sec), int64(stamp.Nsec))
			timestampPresent = true
		}
		if level == solPacket && messageType == packetAuxdata && dataLen >= packetAuxdataStructLength {
			// Remember that PACKET_AUXDATA was present even when the kernel
			// reports that this particular packet had no VLAN TCI.
			vlanPresent = true
			status := binary.NativeEndian.Uint32(control[dataStart : dataStart+4])
			if status&tpStatusVLANValid != 0 {
				tci := binary.NativeEndian.Uint16(control[dataStart+16 : dataStart+18])
				vlanID = tci & vlanIDMask
			}
		}

		alignedLen := (int(messageLen) + wordSize - 1) &^ (wordSize - 1)
		if alignedLen > remaining {
			// The final message may end exactly at the end of msg_controllen
			// without trailing alignment padding.
			if int(messageLen) == remaining {
				break
			}
			return time.Time{}, false, 0, false
		}
		offset += alignedLen
	}
	return capturedAt, timestampPresent, vlanID, vlanPresent
}

func packetSocketTimestamp(control []byte) (time.Time, bool) {
	at, present, _, _ := packetSocketMetadata(control, true)
	return at, present
}

func (c *nativePacketCapture) Close() {
	c.once.Do(func() {
		close(c.done)
		c.filterMu.Lock()
		for _, fd := range c.fds {
			_ = syscall.Close(fd)
		}
		c.fds = nil
		if c.hasLinkMonitor {
			_ = syscall.Close(c.linkMonitorFD)
			c.hasLinkMonitor = false
			c.linkMonitorFD = -1
		}
		c.filterMu.Unlock()
		c.wg.Wait()
		close(c.packets)
	})
}

func (c *nativePacketCapture) Packets() <-chan capturedNetworkPacket { return c.packets }
func (c *nativePacketCapture) Errors() <-chan error                  { return c.errors }

// UpdateDynamicUDPPorts replaces the packet-socket filter with the additional
// short-lived UDP candidate ports currently needed by stateful dissectors such
// as TFTP. The actual packet payload is still validated in Go. If one socket
// update fails, capture falls back to the IP-only filter so newly negotiated
// transfer ports are not silently missed.
func (c *nativePacketCapture) UpdateDynamicUDPPorts(ports []uint16) error {
	if c == nil {
		return nil
	}
	select {
	case <-c.done:
		return fmt.Errorf("packet capture is closed")
	default:
	}
	normalized := normalizeDynamicUDPPorts(ports)
	if len(normalized) > nativeDPIMaxDynamicUDPPorts {
		return fmt.Errorf("too many dynamic UDP ports: %d", len(normalized))
	}
	c.filterMu.Lock()
	defer c.filterMu.Unlock()
	select {
	case <-c.done:
		return fmt.Errorf("packet capture is closed")
	default:
	}
	if equalUDPPorts(c.dynamicUDPPorts, normalized) {
		return nil
	}
	if c.captureAllTransports {
		// Every TCP/UDP packet already reaches userspace in this mode. TFTP
		// transfer IDs therefore require no socket-filter rewrite.
		c.dynamicUDPPorts = normalized
		return nil
	}
	if c.filterFallbackMode != packetFilterNoFallback {
		c.dynamicUDPPorts = normalized
		return nil
	}
	filter, err := buildIPTransportFilterMode(c.captureAllTransports, normalized)
	if err != nil {
		return err
	}
	fallbackMode, err := updateCaptureSocketFilters(c.fds, filter, attachIPTransportFilterProgram)
	if err != nil {
		return err
	}
	if fallbackMode != packetFilterNoFallback {
		c.filterFallbackMode = fallbackMode
		log.Printf("trafficchartd capture: dynamic packet filter update failed; selected fallback mode=%d", fallbackMode)
	}
	c.dynamicUDPPorts = normalized
	return nil
}

func updateCaptureSocketFilters(fds []int, filter []syscall.SockFilter, attach func(int, []syscall.SockFilter) error) (packetFilterFallbackMode, error) {
	for index, fd := range fds {
		if err := attach(fd, filter); err != nil {
			allPorts, buildErr := buildIPTransportFilterAllPorts()
			if buildErr != nil {
				return packetFilterNoFallback, fmt.Errorf("update packet filter on socket %d: %w; build all-port fallback: %v", index, err, buildErr)
			}
			allPortsOK := true
			for fallbackIndex, fallbackFD := range fds {
				if fallbackErr := attach(fallbackFD, allPorts); fallbackErr != nil {
					allPortsOK = false
					ipOnly := buildIPOnlyFilter()
					for ipIndex, ipFD := range fds {
						if ipErr := attach(ipFD, ipOnly); ipErr != nil {
							return packetFilterNoFallback, fmt.Errorf("update optimized filter on socket %d: %w; all-port fallback on socket %d: %v; IP-only fallback on socket %d: %w", index, err, fallbackIndex, fallbackErr, ipIndex, ipErr)
						}
					}
					return packetFilterIPOnly, nil
				}
			}
			if allPortsOK {
				return packetFilterAllTCPUDP, nil
			}
		}
	}
	return packetFilterNoFallback, nil
}

func normalizeDynamicUDPPorts(ports []uint16) []uint16 {
	seen := make(map[uint16]struct{}, len(ports))
	result := make([]uint16, 0, len(ports))
	for _, port := range ports {
		if port == 0 {
			continue
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		result = append(result, port)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

func equalUDPPorts(left, right []uint16) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

type bpfJumpFixup struct {
	trueIndex  int
	falseIndex int
	true       string
	false      string
}

type bpfProgramBuilder struct {
	code   []syscall.SockFilter
	labels map[string]int
	fixups []bpfJumpFixup
}

func newBPFProgramBuilder() *bpfProgramBuilder {
	return &bpfProgramBuilder{labels: make(map[string]int)}
}

func (b *bpfProgramBuilder) label(name string) error {
	if _, exists := b.labels[name]; exists {
		return fmt.Errorf("duplicate BPF label %q", name)
	}
	b.labels[name] = len(b.code)
	return nil
}

func (b *bpfProgramBuilder) emit(code uint16, k uint32) {
	b.code = append(b.code, syscall.SockFilter{Code: code, K: k})
}

func (b *bpfProgramBuilder) jumpEqual(value uint32, yes, no string) {
	// Classic BPF conditional jumps only have 8-bit branch offsets. Use the
	// conditional instruction for a pair of adjacent 32-bit JA trampolines so
	// dynamically expanded port lists cannot push a top-level IPv4/IPv6 branch
	// out of range.
	b.code = append(b.code, syscall.SockFilter{
		Code: bpfJMP | bpfJEQ | bpfK,
		K:    value,
		Jt:   0,
		Jf:   1,
	})
	trueIndex := len(b.code)
	b.emit(bpfJMP|bpfJA|bpfK, 0)
	falseIndex := len(b.code)
	b.emit(bpfJMP|bpfJA|bpfK, 0)
	b.fixups = append(b.fixups, bpfJumpFixup{
		trueIndex: trueIndex, falseIndex: falseIndex, true: yes, false: no,
	})
}

func (b *bpfProgramBuilder) portChecks(loadCode uint16, offset uint32, ports []uint16) {
	if len(ports) == 0 {
		return
	}
	// Very large runtime-expanded lists (for example many concurrent TFTP
	// transfer IDs) use the compact linear form to stay below Linux's 4096-
	// instruction classic-BPF limit. Both forms test exactly the same port set.
	if len(ports) > 80 {
		b.emit(loadCode, offset)
		for _, port := range ports {
			b.emit(bpfJMP|bpfJEQ|bpfK, uint32(port))
			b.code[len(b.code)-1].Jf = 1
			b.emit(bpfRET|bpfK, 0xffffffff)
		}
		return
	}

	// Keep the first candidates in their declared order. The lists are ordered
	// with common infrastructure/application ports first (notably DNS), and a
	// linear equality check is cheaper for those hot ports than walking a tree.
	// Deduplicate while preserving that order, then use a balanced tree for the
	// remaining candidates. This changes neither admitted ports nor packet data.
	unique := make([]uint16, 0, len(ports))
	for _, port := range ports {
		seen := false
		for _, prior := range unique {
			if prior == port {
				seen = true
				break
			}
		}
		if !seen {
			unique = append(unique, port)
		}
	}
	ports = unique
	b.emit(loadCode, offset)
	hotCount := len(ports)
	if hotCount > 8 {
		hotCount = 8
	}
	for _, port := range ports[:hotCount] {
		b.emit(bpfJMP|bpfJEQ|bpfK, uint32(port))
		b.code[len(b.code)-1].Jf = 1
		b.emit(bpfRET|bpfK, 0xffffffff)
	}
	ports = append([]uint16(nil), ports[hotCount:]...)
	if len(ports) == 0 {
		return
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })

	// The old filter tested every candidate port linearly. After preserving the
	// hot prefix above, search the remaining exact candidate set with a balanced
	// decision tree. Each internal node routes values greater than its pivot to
	// the right subtree; values less than or equal to the pivot fall through to
	// the left subtree, which includes the pivot. A leaf either accepts the
	// packet or jumps to the next source/destination/protocol check.
	missJumps := make([]int, 0, len(ports))
	var emitTree func(lo, hi int)
	emitTree = func(lo, hi int) {
		if lo == hi {
			b.code = append(b.code, syscall.SockFilter{
				Code: bpfJMP | bpfJEQ | bpfK,
				K:    uint32(ports[lo]),
				Jt:   0,
				Jf:   1,
			})
			b.emit(bpfRET|bpfK, 0xffffffff)
			missJumps = append(missJumps, len(b.code))
			b.emit(bpfJMP|bpfJA|bpfK, 0)
			return
		}

		mid := lo + (hi-lo)/2
		b.code = append(b.code, syscall.SockFilter{
			Code: bpfJMP | bpfJGT | bpfK,
			K:    uint32(ports[mid]),
			Jt:   0,
			Jf:   1,
		})
		rightJump := len(b.code)
		b.emit(bpfJMP|bpfJA|bpfK, 0)
		emitTree(lo, mid) // includes the pivot when A == ports[mid].
		rightStart := len(b.code)
		b.code[rightJump].K = uint32(rightStart - rightJump - 1)
		emitTree(mid+1, hi)
	}
	emitTree(0, len(ports)-1)

	missTarget := len(b.code)
	for _, jump := range missJumps {
		b.code[jump].K = uint32(missTarget - jump - 1)
	}
}

// jump emits an unconditional forward jump to a label.
func (b *bpfProgramBuilder) jump(target string) {
	index := len(b.code)
	b.emit(bpfJMP|bpfJA|bpfK, 0)
	b.fixups = append(b.fixups, bpfJumpFixup{
		trueIndex: index, falseIndex: index, true: target, false: target,
	})
}

// bpfCompactChunk is the largest number of equality tests that share one
// accept instruction. Classic BPF conditional jumps carry 8-bit offsets.
const bpfCompactChunk = 250

// portMatchesCompact admits the packet when the value loaded from offset equals
// one of ports. Every port costs ONE instruction (JEQ with the true branch
// pointing at a shared accept) instead of two (JEQ + RET). A matching value
// returns "accept"; a non-matching value falls through to the next instruction
// with the accumulator unchanged. The tested port set is exactly ports.
//
// Program size matters: the kernel charges the converted filter against
// net.core.optmem_max (10240 bytes on 32-bit kernels). A filter above that
// limit fails to attach with ENOMEM and capture then degrades to the IP-only
// filter, which sends every packet to userspace.
func (b *bpfProgramBuilder) portMatchesCompact(loadCode uint16, offset uint32, ports []uint16) {
	if len(ports) == 0 {
		return
	}
	b.emit(loadCode, offset)
	for start := 0; start < len(ports); start += bpfCompactChunk {
		end := start + bpfCompactChunk
		if end > len(ports) {
			end = len(ports)
		}
		count := end - start
		// JEQ i jumps forward to the accept that follows the chunk. The last JEQ
		// falls into the accept on a match (Jt 0) and skips it on a miss (Jf 1),
		// so a non-matching packet needs no extra jump instruction.
		for i := 0; i < count; i++ {
			instruction := syscall.SockFilter{
				Code: bpfJMP | bpfJEQ | bpfK,
				K:    uint32(ports[start+i]),
				Jt:   uint8(count - i - 1),
			}
			if i == count-1 {
				instruction.Jf = 1
			}
			b.code = append(b.code, instruction)
		}
		b.emit(bpfRET|bpfK, 0xffffffff)
	}
}

// dedupePortsKeepOrder removes repeated ports and keeps the declared order.
func dedupePortsKeepOrder(ports []uint16) []uint16 {
	seen := make(map[uint16]struct{}, len(ports))
	out := make([]uint16, 0, len(ports))
	for _, port := range ports {
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		out = append(out, port)
	}
	return out
}

// portChecksEither checks a candidate set against both transport endpoints
// (source at sourceOffset, destination at destinationOffset). For the common
// HTTPS case the hot prefix is interleaved: ephemeral source + destination 443
// and source 443 + ephemeral destination are both admitted early. A packet that
// matches nothing falls through to the instruction after this block.
func (b *bpfProgramBuilder) portChecksEither(loadCode uint16, sourceOffset, destinationOffset uint32, ports []uint16) {
	if len(ports) <= 80 {
		b.portChecks(loadCode, sourceOffset, ports)
		b.portChecks(loadCode, destinationOffset, ports)
		return
	}
	ports = dedupePortsKeepOrder(ports)
	hotCount := 8
	if len(ports) < hotCount {
		hotCount = len(ports)
	}
	b.portMatchesCompact(loadCode, sourceOffset, ports[:hotCount])
	b.portMatchesCompact(loadCode, destinationOffset, ports[:hotCount])
	rest := ports[hotCount:]
	b.portMatchesCompact(loadCode, sourceOffset, rest)
	b.portMatchesCompact(loadCode, destinationOffset, rest)
}

func (b *bpfProgramBuilder) finish() ([]syscall.SockFilter, error) {
	for _, fixup := range b.fixups {
		for _, branch := range []struct {
			index int
			name  string
		}{
			{index: fixup.trueIndex, name: fixup.true},
			{index: fixup.falseIndex, name: fixup.false},
		} {
			target, ok := b.labels[branch.name]
			if !ok {
				return nil, fmt.Errorf("BPF branch references missing label %q", branch.name)
			}
			offset := target - branch.index - 1
			if offset < 0 {
				return nil, fmt.Errorf("BPF JA branch to %q must be forward", branch.name)
			}
			b.code[branch.index].K = uint32(offset)
		}
	}
	if len(b.code) == 0 || len(b.code) > 4096 {
		return nil, fmt.Errorf("invalid BPF program length %d", len(b.code))
	}
	return b.code, nil
}

func buildIPTransportFilter(extraUDPPorts ...[]uint16) ([]syscall.SockFilter, error) {
	return buildIPTransportFilterMode(false, extraUDPPorts...)
}

// buildIPTransportFilterAllPorts admits every TCP/UDP packet while retaining
// the IP-version, fragment and non-TCP/UDP protocol checks. Native DPI then
// gets a chance to inspect applications that use non-standard service ports.
func buildIPTransportFilterAllPorts(extraUDPPorts ...[]uint16) ([]syscall.SockFilter, error) {
	return buildIPTransportFilterMode(true, extraUDPPorts...)
}

func buildIPTransportFilterMode(allTCPUDP bool, extraUDPPorts ...[]uint16) ([]syscall.SockFilter, error) {
	b := newBPFProgramBuilder()
	b.emit(bpfLD|bpfB|bpfABS, 0)
	b.emit(bpfALU|bpfAND|bpfK, 0xf0)
	b.jumpEqual(0x40, "ipv4", "ipv6")

	// IPv6 direct TCP/UDP packets have fixed transport offsets. Extension
	// headers are admitted as candidates so Go can walk the full chain safely.
	if err := b.label("ipv6"); err != nil {
		return nil, err
	}
	b.emit(bpfLD|bpfB|bpfABS, 0)
	b.emit(bpfALU|bpfAND|bpfK, 0xf0)
	b.jumpEqual(0x60, "ipv6-protocol", "ipv6-invalid")
	if err := b.label("ipv6-invalid"); err != nil {
		return nil, err
	}
	b.emit(bpfRET|bpfK, 0)
	if err := b.label("ipv6-protocol"); err != nil {
		return nil, err
	}
	b.emit(bpfLD|bpfB|bpfABS, 6)
	b.jumpEqual(ipProtoTCP, "ipv6-tcp", "ipv6-check-udp")
	if err := b.label("ipv6-check-udp"); err != nil {
		return nil, err
	}
	b.jumpEqual(ipProtoUDP, "ipv6-udp", "ipv6-check-nontcp")
	if err := b.label("ipv6-check-nontcp"); err != nil {
		return nil, err
	}
	for index, protocol := range nativeNonTCPUDPProtocolNumbers {
		next := fmt.Sprintf("ipv6-protocol-next-%d", index)
		b.jumpEqual(uint32(protocol), "ipv6-nontcp-accept", next)
		if err := b.label(next); err != nil {
			return nil, err
		}
	}
	if err := b.label("ipv6-check-extension"); err != nil {
		return nil, err
	}
	for _, extension := range []uint32{0, 43, 44, 51, 60, 135} {
		b.emit(bpfJMP|bpfJEQ|bpfK, extension)
		b.code[len(b.code)-1].Jf = 1
		b.emit(bpfRET|bpfK, 0xffffffff)
	}
	b.emit(bpfRET|bpfK, 0)
	if err := b.label("ipv6-nontcp-accept"); err != nil {
		return nil, err
	}
	b.emit(bpfRET|bpfK, 0xffffffff)
	if err := b.label("ipv6-tcp"); err != nil {
		return nil, err
	}
	// Match both directions for TLS and native protocol candidates. Userspace
	// performs stateful tuple correlation and validates signatures. IPv6
	// extension-header candidates are passed by the branch above.
	if allTCPUDP {
		b.emit(bpfRET|bpfK, 0xffffffff)
	} else {
		b.emit(bpfLDX|bpfW|bpfIMM, 40)
		b.jump("tcp-ports")
	}
	if err := b.label("ipv6-udp"); err != nil {
		return nil, err
	}
	if allTCPUDP {
		b.emit(bpfRET|bpfK, 0xffffffff)
	} else {
		b.emit(bpfLDX|bpfW|bpfIMM, 40)
		b.jump("udp-ports")
	}

	// TCP/UDP and the native nDPI non_tcp_udp protocol family must reach
	// userspace. Fragmented packets of every supported IP protocol are passed
	// to the bounded IP reassembler before Go validates the completed packet.
	if err := b.label("ipv4"); err != nil {
		return nil, err
	}
	b.emit(bpfLD|bpfB|bpfABS, 9)
	b.jumpEqual(ipProtoTCP, "ipv4-fragment-check", "ipv4-check-udp-fragment")
	if err := b.label("ipv4-check-udp-fragment"); err != nil {
		return nil, err
	}
	b.jumpEqual(ipProtoUDP, "ipv4-fragment-check", "ipv4-check-ip-fragment")
	if err := b.label("ipv4-check-ip-fragment"); err != nil {
		return nil, err
	}
	for index, protocol := range nativeNonTCPUDPProtocolNumbers {
		next := fmt.Sprintf("ipv4-fragment-protocol-next-%d", index)
		b.jumpEqual(uint32(protocol), "ipv4-fragment-check", next)
		if err := b.label(next); err != nil {
			return nil, err
		}
	}
	b.emit(bpfRET|bpfK, 0)
	if err := b.label("ipv4-fragment-check"); err != nil {
		return nil, err
	}
	b.emit(bpfLD|bpfH|bpfABS, 6)
	b.emit(bpfALU|bpfAND|bpfK, 0x3fff) // MF bit and fragment offset.
	b.jumpEqual(0, "ipv4-check-protocol", "ipv4-fragment-accept")
	if err := b.label("ipv4-fragment-accept"); err != nil {
		return nil, err
	}
	b.emit(bpfRET|bpfK, 0xffffffff)
	if err := b.label("ipv4-check-protocol"); err != nil {
		return nil, err
	}
	b.emit(bpfLD|bpfB|bpfABS, 9)
	b.jumpEqual(ipProtoTCP, "ipv4-tcp", "ipv4-check-protocol-udp")
	if err := b.label("ipv4-check-protocol-udp"); err != nil {
		return nil, err
	}
	b.jumpEqual(ipProtoUDP, "ipv4-udp", "ipv4-check-protocol-ip")
	if err := b.label("ipv4-check-protocol-ip"); err != nil {
		return nil, err
	}
	for index, protocol := range nativeNonTCPUDPProtocolNumbers {
		next := fmt.Sprintf("ipv4-protocol-next-%d", index)
		b.jumpEqual(uint32(protocol), "ipv4-nontcp-accept", next)
		if err := b.label(next); err != nil {
			return nil, err
		}
	}
	b.emit(bpfRET|bpfK, 0)
	if err := b.label("ipv4-nontcp-accept"); err != nil {
		return nil, err
	}
	b.emit(bpfRET|bpfK, 0xffffffff)

	ports := []uint16{53}
	for _, raw := range captureSNIList {
		var port uint16
		if _, err := fmt.Sscan(raw, &port); err == nil {
			ports = append(ports, port)
		}
	}
	// Native nDPI-inspired dissectors only inspect these candidate ports;
	// every match is still validated against the protocol's wire signature.
	// Keep source and destination candidates so client and server directions
	// are both visible to the stateful Go recognizers.
	for _, port := range []uint16{
		21, 22, 25, 80, 102, 104, 110, 139, 143, 179, 389, 445, 854, 830,
		4222, 5672, 7000, 7001, 9042, 88,
		1080, 1720, 3868, 5443, 5555,
		210, 9000, 4342, 446, 4949, 9878, 10050, 10051,
		1153, 2002, 2761, 2762, 3000, 3300, 3389, 4730, 4840, 4843, 4899, 5000, 5432, 61613, 61614, 6789,
		111, 502, 514, 554, 2049, 11211, 27017,
		20000, 2404, 4059, 5094, 9600, 47808,
		3671, 44818, 34962, 34963, 34964,
		6633, 6653, 8080, 8081, 8088, 8888, 9092, 9093, 11112,
		1194, 1195, 1883, 2121, 2525, 3306, 5060, 587, 6379, 8000, 8008,
		// Go406: well-known ports of the generic nDPI dissectors that run
		// without a service-port gate (BitTorrent, eDonkey, Gnutella) and the
		// X11 display ports of XDMCP. Traffic on other ports is not captured.
		4662, 6000, 6001, 6002, 6003, 6004, 6005, 6346,
		// Go408: Blizzard/WoW/Rumble candidate ports for both TCP and UDP. The
		// payload recognizer still validates signatures before publishing a label.
		1119, 3724, 8085,
		6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 6969, 51413,
	} {
		ports = append(ports, port)
	}
	// Include the complete Netify TLS-service port remapping table. Avoid
	// duplicate checks for the subset already present in the legacy SNI list.
	for _, port := range netifyTLSCandidatePortList {
		found := false
		for _, existing := range ports {
			if existing == port {
				found = true
				break
			}
		}
		if !found {
			ports = append(ports, port)
		}
	}
	udpPorts := []uint16{
		// Keep DNS and the common QUIC/VPN services in the hot prefix so both
		// request and response directions are admitted before the long tail.
		53, 443, 8443, 3478, 5353, 5355, 51820, 1194,
		67, 68, 69, 88, 102, 1153, 123, 161, 162, 2002, 319, 320, 389, 2152,
		111, 514, 554, 2049, 11211,
		854, 8805, 3784, 3785, 7400, 7401, 7410, 7411, 7420, 7421,
		4840, 4843, 1195, 1645, 1646, 1812, 1813, 1900,
		5060, 546, 547, 5683, 19302,
		4059, 47808, 5094, 9600, 20000,
		2222, 3671, 30490, 34962, 34963, 34964,
		1719, 5443, 4341, 4342, 25826,
		// Go406: HSRP (v4/v6), XDMCP, Tuya LAN, Syncthing discovery, Mumble
		// and the default BitTorrent/Gnutella UDP ports.
		177, 1985, 2029, 6666, 6667, 21027, 64738,
		6346, 6771, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 6969, 51413,
		// Go406: RakNet default (Minecraft Bedrock IPv4/IPv6) ports.
		19132, 19133,
		// Go408: Blizzard/WoW/Rumble UDP candidates mirrored from the TCP list.
		1119, 3724, 8085,
	}
	if len(extraUDPPorts) != 0 {
		udpPorts = normalizeDynamicUDPPorts(append(udpPorts, extraUDPPorts[0]...))
	}
	// TCP/UDP port candidates are tested in two blocks shared by IPv4 and IPv6
	// ("tcp-ports", "udp-ports" below). The index register X holds the transport
	// header offset (IPv4: IHL*4, IPv6 without extension headers: 40), so the
	// same [x+0]/[x+2] loads serve both IP versions and the program stays well
	// below the net.core.optmem_max limit of 32-bit kernels.
	if err := b.label("ipv4-tcp"); err != nil {
		return nil, err
	}
	if allTCPUDP {
		b.emit(bpfRET|bpfK, 0xffffffff)
	} else {
		b.emit(bpfLDX|bpfB|bpfMSH, 0)
		b.jump("tcp-ports")
	}
	if err := b.label("ipv4-udp"); err != nil {
		return nil, err
	}
	if allTCPUDP {
		b.emit(bpfRET|bpfK, 0xffffffff)
	} else {
		b.emit(bpfLDX|bpfB|bpfMSH, 0)
	}
	// "udp-ports" directly follows the IPv4 UDP entry (no jump on the hot QUIC
	// path); every other entry jumps forward to its block.
	if !allTCPUDP {
		if err := b.label("udp-ports"); err != nil {
			return nil, err
		}
		b.portChecksEither(bpfLD|bpfH|bpfIND, 0, 2, udpPorts)
		b.emit(bpfRET|bpfK, 0)
		if err := b.label("tcp-ports"); err != nil {
			return nil, err
		}
		b.portChecksEither(bpfLD|bpfH|bpfIND, 0, 2, ports)
		b.emit(bpfRET|bpfK, 0)
	}

	return b.finish()
}

func buildIPOnlyFilter() []syscall.SockFilter {
	return []syscall.SockFilter{
		{Code: bpfLD | bpfB | bpfABS, K: 0},
		{Code: bpfALU | bpfAND | bpfK, K: 0xf0},
		{Code: bpfJMP | bpfJEQ | bpfK, K: 0x40, Jt: 1},
		{Code: bpfJMP | bpfJEQ | bpfK, K: 0x60, Jf: 1},
		{Code: bpfRET | bpfK, K: 0xffffffff},
		{Code: bpfRET | bpfK},
	}
}

func attachIPTransportFilterProgram(fd int, filter []syscall.SockFilter) error {
	if len(filter) == 0 {
		return fmt.Errorf("empty packet filter")
	}
	program := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	return setSockoptPointer(fd, syscall.SOL_SOCKET, soAttachBPF,
		unsafe.Pointer(&program), unsafe.Sizeof(program))
}

func htons(value int) uint16 { return uint16(value<<8)&0xff00 | uint16(value>>8)&0x00ff }

// optmemMaxForLog reports net.core.optmem_max for diagnostics. The kernel
// charges attached socket filters against this limit.
func optmemMaxForLog() string {
	data, err := os.ReadFile("/proc/sys/net/core/optmem_max")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}
