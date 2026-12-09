//go:build linux

package traffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNSSQoSNativePacketPathLive validates real packets, not only that the
// kernel accepted the nftables objects. Run it in a disposable user/network
// namespace with TRAFFICCHART_LIVE_NFT_PACKET_TEST=1. It uses iproute2 only to
// create the test veth pair; packet generation and observation use Go sockets.
func TestNSSQoSNativePacketPathLive(t *testing.T) {
	if os.Getenv("TRAFFICCHART_LIVE_NFT_PACKET_TEST") != "1" {
		t.Skip("set TRAFFICCHART_LIVE_NFT_PACKET_TEST=1 in an isolated netns to test packet classification")
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("iproute2 is required for the isolated veth packet-path test")
	}
	const wanIf = "tqwan0"
	const peerIf = "tqpeer0"
	if err := runNSSQoSTestIP(ip, "link", "add", wanIf, "type", "veth", "peer", "name", peerIf); err != nil {
		t.Fatalf("create veth pair: %v", err)
	}
	t.Cleanup(func() { _ = runNSSQoSTestIP(ip, "link", "del", wanIf) })
	for _, args := range [][]string{
		{"addr", "add", "198.18.0.1/24", "dev", wanIf},
		{"-6", "addr", "add", "fd00:18::1/64", "dev", wanIf, "nodad"},
		{"link", "set", wanIf, "up"},
		{"link", "set", peerIf, "up"},
		{"route", "add", "198.19.0.0/24", "dev", wanIf},
	} {
		if err := runNSSQoSTestIP(ip, args...); err != nil {
			t.Fatalf("configure veth (%s): %v", strings.Join(args, " "), err)
		}
	}
	wan, err := net.InterfaceByName(wanIf)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.InterfaceByName(peerIf)
	if err != nil {
		t.Fatal(err)
	}
	if err := runNSSQoSTestIP(ip, "neigh", "replace", "198.19.0.2", "lladdr", peer.HardwareAddr.String(), "nud", "permanent", "dev", wanIf); err != nil {
		t.Fatalf("install deterministic veth neighbour: %v", err)
	}

	cfg := nssQoSRuleConfig{Interfaces: []string{wanIf}, BulkBytes: 60, TTLFix: true}
	requireNSSQoSConntrackAccounting(t)
	if err := applyNSSQoSNativeFullBatch(cfg); err != nil {
		t.Fatalf("install native nftables policy: %v", err)
	}
	t.Cleanup(func() {
		if err := nftDeleteTable(nfprotoInet, "qos_custom"); err != nil {
			t.Errorf("remove packet-path test table: %v", err)
		}
	})

	t.Run("ipv4 ingress DNS receives EF DSCP", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.1"), Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := setSocketOption(conn, syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := sendNSSQoSIPv4UDP(peer.Index, peer.HardwareAddr, wan.HardwareAddr,
			net.IPv4(198, 18, 0, 2), net.IPv4(198, 18, 0, 1), 40000, 53); err != nil {
			t.Fatal(err)
		}
		if got := readNSSQoSReceivedClass(t, conn, syscall.IPPROTO_IP, syscall.IP_TOS); got != (46<<2)|3 {
			t.Fatalf("IPv4 DS field = %#02x, want EF with ECN preserved %#02x", got, (46<<2)|3)
		}
	})

	t.Run("ipv6 ingress DNS receives EF DSCP", func(t *testing.T) {
		conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("fd00:18::1"), Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := setSocketOption(conn, syscall.IPPROTO_IPV6, syscall.IPV6_RECVTCLASS, 1); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := sendNSSQoSIPv6UDP(peer.Index, peer.HardwareAddr, wan.HardwareAddr,
			net.ParseIP("fd00:18::2"), net.ParseIP("fd00:18::1"), 40001, 53); err != nil {
			t.Fatal(err)
		}
		if got := readNSSQoSReceivedClass(t, conn, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS); got != (46<<2)|3 {
			t.Fatalf("IPv6 traffic class = %#02x, want EF with ECN preserved %#02x", got, (46<<2)|3)
		}
	})

	t.Run("UDP port groups preserve their configured DSCP classes", func(t *testing.T) {
		cases := []struct {
			name       string
			sourcePort uint16
			destPort   uint16
			dscp       byte
		}{
			{name: "gaming AF41", sourcePort: 41001, destPort: 3478, dscp: 34},
			{name: "gaming CS4", sourcePort: 41002, destPort: 3074, dscp: 32},
			{name: "VPN AF31", sourcePort: 41003, destPort: 51820, dscp: 26},
			{name: "NTP class CS2", sourcePort: 41004, destPort: 123, dscp: 16},
			{name: "TFTP CS1", sourcePort: 41005, destPort: 69, dscp: 8},
			{name: "directory UDP AF21", sourcePort: 41006, destPort: 88, dscp: 18},
			{name: "database UDP AF21", sourcePort: 41007, destPort: 1434, dscp: 18},
			{name: "management CS2", sourcePort: 41008, destPort: 514, dscp: 16},
			{name: "QUIC AF21", sourcePort: 41009, destPort: 443, dscp: 18},
			{name: "bulk initial CS0", sourcePort: 41010, destPort: 6881, dscp: 0},
			{name: "IoT AF21", sourcePort: 41011, destPort: 5683, dscp: 18},
			{name: "mDNS special EF", sourcePort: 41012, destPort: 5353, dscp: 46},
			{name: "DHCP source special EF", sourcePort: 67, destPort: 41013, dscp: 46},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.1"), Port: int(tc.destPort)})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := setSocketOption(conn, syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1); err != nil {
					t.Fatal(err)
				}
				if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if err := sendNSSQoSIPv4UDP(peer.Index, peer.HardwareAddr, wan.HardwareAddr,
					net.IPv4(198, 18, 0, 2), net.IPv4(198, 18, 0, 1), tc.sourcePort, tc.destPort); err != nil {
					t.Fatal(err)
				}
				got := readNSSQoSReceivedClass(t, conn, syscall.IPPROTO_IP, syscall.IP_TOS)
				want := tc.dscp<<2 | 3 // retain the injected CE ECN bits
				if got != want {
					t.Fatalf("IPv4 TOS = %#02x, want DSCP %d with CE ECN %#02x", got, tc.dscp, want)
				}
			})
		}
	})

	t.Run("bulk demotion changes class 0x7 to CS1 after byte threshold", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.1"), Port: 6881})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := setSocketOption(conn, syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var observed []byte
		for i := 0; i < 4; i++ {
			if err := sendNSSQoSIPv4UDP(peer.Index, peer.HardwareAddr, wan.HardwareAddr,
				net.IPv4(198, 18, 0, 2), net.IPv4(198, 18, 0, 1), 42001, 6881); err != nil {
				t.Fatal(err)
			}
			observed = append(observed, readNSSQoSReceivedClass(t, conn, syscall.IPPROTO_IP, syscall.IP_TOS))
		}
		if observed[0] != 3 {
			t.Fatalf("first DS field = %#02x, want initial CS0 with CE ECN %#02x before byte threshold", observed[0], 3)
		}
		if observed[len(observed)-1] != (8<<2)|3 {
			t.Fatalf("DS fields across repeated class-0x7 flow = %v, want final packet demoted to CS1 with CE ECN", observed)
		}
	})

	t.Run("bulk threshold does not demote non-candidate class", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.1"), Port: 3478})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := setSocketOption(conn, syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			if err := sendNSSQoSIPv4UDP(peer.Index, peer.HardwareAddr, wan.HardwareAddr,
				net.IPv4(198, 18, 0, 2), net.IPv4(198, 18, 0, 1), 42002, 3478); err != nil {
				t.Fatal(err)
			}
			got := readNSSQoSReceivedClass(t, conn, syscall.IPPROTO_IP, syscall.IP_TOS)
			if want := (34 << 2) | 3; got != byte(want) {
				t.Fatalf("packet %d DS field = %#02x, want candidate-excluded AF41 %#02x after bulk byte threshold", i+1, got, want)
			}
		}
	})

	t.Run("local NTP egress gets AF42 and TTL repair", func(t *testing.T) {
		packetFD, err := openNSSQoSPacketReceiver(peer.Index, syscall.ETH_P_IP)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(packetFD)
		conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.1")}, &net.UDPAddr{IP: net.ParseIP("198.19.0.2"), Port: 123})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := setSocketOption(conn, syscall.IPPROTO_IP, syscall.IP_TTL, 63); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("native-nft-packet-path")); err != nil {
			t.Fatal(err)
		}
		frame, err := readNSSQoSPacket(packetFD, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if len(frame) < 34 || binary.BigEndian.Uint16(frame[12:14]) != syscall.ETH_P_IP {
			t.Fatalf("captured frame is not IPv4: %x", frame)
		}
		if got := frame[15]; got != 34<<2 {
			t.Fatalf("egress DS field = %#02x, want AF42 %#02x", got, 34<<2)
		}
		if got := frame[22]; got != 64 {
			t.Fatalf("egress TTL = %d, want repaired value 64", got)
		}

	})
}

func requireNSSQoSConntrackAccounting(t *testing.T) {
	t.Helper()
	const path = "/proc/sys/net/netfilter/nf_conntrack_acct"
	if err := os.WriteFile(path, []byte("1\n"), 0); err != nil {
		data, readErr := os.ReadFile(path)
		if readErr != nil || strings.TrimSpace(string(data)) != "1" {
			t.Skipf("conntrack byte accounting cannot be enabled or confirmed (%v, read %v)", err, readErr)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != "1" {
		t.Skipf("conntrack byte accounting is not enabled: value=%q err=%v", strings.TrimSpace(string(data)), err)
	}
}

func runNSSQoSTestIP(ip string, args ...string) error {
	cmd := exec.Command(ip, args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func setSocketOption(conn interface {
	SyscallConn() (syscall.RawConn, error)
}, level, option, value int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		socketErr = syscall.SetsockoptInt(int(fd), level, option, value)
	}); err != nil {
		return err
	}
	return socketErr
}

func readNSSQoSReceivedClass(t *testing.T, conn *net.UDPConn, level, kind int) byte {
	t.Helper()
	payload := make([]byte, 64)
	oob := make([]byte, 128)
	_, oobn, _, _, err := conn.ReadMsgUDP(payload, oob)
	if err != nil {
		t.Fatalf("receive classified UDP packet: %v", err)
	}
	messages, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		if int(message.Header.Level) != level || int(message.Header.Type) != kind || len(message.Data) == 0 {
			continue
		}
		if len(message.Data) == 1 {
			return message.Data[0]
		}
		if len(message.Data) >= 4 {
			return byte(binary.NativeEndian.Uint32(message.Data[:4]))
		}
		t.Fatalf("unexpected traffic-class cmsg length %d", len(message.Data))
	}
	t.Fatalf("kernel did not return requested traffic-class cmsg (level=%d type=%d)", level, kind)
	return 0
}

func sendNSSQoSIPv4UDP(ifindex int, sourceMAC, destMAC net.HardwareAddr, sourceIP, destIP net.IP, sourcePort, destPort uint16) error {
	payload := []byte("ipv4-ingress-dscp")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sourcePort)
	binary.BigEndian.PutUint16(udp[2:4], destPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	ipHeader := make([]byte, 20)
	ipHeader[0], ipHeader[1], ipHeader[8], ipHeader[9] = 0x45, 0x03, 63, 17
	binary.BigEndian.PutUint16(ipHeader[2:4], uint16(len(ipHeader)+len(udp)))
	binary.BigEndian.PutUint16(ipHeader[4:6], 1)
	copy(ipHeader[12:16], sourceIP.To4())
	copy(ipHeader[16:20], destIP.To4())
	binary.BigEndian.PutUint16(ipHeader[10:12], checksumNSSQoS(ipHeader))
	return sendNSSQoSEthernet(ifindex, sourceMAC, destMAC, syscall.ETH_P_IP, append(ipHeader, udp...))
}

func sendNSSQoSIPv6UDP(ifindex int, sourceMAC, destMAC net.HardwareAddr, sourceIP, destIP net.IP, sourcePort, destPort uint16) error {
	payload := []byte("ipv6-ingress-dscp")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sourcePort)
	binary.BigEndian.PutUint16(udp[2:4], destPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	src, dst := sourceIP.To16(), destIP.To16()
	pseudo := make([]byte, 40+len(udp))
	copy(pseudo[0:16], src)
	copy(pseudo[16:32], dst)
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(udp)))
	pseudo[39] = 17
	copy(pseudo[40:], udp)
	checksum := checksumNSSQoS(pseudo)
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], checksum)
	ipHeader := make([]byte, 40)
	ipv6FirstWord := uint32(6<<28) | uint32(0x17<<20) | 0x54321 // DSCP 5, ECN CE, nonzero flow label.
	binary.BigEndian.PutUint32(ipHeader[0:4], ipv6FirstWord)
	binary.BigEndian.PutUint16(ipHeader[4:6], uint16(len(udp)))
	ipHeader[6], ipHeader[7] = 17, 63
	copy(ipHeader[8:24], src)
	copy(ipHeader[24:40], dst)
	return sendNSSQoSEthernet(ifindex, sourceMAC, destMAC, syscall.ETH_P_IPV6, append(ipHeader, udp...))
}

func checksumNSSQoS(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func sendNSSQoSEthernet(ifindex int, sourceMAC, destMAC net.HardwareAddr, protocol uint16, packet []byte) error {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htonsNSSQoS(syscall.ETH_P_ALL)))
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	frameLen := 14 + len(packet)
	if frameLen < 60 {
		frameLen = 60 // Ethernet minimum frame size excluding FCS.
	}
	frame := make([]byte, frameLen)
	copy(frame[0:6], destMAC)
	copy(frame[6:12], sourceMAC)
	binary.BigEndian.PutUint16(frame[12:14], protocol)
	copy(frame[14:], packet)
	address := &syscall.SockaddrLinklayer{Ifindex: ifindex, Protocol: htonsNSSQoS(syscall.ETH_P_ALL), Halen: 6}
	copy(address.Addr[:], sourceMAC)
	return syscall.Sendto(fd, frame, 0, address)
}

func openNSSQoSPacketReceiver(ifindex int, protocol uint16) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htonsNSSQoS(protocol)))
	if err != nil {
		return -1, err
	}
	address := &syscall.SockaddrLinklayer{Ifindex: ifindex, Protocol: htonsNSSQoS(protocol)}
	if err := syscall.Bind(fd, address); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func readNSSQoSPacket(fd int, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	buffer := make([]byte, 2048)
	for time.Now().Before(deadline) {
		if err := syscall.SetNonblock(fd, true); err != nil {
			return nil, err
		}
		n, _, err := syscall.Recvfrom(fd, buffer, syscall.MSG_DONTWAIT)
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n >= 34 && binary.BigEndian.Uint16(buffer[12:14]) == syscall.ETH_P_IP {
			return append([]byte(nil), buffer[:n]...), nil
		}
	}
	return nil, errors.New("timed out waiting for IPv4 packet on veth peer")
}

func htonsNSSQoS(value uint16) uint16 { return value<<8 | value>>8 }
