package traffic

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

const mappedPTRAddress = "::ffff:192.0.2.123"

func TestReversePTRNameMatchesIPv4AndIPv6Families(t *testing.T) {
	cases := []struct {
		address string
		want    string
	}{
		{"192.0.2.123", "123.2.0.192.in-addr.arpa."},
		{"2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."},
		{mappedPTRAddress, "b.7.2.0.0.0.0.c.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."},
	}
	for _, tc := range cases {
		ip := netip.MustParseAddr(tc.address)
		got, err := reversePTRName(ip)
		if err != nil || got != tc.want {
			t.Errorf("reversePTRName(%q)=%q, %v; want %q", tc.address, got, err, tc.want)
		}
	}
}

func TestReversePTRNamePreservesIPv4MappedIPv6Family(t *testing.T) {
	ip := netip.MustParseAddr(mappedPTRAddress)
	if !ip.Is4In6() {
		t.Fatalf("fixture is not an IPv4-mapped IPv6 address: %v", ip)
	}
	got, err := reversePTRName(ip)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got, ".ip6.arpa.") {
		t.Fatalf("IPv4-mapped IPv6 reverse name = %q, want ip6.arpa", got)
	}
	if strings.HasSuffix(got, ".in-addr.arpa.") {
		t.Fatalf("IPv4-mapped IPv6 address was unmapped: %q", got)
	}
	want := "b.7.2.0.0.0.0.c.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."
	// 192.0.2.123 = c0.00.02.7b -> reverse nibbles b.7.2.0.0.c;
	// mapped IPv6 prefix is ::ffff, so the exact expected nibble owner is
	// checked independently below to make byte order mistakes visible.
	if got != want {
		t.Fatalf("IPv4-mapped IPv6 reverse name = %q, want %q", got, want)
	}
}

func TestRDNSMappedIPv6PTRQueryUsesIP6Arpa(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback UDP listener unavailable: %v", err)
	}
	defer udpConn.Close()
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	serverErr := make(chan error, 1)
	go func() {
		_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, peer, readErr := udpConn.ReadFrom(buf)
		if readErr != nil {
			serverErr <- readErr
			return
		}
		name, next, decodeErr := decodeDNSName(buf[:n], 12)
		if decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		if next+4 > n || binary.BigEndian.Uint16(buf[next:next+2]) != 12 {
			serverErr <- fmt.Errorf("question is not PTR")
			return
		}
		if !strings.HasSuffix(name, ".ip6.arpa") {
			serverErr <- fmt.Errorf("IPv4-mapped address queried as %q, want ip6.arpa", name)
			return
		}
		question, decodeErr := dnsQuestionSection(buf[:n])
		if decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		answer, buildErr := makePTRDNSResponse(buf[:n], question, "mapped.ptr.example.test")
		if buildErr != nil {
			serverErr <- buildErr
			return
		}
		_, writeErr := udpConn.WriteTo(answer, peer)
		serverErr <- writeErr
	}()
	resolver := makeRDNSResolverAtPort("127.0.0.1", fmt.Sprint(port))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if got := lookupPTR(ctx, resolver, mappedPTRAddress); got != "mapped.ptr.example.test" {
		t.Fatalf("mapped IPv6 PTR = %q, want mapped.ptr.example.test", got)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestRDNSMappedIPv6PTRRetriesTruncatedUDPOverTCP(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback UDP listener unavailable: %v", err)
	}
	defer udpConn.Close()
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	tcpListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		t.Skipf("loopback TCP listener unavailable: %v", err)
	}
	defer tcpListener.Close()
	serverErr := make(chan error, 2)
	go func() {
		_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, peer, readErr := udpConn.ReadFrom(buf)
		if readErr != nil {
			serverErr <- fmt.Errorf("read UDP query: %w", readErr)
			return
		}
		name, _, decodeErr := decodeDNSName(buf[:n], 12)
		if decodeErr != nil || !strings.HasSuffix(name, ".ip6.arpa") {
			serverErr <- fmt.Errorf("unexpected mapped IPv6 UDP question %q: %v", name, decodeErr)
			return
		}
		question, decodeErr := dnsQuestionSection(buf[:n])
		if decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		truncated := make([]byte, 12+len(question))
		copy(truncated[:2], buf[:2])
		binary.BigEndian.PutUint16(truncated[2:4], 0x8380) // QR, TC, RD, RA
		binary.BigEndian.PutUint16(truncated[4:6], 1)
		copy(truncated[12:], question)
		_, writeErr := udpConn.WriteTo(truncated, peer)
		serverErr <- writeErr
	}()
	go func() {
		conn, acceptErr := tcpListener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var prefix [2]byte
		if _, readErr := io.ReadFull(conn, prefix[:]); readErr != nil {
			serverErr <- readErr
			return
		}
		query := make([]byte, int(binary.BigEndian.Uint16(prefix[:])))
		if _, readErr := io.ReadFull(conn, query); readErr != nil {
			serverErr <- readErr
			return
		}
		name, _, decodeErr := decodeDNSName(query, 12)
		if decodeErr != nil || !strings.HasSuffix(name, ".ip6.arpa") {
			serverErr <- fmt.Errorf("unexpected mapped IPv6 TCP question %q: %v", name, decodeErr)
			return
		}
		question, decodeErr := dnsQuestionSection(query)
		if decodeErr != nil {
			serverErr <- decodeErr
			return
		}
		answer, buildErr := makePTRDNSResponse(query, question, "mapped.tcp.example.test")
		if buildErr != nil {
			serverErr <- buildErr
			return
		}
		frame := make([]byte, 2+len(answer))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(answer)))
		copy(frame[2:], answer)
		_, writeErr := conn.Write(frame)
		serverErr <- writeErr
	}()
	resolver := makeRDNSResolverAtPort("127.0.0.1", fmt.Sprint(port))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if got := lookupPTR(ctx, resolver, mappedPTRAddress); got != "mapped.tcp.example.test" {
		t.Fatalf("mapped IPv6 PTR after TCP retry = %q", got)
	}
	for i := 0; i < 2; i++ {
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	}
}

func TestRDNSNameserverParser(t *testing.T) {
	path := t.TempDir() + "/resolv.conf"
	content := "# comment\nnameserver 192.0.2.53\nnameserver 2001:db8::53 ; secondary\nnameserver invalid.example\nnameserver 192.0.2.53\noptions timeout:1 attempts:1\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got := rdnsNameserversFromFile(path)
	want := []string{"192.0.2.53:53", "[2001:db8::53]:53"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("nameservers=%v want %v", got, want)
	}
}

func TestAWKDefaultFieldSeparatorMatchesBusyBox(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"  leading space.example", "leading"},
		{"\tleading\ttab.example", "leading"},
		// BusyBox v1.36.1 (OpenWrt 24.10): every isspace() byte separates fields.
		{"\vvertical-tab.example", "vertical-tab.example"},
		{"\fform-feed.example", "form-feed.example"},
		{"carriage\rreturn.example", "carriage"},
		{"trailing.example\r", "trailing.example"},
	}
	for _, tc := range cases {
		if got := awkFirstField(tc.input); got != tc.want {
			t.Errorf("awkFirstField(%q)=%q want %q", tc.input, got, tc.want)
		}
	}
}

func TestRDNSMappedIPv6SystemNameserverFallback(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback UDP listener unavailable: %v", err)
	}
	defer udpConn.Close()
	server := udpConn.LocalAddr().String()
	serverErr := make(chan error, 1)
	go func() {
		_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, peer, readErr := udpConn.ReadFrom(buf)
		if readErr != nil {
			serverErr <- readErr
			return
		}
		question, readErr := dnsQuestionSection(buf[:n])
		if readErr != nil {
			serverErr <- readErr
			return
		}
		answer, readErr := makePTRDNSResponse(buf[:n], question, "fallback.ptr.example.test")
		if readErr == nil {
			_, readErr = udpConn.WriteTo(answer, peer)
		}
		serverErr <- readErr
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	got := lookupPTRDNSWithServers(ctx, nil, netip.MustParseAddr(mappedPTRAddress), []string{"127.0.0.1:1", server})
	if got != "fallback.ptr.example.test" {
		t.Fatalf("PTR using second system nameserver = %q", got)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}
