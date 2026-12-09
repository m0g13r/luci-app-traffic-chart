package traffic

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

var rdnsDNSID atomic.Uint32

// reversePTRName preserves the address family written in rdns.req. In
// particular, an IPv4-mapped IPv6 address is still an IPv6 address here; the
// legacy tools receive its raw colon-form address and query ip6.arpa.
func reversePTRName(ip netip.Addr) (string, error) {
	if !ip.IsValid() {
		return "", fmt.Errorf("invalid IP address")
	}
	if ip.Is4() {
		v := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", v[3], v[2], v[1], v[0]), nil
	}
	v := ip.As16()
	const hex = "0123456789abcdef"
	var b strings.Builder
	b.Grow(72)
	for i := len(v) - 1; i >= 0; i-- {
		b.WriteByte(hex[v[i]&0x0f])
		b.WriteByte('.')
		b.WriteByte(hex[v[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString("ip6.arpa.")
	return b.String(), nil
}

func buildPTRDNSQuery(id uint16, owner string) ([]byte, error) {
	owner = strings.TrimSuffix(owner, ".")
	if owner == "" {
		return nil, fmt.Errorf("empty PTR owner name")
	}
	msg := make([]byte, 12, 12+len(owner)+6)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:6], 1)      // one question
	for _, label := range strings.Split(owner, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid PTR owner label %q", label)
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 12) // PTR
	msg = binary.BigEndian.AppendUint16(msg, 1)  // IN
	if len(msg) > 512 {
		return nil, fmt.Errorf("PTR query exceeds DNS UDP minimum")
	}
	return msg, nil
}

// decodePTRDNSResponse returns (name, truncated, error). A successful answer
// without a PTR RR is an empty name. Only the first PTR answer is used, matching
// the shell worker's `dig +short`/`awk NR == 1` pipeline.
func decodePTRDNSResponse(msg []byte, id uint16, expectedOwner string) (name string, truncated bool, err error) {
	if len(msg) < 12 {
		return "", false, fmt.Errorf("DNS response shorter than header")
	}
	if binary.BigEndian.Uint16(msg[:2]) != id {
		return "", false, fmt.Errorf("DNS response ID mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return "", false, fmt.Errorf("DNS packet is not a response")
	}
	if flags&0x7800 != 0 {
		return "", false, fmt.Errorf("unexpected DNS opcode")
	}
	if flags&0x0200 != 0 {
		return "", true, nil
	}
	if rcode := flags & 0x000f; rcode != 0 {
		return "", false, fmt.Errorf("DNS response code %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if qd != 1 || an > 4096 {
		return "", false, fmt.Errorf("unexpected DNS section counts qd=%d an=%d", qd, an)
	}
	pos := 12
	for i := 0; i < qd; i++ {
		questionName, next, e := decodeDNSName(msg, pos)
		if e != nil || next+4 > len(msg) {
			return "", false, fmt.Errorf("invalid PTR response question")
		}
		qtype := binary.BigEndian.Uint16(msg[next : next+2])
		qclass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		if !strings.EqualFold(questionName, strings.TrimSuffix(expectedOwner, ".")) || qtype != 12 || qclass != 1 {
			return "", false, fmt.Errorf("PTR response question mismatch")
		}
		pos = next + 4
	}
	for i := 0; i < an; i++ {
		_, next, e := decodeDNSName(msg, pos)
		if e != nil || next+10 > len(msg) {
			return "", false, fmt.Errorf("invalid PTR answer header")
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		class := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdata := next + 10
		end := rdata + rdlen
		if end > len(msg) {
			return "", false, fmt.Errorf("truncated PTR answer RDATA")
		}
		if typ == 12 && class == 1 {
			target, consumed, e := decodeDNSName(msg, rdata)
			if e != nil || consumed != end {
				return "", false, fmt.Errorf("invalid PTR target name")
			}
			return target, false, nil
		}
		pos = end
	}
	return "", false, nil
}

func rdnsSystemNameservers() []string {
	return rdnsNameserversFromFile("/etc/resolv.conf")
}

func rdnsNameserversFromFile(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return []string{"127.0.0.1:53"}
	}
	var servers []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		server := net.JoinHostPort(ip.String(), "53")
		if !seen[server] {
			seen[server] = true
			servers = append(servers, server)
		}
	}
	if len(servers) == 0 {
		return []string{"127.0.0.1:53"}
	}
	return servers
}

func nextRDNSDNSID() uint16 {
	var raw [2]byte
	if _, err := cryptorand.Read(raw[:]); err == nil {
		return binary.BigEndian.Uint16(raw[:])
	}
	return uint16(rdnsDNSID.Add(1))
}

func lookupPTRDNS(ctx context.Context, resolver *net.Resolver, ip netip.Addr) string {
	var servers []string
	if resolver == nil || resolver.Dial == nil {
		servers = rdnsSystemNameservers()
	} else {
		// A configured RDNS_SERVER is represented by Resolver.Dial. Let it
		// enforce invalid-but-token-compatible legacy values too; do not fall
		// back to the system resolver on such a failure.
		servers = []string{"configured-rdns-server"}
	}
	return lookupPTRDNSWithServers(ctx, resolver, ip, servers)
}

func lookupPTRDNSWithServers(ctx context.Context, resolver *net.Resolver, ip netip.Addr, servers []string) string {
	owner, err := reversePTRName(ip)
	if err != nil {
		return ""
	}
	id := nextRDNSDNSID()
	query, err := buildPTRDNSQuery(id, owner)
	if err != nil {
		return ""
	}
	for _, server := range servers {
		answer, truncated, e := exchangeRDNSQuery(ctx, resolver, server, "udp", query)
		if e != nil {
			continue
		}
		if truncated {
			answer, _, e = exchangeRDNSQuery(ctx, resolver, server, "tcp", query)
			if e != nil {
				continue
			}
		}
		name, _, e := decodePTRDNSResponse(answer, id, owner)
		if e != nil {
			continue
		}
		if name == "" {
			return ""
		}
		return firstLegacyPTRName([]string{name + "."})
	}
	return ""
}

func exchangeRDNSQuery(ctx context.Context, resolver *net.Resolver, server, network string, query []byte) ([]byte, bool, error) {
	var conn net.Conn
	var err error
	if resolver != nil && resolver.Dial != nil {
		conn, err = resolver.Dial(ctx, network, server)
	} else {
		conn, err = (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, server)
	}
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	if network == "tcp" {
		if len(query) > 65535 {
			return nil, false, fmt.Errorf("DNS TCP query too large")
		}
		frame := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
		copy(frame[2:], query)
		if err := writeRDNSFull(conn, frame); err != nil {
			return nil, false, err
		}
		var prefix [2]byte
		if _, err := io.ReadFull(conn, prefix[:]); err != nil {
			return nil, false, err
		}
		n := int(binary.BigEndian.Uint16(prefix[:]))
		if n < 12 {
			return nil, false, fmt.Errorf("short DNS TCP response")
		}
		answer := make([]byte, n)
		if _, err := io.ReadFull(conn, answer); err != nil {
			return nil, false, err
		}
		return answer, false, nil
	}
	if err := writeRDNSFull(conn, query); err != nil {
		return nil, false, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, false, err
	}
	answer := append([]byte(nil), buf[:n]...)
	if len(answer) < 4 {
		return nil, false, fmt.Errorf("short DNS UDP response")
	}
	return answer, binary.BigEndian.Uint16(answer[2:4])&0x0200 != 0, nil
}

// writeRDNSFull handles short net.Conn writes for framed TCP and datagram
// requests consistently.
func writeRDNSFull(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("zero-byte DNS write")
		}
	}
	return nil
}
