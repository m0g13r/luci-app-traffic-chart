package traffic

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Seeded differential for the TLS ClientHello parser: structured and mutated
// hellos are fed to the unmodified trafficchart-sni reader (BusyBox awk) and to
// parseTLSClientHelloSNI; the host learned per connection must agree.

func u16(n int) []byte { return []byte{byte(n >> 8), byte(n)} }

type helloGen struct{ r *rand.Rand }

func (g helloGen) host() string {
	return []string{
		"video.example.com", "Video.Example.COM", "a.b", "x", "cdn-1.example.org", "xn--bcher-kva.example",
		".lead.example", "trail.example.", "dbl..dot.example", "-x.example", "x-.example", "under_score.example",
		"1.2.3.4", "[::1]", "host:443", "caf\xc3\xa9.example", "sp ace.example", "", strings.Repeat("a", 63) + ".example",
		strings.Repeat("a", 64) + ".example", strings.Repeat("l.", 100) + "example", "UPPER.CASE.NET", "a/b.example", "a.example\x00b",
	}[g.r.Intn(24)]
}

func (g helloGen) sniExt() []byte {
	h := g.host()
	entry := append([]byte{0}, u16(len(h))...)
	entry = append(entry, h...)
	switch g.r.Intn(12) {
	case 0: // wrong name type
		entry[0] = byte(1 + g.r.Intn(3))
	case 1: // second entry after the host name
		entry = append(entry, 1, 0, 3, 'a', 'b', 'c')
	case 2: // host_name only after another type
		entry = append([]byte{1, 0, 2, 'x', 'y'}, entry...)
	case 3: // name length off
		entry[2] += byte(g.r.Intn(3))
	case 4: // empty list
		entry = nil
	}
	list := append(u16(len(entry)), entry...)
	if g.r.Intn(12) == 0 {
		list[1] += byte(g.r.Intn(4))
	}
	ext := append([]byte{0, 0}, u16(len(list))...)
	ext = append(ext, list...)
	if g.r.Intn(12) == 0 {
		ext[3] += byte(g.r.Intn(4))
	}
	return ext
}

func (g helloGen) otherExt() []byte {
	typ := []int{16, 43, 21, 10, 11, 13, 35, 51, 45, 0x1234, 0xff01}[g.r.Intn(11)]
	body := make([]byte, g.r.Intn(24))
	g.r.Read(body)
	return append(append(u16(typ), u16(len(body))...), body...)
}

func (g helloGen) hello() []byte {
	var exts []byte
	n := g.r.Intn(5)
	sniAt := g.r.Intn(n + 1)
	for i := 0; i <= n; i++ {
		if i == sniAt && g.r.Intn(10) != 0 {
			exts = append(exts, g.sniExt()...)
			if g.r.Intn(8) == 0 {
				exts = append(exts, g.sniExt()...) // duplicate SNI extension
			}
		} else {
			exts = append(exts, g.otherExt()...)
		}
	}
	body := []byte{3, byte(1 + g.r.Intn(3))}
	body = append(body, make([]byte, 32)...)
	sid := make([]byte, g.r.Intn(33))
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	ciphers := make([]byte, 2*(1+g.r.Intn(6)))
	g.r.Read(ciphers)
	body = append(body, u16(len(ciphers))...)
	body = append(body, ciphers...)
	comp := make([]byte, 1+g.r.Intn(3))
	body = append(body, byte(len(comp)))
	body = append(body, comp...)
	if g.r.Intn(15) != 0 { // sometimes no extensions block at all
		extLen := len(exts)
		if g.r.Intn(12) == 0 {
			extLen += g.r.Intn(5) - 2
		}
		body = append(body, u16(extLen)...)
		body = append(body, exts...)
	}
	hsLen := len(body)
	if g.r.Intn(12) == 0 {
		hsLen += g.r.Intn(5) - 2
	}
	hs := append([]byte{byte(1 + g.r.Intn(1)*g.r.Intn(2)), byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)}, body...)
	recLen := len(hs)
	if g.r.Intn(12) == 0 {
		recLen += g.r.Intn(5) - 2
	}
	ct := byte(22)
	if g.r.Intn(15) == 0 {
		ct = byte(20 + g.r.Intn(4))
	}
	rec := append([]byte{ct, 3, byte(1 + g.r.Intn(3))}, u16(recLen)...)
	rec = append(rec, hs...)
	switch g.r.Intn(8) {
	case 0:
		rec = rec[:g.r.Intn(len(rec)+1)]
	case 1:
		rec[g.r.Intn(len(rec))] ^= byte(1 << uint(g.r.Intn(8)))
	case 2:
		rec = append(rec, make([]byte, g.r.Intn(9))...)
	}
	return rec
}

func TestSNIClientHelloSeedMatchesShippedReaderUnderBusyBox(t *testing.T) {
	if testing.Short() {
		t.Skip("seeded shell differential")
	}
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required")
	}
	awk, err := referenceAWKBinary(t)
	if err != nil {
		t.Skipf("AWK unavailable: %v", err)
	}
	reference := filepath.Join("..", "..", "..", "traffic-chart_original", "trafficchart-sni")
	if _, err := os.Stat(reference); err != nil {
		t.Skipf("shipped reader unavailable: %v", err)
	}
	for seed := int64(1); seed <= 40; seed++ {
		seed := seed
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			t.Parallel()
			g := helloGen{rand.New(rand.NewSource(seed))}
			const count = 30
			payloads := make([][]byte, count)
			var records []string
			for i := range payloads {
				payloads[i] = g.hello()
				records = append(records, tcpdumpSNIRecord(makeIPv4TCPPacket("192.0.2.10", "198.51.100.20", uint16(40000+i), 443, 1000, payloads[i])))
			}
			work := t.TempDir()
			outDir := filepath.Join(work, "out")
			if err := os.MkdirAll(outDir, 0o700); err != nil {
				t.Fatal(err)
			}
			common := filepath.Join(work, "trafficchart-common")
			if err := os.WriteFile(common, []byte("tc_cfg() { :; }\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(busybox, "ash", reference)
			cmd.Env = append(os.Environ(), "TC_COMMON="+common, "OUT_DIR="+outDir, "ONCE=1", "AWK="+awk,
				"DNS_IFACE=br-lan", "INTERVAL=4", "SNI_TTL=14400", "ATTR_PORTS=")
			cmd.Stdin = strings.NewReader(strings.Join(records, ""))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("shipped reader: %v\n%s", err, out)
			}
			learned := map[int]string{}
			raw := readShippedSNIMap(t, outDir)
			for _, line := range bytes.Split(raw, []byte("\n")) {
				f := strings.Split(string(line), "\t")
				if len(f) < 5 {
					continue
				}
				var sport int
				fmt.Sscanf(f[2], "%d", &sport)
				learned[sport-40000] = f[4]
			}
			for i, p := range payloads {
				want := learned[i]
				if got := parseTLSClientHelloSNI(p); got != want {
					t.Errorf("hello %d: Go=%q shipped=%q\n payload=%x", i, got, want, p)
				}
			}
		})
	}
}
