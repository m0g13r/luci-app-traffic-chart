package traffic

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func go339LISPTCP() []byte {
	p := make([]byte, 12)
	binary.BigEndian.PutUint16(p[2:4], 20)
	copy(p[len(p)-4:], []byte{0xe9, 0xad, 0xac, 0x9f})
	return p
}

func go339CollectdBlock(blockType uint16, data []byte) []byte {
	p := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(p[:2], blockType)
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[4:], data)
	return p
}

func go339CollectdPacket() []byte {
	p := append(go339CollectdBlock(0x0000, []byte("Node")), go339CollectdBlock(0x0002, nil)...)
	p = append(p, go339CollectdBlock(0x0004, nil)...)
	return p
}

func go339CollectdEncryptedPacket(username string) []byte {
	p := make([]byte, 6+len(username)+16)
	binary.BigEndian.PutUint16(p[:2], 0x0210)
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:6], uint16(len(username)))
	copy(p[6:], username)
	return p
}

func go339DRDA() []byte {
	p := make([]byte, 10)
	binary.BigEndian.PutUint16(p[:2], 10)
	p[2] = 0xd0
	binary.BigEndian.PutUint16(p[6:8], 4)
	return p
}

func go339ProtocolCases() []struct {
	name       string
	packet     networkPacket
	app        string
	netifyID   uint16
	detectorID uint16
} {
	return []struct {
		name       string
		packet     networkPacket
		app        string
		netifyID   uint16
		detectorID uint16
	}{
		{"LISP UDP 4341", extraUDPPacket(4341, 4341, []byte{0x00, 0x00, 0x00, 0x00}), "LISP", 236, 236},
		{"LISP UDP 4342", extraUDPPacket(4342, 4342, []byte{0x00, 0x00, 0x00, 0x00}), "LISP", 236, 236},
		{"LISP TCP reliable transport", extraTCPPacket(4342, 50000, go339LISPTCP()), "LISP", 236, 236},
		{"Zabbix TCP", extraTCPPacket(50000, 10051, []byte("ZBXD\x01")), "Zabbix", 288, 248},
		{"Munin TCP", extraTCPPacket(50000, 4949, []byte("# munin node at node-a\n")), "Munin", 311, 329},
		{"Collectd UDP", extraUDPPacket(50000, 25826, go339CollectdPacket()), "Collectd", 171, 298},
		{"FIX TCP", extraTCPPacket(50000, 9878, []byte("8=FIX.4.4")), "FIX", 230, 230},
		{"DRDA TCP", extraTCPPacket(50000, 446, go339DRDA()), "DRDA", 227, 227},
	}
}

func TestNativeDPIIdentifiesGo339Protocols(t *testing.T) {
	now := time.Unix(1_801_200_000, 0)
	for _, tc := range go339ProtocolCases() {
		t.Run(tc.name, func(t *testing.T) {
			r := newNativeDPIReader("")
			if !r.processPacket(tc.packet, now) {
				t.Fatal("processPacket did not publish protocol")
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := r.entries[key]
			if !ok || entry.App != tc.app || entry.ProtocolID != tc.netifyID || entry.MasterID != tc.netifyID {
				t.Fatalf("dpi.map entry=%#v present=%v; want app=%s Netify/master=%d", entry, ok, tc.app, tc.netifyID)
			}
		})
	}
}

func TestNetifyGo339MappingsPoliciesAndReverseMap(t *testing.T) {
	for _, tc := range go339ProtocolCases() {
		t.Run(tc.app, func(t *testing.T) {
			info, ok := netifyProtocolForApp(tc.app)
			if !ok || uint16(info.ID) != tc.netifyID || uint16(info.MasterID) != tc.netifyID || uint16(info.DetectorID) != tc.detectorID {
				t.Fatalf("mapping=%#v known=%v; want Netify/master=%d nDPI=%d", info, ok, tc.netifyID, tc.detectorID)
			}
			got, found := netifyDetectorByProtocolID[netifyProtocolID(tc.netifyID)]
			if !found || uint16(got) != tc.detectorID {
				t.Fatalf("reverse mapping Netify=%d got=%d found=%v; want detector=%d", tc.netifyID, got, found, tc.detectorID)
			}
			policy, err := parseNetifyProtocolPolicy("ALL=exclude," + info.Name + "=include")
			if err != nil || !policy.Allows(tc.app) {
				t.Fatalf("include policy=%#v err=%v", policy, err)
			}
			policy, err = parseNetifyProtocolPolicy(info.Name + "=exclude")
			if err != nil || policy.Allows(tc.app) {
				t.Fatalf("exclude policy=%#v err=%v", policy, err)
			}
		})
	}
}

func TestNativeDPIGo339RejectsMalformedPayloads(t *testing.T) {
	if isLISPMessage(extraUDPPacket(4341, 4342, nil)) {
		t.Fatal("LISP UDP accepted mixed endpoint ports")
	}
	if isLISPMessage(extraTCPPacket(4342, 50000, go339LISPTCP()[:7])) {
		t.Fatal("LISP TCP accepted a short message")
	}
	bad := go339LISPTCP()
	bad[len(bad)-1] = 0
	if isLISPMessage(extraTCPPacket(50000, 4342, bad)) {
		t.Fatal("LISP TCP accepted an invalid end marker")
	}
	if isZabbixMessage(extraUDPPacket(1, 2, []byte("ZBXD"))) || isZabbixMessage(extraTCPPacket(1, 2, []byte("ZBX"))) {
		t.Fatal("Zabbix accepted wrong transport or short signature")
	}
	if isNativeMuninMessage(extraTCPPacket(1, 4949, []byte("# munin node at node-a"))) {
		t.Fatal("Munin accepted a banner without its newline")
	}
	if isNativeMuninMessage(extraTCPPacket(1, 4949, []byte("# munin node at \n"))) {
		t.Fatal("Munin accepted an empty banner field")
	}
	if isCollectdMessage(extraUDPPacket(1, 25826, go339CollectdPacket()[:11])) {
		t.Fatal("collectd accepted a truncated block")
	}
	twoBlocks := append(go339CollectdBlock(0x0000, []byte("node")), go339CollectdBlock(0x0002, nil)...)
	if isCollectdMessage(extraUDPPacket(1, 25826, twoBlocks)) {
		t.Fatal("collectd accepted fewer than three ordinary blocks")
	}
	invalidCollectd := append([]byte(nil), go339CollectdPacket()...)
	binary.BigEndian.PutUint16(invalidCollectd[:2], 0xffff)
	if isCollectdMessage(extraUDPPacket(1, 25826, invalidCollectd)) {
		t.Fatal("collectd accepted an unknown block type")
	}
	if isFIXMessage(extraUDPPacket(1, 9878, []byte("8=FIX.4.4"))) || isFIXMessage(extraTCPPacket(1, 9878, []byte("8=FIX"))) {
		t.Fatal("FIX accepted wrong transport or short prefix")
	}
	if !isFIXMessage(extraTCPPacket(1, 9878, []byte{'8', '=', 'O', 0x01, '9', '='})) {
		t.Fatal("FIX did not accept the nDPI 8=O<SOH>9= variant")
	}
	badDRDA := go339DRDA()
	badDRDA[2] = 0
	if isDRDAMessage(extraTCPPacket(1, 446, badDRDA)) {
		t.Fatal("DRDA accepted invalid magic")
	}
	badDRDA = go339DRDA()
	badDRDA[7]++
	if isDRDAMessage(extraTCPPacket(1, 446, badDRDA)) {
		t.Fatal("DRDA accepted inconsistent length fields")
	}
}

func TestNativeDPIGo339CollectdEncryptedUsernameBlock(t *testing.T) {
	p := make([]byte, 26)
	binary.BigEndian.PutUint16(p[:2], 0x0210)
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:6], 4)
	copy(p[6:10], []byte("user"))
	if !isCollectdMessage(extraUDPPacket(1, 25826, p)) {
		t.Fatal("valid collectd encrypted block was rejected")
	}
	binary.BigEndian.PutUint16(p[4:6], 5)
	if isCollectdMessage(extraUDPPacket(1, 25826, p)) {
		t.Fatal("collectd accepted username length beyond encrypted payload")
	}
}

func TestNativeDPIGo339IPv6TuplePublication(t *testing.T) {
	p := extraTCPPacket(1, 10051, []byte("ZBXD"))
	p.src = netip.MustParseAddr("2001:db8::1")
	p.dst = netip.MustParseAddr("2001:db8::2")
	r := newNativeDPIReader("")
	if !r.processPacket(p, time.Unix(1_801_200_001, 0)) {
		t.Fatal("IPv6 Zabbix was not detected")
	}
	if _, ok := r.entries[tupleKey("tcp", p.src.String(), p.dst.String(), int(p.srcPort), int(p.dstPort))]; !ok {
		t.Fatal("IPv6 forward tuple was not published")
	}
}

func TestNativeDPIGo339MuninAndCollectdAppDetectionOnly(t *testing.T) {
	now := time.Unix(1_801_200_003, 0)
	tests := []struct {
		name   string
		packet networkPacket
		app    string
	}{
		{
			name:   "Munin",
			packet: extraTCPPacket(50000, 4949, []byte("# munin node at Node-A\n")),
			app:    "Munin",
		},
		{
			name:   "collectd",
			packet: extraUDPPacket(50000, 25826, go339CollectdPacket()),
			app:    "Collectd",
		},
		{
			name:   "collectd encrypted",
			packet: extraUDPPacket(50000, 25826, go339CollectdEncryptedPacket("user")),
			app:    "Collectd",
		},
		{
			name:   "collectd encrypted username limit",
			packet: extraUDPPacket(50000, 25826, go339CollectdEncryptedPacket(strings.Repeat("x", 40))),
			app:    "Collectd",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			r := newNativeDPIReader(dir)
			if !r.processPacket(tc.packet, now) {
				t.Fatalf("%s packet was not detected", tc.app)
			}
			key := tupleKey(protocolName(tc.packet.protocol), tc.packet.src.String(), tc.packet.dst.String(), int(tc.packet.srcPort), int(tc.packet.dstPort))
			entry, ok := r.entries[key]
			if !ok || entry.App != tc.app {
				t.Fatalf("%s entry=%#v present=%v", tc.app, entry, ok)
			}
			if err := r.flush(now, true); err != nil {
				t.Fatalf("flush %s app map: %v", tc.app, err)
			}
			data, err := os.ReadFile(filepath.Join(dir, nativeDPIMapFile))
			if err != nil {
				t.Fatalf("read %s dpi.map: %v", tc.app, err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) != 1 || strings.Count(lines[0], "\t") != 4 {
				t.Fatalf("%s dpi.map should contain only the five app/protocol fields: %s", tc.app, data)
			}
			_, parsed, ok := parseNativeDPIMapLine(lines[0], now.Unix()-1)
			if !ok || parsed.App != tc.app {
				t.Fatalf("%s dpi.map application round-trip failed: %#v ok=%v", tc.app, parsed, ok)
			}
		})
	}
}
