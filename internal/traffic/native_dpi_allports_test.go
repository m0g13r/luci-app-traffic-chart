package traffic

import (
	"net/netip"
	"testing"
	"time"
)

func TestNativeDPIAllPortModeRecognizesValidatedTCPProtocols(t *testing.T) {
	now := time.Unix(1_800_000_300, 0)
	tests := []struct {
		name    string
		payload []byte
		want    string
	}{
		{name: "HTTP", payload: []byte("GET /health HTTP/1.1\r\nHost: alt.example.test\r\nUser-Agent: test\r\n\r\n"), want: "HTTP"},
		{name: "SSH", payload: []byte("SSH-2.0-OpenSSH_9.6\r\n"), want: "SSH"},
		{name: "SMTP", payload: []byte("EHLO mail.example.test\r\n"), want: "SMTP"},
		{name: "FTP", payload: []byte("RETR backup.tar\r\n"), want: "FTP"},
		{name: "POP3", payload: []byte("+OK POP3 server ready\r\n"), want: "POP3"},
		{name: "IMAP", payload: []byte("* OK IMAP4rev1 server ready\r\n"), want: "IMAP"},
		{name: "MQTT", payload: []byte{0x10, 0x0a, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x00, 0x00, 0x3c}, want: "MQTT"},
		{name: "RDP", payload: []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00}, want: "RDP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			reader.allTCPUDP = true
			packet := networkPacket{
				src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
				protocol: ipProtoTCP, srcPort: 52000, dstPort: 49152, seq: 100, payload: tt.payload,
			}
			if got := reader.detectTCP(packet, now); got != tt.want {
				t.Fatalf("alternate-port classification = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNativeDPIAllPortModeDoesNotBroadenAmbiguousPayloads(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		want    string
	}{
		{name: "HTTP POST is not MQTT", payload: []byte("POST /submit HTTP/1.1\r\nHost: alt.example.test\r\nContent-Length: 0\r\n\r\n"), want: "HTTP"},
		{name: "Redis server reply is not POP3", payload: []byte("+OK\r\n"), want: ""},
		{name: "ambiguous USER is not FTP", payload: []byte("USER alice\r\n"), want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := newNativeDPIReader("")
			reader.allTCPUDP = true
			packet := networkPacket{
				src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
				protocol: ipProtoTCP, srcPort: 52000, dstPort: 49152, seq: 100, payload: tt.payload,
			}
			if got := reader.detectTCP(packet, time.Unix(1_800_000_301, 0)); got != tt.want {
				t.Fatalf("alternate-port classification = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNativeDPIAllPortModeRemainsOptInForAlternateTCPPorts(t *testing.T) {
	reader := newNativeDPIReader("")
	packet := networkPacket{
		src: netip.MustParseAddr("192.0.2.10"), dst: netip.MustParseAddr("198.51.100.20"),
		protocol: ipProtoTCP, srcPort: 52000, dstPort: 49152, seq: 100,
		payload: []byte("GET / HTTP/1.1\r\nHost: alt.example.test\r\n\r\n"),
	}
	if got := reader.detectTCP(packet, time.Unix(1_800_000_302, 0)); got != "" {
		t.Fatalf("default mode classified non-standard port as %q; all-port mode must remain explicit", got)
	}
}

func TestNativeDPIReaderAllPortModeFollowsCaptureConfig(t *testing.T) {
	reader := newNativeDPIReaderForCapture(captureConfig{Apps: true, DPIAllPorts: true}, 1)
	if reader == nil || !reader.allTCPUDP {
		t.Fatalf("reader all-port flag = %#v; want enabled", reader)
	}
	reader = newNativeDPIReaderForCapture(captureConfig{Apps: true, DPIAllPorts: false}, 1)
	if reader == nil || reader.allTCPUDP {
		t.Fatalf("reader all-port flag = %#v; want disabled", reader)
	}
	if reader = newNativeDPIReaderForCapture(captureConfig{Apps: false, DPIAllPorts: true}, 1); reader == nil || reader.appsEnabled || reader.allTCPUDP {
		t.Fatalf("DPI reader with apps disabled = %#v; want a disabled reader", reader)
	}
}
