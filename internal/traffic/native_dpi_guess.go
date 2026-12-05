package traffic

import (
	"strconv"
	"strings"
)

// nativeDPIServicePortApplication returns a Netify protocol label only for a
// service port that the existing tuple-label table already knows. It does not
// infer a service from an arbitrary port number or from a payload prefix.
func nativeDPIServicePortApplication(transport string, port uint16) string {
	if port == 0 {
		return ""
	}
	label := portNames[strings.ToLower(transport)+"/"+strconv.Itoa(int(port))]
	if label == "" {
		return ""
	}
	switch strings.ToLower(label) {
	case "dns-over-tls":
		label = "DOT"
	case "smb":
		label = "SMBV23"
	case "mdns":
		label = "mDNS"
	}
	if _, ok := netifyProtocolForApp(label); !ok {
		return ""
	}
	return label
}

// guessServicePortApplication mirrors the final nDPI give-up step for the
// bounded service-port subset available to this Go engine. A candidate is
// accepted only when exactly one endpoint port maps to a known Netify protocol
// and that protocol remains enabled by the configured detector policy.
func (r *nativeDPIReader) guessServicePortApplication(packet networkPacket) (string, bool) {
	if r == nil || (packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP) {
		return "", false
	}
	transport := protocolName(packet.protocol)
	source := nativeDPIServicePortApplication(transport, packet.srcPort)
	destination := nativeDPIServicePortApplication(transport, packet.dstPort)
	if source == "" && destination == "" || source != "" && destination != "" {
		return "", false
	}
	app := source
	if app == "" {
		app = destination
	}
	if !r.protocolPolicy.Allows(app) {
		return "", false
	}
	return app, true
}
