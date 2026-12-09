package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// NetifyFlowEvent models a Netify Agent v5.2 flow JSON event, retaining
// backwards compatibility with Netify v4/v5 fields consumed by appstream.go.
type NetifyFlowEvent struct {
	Type                    string                `json:"type"`
	Established             bool                  `json:"established"`
	Digest                  string                `json:"digest"`
	IPVersion               uint8                 `json:"ip_version"`
	IPProtocol              uint8                 `json:"ip_protocol"`
	VLANID                  *uint16               `json:"vlan_id,omitempty"`
	LocalIP                 string                `json:"local_ip"`
	OtherIP                 string                `json:"other_ip"`
	LocalPort               uint16                `json:"local_port"`
	OtherPort               uint16                `json:"other_port"`
	LocalMAC                string                `json:"local_mac,omitempty"`
	OtherMAC                string                `json:"other_mac,omitempty"`
	LocalOrigin             bool                  `json:"local_origin"`
	IPNAT                   bool                  `json:"ip_nat"`
	OtherType               string                `json:"other_type"`
	ReplySrcIP              string                `json:"reply_src_ip,omitempty"`
	ReplyDstIP              string                `json:"reply_dst_ip,omitempty"`
	ReplySrcPort            uint16                `json:"reply_src_port,omitempty"`
	ReplyDstPort            uint16                `json:"reply_dst_port,omitempty"`
	DetectedApplication     uint32                `json:"detected_application,omitempty"`
	DetectedApplicationName string                `json:"detected_application_name,omitempty"`
	DetectedProtocol        uint16                `json:"detected_protocol,omitempty"`
	DetectedProtocolName    string                `json:"detected_protocol_name,omitempty"`
	DetectedMasterProtocol  uint16                `json:"detected_master_protocol,omitempty"`
	DetectionGuessed        bool                  `json:"detection_guessed"`
	DetectionUpdated        bool                  `json:"detection_updated"`
	HostServerName          string                `json:"host_server_name,omitempty"`
	DNSHostName             string                `json:"dns_host_name,omitempty"`
	ClientSNI               string                `json:"client_sni,omitempty"`
	Category                *flowCategoryMetadata `json:"category,omitempty"`
	Fwmark                  uint32                `json:"fwmark,omitempty"`
	SSL                     *NetifyFlowSSL        `json:"ssl,omitempty"`
	SSH                     *NetifyFlowSSH        `json:"ssh,omitempty"`
	GTP                     *NetifyFlowGTP        `json:"gtp,omitempty"`
	BytesIn                 uint64                `json:"bytes_in"`
	BytesOut                uint64                `json:"bytes_out"`
	PacketsIn               uint64                `json:"packets_in"`
	PacketsOut              uint64                `json:"packets_out"`
	FirstSeenAt             int64                 `json:"first_seen_at"`
	LastSeenAt              int64                 `json:"last_seen_at"`
}

type NetifyFlowSSL struct {
	ClientJA3  string `json:"client_ja3,omitempty"`
	ClientJA4  string `json:"client_ja4,omitempty"`
	ServerJA3S string `json:"server_ja3s,omitempty"`
	ServerJA4S string `json:"server_ja4s,omitempty"`
	ClientSNI  string `json:"client_sni,omitempty"`
	ALPN       string `json:"alpn,omitempty"`
	Version    string `json:"version,omitempty"`
	Cipher     string `json:"cipher,omitempty"`
	ECHVersion string `json:"ech_version,omitempty"`
}

type NetifyFlowSSH struct {
	ClientHASSH        string `json:"client_hassh,omitempty"`
	ServerHASSH        string `json:"server_hassh,omitempty"`
	ClientAlgorithms   string `json:"client_algorithms,omitempty"`
	ServerAlgorithms   string `json:"server_algorithms,omitempty"`
	HostKeyType        string `json:"host_key_type,omitempty"`
	HostKeySHA256      string `json:"host_key_sha256,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
}

type NetifyFlowGTP struct {
	Version   uint8  `json:"version"`
	IPVersion uint8  `json:"ip_version"`
	LocalIP   string `json:"local_ip"`
	OtherIP   string `json:"other_ip"`
	LocalPort uint16 `json:"local_port"`
	OtherPort uint16 `json:"other_port"`
	LocalTEID uint32 `json:"local_teid"`
	OtherTEID uint32 `json:"other_teid"`
	OtherType string `json:"other_type"`
}

type NetifyFlowPurgeEvent struct {
	Type       string `json:"type"`
	Digest     string `json:"digest"`
	LastSeenAt int64  `json:"last_seen_at"`
}

type NetifyAgentStatusEvent struct {
	Type          string  `json:"type"`
	Timestamp     int64   `json:"timestamp"`
	Uptime        float64 `json:"uptime"`
	FlowCount     int     `json:"flows"`
	AddressGroups int     `json:"address_groups"`
}

func netifyFlowDigest(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:20])
}

func netifyIPProtocolNumber(proto string) uint8 {
	switch strings.ToLower(proto) {
	case "tcp":
		return 6
	case "udp":
		return 17
	case "icmp":
		return 1
	case "icmpv6", "icmp6":
		return 58
	case "sctp":
		return 132
	case "gre":
		return 47
	case "esp":
		return 50
	case "ah":
		return 51
	default:
		return 0
	}
}

func (a *Aggregator) buildNetifyFlowEvent(f Flow, key string, class trafficClass, st *flowState, now time.Time, firstSeen time.Time, digestKey ...string) NetifyFlowEvent {
	nowMS := now.UnixMilli()
	firstMS := nowMS
	if !firstSeen.IsZero() {
		firstMS = firstSeen.UnixMilli()
	}
	localIP, otherIP := f.Src, f.Dst
	localPort, otherPort := f.SrcPort, f.DstPort
	localOrigin := !class.inOriginal
	if class.inOriginal {
		localIP, otherIP = f.Dst, f.Src
		localPort, otherPort = f.DstPort, f.SrcPort
	}
	if !localIP.IsValid() {
		localIP = f.Src
	}
	if !otherIP.IsValid() {
		otherIP = f.Dst
	}
	ipVer := uint8(4)
	if localIP.IsValid() && localIP.Is6() && !localIP.Is4In6() {
		ipVer = 6
	} else if otherIP.IsValid() && otherIP.Is6() && !otherIP.Is4In6() {
		ipVer = 6
	}
	localMAC := a.resolveEndpointMAC(localIP, "", f.VLANID, f.HasVLANID)
	otherMAC := a.resolveEndpointMAC(otherIP, "", f.VLANID, f.HasVLANID)
	if class.inOriginal {
		if f.DstMAC != "" {
			localMAC = f.DstMAC
		}
		if f.SrcMAC != "" {
			otherMAC = f.SrcMAC
		}
	} else {
		if f.SrcMAC != "" {
			localMAC = f.SrcMAC
		}
		if f.DstMAC != "" {
			otherMAC = f.DstMAC
		}
	}
	app, host, _ := a.flowDisplay(key, f)
	dpi := a.flowNativeDPIFieldsForFlow(key, f, now.Unix())
	identityKey := key
	if len(digestKey) > 0 && digestKey[0] != "" {
		identityKey = digestKey[0]
	}
	var appID uint32
	var appTag string
	if isZeroAppLabel(app) {
		app = "Unknown"
	}
	if a.netifyAppSignatures != nil && app != "" && app != "Unknown" {
		appTag = a.netifyAppSignatures.applicationTagForLabel(app)
		if appTag != "" {
			appID = a.netifyAppSignatures.appID(appTag)
		}
	}
	if appTag == "" && app != "" && app != "Unknown" && !isZeroAppLabel(app) {
		if info, ok := netifyProtocolForApp(app); ok && info.ApplicationID != 0 && info.ApplicationTag != "" {
			appID = info.ApplicationID
			appTag = info.ApplicationTag
		} else if info, ok := netifyApplicationMetadataForLabel(app); ok && info.ID != 0 && info.Tag != "" {
			appID = info.ID
			appTag = info.Tag
		} else {
			appTag = app
		}
	}
	protoName := dpi.Protocol
	if protoName == "" && dpi.ProtocolID != 0 {
		protoName = netifySoftProtocolDisplayName(dpi.ProtocolID)
	}
	var vlanID *uint16
	if f.HasVLANID {
		value := f.VLANID
		vlanID = &value
	}
	event := NetifyFlowEvent{
		Type:                    "flow",
		Established:             strings.EqualFold(f.State, "ESTABLISHED") || f.Protocol == "udp",
		Digest:                  netifyFlowDigest(identityKey),
		IPVersion:               ipVer,
		IPProtocol:              netifyIPProtocolNumber(f.Protocol),
		VLANID:                  vlanID,
		LocalIP:                 localIP.String(),
		OtherIP:                 otherIP.String(),
		LocalPort:               localPort,
		OtherPort:               otherPort,
		LocalMAC:                localMAC,
		OtherMAC:                otherMAC,
		LocalOrigin:             localOrigin,
		IPNAT:                   a.netifyFlowIPNAT(f),
		OtherType:               a.netifyOtherType(f.Src, f.Dst),
		DetectedApplication:     appID,
		DetectedApplicationName: appTag,
		DetectedProtocol:        dpi.ProtocolID,
		DetectedProtocolName:    protoName,
		DetectedMasterProtocol:  dpi.MasterID,
		DetectionGuessed:        dpi.DetectionGuessed,
		GTP:                     dpi.GTP,
		HostServerName:          host,
		Fwmark:                  f.Fwmark,
		BytesIn:                 class.inBytes(f.Bytes[0], f.Bytes[1]),
		BytesOut:                class.outBytes(f.Bytes[0], f.Bytes[1]),
		PacketsIn:               class.inPackets(f.Packets[0], f.Packets[1]),
		PacketsOut:              class.outPackets(f.Packets[0], f.Packets[1]),
		FirstSeenAt:             firstMS,
		LastSeenAt:              nowMS,
	}
	if f.ReplySrc.IsValid() && f.ReplyDst.IsValid() {
		event.ReplySrcIP = f.ReplySrc.String()
		event.ReplyDstIP = f.ReplyDst.String()
		event.ReplySrcPort = f.ReplySPort
		event.ReplyDstPort = f.ReplyDPort
	}
	if st != nil && st.hostSrc == "dns" && st.host != "" {
		event.DNSHostName = st.host
	}
	if st != nil && st.hostSrc == "sni" && st.host != "" {
		event.ClientSNI = st.host
	}
	cat := a.flowCategoryMetadata(app, host, dpi.ProtocolID)
	if cat.Application != 0 || cat.Protocol != 0 || cat.Domain != 0 {
		event.Category = &cat
	}
	if fp, ok := a.lookupFlowTLSFingerprint(f, now.Unix()); ok {
		ssl := &NetifyFlowSSL{
			ClientJA3:  fp.JA3,
			ClientJA4:  fp.JA4,
			ServerJA3S: fp.JA3S,
			ServerJA4S: fp.JA4S,
			ALPN:       fp.ALPN,
		}
		if fp.HasSNI && fp.Host != "" {
			ssl.ClientSNI = fp.Host
			if event.ClientSNI == "" {
				event.ClientSNI = fp.Host
			}
		}
		if fp.NegotiatedVersion != 0 {
			ssl.Version = netifyTLSVersionString(fp.NegotiatedVersion)
		}
		if fp.ServerHelloSeen || fp.Cipher != 0 {
			ssl.Cipher = netifyTLSCipherName(fp.Cipher)
		}
		if fp.ECHVersion != 0 {
			ssl.ECHVersion = "0x" + strings.ToLower(strconvFormatUint16Hex(fp.ECHVersion))
		}
		event.SSL = ssl
	}
	if dpi.SSHClientHASSH != "" || dpi.SSHServerHASSH != "" || dpi.SSHHostKeySHA256 != "" {
		event.SSH = &NetifyFlowSSH{
			ClientHASSH:        dpi.SSHClientHASSH,
			ServerHASSH:        dpi.SSHServerHASSH,
			ClientAlgorithms:   dpi.SSHClientAlgorithms,
			ServerAlgorithms:   dpi.SSHServerAlgorithms,
			HostKeyType:        dpi.SSHHostKeyType,
			HostKeySHA256:      dpi.SSHHostKeySHA256,
			SignatureAlgorithm: dpi.SSHSignatureAlgorithm,
		}
	}
	return event
}

// netifyFlowEventDetectionSignature identifies the classification and
// protocol-specific metadata that can change after the first flow event.
// Traffic counters and unrelated routing fields are deliberately excluded.
func netifyFlowEventDetectionSignature(event NetifyFlowEvent) (string, bool) {
	known := event.DetectedApplication != 0 || event.DetectedApplicationName != "" ||
		event.DetectedProtocol != 0 || event.DetectedProtocolName != "" ||
		event.DetectedMasterProtocol != 0 || event.HostServerName != "" ||
		event.DNSHostName != "" || event.ClientSNI != "" || event.SSL != nil ||
		event.SSH != nil || event.GTP != nil
	if !known {
		return "", false
	}
	state := struct {
		ApplicationID   uint32
		ApplicationName string
		ProtocolID      uint16
		ProtocolName    string
		MasterID        uint16
		Guessed         bool
		Host            string
		DNSHost         string
		SNI             string
		SSL             *NetifyFlowSSL
		SSH             *NetifyFlowSSH
		GTP             *NetifyFlowGTP
	}{
		ApplicationID: event.DetectedApplication, ApplicationName: event.DetectedApplicationName,
		ProtocolID: event.DetectedProtocol, ProtocolName: event.DetectedProtocolName,
		MasterID: event.DetectedMasterProtocol, Guessed: event.DetectionGuessed, Host: event.HostServerName,
		DNSHost: event.DNSHostName, SNI: event.ClientSNI,
		SSL: event.SSL, SSH: event.SSH, GTP: event.GTP,
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), true
}

func strconvFormatUint16Hex(v uint16) string {
	const hexDigits = "0123456789abcdef"
	buf := [4]byte{
		hexDigits[(v>>12)&0xf],
		hexDigits[(v>>8)&0xf],
		hexDigits[(v>>4)&0xf],
		hexDigits[v&0xf],
	}
	return string(buf[:])
}

func (a *Aggregator) resolveEndpointMAC(ip netip.Addr, explicit string, vlanID uint16, hasVLANID bool) string {
	if explicit != "" {
		return explicit
	}
	if a == nil || !ip.IsValid() {
		return ""
	}
	key := hostIdentityAddrKey(ip)
	if mac := a.macOf(key); mac != "" {
		return mac
	}
	return a.captureMACForFlow(ip, vlanID, hasVLANID)
}

// BuildNetifyAgentStatusEvent returns a Netify v5.2 agent_status event for the
// current aggregator state.
func (a *Aggregator) BuildNetifyAgentStatusEvent(now time.Time) NetifyAgentStatusEvent {
	if a == nil {
		return NetifyAgentStatusEvent{Type: "agent_status", Timestamp: now.Unix()}
	}
	a.netifyFlowEventMu.RLock()
	flowCount := len(a.netifyFirstSeen)
	a.netifyFlowEventMu.RUnlock()
	groups := a.netifyAddressGroupsSnapshot()
	groupCount := 0
	if groups != nil {
		groupCount = len(groups.groups)
	}
	uptime := 0.0
	if !a.startedAt.IsZero() {
		uptime = now.Sub(a.startedAt).Seconds()
		if uptime < 0 {
			uptime = 0
		}
	}
	return NetifyAgentStatusEvent{
		Type:          "agent_status",
		Timestamp:     now.Unix(),
		Uptime:        uptime,
		FlowCount:     flowCount,
		AddressGroups: groupCount,
	}
}

// NetifyFlowEventsSnapshot returns a copy of the most recently published Netify
// flow events, ordered deterministically by digest.
func (a *Aggregator) NetifyFlowEventsSnapshot() []NetifyFlowEvent {
	if a == nil {
		return nil
	}
	a.netifyFlowEventMu.RLock()
	events := append([]NetifyFlowEvent(nil), a.netifyLastEvents...)
	a.netifyFlowEventMu.RUnlock()
	sort.Slice(events, func(i, j int) bool { return events[i].Digest < events[j].Digest })
	return events
}

// MarshalNetifyEventsNDJSON encodes flow, purge, and status events as
// newline-delimited JSON suitable for Netify sink/local socket consumers.
func MarshalNetifyEventsNDJSON(events []NetifyFlowEvent, purges []NetifyFlowPurgeEvent, status *NetifyAgentStatusEvent) ([]byte, error) {
	var buf strings.Builder
	for _, event := range events {
		line, err := json.Marshal(event)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	for _, purge := range purges {
		line, err := json.Marshal(purge)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if status != nil {
		line, err := json.Marshal(status)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return []byte(buf.String()), nil
}

// netifyEventsActive reports whether the optional Netify local event stream is configured.
func (a *Aggregator) netifyEventsActive() bool {
	return a != nil && strings.TrimSpace(a.cfg.NetifyLocalSocket) != ""
}

// SetNetifyLocalSocketServer attaches the optional Unix-socket event publisher.
// It should be called once during daemon startup, before polling begins.
func (a *Aggregator) SetNetifyLocalSocketServer(server *NetifyLocalSocketServer) {
	if a != nil {
		a.netifySocket = server
	}
}
