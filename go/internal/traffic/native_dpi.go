package traffic

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	nativeDPIMapFile            = "dpi.map"
	nativeDPIMapFlagsMarker     = "__NATIVE_DPI_FLAGS_V1__"
	nativeDPIMaxEntries         = 4096
	nativeDPIMaxTCPStreams      = 512
	nativeDPIMaxTCPBytes        = 4096
	nativeDPIMaxSCTPMessages    = 128
	nativeDPIMaxSCTPBytes       = 4096
	nativeDPISCTPMessageTTL     = 8 * time.Second
	nativeDPIMaxTFTPSessions    = 128
	nativeDPIMaxDynamicUDPPorts = nativeDPIMaxTFTPSessions * 2
	// Netify Agent 4.5.13 uses ND_MAX_DETECTION_PKTS=32. The configurable
	// budget is applied per bidirectional flow, not per packet direction.
	defaultNativeDPIMaxDetectionPackets = 32
	maxNativeDPIMaxDetectionPackets     = 1024
	nativeDPIMaxFlowStates              = 4096
	nativeDPIEntryTTL                   = 90 * time.Second
	nativeDPIEntryRefreshInterval       = 5 * time.Second
	nativeDPIEntryRefreshSeconds        = int64(nativeDPIEntryRefreshInterval / time.Second)
	nativeDPIStateTTL                   = 10 * time.Minute
	nativeDPITFTPStateTTL               = 3 * time.Minute
	nativeDPITCPStreamTTL               = 8 * time.Second
	nativeDPIExtraPacketTTL             = 8 * time.Second
	nativeDPIRTPExtraPacketLimit        = 32
)

type nativeDPIEntry struct {
	App                   string
	ProtocolID            uint16
	MasterID              uint16
	DetectionGuessed      bool
	ExpiryUnix            int64
	SSHClientHASSH        string
	SSHServerHASSH        string
	SSHClientAlgorithms   string
	SSHServerAlgorithms   string
	SSHHostKeyType        string
	SSHHostKeySHA256      string
	SSHSignatureAlgorithm string
}

type nativeDPITCPStream struct {
	next            uint64
	data            []byte
	last            time.Time
	dcerpcFragments map[uint32]*nativeDCERPCFragmentState
	dcerpcActive    bool
	// TLS metadata is attached by sniReader when it owns the shared TLS
	// reassembly stream. Native DPI consumes this parsed result rather than
	// keeping a second TCP stream and parsing the same ClientHello/ServerHello.
	nativeTLSClientHello *tlsClientHelloFingerprint
	nativeTLSServerHello *tlsServerHelloFingerprints
}

type nativeDPIDetectionFlowState struct {
	packets             uint32
	bytes               uint64
	memcachedTCPMatches uint8
	memcachedUDPMatches uint8
	memcachedExcluded   bool
	// Go416: nDPI 6.0-era stateful protocol and game handshakes.
	netMotionStage              uint8
	netMotionConnection         [2]uint16
	netMotionToken              [2]uint32
	netMotionSeen               [2]bool
	netMotionExcluded           bool
	discordCallRequestSeen      bool
	discordCallRequestDirection uint8
	freeFireExcluded            bool
	freeFireFingerprints        [2][nativeDPITCPRetransmissionWindow]nativeDPITCPPayloadFingerprint
	freeFireFingerprintNext     [2]uint8
	freeFireTCPSetupSeen        bool
	freeFireTCPPayloadPackets   uint8
	freeFireClientPayloads      uint8
	nebulaExcluded              bool
	gearUPBoosterExcluded       bool
	sonosExcluded               bool
	dingTalkExcluded            bool
	paltalkExcluded             bool
	mikroTikExcluded            bool
	// Go406: nDPI per-flow exclusion bits and Mumble/BitTorrent stage state.
	go406Excluded             uint16
	raknetCustom              bool // nDPI flow->l4.udp.raknet_custom, set on the first payload packet
	go406ClientDir            int
	go406ClientDirSet         bool
	mumbleStage               uint8
	mumbleIdent               uint64
	btStage                   uint8
	tcpPayloadFingerprints    [2][nativeDPITCPRetransmissionWindow]nativeDPITCPPayloadFingerprint
	tcpPayloadFingerprintNext [2]uint8
	cassandraDirectionPackets [2]uint8
	cassandraExcluded         bool
	firstSeen                 time.Time
	lastSeen                  time.Time
	// dpiMapKeys caches the two directional text keys after classification.
	// The hot path needs the legacy strings for the published map format, but
	// must not format/expand them again for every packet of a completed flow.
	dpiMapKeys               [2]string
	dpiMapLastRefresh        [2]int64
	detectionComplete        bool
	detectionGiveup          bool
	giveupReason             string
	application              string
	dnscryptDirectionPackets [2]uint8
	dnscryptExcluded         bool
	socks4Stage              uint8
	socks5Stage              uint8
	zmqPreviousPacket        [10]byte
	zmqPreviousPacketLength  uint8
	rtpStage                 uint8
	rtcpStage                uint8
	rtpSequence              [2]uint16
	rtpSequenceSet           [2]bool
	rtpExcluded              bool
	rtpPayloadType           [2]uint8
	rtpPayloadDetected       [2]bool
	rtpEVSSubtype            [2]uint16
	rtpEVSSubtypeSet         [2]bool
	rtpAudioFlow             bool
	rtpVideoFlow             bool
	rtpUnknownMediaFlow      bool
	rtpExtraPacketsSeen      uint8
	epicGamesStage           uint8
	epicGamesWord            uint32
	epicGamesExcluded        bool
	epicGamesMatched         bool
	lineBaseCount            [2]byte
	linePackets              [2]uint8
	lineExcluded             bool
	extraPacketsPending      bool
	extraPacketDeadline      time.Time
	sshExtraPacketsSeen      uint8
	stompClientDirection     uint8
	stompClientDirectionSet  bool
	radminStage              uint8
	radminClientDirection    uint8
	radminClientDirectionSet bool
	rtspStage                uint8
	imapCommandStage         uint8
	rshExcluded              bool
	rshFirstPacketValid      bool
	telnetStage              uint8
	telnetDetected           bool
	telnetExcluded           bool
	ircStage                 uint8
	ircColonCount            uint8
	ircStage2                uint8
	ircDirection             uint8
	irc0x1000Full            bool
	ircExcluded              bool
	sshClientKEXSeen         bool
	sshServerKEXSeen         bool
	sshClientHASSH           string
	sshServerHASSH           string
	sshClientAlgorithms      string
	sshServerAlgorithms      string
	sshHostKeyType           string
	sshHostKeySHA256         string
	sshSignatureAlgorithm    string
	tcpSYNSSeen              [2]bool
	tcpSYNSSeq               [2]uint32
	// The first ACK timestamp marks completion of the initial TCP handshake.
	tcpHandshakeACK    time.Time
	z3950Stage         uint8
	z3950SeenDirection [2]bool
}

type nativeDPITLSExtraFlowState struct {
	clientAddr      netip.Addr
	serverAddr      netip.Addr
	clientPort      uint16
	serverPort      uint16
	serverName      string
	expires         time.Time
	serverHelloSeen bool
	selectedALPN    string
}

// matchesPacket reports whether packet belongs to this TLS flow, in either
// direction, by exact address and port tuple.
func (e nativeDPITLSExtraFlowState) matchesPacket(packet networkPacket) bool {
	return (packet.src == e.clientAddr && packet.dst == e.serverAddr && packet.srcPort == e.clientPort && packet.dstPort == e.serverPort) ||
		(packet.src == e.serverAddr && packet.dst == e.clientAddr && packet.srcPort == e.serverPort && packet.dstPort == e.clientPort)
}

type nativeTFTPSession struct {
	expires    time.Time
	serverPort uint16
}

// nativeDPIReader is a small, bounded, stateful protocol-dissection engine.
// Its matching model follows the useful nDPI pattern of selecting candidate
// dissectors by transport/port and then validating the actual payload. The
// recognizers below are independent Go implementations based on public wire
// specifications; no nDPI source code or dual-licensed DNS/TLS/QUIC dissector
// code is embedded here.
type nativeDPIReader struct {
	outDir               string
	path                 string
	gtpPath              string
	captureGeneration    string
	appsEnabled          bool
	allTCPUDP            bool // capture is configured to feed all TCP/UDP ports into DPI
	entries              map[string]nativeDPIEntry
	wireGuardPeers       map[string]time.Time
	openVPNPeers         map[string]time.Time
	tftpSessions         map[string]nativeTFTPSession
	tcpStreams           map[sniKey]*nativeDPITCPStream
	sctpMessages         map[string]*nativeSCTPMessageState
	sctpIDataMessages    map[string]*nativeSCTPIDataMessageState
	sctpReconfigRequests map[string]map[uint32]*nativeSCTPReconfigResetRequest
	sctpAssociations     map[string]*nativeSCTPAssociationState
	flowStates           map[nativeDPIFlowKey]*nativeDPIDetectionFlowState
	gtpFlows             map[nativeDPIFlowKey]*nativeDPIGTPFlowState
	tlsExtraFlows        map[nativeDPIFlowKey]nativeDPITLSExtraFlowState
	maxDetectionPkts     int
	dirty                bool
	gtpDirty             bool
	dynamicUDPPortsDirty bool
	sequence             uint64
	gtpSequence          uint64
	lastFlush            time.Time
	protocolPolicy       netifyProtocolPolicy
	protocolPolicyErr    string
	quicMetadata         *sniReader
	detectionBudgetErr   string
}

func newNativeDPIReader(outDir string, generation ...string) *nativeDPIReader {
	reader := &nativeDPIReader{
		outDir: outDir, path: nativeDPIMapFile,
		gtpPath:              nativeGTPMapFile,
		appsEnabled:          true,
		entries:              make(map[string]nativeDPIEntry),
		wireGuardPeers:       make(map[string]time.Time),
		openVPNPeers:         make(map[string]time.Time),
		tftpSessions:         make(map[string]nativeTFTPSession),
		tcpStreams:           make(map[sniKey]*nativeDPITCPStream),
		sctpMessages:         make(map[string]*nativeSCTPMessageState),
		sctpIDataMessages:    make(map[string]*nativeSCTPIDataMessageState),
		sctpReconfigRequests: make(map[string]map[uint32]*nativeSCTPReconfigResetRequest),
		sctpAssociations:     make(map[string]*nativeSCTPAssociationState),
		flowStates:           make(map[nativeDPIFlowKey]*nativeDPIDetectionFlowState),
		gtpFlows:             make(map[nativeDPIFlowKey]*nativeDPIGTPFlowState),
		tlsExtraFlows:        make(map[nativeDPIFlowKey]nativeDPITLSExtraFlowState),
		maxDetectionPkts:     defaultNativeDPIMaxDetectionPackets,
		protocolPolicy:       defaultNetifyProtocolPolicy(),
		dirty:                true,
		gtpDirty:             true,
	}
	if outDir != "" {
		reader.path = filepathJoin(outDir, nativeDPIMapFile)
		reader.gtpPath = filepathJoin(outDir, nativeGTPMapFile)
	}
	if len(generation) > 0 {
		reader.captureGeneration = generation[0]
	}
	return reader
}

// newNativeDPIReaderForCapture keeps the capture writer and aggregator reader
// on the same configured map path. A blank option falls back to OUT_DIR/dpi.map.
func newNativeDPIReaderForCapture(cfg captureConfig, generation int64) *nativeDPIReader {
	reader := newNativeDPIReader(cfg.OutDir, strconv.FormatInt(generation, 10))
	reader.appsEnabled = cfg.Apps
	reader.allTCPUDP = cfg.Apps && cfg.DPIAllPorts
	if !cfg.Apps {
		// Tunnel metadata is part of flow capture, not application detection.
		// Keep the GTP sidecar active when Apps is disabled, without creating
		// or replacing the application DPI map.
		reader.path = ""
		reader.dirty = false
		reader.protocolPolicy = netifyProtocolPolicy{defaultAllow: false, overrides: map[ndpiProtocolID]bool{}}
		return reader
	}
	if cfg.NativeDPIMap != "" {
		reader.path = cfg.NativeDPIMap
	}
	if cfg.NativeDPIMaxPackets > 0 {
		reader.maxDetectionPkts = cfg.NativeDPIMaxPackets
	} else if cfg.NativeDPIMaxPackets < 0 {
		reader.detectionBudgetErr = "max_detection_pkts must be an integer from 1 to 1024"
	}
	policy, err := parseNetifyProtocolPolicy(cfg.NativeDPIProtocols)
	if err != nil {
		reader.protocolPolicy = netifyProtocolPolicy{defaultAllow: false, overrides: map[ndpiProtocolID]bool{}}
		reader.protocolPolicyErr = err.Error()
	} else {
		reader.protocolPolicy = policy
	}
	if reader.detectionBudgetErr != "" {
		reader.protocolPolicy = netifyProtocolPolicy{defaultAllow: false, overrides: map[ndpiProtocolID]bool{}}
	}
	return reader
}

// filepathJoin is kept as a tiny wrapper so native_dpi.go does not need to
// expose filesystem paths to protocol parser helpers.
func filepathJoin(dir, name string) string { return filepath.Join(dir, name) }
func (r *nativeDPIReader) processPacket(packet networkPacket, now time.Time) bool {
	if r == nil || !packet.src.IsValid() || !packet.dst.IsValid() {
		return false
	}
	if packet.vlanAmbiguous && nativeVLANHasTransportProtocol(packet.protocol) {
		r.resetAmbiguousTransportFlow(packet)
		return false
	}
	// Tunnel metadata belongs to the inner flow for G-PDUs, and to the outer
	// UDP flow for GTP control messages. Record it before application protocol
	// dispatch so every later dissector result can be joined to the same tuple.
	if packet.gtp != nil {
		if !packet.gtpFlowObserved {
			r.updateGTPFlow(packet, now)
			flowKey := nativeDPIDetectionFlowKey(packet)
			if flowKey != (nativeDPIFlowKey{}) {
				state := r.gtpFlows[flowKey]
				if state == nil || state.ambiguous {
					// The bounded GTP tracker rejected an untracked tuple while
					// saturated. Fail closed instead of allowing tuple-only DPI
					// state to cross an identity the tracker cannot retain.
					packet.gtpAmbiguous = true
				}
			}
		}
	}
	if packet.gtpAmbiguous {
		r.resetGTPAmbiguousTransportFlow(packet)
		return false
	}
	if !r.appsEnabled {
		return false
	}
	if packet.protocol != ipProtoTCP && packet.protocol != ipProtoUDP {
		// Netify's non_tcp_udp dissector selects these protocols directly from
		// the IP header. They do not use the TCP/UDP packet budget or stream
		// state, but they still pass through the same Netify detector bitmask
		// and bidirectional dpi.map publication path.
		app := ""
		if packet.protocol == ipProtoSCTP {
			// SCTP carries application payloads inside DATA chunks. Check the
			// registered PPID and bounded, directional TSN reassembly before
			// falling back to the generic IP-protocol label.
			app = r.nativeSCTPApplication(packet, now)
		}
		if app == "" {
			app = nativeDPIIPProtocolApplication(packet.protocol)
		}
		if app == "" || !r.protocolPolicy.Allows(app) {
			return false
		}
		r.recordNativeFlowBothDirections(packet, app, now)
		return true
	}
	flowKey := nativeDPIDetectionFlowKey(packet)
	if flowKey == (nativeDPIFlowKey{}) {
		return false
	}
	state := r.detectionFlowState(flowKey, now)
	if packet.protocol == ipProtoTCP && packet.tcpFlags&0x02 != 0 {
		direction := nativeDPITCPDirection(packet)
		noSYNObserved := !state.tcpSYNSSeen[0] && !state.tcpSYNSSeen[1]
		newIncarnation := state.tcpSYNSSeen[direction] && state.tcpSYNSSeq[direction] != packet.seq
		// If capture began midstream, the first later-observed SYN is the only
		// available indication that the tuple has moved to a new incarnation.
		newIncarnation = newIncarnation || (state.packets > 0 && noSYNObserved)
		if newIncarnation {
			// A different SYN ISN in the same direction is a new TCP incarnation,
			// not a retransmission. Reset the bidirectional DPI state, both TCP
			// reassembly streams, pending TLS refinement and old map labels.
			r.resetTCPFlowIncarnation(packet, flowKey)
			state = r.detectionFlowState(flowKey, now)
		}
		state.tcpSYNSSeen[direction] = true
		state.tcpSYNSSeq[direction] = packet.seq
		if packet.tcpFlags&0x10 == 0 {
			state.radminClientDirection = uint8(direction)
			state.radminClientDirectionSet = true
		}
	}
	state.lastSeen = now
	if state.extraPacketsPending && !state.extraPacketDeadline.After(now) {
		// Netify's nDPI adapter keeps selected flows alive for bounded
		// extra-packet processing (TLS ServerHello metadata and SSH KEXINIT
		// offers). If the window expires, retain the validated application and
		// finish the flow rather than leaving a permanent pending state.
		state.extraPacketsPending = false
		state.detectionComplete = true
		if state.application == "SSH" {
			r.discardFlowTCPStreams(packet)
		}
		if extra, ok := r.tlsExtraFlows[flowKey]; ok {
			r.recordTLSFlowBothDirections(extra, state.application, now)
			delete(r.tlsExtraFlows, flowKey)
		}
	}
	if state.application == "RTP" && state.extraPacketsPending {
		return r.processRTPExtraPacket(packet, state)
	}
	if state.detectionComplete {
		if len(packet.payload) > 0 {
			state.packets++
		}
		if len(packet.payload) > 0 {
			switch {
			case (state.application == "HTTP" || state.application == "IPP") && packet.protocol == ipProtoTCP:
				if isHTTP2PriorKnowledgePreface(packet.payload) || looksLikeHTTPPrefix(packet.payload) || r.hasTCPStreamForPacket(packet) || (state.ircStage == 1 && !state.ircExcluded) {
					app := r.detectTCP(packet, now, state)
					switch app {
					case "IRC", "HTTP/2", "WebSocket":
						state.application = app
						state.detectionComplete = true
						r.recordNativeFlowBothDirections(packet, app, now)
					}
				}
			}
		}
		if state.application != "" {
			direction := nativeDPITCPDirection(packet)
			lastRefresh := state.dpiMapLastRefresh[direction]
			nowUnix := now.Unix()
			if lastRefresh == 0 || nowUnix-lastRefresh >= nativeDPIEntryRefreshSeconds {
				key := state.dpiMapKeyForPacket(packet)
				if key != "" {
					r.refreshActiveFlowEntry(key, state.application, now)
					state.dpiMapLastRefresh[direction] = nowUnix
				}
			}
		}
		return state.application != ""
	}

	if state.detectionGiveup {
		return false
	}
	if packet.protocol == ipProtoTCP && len(packet.payload) > 0 && !state.radminClientDirectionSet {
		state.radminClientDirection = uint8(nativeDPITCPDirection(packet))
		state.radminClientDirectionSet = true
	}
	state.bytes += uint64(len(packet.payload))
	// nDPI 4.6 flow.packet_counter advances only for packets carrying TCP/UDP
	// payload; all_packets_counter is a separate counter. Keep this budget
	// payload-scoped because generic protocol dissectors (including RSH and
	// Telnet) use it.
	if len(packet.payload) > 0 {
		state.packets++
		if packet.protocol == ipProtoTCP {
			direction := nativeDPITCPDirection(packet)
			if state.cassandraDirectionPackets[direction] < 255 {
				state.cassandraDirectionPackets[direction]++
			}
		}
	}
	if state.application == "SSH" && state.extraPacketsPending {
		state.sshExtraPacketsSeen++
	}

	// nDPI receives both directions of a flow and counts packets before
	// calling ndpi_detection_process_packet. Keep that budget independent of
	// the directional TCP reassembly streams below.
	var app string
	if len(packet.payload) > 0 {
		switch packet.protocol {
		case ipProtoUDP:
			app = r.detectUDP(packet, now, state)
		case ipProtoTCP:
			app = r.detectTCP(packet, now, state)
		}
	}

	// Apply the configured protocol policy before any metadata callback can
	// publish or refine a flow label.
	if app != "" && !r.protocolPolicy.Allows(app) {
		if _, pendingTLS := r.tlsExtraFlows[flowKey]; pendingTLS {
			delete(r.tlsExtraFlows, flowKey)
			r.discardFlowTCPStreams(packet)
		}
		app = ""
	}

	// SSH application recognition and passive metadata extraction are separate
	// concerns. Keep HASSH and host-key fingerprints as flow metadata.
	if (app == "SSH" || state.application == "SSH") && packet.protocol == ipProtoTCP {
		if state.application != "SSH" {
			// A fresh flow can reuse a 5-tuple while an older dpi.map row is still
			// within TTL. Never attach the previous connection's fingerprint.
			r.clearSSHMetadataBothDirections(packet)
		}
		observation := r.observeSSH(packet)
		state.sshClientKEXSeen = state.sshClientKEXSeen || observation.ClientKEX
		state.sshServerKEXSeen = state.sshServerKEXSeen || observation.ServerKEX
		if observation.ClientHASSH != "" {
			state.sshClientHASSH = observation.ClientHASSH
			state.sshClientAlgorithms = observation.ClientAlgorithms
		}
		if observation.ServerHASSH != "" {
			state.sshServerHASSH = observation.ServerHASSH
			state.sshServerAlgorithms = observation.ServerAlgorithms
		}
		if observation.HostKeySHA256 != "" {
			state.sshHostKeyType = observation.HostKeyType
			state.sshHostKeySHA256 = observation.HostKeySHA256
			state.sshSignatureAlgorithm = observation.SignatureAlgorithm
		}
	}
	if (app == "SSH" || state.application == "SSH") && packet.protocol == ipProtoTCP &&
		(state.sshClientHASSH != "" || state.sshServerHASSH != "" || state.sshHostKeySHA256 != "") {
		r.recordSSHMetadataBothDirections(packet, state, now)
	}
	// A TLS ServerHello is an nDPI-style extra-packet update. The initial
	// ClientHello classification has already been published; now use the
	// server-selected ALPN (never the client's offered list) to refine it.
	if extra, ok := r.tlsExtraFlows[flowKey]; ok && extra.serverHelloSeen {
		delete(r.tlsExtraFlows, flowKey)
		state.extraPacketsPending = false
		state.detectionComplete = true
		if selectedApp, mapped := netifyTLSALPNApplication(extra.selectedALPN); mapped {
			state.application = selectedApp
		}
		r.recordTLSFlowBothDirections(extra, state.application, now)
		return state.application != ""
	}

	if app != "" && r.protocolPolicy.Allows(app) {
		key := state.cacheDPIMapKey(packet, tupleKey(protocolName(packet.protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort)))
		if key != "" {
			wasSSH := state.application == "SSH"
			if app == "DNS" || isSMBApplication(app) || app == "TELNET" || app == "Radmin" || app == "HTTP/2" || app == "WebSocket" {
				// These detectors publish flow-scoped labels for both tuple directions.
				r.recordNativeFlowBothDirections(packet, app, now)
			} else {
				r.record(key, app, now)
			}
			state.application = app
			state.dpiMapLastRefresh[nativeDPITCPDirection(packet)] = now.Unix()
			if _, needsExtraPackets := r.tlsExtraFlows[flowKey]; needsExtraPackets {
				state.extraPacketsPending = true
				state.extraPacketDeadline = now.Add(nativeDPIExtraPacketTTL)
				if state.packets >= uint32(r.maxDetectionPkts) {
					// A known TLS application does not need an nDPI give-up
					// guess when the packet budget is exhausted. Keep the
					// validated service-port result as the fallback.
					state.extraPacketsPending = false
					state.detectionComplete = true
					extra := r.tlsExtraFlows[flowKey]
					r.recordTLSFlowBothDirections(extra, state.application, now)
					delete(r.tlsExtraFlows, flowKey)
				}
			} else if app == "SSH" {
				// nDPI's SSH dissector continues for up to twelve extra
				// packets so it can inspect both KEXINIT messages after the
				// identification strings. Keep the bounded directional TCP
				// streams alive for that same metadata window.
				if !wasSSH {
					state.extraPacketsPending = true
					state.extraPacketDeadline = now.Add(nativeDPIExtraPacketTTL)
					state.sshExtraPacketsSeen = 0
				}
				if state.sshClientKEXSeen && state.sshServerKEXSeen && state.sshHostKeySHA256 != "" ||
					state.sshExtraPacketsSeen >= 12 || state.packets >= uint32(r.maxDetectionPkts) {
					state.extraPacketsPending = false
					state.detectionComplete = true
					r.recordNativeFlowBothDirections(packet, "SSH", now)
					r.discardFlowTCPStreams(packet)
				}
			} else if app == "RTP" {
				state.rtpExtraPacketsSeen = 0
				if !state.rtpPayloadDetected[0] || !state.rtpPayloadDetected[1] {
					state.extraPacketsPending = true
					state.extraPacketDeadline = now.Add(nativeDPIExtraPacketTTL)
					state.detectionComplete = false
				} else {
					state.detectionComplete = true
				}
			} else {
				state.detectionComplete = true
			}
			return true
		}
	}
	if state.application == "SSH" && state.extraPacketsPending {
		// SSH's twelve-packet extra dissector window is independent of the
		// normal protocol-detection packet budget. Keep the stream alive until
		// the server's KEX reply is parsed or the dedicated callback limit ends.
		if state.sshClientKEXSeen && state.sshServerKEXSeen && state.sshHostKeySHA256 != "" || state.sshExtraPacketsSeen >= 12 {
			state.extraPacketsPending = false
			state.detectionComplete = true
			r.recordNativeFlowBothDirections(packet, "SSH", now)
			r.discardFlowTCPStreams(packet)
			return true
		}
		return true
	}
	if state.packets >= uint32(r.maxDetectionPkts) {
		if state.extraPacketsPending {
			// The protocol is already known; stop waiting for protocol-specific
			// extra metadata at the configured bidirectional packet budget.
			state.extraPacketsPending = false
			state.detectionComplete = true
			if state.application == "SSH" {
				r.recordNativeFlowBothDirections(packet, "SSH", now)
				r.discardFlowTCPStreams(packet)
			}
			if extra, ok := r.tlsExtraFlows[flowKey]; ok {
				r.recordTLSFlowBothDirections(extra, state.application, now)
				delete(r.tlsExtraFlows, flowKey)
			}
			return state.application != ""
		}
		// Netify calls ndpi_detection_giveup() when max_detection_pkts is
		// reached. nDPI can return a protocol guess from its enabled detector
		// candidates; this Go port uses only the explicit service-port table
		// shared with the legacy flow-label fallback and marks the result as
		// guessed. It never silently presents a port-only label as inspected DPI.
		if state.application == "" {
			if app, ok := r.guessServicePortApplication(packet); ok {
				state.application = app
				state.detectionComplete = true
				state.giveupReason = "max_detection_packets_guessed"
				r.recordNativeFlowBothDirections(packet, app, now)
				r.markNativeFlowGuessed(packet)
				if packet.protocol == ipProtoTCP {
					r.discardFlowTCPStreams(packet)
				}
				return true
			}
		}
		state.detectionGiveup = true
		state.giveupReason = "max_detection_packets"
		if packet.protocol == ipProtoTCP {
			r.discardFlowTCPStreams(packet)
		}
	}
	return false
}

func (r *nativeDPIReader) recordNativeFlowBothDirections(packet networkPacket, app string, now time.Time) {
	if app == "" || !packet.src.IsValid() || !packet.dst.IsValid() {
		return
	}
	switch packet.protocol {
	case ipProtoTCP, ipProtoUDP:
		if packet.srcPort == 0 || packet.dstPort == 0 {
			return
		}
	case ipProtoSCTP:
		if (packet.srcPort == 0) != (packet.dstPort == 0) {
			return
		}
	default:
		if packet.srcPort != 0 || packet.dstPort != 0 {
			return
		}
	}
	proto := protocolName(packet.protocol)
	if proto == "" {
		return
	}
	forward := tupleKey(proto, packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverse := tupleKey(proto, packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	if forward != "" {
		r.record(forward, app, now)
	}
	if reverse != "" {
		r.record(reverse, app, now)
	}
}

func (r *nativeDPIReader) recordTLSFlowBothDirections(extra nativeDPITLSExtraFlowState, app string, now time.Time) {
	if app == "" || !extra.clientAddr.IsValid() || !extra.serverAddr.IsValid() || extra.clientPort == 0 || extra.serverPort == 0 {
		return
	}
	clientAddr, serverAddr := extra.clientAddr.String(), extra.serverAddr.String()
	forward := tupleKey("tcp", clientAddr, serverAddr, int(extra.clientPort), int(extra.serverPort))
	reverse := tupleKey("tcp", serverAddr, clientAddr, int(extra.serverPort), int(extra.clientPort))
	if forward != "" {
		r.record(forward, app, now)
	}
	if reverse != "" {
		r.record(reverse, app, now)
	}
}

// nativeDPIFlowKey is the canonical, comparable in-memory identity of a
// bidirectional flow. The previous string key formatted both IP addresses,
// both ports, joined two host:port strings and concatenated the protocol for
// every packet. A value key avoids all of that per-packet formatting and heap
// allocation. It is intentionally not used for persisted map formats.
type nativeDPIFlowKey struct {
	protocol  uint8
	leftAddr  netip.Addr
	rightAddr netip.Addr
	leftPort  uint16
	rightPort uint16
}

func nativeDPIDetectionFlowKey(packet networkPacket) nativeDPIFlowKey {
	if !packet.src.IsValid() || !packet.dst.IsValid() || protocolName(packet.protocol) == "" {
		return nativeDPIFlowKey{}
	}
	leftAddr, rightAddr := packet.src, packet.dst
	leftPort, rightPort := packet.srcPort, packet.dstPort
	if compareNativeDPIEndpoints(leftAddr, leftPort, rightAddr, rightPort) > 0 {
		leftAddr, rightAddr = rightAddr, leftAddr
		leftPort, rightPort = rightPort, leftPort
	}
	return nativeDPIFlowKey{
		protocol: packet.protocol,
		leftAddr: leftAddr, rightAddr: rightAddr,
		leftPort: leftPort, rightPort: rightPort,
	}
}

// compareNativeDPIEndpoints orders internal flow endpoints by binary address
// family, address bytes and numeric port. This is a stable canonicalization
// order for in-memory bidirectional keys and direction slots; external tuple
// strings are still published through their existing text format. Using
// netip.Addr.Compare avoids formatting or string comparisons in hot paths.
func compareNativeDPIEndpoints(a netip.Addr, aPort uint16, b netip.Addr, bPort uint16) int {
	if compared := a.Compare(b); compared != 0 {
		return compared
	}
	if aPort < bPort {
		return -1
	}
	if aPort > bPort {
		return 1
	}
	return 0
}
func nativeDPITCPDirection(packet networkPacket) int {
	if compareNativeDPIEndpoints(packet.src, packet.srcPort, packet.dst, packet.dstPort) > 0 {
		return 1
	}
	return 0
}

// cacheDPIMapKey retains the directional legacy map key already needed for
// the first classification update. Direction 0 always means the same
// canonical endpoint ordering as nativeDPIDetectionFlowKey, independent of
// which side sent the first packet.
func (state *nativeDPIDetectionFlowState) cacheDPIMapKey(packet networkPacket, key string) string {
	if state == nil || key == "" {
		return key
	}
	direction := nativeDPITCPDirection(packet)
	if state.dpiMapKeys[direction] == "" {
		state.dpiMapKeys[direction] = key
	}
	return state.dpiMapKeys[direction]
}

func (state *nativeDPIDetectionFlowState) dpiMapKeyForPacket(packet networkPacket) string {
	if state == nil {
		return ""
	}
	direction := nativeDPITCPDirection(packet)
	if key := state.dpiMapKeys[direction]; key != "" {
		return key
	}
	key := tupleKey(protocolName(packet.protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	state.dpiMapKeys[direction] = key
	return key
}

// hasTCPStreamForPacket delays IPv6 expansion and string-key construction
// until a completed-flow dissector actually needs an existing stream.
func (r *nativeDPIReader) hasTCPStreamForPacket(packet networkPacket) bool {
	if r == nil || packet.protocol != ipProtoTCP || r.tcpStreams == nil {
		return false
	}
	key := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	return r.tcpStreams[key] != nil
}

// refreshActiveFlowEntry runs only at a bounded per-direction interval. The
// existing record implementation retains its ten-second persistence
// dirtiness threshold while refreshing the in-memory expiry for live flows.
func (r *nativeDPIReader) refreshActiveFlowEntry(key, app string, now time.Time) {
	if r == nil || key == "" || app == "" {
		return
	}
	r.record(key, app, now)
}

func (r *nativeDPIReader) resetTCPFlowIncarnation(packet networkPacket, flowKey nativeDPIFlowKey) {
	r.discardFlowTCPStreams(packet)
	delete(r.flowStates, flowKey)
	delete(r.tlsExtraFlows, flowKey)
	forward := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverse := tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	delete(r.entries, forward)
	delete(r.entries, reverse)
	r.dirty = true
	if r.quicMetadata != nil {
		r.quicMetadata.resetTCPFlowIncarnation(packet)
	}
}

// resetAmbiguousTransportFlow drops tuple-only Native DPI and tunnel metadata
// once capture has proved that the same tuple occurs on different VLANs. Those
// rows cannot be assigned safely to a single conntrack zone.
func (r *nativeDPIReader) resetAmbiguousTransportFlow(packet networkPacket) {
	r.resetAmbiguousTransportFlowState(packet, true)
}

// resetGTPAmbiguousTransportFlow drops tuple-only application state but keeps
// the GTP ambiguity tombstone. Removing that tombstone would let the next
// packet from just one of the colliding tunnels recreate a false unique map.
func (r *nativeDPIReader) resetGTPAmbiguousTransportFlow(packet networkPacket) {
	r.resetAmbiguousTransportFlowState(packet, false)
}

func (r *nativeDPIReader) resetAmbiguousTransportFlowState(packet networkPacket, clearGTP bool) {
	if r == nil {
		return
	}
	flowKey := nativeDPIDetectionFlowKey(packet)
	if flowKey != (nativeDPIFlowKey{}) {
		delete(r.flowStates, flowKey)
		delete(r.tlsExtraFlows, flowKey)
		if clearGTP {
			if _, exists := r.gtpFlows[flowKey]; exists {
				delete(r.gtpFlows, flowKey)
				r.gtpDirty = true
			}
		}
	}
	proto := protocolName(packet.protocol)
	if proto != "" {
		forward := tupleKey(proto, packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
		reverse := tupleKey(proto, packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
		if _, exists := r.entries[forward]; exists {
			delete(r.entries, forward)
			r.dirty = true
		}
		if _, exists := r.entries[reverse]; exists {
			delete(r.entries, reverse)
			r.dirty = true
		}
	}
	if packet.protocol == ipProtoTCP {
		r.discardFlowTCPStreams(packet)
	}
	if packet.protocol == ipProtoUDP {
		clientKey := tftpClientSessionKey(packet.src, packet.srcPort, packet.dst)
		serverKey := tftpClientSessionKey(packet.dst, packet.dstPort, packet.src)
		sessionsChanged := false
		if _, exists := r.tftpSessions[clientKey]; exists {
			delete(r.tftpSessions, clientKey)
			sessionsChanged = true
		}
		if _, exists := r.tftpSessions[serverKey]; exists {
			delete(r.tftpSessions, serverKey)
			sessionsChanged = true
		}
		if sessionsChanged {
			r.dynamicUDPPortsDirty = true
		}
	}
	if packet.protocol == ipProtoSCTP {
		r.resetAmbiguousSCTPState(packet)
	}
	if r.quicMetadata != nil {
		if packet.protocol == ipProtoTCP {
			r.quicMetadata.resetTCPFlowIncarnation(packet)
		}
		if packet.protocol == ipProtoUDP {
			r.quicMetadata.resetAmbiguousUDPFlow(packet)
		}
	}
}

// resetAmbiguousSCTPState removes every direction/tag-specific assembly and
// association record for a VLAN-ambiguous SCTP endpoint pair. These keys are
// tuple-derived and contain no VLAN/conntrack-zone component.
func (r *nativeDPIReader) resetAmbiguousSCTPState(packet networkPacket) {
	if r == nil {
		return
	}
	direction := nativeSCTPAssociationDirectionKey(packet)
	reverse := reverseNativeSCTPAssociationDirectionKey(direction)
	base := nativeSCTPAssociationBaseKey(packet)
	if base != "" {
		delete(r.sctpAssociations, base)
	}
	for key := range r.sctpMessages {
		if strings.HasPrefix(key, direction+"|") || strings.HasPrefix(key, reverse+"|") {
			delete(r.sctpMessages, key)
		}
	}
	for key := range r.sctpIDataMessages {
		if strings.HasPrefix(key, direction+"|") || strings.HasPrefix(key, reverse+"|") {
			delete(r.sctpIDataMessages, key)
		}
	}
	delete(r.sctpReconfigRequests, direction)
	delete(r.sctpReconfigRequests, reverse)
}

func (r *nativeDPIReader) detectionFlowState(key nativeDPIFlowKey, now time.Time) *nativeDPIDetectionFlowState {
	if r.flowStates == nil {
		r.flowStates = make(map[nativeDPIFlowKey]*nativeDPIDetectionFlowState)
	}
	if state := r.flowStates[key]; state != nil {
		return state
	}
	if len(r.flowStates) >= nativeDPIMaxFlowStates {
		var victim nativeDPIFlowKey
		hasVictim := false
		var oldest time.Time
		for candidate, state := range r.flowStates {
			if state == nil {
				victim, hasVictim, oldest = candidate, true, time.Time{}
				break
			}
			if !hasVictim || oldest.IsZero() || state.lastSeen.Before(oldest) {
				victim, hasVictim, oldest = candidate, true, state.lastSeen
			}
		}
		if hasVictim {
			delete(r.flowStates, victim)
			delete(r.tlsExtraFlows, victim)
		}
	}
	state := &nativeDPIDetectionFlowState{firstSeen: now, lastSeen: now}
	r.flowStates[key] = state
	return state
}

func (r *nativeDPIReader) discardFlowTCPStreams(packet networkPacket) {
	// The budget is bidirectional; discard both directional assemblers when
	// detection is terminal so a guessed/unknown flow cannot keep consuming
	// bounded reassembly memory until the independent stream TTL expires.
	forward := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	reverse := sniKey{client: sniPacketAddress(packet.dst), server: sniPacketAddress(packet.src), sport: packet.dstPort, dport: packet.srcPort}
	delete(r.tcpStreams, forward)
	delete(r.tcpStreams, reverse)
}

func protocolName(protocol uint8) string {
	switch protocol {
	case ipProtoTCP:
		return "tcp"
	case ipProtoUDP:
		return "udp"
	case ipProtoICMP:
		return "icmp"
	case ipProtoIGMP:
		return "igmp"
	case ipProtoIPIP:
		return "ipip"
	case ipProtoEGP:
		return "egp"
	case ipProtoGRE:
		return "gre"
	case ipProtoESP:
		return "esp"
	case ipProtoAH:
		return "ah"
	case ipProtoICMPv6:
		return "icmpv6"
	case ipProtoOSPF:
		return "ospf"
	case ipProtoPIM:
		return "pim"
	case ipProtoVRRP:
		return "vrrp"
	case ipProtoPGM:
		return "pgm"
	case ipProtoSCTP:
		return "sctp"
	case ipProtoUDPLite:
		return "udplite"
	default:
		return ""
	}
}

// ipv4ICMPChecksum returns the one's-complement checksum over the complete
// ICMPv4 message. A valid message (including its checksum field) returns zero.
func ipv4ICMPChecksum(message []byte) uint16 {
	var sum uint32
	for len(message) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(message[:2]))
		message = message[2:]
	}
	if len(message) == 1 {
		sum += uint32(message[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (r *nativeDPIReader) detectUDP(packet networkPacket, now time.Time, flowStates ...*nativeDPIDetectionFlowState) string {
	var flowState *nativeDPIDetectionFlowState
	if len(flowStates) > 0 {
		flowState = flowStates[0]
	}
	go406NoteClientDirection(packet, flowState)
	if r.protocolPolicy.Allows("Free Fire") && isNativeFreeFireUDP(packet) {
		return "Free Fire"
	}
	if r.protocolPolicy.Allows("JSON") && isNativeJSONMessage(packet.payload) {
		return "JSON"
	}
	if r.protocolPolicy.Allows("MessagePack") && isNativeMessagePackMessage(packet.payload) {
		return "MessagePack"
	}
	if r.protocolPolicy.Allows("SBE") && isNativeSBEMessage(packet.payload, false) {
		return "SBE"
	}
	if flowState != nil && r.protocolPolicy.Allows("NetMotion") && observeNativeNetMotion(packet.payload, nativeDPITCPDirection(packet), flowState) {
		return "NetMotion"
	}
	if flowState != nil && r.protocolPolicy.Allows("Nebula") && !flowState.nebulaExcluded {
		if isNativeNebulaMessage(packet.payload, flowState.packets) {
			return "Nebula"
		}
		flowState.nebulaExcluded = true
	}
	if flowState != nil && r.protocolPolicy.Allows("Discord Call") &&
		observeNativeDiscordCallMessage(packet.payload, flowState.packets, nativeDPITCPDirection(packet), flowState) {
		return "Discord Call"
	}
	if flowState != nil && flowState.epicGamesMatched && r.protocolPolicy.defaultAllow {
		return ""
	}
	if r.protocolPolicy.defaultAllow && observeNativeEpicGames(packet, flowState) {
		return ""
	}
	if r.protocolPolicy.Allows("LineCall") {
		if app := observeNativeLineCall(packet, flowState); app != "" {
			return app
		}
	}
	if r.protocolPolicy.Allows(nativeBitTorrentApplication) && isBitTorrentUDP(packet.payload) {
		return nativeBitTorrentApplication
	}
	if flowState != nil && r.protocolPolicy.Allows("WorldOfWarcraft") {
		if app := isBlizzardUDPMessage(packet, flowState); app != "" {
			return app
		}
	}
	if app := observeNativeRTP(packet, flowState); app != "" {
		return app
	}
	if isLISPMessage(packet) {
		return "LISP"
	}
	if isCollectdMessage(packet) {
		return "Collectd"
	}
	if app := r.observeMemcached(packet, flowState); app != "" {
		return app
	}
	if isNFSMessage(packet) {
		return "NFS"
	}
	if isDNSCryptMessage(packet, flowState) {
		return "DNSCrypt"
	}
	if isH323Message(packet) {
		return "H323"
	}
	if isSyslogMessage(packet.payload) {
		return "Syslog"
	}
	if isRTSPMessage(packet) || observeRTSPHandshake(packet, flowState) {
		return "RTSP"
	}
	if matched, _ := isCANMessage(packet); matched {
		return "CAN"
	}
	if isCIPMessage(packet) {
		return "CIP"
	}
	if isKNXnetIPMessage(packet) {
		return "KNXnet/IP"
	}
	if isSOMEIPMessage(packet) {
		return "SOME/IP"
	}
	// nDPI 4.14's Sonos and MikroTik dissectors are UDP-only. They keep
	// flow-scoped exclusion state because a failed first eligible packet
	// removes the detector from subsequent processing.
	if flowState != nil && r.protocolPolicy.Allows("Sonos") && isSonosMessage(packet, flowState) {
		return "Sonos"
	}
	if flowState != nil && r.protocolPolicy.Allows("MNDP") && isMikroTikMNDPMessage(packet, flowState) {
		return "MNDP"
	}
	// Go406: nDPI 4.14 UDP dissectors with first-packet exclusion state.
	if flowState != nil {
		if r.protocolPolicy.Allows("HSRP") && isHSRPMessage(packet, flowState) {
			return "HSRP"
		}
		if r.protocolPolicy.Allows("Syncthing") && isSyncthingMessage(packet, flowState) {
			return "Syncthing"
		}
		if r.protocolPolicy.Allows("TuyaLAN") && isTuyaLANMessage(packet, flowState) {
			return "TuyaLAN"
		}
		if r.protocolPolicy.Allows("Mumble") && isMumbleMessage(packet, flowState) {
			return "Mumble"
		}
		if r.protocolPolicy.Allows("RakNet") && isRakNetMessage(packet, flowState) {
			return "RakNet"
		}
		if r.protocolPolicy.Allows("XDMCP") && isXDMCPMessage(packet, flowState) {
			return "XDMCP"
		}
		if r.protocolPolicy.Allows("Gnutella") && isGnutellaMessage(packet, flowState) {
			return "Gnutella"
		}
	}
	// Protocols ported from nDPI 4.14 are evaluated from the packet payload
	// and their protocol-specific header/port constraints.
	switch {
	case isLagoFastMessage(packet):
		return "LagoFast"
	case isGearUPBoosterMessage(packet, flowState):
		return "GearUP"
	case isBFDMessage(packet):
		return "BFD"
	case isPTPv2Message(packet):
		return "PTPv2"
	case isRTPSMessage(packet):
		return "RTPS"
	case isPFCPMessage(packet):
		return "PFCP"
	case isDLEPUDPMessage(packet):
		return "DLEP"
	case isC1222Message(packet):
		return "ANSI C12.22"
	case isKCPMessage(packet):
		return "KCP"
	case isRoughtimeMessage(packet):
		return "Roughtime"
	case isBACnetMessage(packet):
		return "BACnet"
	case isIEC62056Message(packet):
		return "IEC62056"
	case isHARTIPMessage(packet):
		return "HART-IP"
	case isFINSMessage(packet):
		return "FINS"
	}
	// DCE/RPC's connectionless PDU discriminator is generic UDP and does not
	// depend on a conventional endpoint port.
	if isDCERPCMessage(packet.protocol, packet.payload) {
		if isPROFINETIOMessage(packet) {
			return "PROFINET"
		}
		return "RPC"
	}
	// Netify's nDPI engine identifies QUIC only after the Initial packet's
	// TLS ClientHello has been authenticated and reassembled. The earlier
	// priority-ordered metadata engine performs that bounded decryption and
	// exposes this tuple-scoped validation result; a QUIC-looking UDP port or
	// unauthenticated long-header prefix is not sufficient.
	if r.quicMetadata != nil {
		if app, valid := r.quicMetadata.validatedQUICApplication(packet, now); valid {
			return app
		}
	}
	if isKerberosMessage(packet, packet.payload) {
		return "Kerberos"
	}
	if packet.srcPort == 53 || packet.dstPort == 53 {
		if packet.dnsDecodeDone {
			if packet.dnsDecodeValid && packet.dnsDecoded != nil {
				return "DNS"
			}
		} else if _, err := decodeDNSMessage(packet.payload); err == nil {
			return "DNS"
		}
	}
	if (packet.srcPort == 5353 || packet.dstPort == 5353) && isMulticastDNSMessage(packet.payload) {
		return "mDNS"
	}
	if (packet.srcPort == 5355 || packet.dstPort == 5355) && isLLMNRMessage(packet.payload) {
		return "LLMNR"
	}
	if (packet.srcPort == 1900 || packet.dstPort == 1900) && isSSDPMessage(packet.payload) {
		return "SSDP"
	}
	if (packet.srcPort == 5060 || packet.dstPort == 5060) && isSIPMessage(packet.payload) {
		return "SIP"
	}
	if (packet.srcPort == 161 || packet.dstPort == 161 || packet.srcPort == 162 || packet.dstPort == 162) && isSNMPMessage(packet.payload) {
		return "SNMP"
	}
	if nativeTCPPort(packet.srcPort, packet.dstPort, 389) && isLDAPMessage(packet.payload) {
		return "LDAP"
	}
	if nativeTCPPort(packet.srcPort, packet.dstPort, 1812, 1813, 1645, 1646) && isRADIUSMessage(packet.payload) {
		return "RADIUS"
	}
	if isTFTPMessage(packet.payload) && r.observeTFTP(packet, now) {
		return "TFTP"
	}
	if (packet.srcPort == 67 || packet.srcPort == 68 || packet.dstPort == 67 || packet.dstPort == 68) && isDHCPv4Message(packet.payload) {
		return "DHCP"
	}
	if (packet.srcPort == 546 || packet.srcPort == 547 || packet.dstPort == 546 || packet.dstPort == 547) && isDHCPv6Message(packet.payload) {
		return "DHCPv6"
	}
	if (packet.srcPort == 123 || packet.dstPort == 123) && isNTPMessage(packet.payload) {
		return "NTP"
	}
	if (packet.srcPort == 5683 || packet.dstPort == 5683) && isCoAPMessage(packet.payload) {
		return "CoAP"
	}
	peer := nativeDPIPeerKey(packet)
	if isWireGuardMessage(packet.payload) {
		messageType := packet.payload[0]
		switch messageType {
		case 1, 2, 3:
			r.rememberPeer(r.wireGuardPeers, peer, now)
			return "WireGuard"
		case 4:
			_, known := r.wireGuardPeers[peer]
			if packet.srcPort == 51820 || packet.dstPort == 51820 || known {
				r.rememberPeer(r.wireGuardPeers, peer, now)
				return "WireGuard"
			}
		}
	}
	if isOpenVPNCandidatePort(packet.srcPort, packet.dstPort) && isOpenVPNUDPMessage(packet.payload) {
		peer := nativeDPIPeerKey(packet)
		messageType := packet.payload[0] >> 3
		if isOpenVPNHandshakeOpcode(messageType) {
			r.rememberPeer(r.openVPNPeers, peer, now)
			return "OpenVPN"
		}
		if _, known := r.openVPNPeers[peer]; known {
			return "OpenVPN"
		}
	}
	if label, ok := parseSTUNApplication(packet.payload); ok {
		return label
	}
	// nDPI's remaining BitTorrent UDP heuristics (uTP v1 and others) are weak
	// enough that they must not shadow any more specific detector above.
	if r.protocolPolicy.Allows(nativeBitTorrentApplication) && isBitTorrentUDPnDPI(packet, now, flowState) {
		return nativeBitTorrentApplication
	}
	return ""
}

// isXMPPTCPMessage mirrors the protocol-shape checks in nDPI 4.14's
// Jabber dissector. It intentionally examines one TCP payload at a time: the
// reference dissector is packet-oriented and does not classify on a port
// number alone. flowState supplies the packet counter for the legacy SSL form.
func isXMPPTCPMessage(payload []byte, flowState *nativeDPIDetectionFlowState) bool {
	if len(payload) >= 3 && payload[1] == 0 && int(payload[2]) == len(payload) {
		// The legacy framing requires more than three flow payload packets
		// before the Jabber guess is accepted. A few handshake markers are
		// tolerated while waiting for that threshold.
		if flowState != nil && flowState.packets > 3 {
			return true
		}
		switch payload[0] {
		case 0x25, 0x26, 0x30:
			return false
		default:
			return false
		}
	}

	if len(payload) >= len("<presence ") && bytes.HasPrefix(payload, []byte("<presence ")) &&
		bytes.Contains(payload, []byte("xmlns='http://jabber.org/protocol/")) {
		return true
	}
	if len(payload) >= len("<iq type='") && bytes.HasPrefix(payload, []byte("<iq type='")) &&
		bytes.Contains(payload, []byte("xmlns='http://jabber.org/protocol/commands'")) {
		return true
	}
	if bytes.Equal(payload, []byte("</stream:stream>")) {
		return true
	}
	if bytes.HasPrefix(payload, []byte("<?xml version=")) || bytes.HasPrefix(payload, []byte("<stream:stream ")) {
		if len(payload) < 13 {
			return false
		}
		streamPayload := payload[13:]
		const singleQuotedNamespace = "xmlns:stream='http://etherx.jabber.org/streams'"
		const doubleQuotedNamespace = `xmlns:stream="http://etherx.jabber.org/streams"`
		marker := []byte(singleQuotedNamespace)
		index := bytes.Index(streamPayload, marker)
		if index < 0 {
			marker = []byte(doubleQuotedNamespace)
			index = bytes.Index(streamPayload, marker)
		}
		if index < 0 {
			return false
		}
		// Wait for the opening element to finish before committing XMPP. The
		// XML declaration itself ends in ?>, which must not count as the stream
		// element terminator while the Truphone attribute may still be arriving.
		return bytes.IndexByte(streamPayload[index+len(marker):], '>') >= 0
	}
	return false
}

func looksLikeXMPPTCPPrefix(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	prefixes := [][]byte{
		[]byte("<?xml version="),
		[]byte("<stream:stream "),
		[]byte("<presence "),
		[]byte("<iq type='"),
		[]byte(`<iq type="`),
		[]byte("</stream:stream>"),
	}
	for _, prefix := range prefixes {
		if len(payload) <= len(prefix) && bytes.Equal(payload, prefix[:len(payload)]) {
			return true
		}
		if bytes.HasPrefix(payload, prefix) {
			return true
		}
	}
	return false
}

func nativeXMPPTCPApplication(payload []byte, flowState *nativeDPIDetectionFlowState) string {
	if !isXMPPTCPMessage(payload, flowState) {
		return ""
	}
	if len(payload) > 13 &&
		(bytes.HasPrefix(payload, []byte("<?xml version=")) || bytes.HasPrefix(payload, []byte("<stream:stream "))) {
		streamPayload := payload[13:]
		if bytes.Contains(streamPayload, []byte("='im.truphone.com'")) ||
			bytes.Contains(streamPayload, []byte(`="im.truphone.com"`)) {
			return "TruPhone"
		}
	}
	return "XMPP"
}

// looksLikeDCERPCPrefix validates the bytes available so far against the
// connection-oriented DCE/RPC v5 common header. It deliberately accepts a
// short prefix so the bounded TCP stream collector can finish a split header.
func looksLikeDCERPCPrefix(payload []byte) bool {
	if len(payload) == 0 || payload[0] != nativeDCERPCVersion {
		return false
	}
	if len(payload) > 1 && payload[1] != 0x00 {
		return false
	}
	if len(payload) > 2 && payload[2] >= 16 {
		return false
	}
	if len(payload) >= 10 {
		if _, ok := nativeDCERPCFragmentLength(payload); !ok {
			return false
		}
	}
	return true
}

// isDCERPCMessage ports the connection-oriented TCP and connectionless UDP
// packet-length/signature checks from nDPI 4.14's DCE/RPC dissector. The TCP
// stream path below additionally tracks complete RPC calls across PDU
// fragment boundaries and consumes multiple concatenated PDUs.
func isDCERPCMessage(protocol uint8, payload []byte) bool {
	switch protocol {
	case ipProtoTCP:
		if len(payload) < nativeDCERPCMinPDUBytes {
			return false
		}
		header, incomplete, valid := parseNativeDCERPCPDUHeader(payload)
		if !valid || incomplete || header.fragmentLength != len(payload) {
			return false
		}
		completeCall := header.flags&nativeDCERPCFlagFirstFragment != 0 &&
			header.flags&nativeDCERPCFlagLastFragment != 0
		controlPDU := header.packetType != 0 && header.packetType != 2 && header.packetType != 3
		return completeCall || controlPDU
	case ipProtoUDP:
		if len(payload) < 80 || payload[0] != 0x04 || payload[1] > 10 || payload[3]&0xfc != 0 || payload[4]&0xee != 0 || payload[5] > 3 {
			return false
		}
		var fragmentLength int
		if payload[4] == 0x10 {
			fragmentLength = int(payload[75])<<8 | int(payload[74])
		} else {
			fragmentLength = int(payload[74])<<8 | int(payload[75])
		}
		return len(payload) == fragmentLength+80
	default:
		return false
	}
}

// hasActiveTCPRetransmissionDetectors avoids hashing packet payloads after all
// retransmission-sensitive dissectors have excluded themselves for a flow.
// Gnutella intentionally remains active after a short payload or a GIV header
// ending in a blank line because its signature may continue in the next packet.
func (r *nativeDPIReader) hasActiveTCPRetransmissionDetectors(state *nativeDPIDetectionFlowState) bool {
	if r == nil || state == nil || state.application != "" {
		return false
	}
	policy := r.protocolPolicy
	return (policy.Allows("DingTalk") && !state.dingTalkExcluded) ||
		(policy.Allows("Paltalk") && !state.paltalkExcluded) ||
		(policy.Allows("eDonkey") && !state.go406IsExcluded(go406ExcludeEDonkey)) ||
		(policy.Allows("XDMCP") && !state.go406IsExcluded(go406ExcludeXDMCP)) ||
		(policy.Allows("Gnutella") && !state.go406IsExcluded(go406ExcludeGnutella))
}

func (r *nativeDPIReader) detectTCP(packet networkPacket, now time.Time, flowStates ...*nativeDPIDetectionFlowState) (app string) {
	var flowState *nativeDPIDetectionFlowState
	if len(flowStates) != 0 {
		flowState = flowStates[0]
	}
	if flowState != nil && r.protocolPolicy.Allows("Free Fire") && observeNativeFreeFireTCP(packet, flowState) {
		return "Free Fire"
	}
	// DingTalk, Paltalk, eDonkey, XDMCP and Gnutella are registered with
	// TCP_WITH_PAYLOAD_WITHOUT_RETRANSMISSION. Keep the exact-segment filter
	// only while at least one enabled detector is still active for this flow;
	// otherwise every later packet would pay for a SHA-256 that no detector uses.
	if packet.protocol == ipProtoTCP && r.hasActiveTCPRetransmissionDetectors(flowState) &&
		!nativeDPITCPPayloadIsRetransmission(packet, flowState) {
		if r.protocolPolicy.Allows("DingTalk") && isDingTalkMessage(packet, flowState) {
			return "DingTalk"
		}
		if r.protocolPolicy.Allows("Paltalk") && isPaltalkMessage(packet, flowState) {
			return "Paltalk"
		}
		// Go406: eDonkey, XDMCP and Gnutella share the same nDPI selection
		// bitmask (TCP without retransmissions), so they sit behind the same
		// single retransmission filter.
		if r.protocolPolicy.Allows("eDonkey") && isEDonkeyMessage(packet, flowState) {
			return "eDonkey"
		}
		if r.protocolPolicy.Allows("XDMCP") && isXDMCPMessage(packet, flowState) {
			return "XDMCP"
		}
		if r.protocolPolicy.Allows("Gnutella") && isGnutellaMessage(packet, flowState) {
			return "Gnutella"
		}
	}
	// nDPI 4.14 runs the HTTP/2 prior-knowledge detector without a service-port
	// gate and requires the complete client preface at the start of one TCP
	// payload. Keep it separate from the HTTP/1 parser and its stream state.
	if packet.protocol == ipProtoTCP && isHTTP2PriorKnowledgePreface(packet.payload) &&
		(flowState == nil || flowState.application == "" || flowState.application == "HTTP" || flowState.application == "IPP") {
		return "HTTP/2"
	}
	if packet.protocol == ipProtoTCP && flowState != nil && flowState.application == "STOMP" {
		if isSTOMPServerResponse(packet.payload) && flowState.stompClientDirectionSet &&
			int(flowState.stompClientDirection) != nativeDPITCPDirection(packet) {
			return "STOMP"
		}
		return ""
	}
	// nDPI runs several application dissectors without a service-port gate.
	// XMPP/Jabber and DCE/RPC are generic TCP detectors; the legacy Netify
	// protocol IDs are mapped separately from nDPI's detector IDs.
	if packet.protocol == ipProtoTCP && r.protocolPolicy.Allows("Yggdrasil") && isNativeYggdrasilMessage(packet.payload) &&
		(flowState == nil || flowState.application == "" || flowState.application == "HTTP") {
		return "Yggdrasil"
	}
	if packet.protocol == ipProtoTCP && (flowState == nil || flowState.application == "") {
		if r.protocolPolicy.Allows("Iris") && (packet.srcPort == 1972 || packet.dstPort == 1972) && isNativeIrisMessage(packet.payload) {
			return "Iris"
		}
		if r.protocolPolicy.Allows("JSON") && isNativeJSONMessage(packet.payload) {
			return "JSON"
		}
		if r.protocolPolicy.Allows("MessagePack") && isNativeMessagePackMessage(packet.payload) {
			return "MessagePack"
		}
		if r.protocolPolicy.Allows("Meshtastic") && isNativeMeshtasticMessage(packet.payload) {
			return "Meshtastic"
		}
		if r.protocolPolicy.Allows("SBE") && isNativeSBEMessage(packet.payload, true) {
			return "SBE"
		}
		if r.protocolPolicy.Allows(nativeBitTorrentApplication) && (isBitTorrentTCP(packet.payload) || isBitTorrentTCPnDPI(packet.payload)) {
			return nativeBitTorrentApplication
		}
		if isZ3950Packet(packet.payload) && flowState != nil {
			if packet.srcPort == 210 {
				flowState.z3950SeenDirection[1] = true
			} else if packet.dstPort == 210 {
				flowState.z3950SeenDirection[0] = true
			}
			if flowState.z3950Stage < 3 {
				flowState.z3950Stage++
			}
			if flowState.z3950Stage == 3 &&
				flowState.z3950SeenDirection[0] && flowState.z3950SeenDirection[1] {
				return "Z3950"
			}
		}
		if recordType, content, validRecord := fastCGIRecord(packet.payload); validRecord {
			if recordType == 4 && len(content) > 0 {
				return "FastCGI"
			}
			if flowState != nil && flowState.packets > 2 {
				return "FastCGI"
			}
		}
		if app := observeNativeRTP(packet, flowState); app != "" {
			return app
		}
		if isLISPMessage(packet) {
			return "LISP"
		}
		if isZabbixMessage(packet) {
			return "Zabbix"
		}
		if isNativeMuninMessage(packet) {
			return "Munin"
		}
		if isFIXMessage(packet) {
			return "FIX"
		}
		if isDRDAMessage(packet) {
			return "DRDA"
		}
		if isDiameterMessage(packet) {
			return "Diameter"
		}
		if isDNSCryptMessage(packet, flowState) {
			return "DNSCrypt"
		}
		if isH323Message(packet) {
			return "H323"
		}
		if flowState != nil {
			if observeSOCKSMessage(packet, flowState) {
				return "SOCKS"
			}
			if observeZMQMessage(packet, flowState) {
				return "ZMQ"
			}
		}
		if matched, _ := isCANMessage(packet); matched {
			return "CAN"
		}
		if isKNXnetIPMessage(packet) {
			return "KNXnet/IP"
		}
		if isEtherNetIPMessage(packet) {
			return "EtherNet/IP"
		}
		if isSOMEIPMessage(packet) {
			return "SOME/IP"
		}
		if isNATSMessageForDetection(packet) {
			return "NATS"
		}
		if isAMQPMessage(packet.payload) {
			return "AMQP"
		}
		if r.observeCassandra(packet, flowState) {
			return "Cassandra"
		}
		if app := r.observeMemcached(packet, flowState); app != "" {
			return app
		}
		if isNFSMessage(packet) {
			return "NFS"
		}
		if isSyslogMessage(packet.payload) {
			return "Syslog"
		}
		if (flowState == nil || flowState.packets <= 6) && isMongoDBMessage(packet.payload) {
			return "MongoDB"
		}
		if isRTSPMessage(packet) || observeRTSPHandshake(packet, flowState) {
			return "RTSP"
		}
		if isModbusTCPMessage(packet) {
			if len(packet.payload) > 7 && packet.payload[7] == 0x5a {
				return "UMAS"
			}
			return "Modbus"
		}
		if app := nativeXMPPTCPApplication(packet.payload, flowState); app != "" {
			return app
		}
		if isDCERPCMessage(packet.protocol, packet.payload) {
			return "RPC"
		}
		if isBGPMessage(packet) {
			return "BGP"
		}
		if isDICOMMessage(packet) {
			return "DICOM"
		}
		if isOPCUAMessage(packet) {
			return "OPC UA"
		}
		if isOpenFlowMessage(packet) {
			return "OpenFlow"
		}
		if isKafkaMessage(packet) {
			return "Kafka"
		}
		if isSTOMPClientRequest(packet.payload) {
			if flowState != nil {
				flowState.stompClientDirection = uint8(nativeDPITCPDirection(packet))
				flowState.stompClientDirectionSet = true
			}
			return "STOMP"
		}
		if flowState != nil && isSTOMPServerResponse(packet.payload) {
			direction := nativeDPITCPDirection(packet)
			if flowState.tcpSYNSSeen[1-direction] {
				flowState.stompClientDirection = uint8(1 - direction)
				flowState.stompClientDirectionSet = true
				return "STOMP"
			}
		}
		if isDLEPTCPMessage(packet) {
			return "DLEP"
		}
		if app := s7CommApplication(packet); app != "" {
			return app
		}
		if isC1222Message(packet) {
			return "ANSI C12.22"
		}
		if isGearmanMessage(packet) {
			return "Gearman"
		}
		if isCephMessage(packet) {
			return "Ceph"
		}
		packetCounter := uint32(0)
		if flowState != nil {
			packetCounter = flowState.packets
		}
		if isRaftMessage(packet.payload, packetCounter) {
			return "Raft"
		}
		if isRoughtimeMessage(packet) {
			return "Roughtime"
		}
		if isRadminMessage(packet, flowState) {
			return "Radmin"
		}
		if isDNP3Message(packet) {
			return "DNP3"
		}
		if isIEC60870Message(packet) {
			return "IEC104"
		}
		if isIEC62056Message(packet) {
			return "IEC62056"
		}
		if isHARTIPMessage(packet) {
			return "HART-IP"
		}
		if isFINSMessage(packet) {
			return "FINS"
		}
	}
	// RSH, Telnet and IRC are generic TCP dissectors in nDPI 4.6, not port-only
	// recognizers. Inspect their flow state before candidate-port gates. The
	// Web-IRC branch is also allowed after HTTP has been identified: nDPI's IRC
	// dissector can replace the HTTP guess when a later POST body completes the
	// web-chat login signature.
	if packet.protocol == ipProtoTCP && flowState != nil && flowState.application != "IRC" {
		if flowState.application == "" {
			if app := ndpi46RSHPacket(packet, flowState); app != "" {
				return app
			}
			if app := ndpi46TelnetInitialPacket(packet, flowState); app != "" {
				return app
			}
			if app := ndpi46IRCSearch(packet, flowState); app != "" {
				return app
			}
		}
		if app := ndpi46IRCWebSearch(packet.payload, flowState); app != "" {
			return app
		}
	}
	// The nDPI Blizzard TCP dissector includes a deliberately broad Hearthstone
	// length-field predicate (payload[4:8] == payload length - 8). Run it only
	// after the more-specific generic TCP dissectors above: valid OpenFlow and
	// other framed protocols can satisfy the same arithmetic by coincidence.
	if packet.protocol == ipProtoTCP && flowState != nil && flowState.application == "" && r.protocolPolicy.Allows("WorldOfWarcraft") {
		if app := isBlizzardTCPMessage(packet, flowState); app != "" {
			return app
		}
	}
	key := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	stream := r.tcpStreams[key]
	sharedTLSStream := false
	streamPayload := []byte(nil)
	if stream != nil {
		streamPayload = stream.data
	}
	looksLike := func(prefix func([]byte) bool) bool {
		return prefix(packet.payload) || (len(streamPayload) != 0 && prefix(streamPayload))
	}
	// Keep service-port eligibility separate from signature eligibility. This
	// prevents generic candidate matching from allowing ambiguous payloads to
	// be relabelled (for example POP3 USER as FTP or HTTP POST as MQTT).
	sshPort := packet.srcPort == 22 || packet.dstPort == 22 || packet.srcPort == 830 || packet.dstPort == 830
	dnsPort := packet.srcPort == 53 || packet.dstPort == 53
	openVPNPort := isOpenVPNCandidatePort(packet.srcPort, packet.dstPort)
	mqttPort := packet.srcPort == 1883 || packet.dstPort == 1883
	rdpPort := packet.srcPort == 3389 || packet.dstPort == 3389
	sipPort := packet.srcPort == 5060 || packet.dstPort == 5060
	httpPort := nativeTCPPort(packet.srcPort, packet.dstPort, 80, 8000, 8008, 8080, 8081, 8088, 8888, 3000, 5000)
	ftpPort := nativeTCPPort(packet.srcPort, packet.dstPort, 21, 2121)
	smtpPort := nativeTCPPort(packet.srcPort, packet.dstPort, 25, 587, 2525)
	pop3Port := nativeTCPPort(packet.srcPort, packet.dstPort, 110)
	imapPort := nativeTCPPort(packet.srcPort, packet.dstPort, 143)
	smbPort := packet.srcPort == 445 || packet.dstPort == 445
	ldapPort := nativeTCPPort(packet.srcPort, packet.dstPort, 389)
	mysqlPort := nativeTCPPort(packet.srcPort, packet.dstPort, 3306)
	postgresPort := nativeTCPPort(packet.srcPort, packet.dstPort, 5432)
	redisPort := nativeTCPPort(packet.srcPort, packet.dstPort, 6379)
	kerberosPort := nativeTCPPort(packet.srcPort, packet.dstPort, 88)
	tlsPort := isNativeTLSCandidatePort(packet.srcPort) || isNativeTLSCandidatePort(packet.dstPort)
	sshCandidate := sshPort || r.allTCPUDP && looksLike(looksLikeSSHIdentificationPrefix)
	dnsCandidate := dnsPort || r.allTCPUDP && looksLike(looksLikeDNSTCPPrefix)
	openVPNCandidate := openVPNPort || r.allTCPUDP && looksLike(looksLikeOpenVPNTCPPrefix)
	mqttCandidate := mqttPort || r.allTCPUDP && looksLike(func(b []byte) bool { return parseMQTTPacket(b) })
	rdpCandidate := rdpPort || r.allTCPUDP && looksLike(looksLikeRDPPrefix)
	sipCandidate := sipPort || r.allTCPUDP && looksLike(func(b []byte) bool { return isSIPMessage(b) })
	httpCandidate := httpPort || r.allTCPUDP && (looksLike(looksLikeHTTPPrefix) || looksLike(isHTTP2PriorKnowledgePreface))
	ftpCandidate := ftpPort || r.allTCPUDP && looksLike(func(b []byte) bool { return looksLikeNativeTextProtocolCandidate(b, "FTP") })
	smtpCandidate := smtpPort || r.allTCPUDP && looksLike(func(b []byte) bool { return looksLikeNativeTextProtocolCandidate(b, "SMTP") })
	pop3Candidate := pop3Port || r.allTCPUDP && looksLike(func(b []byte) bool { return looksLikeNativeTextProtocolCandidate(b, "POP3") })
	imapCandidate := imapPort || r.allTCPUDP && looksLike(func(b []byte) bool { return looksLikeNativeTextProtocolCandidate(b, "IMAP") })
	smbCandidate := smbPort || r.allTCPUDP && looksLike(looksLikeSMBPrefix)
	ldapCandidate := ldapPort || r.allTCPUDP && looksLike(func(b []byte) bool { return isLDAPMessage(b) })
	mysqlCandidate := mysqlPort || r.allTCPUDP && looksLike(func(b []byte) bool { return isMySQLMessage(b) })
	postgresCandidate := postgresPort || r.allTCPUDP && looksLike(func(b []byte) bool { return isPostgreSQLMessage(b) })
	redisCandidate := redisPort || r.allTCPUDP && looksLike(func(b []byte) bool { return isRedisMessage(b) })
	kerberosCandidate := kerberosPort || r.allTCPUDP && looksLike(looksLikeKerberosPrefix)
	tlsCandidate := tlsPort || r.allTCPUDP && looksLike(looksLikeTLSRecordPrefix)

	if tlsCandidate && r.quicMetadata != nil {
		if shared, ok := r.quicMetadata.sharedNativeTLSStream(packet); ok {
			// SNI's higher-priority engine has already appended this packet and
			// attempted the shared TLS parser. Drop any stale Native-DPI stream
			// for the tuple and use the exact same reassembly buffer instead.
			stream, sharedTLSStream = shared, true
			delete(r.tcpStreams, key)
		}
	}
	flowUndetected := flowState == nil || flowState.application == ""
	xmppCandidate := flowUndetected && (looksLikeXMPPTCPPrefix(packet.payload) || stream != nil && looksLikeXMPPTCPPrefix(stream.data))
	dcerpcCandidate := flowUndetected && (looksLikeDCERPCPrefix(packet.payload) || stream != nil && (stream.dcerpcActive || looksLikeDCERPCPrefix(stream.data)))
	// When capture has already reassembled and decoded DNS/TCP, do not allocate
	// Native DPI's second directional stream table for an ordinary DNS flow.
	// Keep the legacy stream path for standalone callers and tuples that are
	// independently eligible for another TCP dissector.
	otherTCPCandidate := sshCandidate || openVPNCandidate || mqttCandidate || rdpCandidate || sipCandidate || httpCandidate ||
		ftpCandidate || smtpCandidate || pop3Candidate || imapCandidate || smbCandidate || ldapCandidate || mysqlCandidate ||
		postgresCandidate || redisCandidate || kerberosCandidate || tlsCandidate || xmppCandidate || dcerpcCandidate
	if dnsPort && packet.dnsTCPDecodeDone && !otherTCPCandidate {
		for _, message := range packet.dnsTCPMessages {
			// Preserve Native DPI's historical 4 KiB DNS/TCP frame ceiling and
			// first-complete-frame behavior. The DNS observer still receives every
			// decoded frame from this packet, as it did with the shared assembler.
			if message.length > nativeDPIMaxTCPBytes {
				continue
			}
			return "DNS"
		}
		return ""
	}
	if !sshCandidate && !dnsCandidate && !openVPNCandidate && !mqttCandidate && !rdpCandidate && !sipCandidate &&
		!httpCandidate && !ftpCandidate && !smtpCandidate && !pop3Candidate && !imapCandidate && !smbCandidate && !ldapCandidate &&
		!mysqlCandidate && !postgresCandidate && !redisCandidate && !kerberosCandidate && !tlsCandidate && !xmppCandidate && !dcerpcCandidate {
		return ""
	}
	if stream == nil {
		if len(r.tcpStreams) >= nativeDPIMaxTCPStreams {
			r.evictOldestTCPStream()
		}
		seq := uint64(packet.seq) + uint64(tcpSYNSequenceOffset(packet.tcpFlags))
		stream = &nativeDPITCPStream{next: seq + uint64(len(packet.payload)), data: append([]byte(nil), packet.payload...), last: now}
		r.tcpStreams[key] = stream
	} else if !sharedTLSStream {
		seq := uint64(packet.seq) + uint64(tcpSYNSequenceOffset(packet.tcpFlags))
		end := seq + uint64(len(packet.payload))
		switch {
		case seq == stream.next:
			stream.data = append(stream.data, packet.payload...)
			stream.next = end
			stream.last = now
		case seq < stream.next && end > stream.next:
			trim := int(stream.next - seq)
			stream.data = append(stream.data, packet.payload[trim:]...)
			stream.next = end
			stream.last = now
		case seq > stream.next:
			// A later segment can begin with a new protocol preamble after a
			// retransmission gap. Restart only on a plausible recognizer prefix.
			if (sshCandidate && looksLikeSSHIdentificationPrefix(packet.payload)) ||
				(dnsCandidate && looksLikeDNSTCPPrefix(packet.payload)) ||
				(openVPNCandidate && looksLikeOpenVPNTCPPrefix(packet.payload)) ||
				(mqttCandidate && looksLikeMQTTPrefix(packet.payload)) ||
				(rdpCandidate && looksLikeRDPPrefix(packet.payload)) ||
				(sipCandidate && looksLikeSIPPrefix(packet.payload)) ||
				(httpCandidate && looksLikeHTTPPrefix(packet.payload)) ||
				(ftpCandidate && looksLikeTextProtocolPrefix(packet.payload, "FTP")) ||
				(smtpCandidate && looksLikeTextProtocolPrefix(packet.payload, "SMTP")) ||
				(pop3Candidate && looksLikeTextProtocolPrefix(packet.payload, "POP3")) ||
				(imapCandidate && looksLikeTextProtocolPrefix(packet.payload, "IMAP")) ||
				(smbCandidate && looksLikeSMBPrefix(packet.payload)) ||
				(ldapCandidate && looksLikeLDAPPrefix(packet.payload)) ||
				(mysqlCandidate && looksLikeMySQLPrefix(packet.payload)) ||
				(postgresCandidate && looksLikePostgreSQLPrefix(packet.payload)) ||
				(redisCandidate && looksLikeRedisPrefix(packet.payload)) ||
				(kerberosCandidate && looksLikeKerberosPrefix(packet.payload)) ||
				(tlsCandidate && looksLikeTLSRecordPrefix(packet.payload)) ||
				(xmppCandidate && looksLikeXMPPTCPPrefix(packet.payload)) ||
				(dcerpcCandidate && looksLikeDCERPCPrefix(packet.payload)) {
				stream.data = append(stream.data[:0], packet.payload...)
				stream.next = end
				stream.last = now
				stream.dcerpcFragments = nil
				stream.dcerpcActive = false
			} else {
				return ""
			}
		default:
			return ""
		}
	}
	maxStreamBytes := nativeDPIMaxTCPBytes
	if dcerpcCandidate {
		// One TCP segment may contain several complete RPC PDUs. Give the
		// message splitter a bounded multi-PDU window before consuming them.
		maxStreamBytes = nativeDPIMaxTCPBytes * nativeDCERPCMaxActiveCalls
	}
	if kerberosPort {
		// nDPI accepts a Kerberos body length below 12000 bytes, plus its
		// four-byte TCP record prefix. Keep that larger ceiling scoped to
		// Kerberos rather than changing the budget for every TCP dissector.
		maxStreamBytes = 12003
	}
	if len(stream.data) > maxStreamBytes {
		delete(r.tcpStreams, key)
		return ""
	}
	if xmppCandidate {
		if app := nativeXMPPTCPApplication(stream.data, flowState); app != "" {
			delete(r.tcpStreams, key)
			return app
		}
	}
	if dcerpcCandidate && (len(stream.data) >= 10 || stream.dcerpcActive) {
		matched, malformed := stream.consumeDCERPCMessages()
		if matched {
			delete(r.tcpStreams, key)
			return "RPC"
		}
		if malformed {
			delete(r.tcpStreams, key)
			return ""
		}
	}
	if kerberosCandidate && isKerberosMessage(packet, stream.data) {
		delete(r.tcpStreams, key)
		return "Kerberos"
	}
	if dnsCandidate {
		if dnsPort && packet.dnsTCPDecodeDone {
			for _, message := range packet.dnsTCPMessages {
				if message.length > nativeDPIMaxTCPBytes {
					continue
				}
				delete(r.tcpStreams, key)
				return "DNS"
			}
		} else if _, ok := parseDNSTCPFrame(stream.data); ok {
			delete(r.tcpStreams, key)
			return "DNS"
		}
	}
	if sshCandidate && parseSSHIdentification(stream.data) {
		return "SSH"
	}
	if openVPNCandidate && parseOpenVPNTCPMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "OpenVPN"
	}
	if mqttCandidate && parseMQTTPacket(stream.data) {
		delete(r.tcpStreams, key)
		return "MQTT"
	}
	if rdpCandidate && parseRDPPacket(stream.data) {
		delete(r.tcpStreams, key)
		return "RDP"
	}
	if sipCandidate && isSIPMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "SIP"
	}
	if httpCandidate && isHTTPMessage(stream.data) {
		if flowState != nil {
			if method, target, ok := ippRequestMethodAndTarget(stream.data); ok &&
				isIPPHTTPRequest(method, target) && r.protocolPolicy.Allows("HTTP") && r.protocolPolicy.Allows("IPP") {
				delete(r.tcpStreams, key)
				return "IPP"
			}
		}
		if isNDPI414WebSocketHTTPUpgrade(stream.data) && r.protocolPolicy.Allows("HTTP") {
			delete(r.tcpStreams, key)
			return "WebSocket"
		}
		delete(r.tcpStreams, key)
		return "HTTP"
	}

	if ftpCandidate && isFTPControlMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "FTP"
	}
	if smtpCandidate && isSMTPMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "SMTP"
	}
	if pop3Candidate && isPOP3Message(stream.data) {
		delete(r.tcpStreams, key)
		return "POP3"
	}
	if imapCandidate && isIMAPMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "IMAP"
	}
	if smbPort {
		// A TCP stream can contain several NetBIOS Session Messages. Consume
		// SMB1 NEGOTIATE frames without classifying them, as nDPI does, then
		// continue with any following complete frame in the same stream.
		for len(stream.data) >= 4 && stream.data[0] == 0x00 {
			frameLength := int(stream.data[1]&0x01)<<16 | int(stream.data[2])<<8 | int(stream.data[3])
			if frameLength < 32 || frameLength > nativeDPIMaxTCPBytes-4 {
				break
			}
			frameEnd := 4 + frameLength
			if len(stream.data) < frameEnd {
				break
			}
			frame := stream.data[:frameEnd]
			app := ndpiSMBApplication(frame, packet.srcPort, packet.dstPort)
			if app == "" {
				if isSMB1NegotiateSessionFrame(frame) {
					// nDPI intentionally skips SMB1 NEGOTIATE without setting a
					// protocol. Consume only this validated frame and continue.
					stream.data = append(stream.data[:0], stream.data[frameEnd:]...)
					continue
				}
				break
			}
			stream.data = append(stream.data[:0], stream.data[frameEnd:]...)
			if len(stream.data) == 0 {
				delete(r.tcpStreams, key)
			}
			return app
		}
		if len(stream.data) == 0 {
			stream.data = stream.data[:0]
		}
	}
	if ldapCandidate && isLDAPMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "LDAP"
	}
	if mysqlCandidate && isMySQLMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "MySQL"
	}
	if postgresCandidate && isPostgreSQLMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "PostgreSQL"
	}
	if redisCandidate && isRedisMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "Redis"
	}
	// Server replies flow from TCP/6379. Validate one complete RESP2/RESP3
	// value (including aggregate and attribute framing) before labelling the
	// reverse tuple; client-to-server traffic still needs a known command.
	if redisPort && packet.srcPort == 6379 && isRedisServerMessage(stream.data) {
		delete(r.tcpStreams, key)
		return "Redis"
	}
	// nDPI's extra-packet callback continues after ClientHello so
	// the server-selected ALPN can refine the TLS application. Associate the
	// response only with the exact bidirectional tuple that supplied a valid
	// ClientHello; an unrelated TLS-looking packet cannot claim the flow.
	flowKey := nativeDPIDetectionFlowKey(packet)
	if extra, ok := r.tlsExtraFlows[flowKey]; ok &&
		packet.src == extra.serverAddr && packet.dst == extra.clientAddr &&
		packet.srcPort == extra.serverPort && packet.dstPort == extra.clientPort {
		var hello tlsServerHelloFingerprints
		parsed := false
		if sharedTLSStream {
			if stream.nativeTLSServerHello != nil {
				hello, parsed = *stream.nativeTLSServerHello, true
			}
		} else {
			hello, parsed = parseTLSServerHelloStream(stream.data)
		}
		if parsed {
			// A HelloRetryRequest is not the final key exchange. Keep the
			// ClientHello extra-packet window open so a subsequent ServerHello
			// can supply the actually negotiated group.
			if !hello.HelloRetryRequest {
				extra.serverHelloSeen = true
				extra.selectedALPN = hello.SelectedALPN
				r.tlsExtraFlows[flowKey] = extra
			}
			if sharedTLSStream && r.quicMetadata != nil {
				r.quicMetadata.releaseSharedNativeTLSStream(packet)
			} else {
				delete(r.tcpStreams, key)
			}
		}
		return ""
	}

	// The Netify nDPI adapter initially identifies the TLS master detector and
	// uses its service-port table as the fallback application. Advertised
	// ClientHello ALPNs are metadata only; protocol refinement waits for the
	// server-selected ALPN in ServerHello (when visible).
	if tlsCandidate {
		var hello tlsClientHelloFingerprint
		parsed := false
		if sharedTLSStream {
			if stream.nativeTLSClientHello != nil {
				hello, parsed = *stream.nativeTLSClientHello, true
			}
		} else {
			hello, parsed = parseTLSClientHelloStream(stream.data)
		}
		if parsed {
			if sharedTLSStream && r.quicMetadata != nil {
				r.quicMetadata.releaseSharedNativeTLSStream(packet)
			} else {
				delete(r.tcpStreams, key)
			}
			if r.tlsExtraFlows == nil {
				r.tlsExtraFlows = make(map[nativeDPIFlowKey]nativeDPITLSExtraFlowState)
			}
			r.tlsExtraFlows[flowKey] = nativeDPITLSExtraFlowState{
				clientAddr: packet.src, serverAddr: packet.dst,
				clientPort: packet.srcPort, serverPort: packet.dstPort,
				serverName: hello.Host,
				expires:    now.Add(nativeDPIExtraPacketTTL),
			}
			// Current nDPI also refines validated ClientHello traffic from
			// known SNI domains and selected advertised ALPN values.
			if app := nativeTLSApplicationForHost(hello.Host); app != "" {
				return app
			}
			if app := nativeTLSApplicationFromOfferedALPN(hello.ALPN); app != "" {
				return app
			}
			return netifyTLSApplication(packet.dstPort, "")
		}
	}
	return ""
}

func (r *nativeDPIReader) record(key, app string, now time.Time) {
	if r.entries == nil {
		r.entries = make(map[string]nativeDPIEntry)
	}
	expiry := now.Add(nativeDPIEntryTTL).Unix()
	old, exists := r.entries[key]
	if !exists && len(r.entries) >= nativeDPIMaxEntries {
		var victim string
		var oldest int64
		for candidate, entry := range r.entries {
			if victim == "" || entry.ExpiryUnix < oldest {
				victim, oldest = candidate, entry.ExpiryUnix
			}
		}
		if victim != "" {
			delete(r.entries, victim)
		}
	}
	protocol, knownProtocol := netifyProtocolForApp(app)
	var protocolID, masterID uint16
	if knownProtocol {
		protocolID, masterID = uint16(protocol.ID), uint16(protocol.MasterID)
	}
	if !exists || old.App != app || old.ProtocolID != protocolID || old.MasterID != masterID ||
		old.DetectionGuessed || old.ExpiryUnix < expiry-10 {
		r.dirty = true
	}
	entry := nativeDPIEntry{App: app, ProtocolID: protocolID, MasterID: masterID, ExpiryUnix: expiry}
	if exists {
		entry.SSHClientHASSH = old.SSHClientHASSH
		entry.SSHServerHASSH = old.SSHServerHASSH
		entry.SSHClientAlgorithms = old.SSHClientAlgorithms
		entry.SSHServerAlgorithms = old.SSHServerAlgorithms
		entry.SSHHostKeyType = old.SSHHostKeyType
		entry.SSHHostKeySHA256 = old.SSHHostKeySHA256
		entry.SSHSignatureAlgorithm = old.SSHSignatureAlgorithm
	}
	r.entries[key] = entry
}

func (r *nativeDPIReader) rememberPeer(peers map[string]time.Time, key string, now time.Time) {
	if key == "" {
		return
	}
	if len(peers) >= nativeDPIMaxEntries {
		var victim string
		var oldest time.Time
		for candidate, at := range peers {
			if oldest.IsZero() || at.Before(oldest) {
				victim, oldest = candidate, at
			}
		}
		if victim != "" {
			delete(peers, victim)
		}
	}
	peers[key] = now.Add(nativeDPIStateTTL)
}

// observeTFTP tracks the original client TID, server address, and the
// server-selected transfer ID. The first valid server response binds the
// server TID; later packets must use that exact port in either direction.
func (r *nativeDPIReader) observeTFTP(packet networkPacket, now time.Time) bool {
	if r.tftpSessions == nil {
		r.tftpSessions = make(map[string]nativeTFTPSession)
	}
	opcode := binary.BigEndian.Uint16(packet.payload[:2])
	if packet.dstPort == 69 && (opcode == 1 || opcode == 2) {
		key := tftpClientSessionKey(packet.src, packet.srcPort, packet.dst)
		if key == "" || packet.srcPort == 0 {
			return false
		}
		// A new RRQ/WRQ using this client TID starts a new transfer. A
		// retransmission can safely rebind the same server TID on its reply.
		r.rememberTFTPSession(key, nativeTFTPSession{expires: now.Add(nativeDPITFTPStateTTL)})
		return true
	}

	// Client-to-server transfer packets retain the original client TID and
	// must target the server TID learned from the first server response.
	clientKey := tftpClientSessionKey(packet.src, packet.srcPort, packet.dst)
	if session, ok := r.tftpSessions[clientKey]; ok && session.expires.After(now) {
		if session.serverPort == 0 || packet.dstPort != session.serverPort || !isTFTPClientTransferOpcode(opcode) {
			return false
		}
		session.expires = now.Add(nativeDPITFTPStateTTL)
		r.rememberTFTPSession(clientKey, session)
		return true
	}

	// Server-to-client packets target the original client TID. The first
	// valid response selects the server TID; subsequent packets must match it.
	serverKey := tftpClientSessionKey(packet.dst, packet.dstPort, packet.src)
	if session, ok := r.tftpSessions[serverKey]; ok && session.expires.After(now) {
		if session.serverPort == 0 {
			if packet.srcPort == 69 || !isTFTPServerTransferOpcode(opcode) {
				return false
			}
			session.serverPort = packet.srcPort
		} else if packet.srcPort != session.serverPort || !isTFTPServerTransferOpcode(opcode) {
			return false
		}
		session.expires = now.Add(nativeDPITFTPStateTTL)
		r.rememberTFTPSession(serverKey, session)
		return true
	}
	return false
}

func isTFTPServerTransferOpcode(opcode uint16) bool {
	return opcode == 3 || opcode == 4 || opcode == 5 || opcode == 6
}

func isTFTPClientTransferOpcode(opcode uint16) bool {
	return opcode == 3 || opcode == 4 || opcode == 5
}

func (r *nativeDPIReader) rememberTFTPSession(key string, session nativeTFTPSession) {
	if key == "" {
		return
	}
	if r.tftpSessions == nil {
		r.tftpSessions = make(map[string]nativeTFTPSession)
	}
	previous, exists := r.tftpSessions[key]
	portsChanged := !exists || previous.serverPort != session.serverPort
	if !exists && len(r.tftpSessions) >= nativeDPIMaxTFTPSessions {
		var victim string
		var oldest time.Time
		for candidate, candidateSession := range r.tftpSessions {
			if oldest.IsZero() || candidateSession.expires.Before(oldest) {
				victim, oldest = candidate, candidateSession.expires
			}
		}
		if victim != "" {
			delete(r.tftpSessions, victim)
			portsChanged = true
		}
	}
	r.tftpSessions[key] = session
	if portsChanged {
		r.dynamicUDPPortsDirty = true
	}
}

// takeDynamicUDPPortsChanged reports and clears changes to the set of
// transfer-ID ports admitted by the capture BPF. Refreshing a session's TTL
// with the same client/server ports does not change filter membership.
func (r *nativeDPIReader) takeDynamicUDPPortsChanged() bool {
	if r == nil || !r.dynamicUDPPortsDirty {
		return false
	}
	r.dynamicUDPPortsDirty = false
	return true
}

// dynamicUDPPorts returns the short-lived TFTP client/server transfer IDs that
// must be admitted by the AF_PACKET filter after an RRQ/WRQ is observed. Port
// membership is only a capture hint; observeTFTP validates the exact endpoints
// and client/server transfer-ID pair before publishing a protocol label.
func (r *nativeDPIReader) dynamicUDPPorts(now time.Time) []uint16 {
	if r == nil {
		return nil
	}
	ports := make(map[uint16]struct{}, len(r.tftpSessions)*2)
	for key, session := range r.tftpSessions {
		if !session.expires.After(now) {
			delete(r.tftpSessions, key)
			continue
		}
		parts := strings.Split(key, "|")
		if len(parts) != 3 {
			continue
		}
		clientPort, err := strconv.ParseUint(parts[1], 10, 16)
		if err != nil || clientPort == 0 {
			continue
		}
		ports[uint16(clientPort)] = struct{}{}
		if session.serverPort != 0 {
			ports[session.serverPort] = struct{}{}
		}
	}
	result := make([]uint16, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	if len(result) > nativeDPIMaxDynamicUDPPorts {
		result = result[:nativeDPIMaxDynamicUDPPorts]
	}
	return result
}

func tftpClientSessionKey(client netip.Addr, clientPort uint16, server netip.Addr) string {
	if !client.IsValid() || !server.IsValid() || clientPort == 0 {
		return ""
	}
	return client.String() + "|" + strconv.Itoa(int(clientPort)) + "|" + server.String()
}

func (r *nativeDPIReader) evictOldestTCPStream() {
	var victim sniKey
	var oldest time.Time
	for key, stream := range r.tcpStreams {
		if stream != nil && (oldest.IsZero() || stream.last.Before(oldest)) {
			victim, oldest = key, stream.last
		}
	}
	if !oldest.IsZero() {
		delete(r.tcpStreams, victim)
	}
}

func (r *nativeDPIReader) clean(now time.Time) {
	if r == nil {
		return
	}
	for key, entry := range r.entries {
		if entry.ExpiryUnix <= now.Unix() {
			delete(r.entries, key)
			r.dirty = true
		}
	}
	for key, expiry := range r.wireGuardPeers {
		if !expiry.After(now) {
			delete(r.wireGuardPeers, key)
		}
	}
	for key, expiry := range r.openVPNPeers {
		if !expiry.After(now) {
			delete(r.openVPNPeers, key)
		}
	}
	for key, session := range r.tftpSessions {
		if !session.expires.After(now) {
			delete(r.tftpSessions, key)
		}
	}
	for key, stream := range r.tcpStreams {
		if stream == nil || now.Sub(stream.last) > nativeDPITCPStreamTTL {
			delete(r.tcpStreams, key)
		}
	}
	for key, message := range r.sctpMessages {
		if message == nil || now.Sub(message.last) > nativeDPISCTPMessageTTL {
			delete(r.sctpMessages, key)
		}
	}
	for key, message := range r.sctpIDataMessages {
		if message == nil || now.Sub(message.last) > nativeDPISCTPMessageTTL {
			delete(r.sctpIDataMessages, key)
		}
	}
	for association, pending := range r.sctpReconfigRequests {
		for sequence, request := range pending {
			if request == nil || now.Sub(request.last) > nativeDPISCTPReconfigTTL {
				delete(pending, sequence)
			}
		}
		if len(pending) == 0 {
			delete(r.sctpReconfigRequests, association)
		}
	}
	for key, association := range r.sctpAssociations {
		if association == nil || now.Sub(association.last) > nativeDPISCTPAssociationTTL {
			delete(r.sctpAssociations, key)
		}
	}
	for key, state := range r.flowStates {
		if state == nil || now.Sub(state.lastSeen) > nativeDPIStateTTL {
			delete(r.flowStates, key)
			delete(r.tlsExtraFlows, key)
			continue
		}
		if state.extraPacketsPending && !state.extraPacketDeadline.After(now) {
			state.extraPacketsPending = false
			state.detectionComplete = true
			if extra, ok := r.tlsExtraFlows[key]; ok {
				r.recordTLSFlowBothDirections(extra, state.application, now)
				delete(r.tlsExtraFlows, key)
			}
		}
	}
	for key, state := range r.gtpFlows {
		if state == nil || now.Sub(state.lastSeen) > nativeDPIStateTTL {
			delete(r.gtpFlows, key)
			r.gtpDirty = true
		}
	}
	for key, extra := range r.tlsExtraFlows {
		if !extra.expires.After(now) {
			delete(r.tlsExtraFlows, key)
		}
	}
}

func nativeDPIGuessFlagsSuffix(entry nativeDPIEntry) string {
	if entry.DetectionGuessed {
		return "\t" + nativeDPIMapFlagsMarker + "\t1"
	}
	return ""
}

func (r *nativeDPIReader) markNativeFlowGuessed(packet networkPacket) {
	if r == nil {
		return
	}
	for _, key := range nativeDPIFlowTupleKeys(packet) {
		entry, ok := r.entries[key]
		if !ok || entry.DetectionGuessed {
			continue
		}
		entry.DetectionGuessed = true
		r.entries[key] = entry
		r.dirty = true
	}
}

func (r *nativeDPIReader) flush(now time.Time, force bool) error {
	if r == nil || r.outDir == "" {
		return nil
	}
	if !captureGenerationCurrent(r.outDir, r.captureGeneration) {
		return nil
	}
	r.clean(now)
	if !r.dirty && !r.gtpDirty && !force {
		return nil
	}
	if r.path == "" {
		return r.writeGTPMap(now, force)
	}
	keys := make([]string, 0, len(r.entries))
	for key := range r.entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var data strings.Builder
	for _, key := range keys {
		entry := r.entries[key]
		if entry.App == "" || entry.ExpiryUnix <= now.Unix() {
			continue
		}
		if entry.App == "SSH" && (entry.SSHClientHASSH != "" || entry.SSHServerHASSH != "" || entry.SSHHostKeySHA256 != "") {
			if entry.SSHHostKeySHA256 != "" {
				fmt.Fprintf(&data, "%s\t%s\t%d\t%d\t%d\tS\t%s\t%s\t%s\t%s\t%s\t%s\t%s%s\n",
					key, cleanAppLabel(entry.App), entry.ProtocolID, entry.MasterID, entry.ExpiryUnix,
					entry.SSHClientHASSH, entry.SSHServerHASSH,
					encodeSSHMapField(entry.SSHClientAlgorithms), encodeSSHMapField(entry.SSHServerAlgorithms),
					encodeSSHMapField(entry.SSHHostKeyType), encodeSSHMapField(entry.SSHHostKeySHA256), encodeSSHMapField(entry.SSHSignatureAlgorithm), nativeDPIGuessFlagsSuffix(entry))
			} else {
				fmt.Fprintf(&data, "%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\t%s%s\n",
					key, cleanAppLabel(entry.App), entry.ProtocolID, entry.MasterID, entry.ExpiryUnix,
					entry.SSHClientHASSH, entry.SSHServerHASSH,
					encodeSSHMapField(entry.SSHClientAlgorithms), encodeSSHMapField(entry.SSHServerAlgorithms), nativeDPIGuessFlagsSuffix(entry))
			}
		} else {
			fmt.Fprintf(&data, "%s\t%s\t%d\t%d\t%d%s\n", key, cleanAppLabel(entry.App), entry.ProtocolID, entry.MasterID, entry.ExpiryUnix, nativeDPIGuessFlagsSuffix(entry))
		}
	}
	if err := atomicWrite(r.path, []byte(data.String()), 0600); err != nil {
		r.dirty = true
		return err
	}
	r.sequence++
	version := fmt.Sprintf("%s.%d\n", r.captureGeneration, r.sequence)
	if err := atomicWrite(r.path+".ver", []byte(version), 0600); err != nil {
		r.dirty = true
		return err
	}
	r.dirty = false
	r.lastFlush = now
	return r.writeGTPMap(now, force)
}

func nativeDPIPeerKey(packet networkPacket) string {
	left := net.JoinHostPort(packet.src.String(), strconv.Itoa(int(packet.srcPort)))
	right := net.JoinHostPort(packet.dst.String(), strconv.Itoa(int(packet.dstPort)))
	if right < left {
		left, right = right, left
	}
	return left + "|" + right
}

// WireGuard's outer message header is a little-endian uint32 type followed by
// three reserved zero bytes. The message sizes and transport-data padding are
// checked before the tuple can acquire a WireGuard label.
func isWireGuardMessage(payload []byte) bool {
	if len(payload) < 4 || payload[1] != 0 || payload[2] != 0 || payload[3] != 0 {
		return false
	}
	switch payload[0] {
	case 1:
		return len(payload) == 148
	case 2:
		return len(payload) == 92
	case 3:
		return len(payload) == 64
	case 4:
		return len(payload) >= 32 && (len(payload)-16)%16 == 0
	default:
		return false
	}
}

func isOpenVPNCandidatePort(src, dst uint16) bool {
	return src == 1194 || dst == 1194 || src == 1195 || dst == 1195
}

func isOpenVPNHandshakeOpcode(opcode byte) bool {
	switch opcode {
	case 1, 2, 7, 8, 10, 12:
		return true
	default:
		return false
	}
}

func isOpenVPNControlOpcode(opcode byte) bool {
	switch opcode {
	case 1, 2, 3, 4, 5, 7, 8, 10, 11, 12, 13, 14:
		return true
	default:
		return false
	}
}

func isOpenVPNUDPMessage(payload []byte) bool {
	if len(payload) < 2 {
		return false
	}
	opcode := payload[0] >> 3
	if opcode == 0 || opcode > 14 {
		return false
	}
	if isOpenVPNControlOpcode(opcode) {
		// Control/ACK messages carry an 8-byte session ID after the opcode.
		return len(payload) >= 14
	}
	switch opcode {
	case 6: // P_DATA_V1: opcode/key-id + encrypted data-channel payload.
		return len(payload) >= 8
	case 9: // P_DATA_V2: opcode/key-id + 24-bit peer-id + encrypted payload.
		return len(payload) >= 12
	default:
		return false
	}
}

func looksLikeOpenVPNTCPPrefix(payload []byte) bool {
	if len(payload) < 3 {
		return false
	}
	length := int(binary.BigEndian.Uint16(payload[:2]))
	if length < 8 {
		return false
	}
	opcode := payload[2] >> 3
	return isOpenVPNControlOpcode(opcode) || opcode == 6 || opcode == 9
}

func parseOpenVPNTCPMessage(stream []byte) bool {
	if len(stream) < 3 {
		return false
	}
	length := int(binary.BigEndian.Uint16(stream[:2]))
	if length < 8 || length+2 > len(stream) {
		return false
	}
	payload := stream[2 : length+2]
	opcode := payload[0] >> 3
	if isOpenVPNHandshakeOpcode(opcode) {
		return len(payload) >= 14
	}
	if isOpenVPNControlOpcode(opcode) {
		return len(payload) >= 14
	}
	return isOpenVPNUDPMessage(payload)
}

// Multicast DNS and LLMNR share the DNS wire format but have dedicated
// link-local ports. Reuse the strict DNS decoder so malformed compression,
// impossible section counts, and truncated records are not labelled.
func isMulticastDNSMessage(payload []byte) bool {
	_, err := decodeDNSMessage(payload)
	return err == nil
}

func isLLMNRMessage(payload []byte) bool {
	_, err := decodeDNSMessage(payload)
	return err == nil
}

// SSDP uses an HTTP-like, CRLF-delimited message envelope on UDP/1900.
// Require a recognized start line, a bounded header block, and key headers.
func isSSDPMessage(payload []byte) bool {
	if len(payload) < 20 || len(payload) > 8192 || !bytes.Contains(payload, []byte("\r\n\r\n")) {
		return false
	}
	text := string(payload)
	if strings.ContainsAny(text, "\x00") {
		return false
	}
	lines := strings.Split(text, "\r\n")
	if len(lines) < 3 {
		return false
	}
	start := lines[0]
	if start != "M-SEARCH * HTTP/1.1" && start != "NOTIFY * HTTP/1.1" && start != "HTTP/1.1 200 OK" {
		return false
	}
	hasHost, hasST, hasNT, hasDiscover, hasNTS := false, false, false, false, false
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if len(line) > 1024 || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			return false
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(value) == "" {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "host":
			hasHost = strings.Contains(strings.ToLower(value), ":1900")
		case "st":
			hasST = true
		case "nt":
			hasNT = true
		case "man":
			hasDiscover = strings.Contains(strings.ToLower(value), "ssdp:discover")
		case "nts":
			nts := strings.ToLower(strings.TrimSpace(value))
			hasNTS = nts == "ssdp:alive" || nts == "ssdp:byebye" || nts == "ssdp:update"
		}
	}
	switch start {
	case "M-SEARCH * HTTP/1.1":
		return hasHost && hasST && hasDiscover
	case "NOTIFY * HTTP/1.1":
		return hasHost && hasNT && hasNTS
	case "HTTP/1.1 200 OK":
		return hasHost && hasST
	default:
		return false
	}
}

func looksLikeSIPPrefix(payload []byte) bool {
	return bytes.HasPrefix(payload, []byte("SIP/2.0 ")) ||
		bytes.HasPrefix(payload, []byte("INVITE ")) ||
		bytes.HasPrefix(payload, []byte("ACK ")) ||
		bytes.HasPrefix(payload, []byte("BYE ")) ||
		bytes.HasPrefix(payload, []byte("CANCEL ")) ||
		bytes.HasPrefix(payload, []byte("OPTIONS ")) ||
		bytes.HasPrefix(payload, []byte("REGISTER ")) ||
		bytes.HasPrefix(payload, []byte("PRACK ")) ||
		bytes.HasPrefix(payload, []byte("SUBSCRIBE ")) ||
		bytes.HasPrefix(payload, []byte("NOTIFY ")) ||
		bytes.HasPrefix(payload, []byte("PUBLISH ")) ||
		bytes.HasPrefix(payload, []byte("INFO ")) ||
		bytes.HasPrefix(payload, []byte("REFER ")) ||
		bytes.HasPrefix(payload, []byte("MESSAGE ")) ||
		bytes.HasPrefix(payload, []byte("UPDATE "))
}

func isSIPToken(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("-.!%*_+`'~", r)) {
			return false
		}
	}
	return true
}

// isSIPMessage validates the RFC 3261 request/response line, mandatory
// transaction headers and the optional Content-Length against the captured
// datagram/stream. It deliberately does not inspect SIP-TLS on port 5061.
func isSIPMessage(message []byte) bool {
	if len(message) < 16 || len(message) > 8192 {
		return false
	}
	headerEnd := bytes.Index(message, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return false
	}
	header := string(message[:headerEnd])
	if strings.ContainsAny(header, "\x00") {
		return false
	}
	lines := strings.Split(header, "\r\n")
	if len(lines) < 2 {
		return false
	}
	request := false
	start := strings.Fields(lines[0])
	if len(start) == 3 && start[2] == "SIP/2.0" && looksLikeSIPPrefix([]byte(lines[0])) {
		request = true
		if !(strings.HasPrefix(start[1], "sip:") || strings.HasPrefix(start[1], "sips:")) {
			return false
		}
	} else if len(start) == 3 && start[0] == "SIP/2.0" {
		status, err := strconv.Atoi(start[1])
		if err != nil || status < 100 || status > 699 {
			return false
		}
	} else {
		return false
	}
	headerNames := make(map[string]string, 12)
	for _, line := range lines[1:] {
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || len(line) > 1024 {
			return false
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(value) == "" {
			return false
		}
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "v":
			name = "via"
		case "f":
			name = "from"
		case "t":
			name = "to"
		case "i":
			name = "call-id"
		case "l":
			name = "content-length"
		}
		if _, exists := headerNames[name]; !exists {
			headerNames[name] = strings.TrimSpace(value)
		}
	}
	for _, name := range []string{"via", "from", "to", "call-id", "cseq"} {
		if headerNames[name] == "" {
			return false
		}
	}
	cseq := strings.Fields(headerNames["cseq"])
	if len(cseq) != 2 {
		return false
	}
	cseqNumber, err := strconv.ParseUint(cseq[0], 10, 32)
	if err != nil || cseqNumber == 0 || !isSIPToken(cseq[1]) {
		return false
	}
	if request && (headerNames["max-forwards"] == "" || !strings.EqualFold(cseq[1], start[0])) {
		return false
	}
	body := message[headerEnd+4:]
	if rawLength := headerNames["content-length"]; rawLength != "" {
		length, err := strconv.Atoi(rawLength)
		if err != nil || length < 0 || length != len(body) {
			return false
		}
	} else if len(body) != 0 {
		return false
	}
	return true
}

// BER TLV parser used by SNMP. It rejects indefinite lengths, overlong length
// forms, and truncated values before inspecting version and PDU envelope.
func readBERElement(data []byte, offset int) (tag byte, value []byte, next int, ok bool) {
	if offset < 0 || offset > len(data)-2 {
		return 0, nil, offset, false
	}
	tag = data[offset]
	first := data[offset+1]
	length := 0
	header := 2
	if first&0x80 == 0 {
		length = int(first)
	} else {
		count := int(first & 0x7f)
		if count == 0 || count > 4 || offset+2+count > len(data) || data[offset+2] == 0 {
			return 0, nil, offset, false
		}
		header += count
		for _, b := range data[offset+2 : offset+2+count] {
			if length > (int(^uint(0)>>1)-int(b))/256 {
				return 0, nil, offset, false
			}
			length = length*256 + int(b)
		}
		if length < 128 {
			return 0, nil, offset, false
		}
	}
	start := offset + header
	if start < 0 || start > len(data) || length < 0 || length > len(data)-start {
		return 0, nil, offset, false
	}
	return tag, data[start : start+length], start + length, true
}

func isSNMPMessage(message []byte) bool {
	tag, outer, next, ok := readBERElement(message, 0)
	if !ok || tag != 0x30 || next != len(message) {
		return false
	}
	versionTag, versionBytes, offset, ok := readBERElement(outer, 0)
	if !ok || versionTag != 0x02 || len(versionBytes) != 1 {
		return false
	}
	version := versionBytes[0]
	if version != 0 && version != 1 && version != 3 {
		return false
	}
	if version == 3 {
		headerTag, header, afterHeader, ok := readBERElement(outer, offset)
		if !ok || headerTag != 0x30 || len(header) < 3 {
			return false
		}
		securityTag, security, afterSecurity, ok := readBERElement(outer, afterHeader)
		if !ok || securityTag != 0x04 || len(security) == 0 {
			return false
		}
		pduTag, pdu, afterPDU, ok := readBERElement(outer, afterSecurity)
		return ok && afterPDU == len(outer) && (pduTag == 0x30 || pduTag == 0x04) && len(pdu) > 0
	}
	communityTag, community, afterCommunity, ok := readBERElement(outer, offset)
	if !ok || communityTag != 0x04 || len(community) > 255 {
		return false
	}
	pduTag, pdu, afterPDU, ok := readBERElement(outer, afterCommunity)
	return ok && afterPDU == len(outer) && pduTag >= 0xa0 && pduTag <= 0xa8 && len(pdu) >= 2
}

// TFTP RRQ/WRQ requests start on UDP/69; DATA/ACK/ERROR and RFC 2347 OACK
// messages use the server-selected transfer ID tracked for a bounded interval.
func isTFTPMessage(message []byte) bool {
	if len(message) < 4 || len(message) > 8192 {
		return false
	}
	opcode := binary.BigEndian.Uint16(message[:2])
	switch opcode {
	case 1, 2:
		first := bytes.IndexByte(message[2:], 0)
		if first <= 0 || first > 255 || 2+first+1 >= len(message) {
			return false
		}
		modeStart := 2 + first + 1
		modeEnd := bytes.IndexByte(message[modeStart:], 0)
		if modeEnd <= 0 {
			return false
		}
		mode := strings.ToLower(string(message[modeStart : modeStart+modeEnd]))
		if mode != "netascii" && mode != "octet" && mode != "mail" {
			return false
		}
		optionOffset := modeStart + modeEnd + 1
		return parseTFTPOptions(message[optionOffset:])
	case 3:
		return len(message) >= 4
	case 4:
		return len(message) == 4
	case 5:
		return len(message) >= 5 && binary.BigEndian.Uint16(message[2:4]) <= 8 && message[len(message)-1] == 0 && bytes.IndexByte(message[4:len(message)-1], 0) < 0
	case 6: // RFC 2347 option acknowledgement (OACK).
		return len(message) >= 6 && parseTFTPOptions(message[2:])
	default:
		return false
	}
}

func parseTFTPOptions(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	pairs := 0
	for offset := 0; offset < len(data); {
		nameEnd := bytes.IndexByte(data[offset:], 0)
		if nameEnd <= 0 {
			return false
		}
		valueStart := offset + nameEnd + 1
		if valueStart >= len(data) {
			return false
		}
		valueEnd := bytes.IndexByte(data[valueStart:], 0)
		if valueEnd <= 0 {
			return false
		}
		for _, part := range [][]byte{data[offset : offset+nameEnd], data[valueStart : valueStart+valueEnd]} {
			for _, b := range part {
				if b < 0x21 || b > 0x7e {
					return false
				}
			}
		}
		offset = valueStart + valueEnd + 1
		pairs++
	}
	return pairs > 0
}

// DHCPv4 is accepted only on the BOOTP client/server ports and only when the
// fixed BOOTP header, DHCP magic cookie, and a well-formed DHCP Message Type
// option are present. This avoids classifying arbitrary UDP broadcasts as DHCP.
func isDHCPv4Message(payload []byte) bool {
	if len(payload) < 244 || (payload[0] != 1 && payload[0] != 2) || payload[1] == 0 || payload[2] == 0 || payload[2] > 16 ||
		binary.BigEndian.Uint32(payload[236:240]) != 0x63825363 {
		return false
	}
	messageType := byte(0)
	for offset := 240; offset < len(payload); {
		option := payload[offset]
		offset++
		switch option {
		case 0: // Pad.
			continue
		case 255: // End.
			return messageType >= 1 && messageType <= 8
		}
		if offset >= len(payload) {
			return false
		}
		length := int(payload[offset])
		offset++
		if offset+length > len(payload) {
			return false
		}
		if option == 53 {
			if length != 1 || payload[offset] < 1 || payload[offset] > 8 {
				return false
			}
			messageType = payload[offset]
		}
		offset += length
	}
	return messageType >= 1 && messageType <= 8
}

// DHCPv6 messages start with a type and 24-bit transaction ID, followed by
// 16-bit option code/length TLVs. Relay messages have a fixed 34-byte header
// before their options. The well-known client/server ports are checked outside.
func isDHCPv6Message(payload []byte) bool {
	if len(payload) < 4 || payload[0] < 1 || payload[0] > 13 {
		return false
	}
	offset := 4
	if payload[0] == 12 || payload[0] == 13 { // Relay-forward / relay-reply.
		if len(payload) < 34 {
			return false
		}
		offset = 34
	}
	options := 0
	for offset < len(payload) {
		if offset+4 > len(payload) {
			return false
		}
		length := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
		offset += 4
		if offset+length > len(payload) {
			return false
		}
		offset += length
		options++
	}
	return offset == len(payload) && options > 0
}

// NTP's fixed header is 48 bytes. We require a supported version and a real
// client/server/peer/broadcast mode, and only inspect the well-known NTP port.
func isNTPMessage(payload []byte) bool {
	if len(payload) < 48 || len(payload) > 512 {
		return false
	}
	version := (payload[0] >> 3) & 0x07
	mode := payload[0] & 0x07
	return version >= 1 && version <= 4 && mode >= 1 && mode <= 5
}

// CoAP messages start with a version/type/token-length byte followed by a
// code and message ID. Token length is limited to eight bytes; a payload marker
// must be followed by at least one payload byte.
func isCoAPMessage(payload []byte) bool {
	if len(payload) < 4 || payload[0]>>6 != 1 {
		return false
	}
	tokenLength := int(payload[0] & 0x0f)
	if tokenLength > 8 || 4+tokenLength > len(payload) {
		return false
	}
	if payload[1] == 0 {
		return tokenLength == 0 && len(payload) == 4
	}
	for i := 4 + tokenLength; i < len(payload); i++ {
		if payload[i] == 0xff {
			return i+1 < len(payload)
		}
	}
	return true
}

func looksLikeMQTTPrefix(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	packetType, flags := payload[0]>>4, payload[0]&0x0f
	return mqttFixedFlagsValid(packetType, flags)
}

func mqttFixedFlagsValid(packetType, flags byte) bool {
	switch packetType {
	case 1, 2, 4, 5, 7, 9, 11, 12, 13, 14, 15:
		return flags == 0
	case 3:
		return flags&0x06 != 0x06 // QoS 3 is reserved.
	case 6, 8, 10:
		return flags == 2
	default:
		return false
	}
}

// parseMQTTPacket validates one MQTT fixed header and its variable-byte
// remaining-length field. For CONNECT/CONNACK/PUBLISH it also validates the
// protocol-specific minimum fields, so random data on TCP/1883 is not enough.
func parseMQTTPacket(stream []byte) bool {
	if len(stream) < 2 || !looksLikeMQTTPrefix(stream) {
		return false
	}
	remaining, bytesUsed, ok := decodeMQTTRemainingLength(stream[1:])
	if !ok {
		return false
	}
	total := 1 + bytesUsed + remaining
	if total > len(stream) {
		return false
	}
	body := stream[1+bytesUsed : total]
	switch stream[0] >> 4 {
	case 1: // CONNECT.
		if len(body) < 10 {
			return false
		}
		nameLength := int(binary.BigEndian.Uint16(body[:2]))
		if nameLength != 4 && nameLength != 6 {
			return false
		}
		if 2+nameLength+4 > len(body) {
			return false
		}
		name := string(body[2 : 2+nameLength])
		level := body[2+nameLength]
		if (name == "MQTT" && level != 4 && level != 5) || (name == "MQIsdp" && level != 3) {
			return false
		}
		if name != "MQTT" && name != "MQIsdp" {
			return false
		}
		connectFlags := body[3+nameLength]
		return connectFlags&1 == 0
	case 2: // CONNACK.
		return len(body) >= 2 && body[0]&0xfe == 0 && body[1] <= 0x10
	case 3: // PUBLISH.
		if len(body) < 2 {
			return false
		}
		topicLength := int(binary.BigEndian.Uint16(body[:2]))
		return topicLength > 0 && 2+topicLength <= len(body)
	case 4, 5, 6, 7: // PUBACK/PUBREC/PUBREL/PUBCOMP: packet ID plus optional MQTT 5 properties.
		if len(body) == 2 {
			return binary.BigEndian.Uint16(body[:2]) != 0
		}
		if len(body) >= 4 {
			propertiesLength, used, ok := decodeMQTTRemainingLength(body[3:])
			return body[2] <= 0x9f && ok && 3+used+propertiesLength == len(body) && binary.BigEndian.Uint16(body[:2]) != 0
		}
		return false
	case 8, 10: // SUBSCRIBE / UNSUBSCRIBE: packet ID and at least one topic filter.
		return len(body) >= 5 && binary.BigEndian.Uint16(body[:2]) != 0
	case 9, 11: // SUBACK / UNSUBACK.
		return len(body) >= 3 && binary.BigEndian.Uint16(body[:2]) != 0
	case 12, 13:
		return len(body) == 0
	case 14:
		return len(body) == 0 || len(body) >= 1
	case 15: // AUTH (MQTT 5).
		return len(body) >= 1
	default:
		return false
	}
}

func decodeMQTTRemainingLength(data []byte) (int, int, bool) {
	value, multiplier := 0, 1
	for i := 0; i < 4 && i < len(data); i++ {
		encoded := data[i]
		value += int(encoded&0x7f) * multiplier
		if encoded&0x80 == 0 {
			if i > 0 && encoded == 0 { // Reject non-minimal encodings.
				return 0, 0, false
			}
			return value, i + 1, value <= 268435455
		}
		multiplier *= 128
	}
	return 0, 0, false
}

func looksLikeRDPPrefix(payload []byte) bool {
	return len(payload) >= 6 && payload[0] == 0x03 && payload[1] == 0x00
}

// RDP's initial connection uses TPKT followed by an X.224 Connection Request
// or Confirm. The TPKT length and X.224 length indicator are checked before
// classifying a TCP/3389 stream.
func parseRDPPacket(stream []byte) bool {
	if !looksLikeRDPPrefix(stream) {
		return false
	}
	total := int(binary.BigEndian.Uint16(stream[2:4]))
	if total < 11 || total > len(stream) {
		return false
	}
	li := int(stream[4])
	if li < 6 || 5+li > total {
		return false
	}
	code := stream[5]
	return code == 0xe0 || code == 0xd0 || code == 0xf0
}

// STUN has a fixed 20-byte header, a 0x2112a442 magic cookie, a 16-bit
// length that excludes the header, and 32-bit-aligned TLV attributes. TURN
// uses the same message envelope with Allocate/Refresh/Send/Data/etc. methods.
func parseSTUNApplication(payload []byte) (string, bool) {
	if len(payload) < 20 || payload[0]&0xc0 != 0 || binary.BigEndian.Uint32(payload[4:8]) != 0x2112a442 {
		return "", false
	}
	messageLength := int(binary.BigEndian.Uint16(payload[2:4]))
	if messageLength&3 != 0 || messageLength+20 != len(payload) {
		return "", false
	}
	for offset := 20; offset < len(payload); {
		if offset+4 > len(payload) {
			return "", false
		}
		attributeLength := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
		padded := (attributeLength + 3) &^ 3
		if offset+4+padded > len(payload) {
			return "", false
		}
		offset += 4 + padded
	}
	messageType := binary.BigEndian.Uint16(payload[:2])
	method := (messageType & 0x000f) | ((messageType & 0x00e0) >> 1) | ((messageType & 0x3e00) >> 2)
	switch method {
	case 0x003, 0x004, 0x006, 0x007, 0x008, 0x009, 0x00a, 0x00b, 0x00c:
		return "TURN", true
	default:
		return "STUN", true
	}
}

func looksLikeSSHIdentificationPrefix(payload []byte) bool {
	return bytes.HasPrefix(payload, []byte("SSH-")) || bytes.Contains(payload, []byte("\nSSH-"))
}

// parseSSHIdentification accepts the RFC 4253 identification line. Server
// pre-banner lines are allowed, but the version string itself must be a
// printable, bounded SSH-1.99/2.0 identification line.
func parseSSHIdentification(stream []byte) bool {
	_, _, ok := parseSSHIdentificationLine(stream)
	return ok
}

// parseSSHIdentificationLine validates the identification line while allowing
// binary SSH packets to follow it in the same reassembled TCP stream. It
// returns the exact banner and the first byte after its LF terminator.
func parseSSHIdentificationLine(stream []byte) (string, int, bool) {
	if len(stream) == 0 || len(stream) > nativeDPIMaxTCPBytes {
		return "", 0, false
	}
	offset := 0
	for lines := 0; lines < 4 && offset < len(stream); lines++ {
		relativeEnd := bytes.IndexByte(stream[offset:], '\n')
		if relativeEnd < 0 {
			return "", 0, false
		}
		lineEnd := offset + relativeEnd
		line := stream[offset:lineEnd]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) >= 9 && (bytes.HasPrefix(line, []byte("SSH-2.0-")) || bytes.HasPrefix(line, []byte("SSH-1.99-"))) {
			if len(line) > 253 || len(line) <= 8 {
				return "", 0, false
			}
			hasSoftware := false
			for _, value := range line[8:] {
				if value < 0x20 || value > 0x7e {
					return "", 0, false
				}
				if value != ' ' && value != '\t' {
					hasSoftware = true
				}
			}
			return string(line), lineEnd + 1, hasSoftware
		}
		// RFC 4253 permits the server to send non-SSH informational lines
		// before its identification string. Do not retain an unbounded banner.
		if len(line) == 0 || len(line) > 255 {
			return "", 0, false
		}
		for _, value := range line {
			if value < 0x20 || value > 0x7e {
				return "", 0, false
			}
		}
		offset = lineEnd + 1
	}
	return "", 0, false
}

// observeSSH derives HASSH from one validated directional KEXINIT stream. The
// standard SSH service ports provide the client/server role; ambiguous
// service-to-service tuples are deliberately left without directional
// fingerprint attribution.
func (r *nativeDPIReader) observeSSH(packet networkPacket) sshObservation {
	var result sshObservation
	isClient, directionKnown := sshPacketIsClient(packet)
	if !directionKnown {
		return result
	}
	key := sniKey{client: sniPacketAddress(packet.src), server: sniPacketAddress(packet.dst), sport: packet.srcPort, dport: packet.dstPort}
	stream := r.tcpStreams[key]
	if stream == nil {
		return result
	}
	_, consumed, ok := parseSSHIdentificationLine(stream.data)
	if !ok {
		return result
	}
	kex, hasKEX := parseSSHKeyExchangeInitDetails(stream.data[consumed:])
	if !isClient {
		if hostKey, ok := parseSSHKeyExchangeReplyDetails(stream.data[consumed:]); ok {
			result.HostKeyType = hostKey.KeyType
			result.HostKeySHA256 = hostKey.SHA256
			result.SignatureAlgorithm = hostKey.SignatureAlgorithm
		}
	}
	if !hasKEX {
		return result
	}
	if isClient {
		result.ClientKEX = true
		result.ClientAlgorithms = sshHASSHClientAlgorithms(kex)
		result.ClientHASSH = sshHASSHHash(result.ClientAlgorithms)
	} else {
		result.ServerKEX = true
		result.ServerAlgorithms = sshHASSHServerAlgorithms(kex)
		result.ServerHASSH = sshHASSHHash(result.ServerAlgorithms)
	}
	return result
}

// clearSSHMetadataBothDirections prevents a fresh SSH connection that reuses
// a 5-tuple from inheriting fingerprints from an earlier connection still in
// the native DPI map's TTL window.
func (r *nativeDPIReader) clearSSHMetadataBothDirections(packet networkPacket) {
	if r == nil || packet.protocol != ipProtoTCP || packet.srcPort == 0 || packet.dstPort == 0 {
		return
	}
	forward := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverse := tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	for _, key := range []string{forward, reverse} {
		entry, ok := r.entries[key]
		if !ok || (entry.SSHClientHASSH == "" && entry.SSHServerHASSH == "" &&
			entry.SSHClientAlgorithms == "" && entry.SSHServerAlgorithms == "" && entry.SSHHostKeySHA256 == "") {
			continue
		}
		entry.SSHClientHASSH, entry.SSHServerHASSH = "", ""
		entry.SSHClientAlgorithms, entry.SSHServerAlgorithms = "", ""
		entry.SSHHostKeyType, entry.SSHHostKeySHA256, entry.SSHSignatureAlgorithm = "", "", ""
		r.entries[key] = entry
		r.dirty = true
	}
}

// recordSSHMetadataBothDirections enriches the existing nDPI hand-off rows
// with passive HASSH metadata. The directional tuple keys are retained so
// the aggregator can reconcile either conntrack direction and NAT view.
func (r *nativeDPIReader) recordSSHMetadataBothDirections(packet networkPacket, state *nativeDPIDetectionFlowState, now time.Time) {
	if state == nil || packet.protocol != ipProtoTCP || packet.srcPort == 0 || packet.dstPort == 0 {
		return
	}
	r.recordNativeFlowBothDirections(packet, "SSH", now)
	forward := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	reverse := tupleKey("tcp", packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort))
	for _, key := range []string{forward, reverse} {
		entry, ok := r.entries[key]
		if !ok {
			continue
		}
		changed := entry.SSHClientHASSH != state.sshClientHASSH || entry.SSHServerHASSH != state.sshServerHASSH ||
			entry.SSHClientAlgorithms != state.sshClientAlgorithms || entry.SSHServerAlgorithms != state.sshServerAlgorithms ||
			entry.SSHHostKeyType != state.sshHostKeyType || entry.SSHHostKeySHA256 != state.sshHostKeySHA256 ||
			entry.SSHSignatureAlgorithm != state.sshSignatureAlgorithm
		entry.SSHClientHASSH = state.sshClientHASSH
		entry.SSHServerHASSH = state.sshServerHASSH
		entry.SSHClientAlgorithms = state.sshClientAlgorithms
		entry.SSHServerAlgorithms = state.sshServerAlgorithms
		entry.SSHHostKeyType = state.sshHostKeyType
		entry.SSHHostKeySHA256 = state.sshHostKeySHA256
		entry.SSHSignatureAlgorithm = state.sshSignatureAlgorithm
		if changed {
			r.entries[key] = entry
			r.dirty = true
		}
	}
}

func nativeDPIFlowTupleKeys(packet networkPacket) []string {
	return []string{
		tupleKey(protocolName(packet.protocol), packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort)),
		tupleKey(protocolName(packet.protocol), packet.dst.String(), packet.src.String(), int(packet.dstPort), int(packet.srcPort)),
	}
}

func sshPacketIsClient(packet networkPacket) (bool, bool) {
	srcService := packet.srcPort == 22 || packet.srcPort == 830
	dstService := packet.dstPort == 22 || packet.dstPort == 830
	if dstService == srcService {
		return false, false
	}
	return dstService, true
}

// parseSSHKeyExchangeInit reads SSH binary packet framing and the first ten
// SSH strings from message 20 (KEXINIT). It returns the directional cipher
// offers only after the whole packet and all string bounds have validated.
func parseSSHKeyExchangeInit(data []byte) (clientToServer, serverToClient string, ok bool) {
	kex, ok := parseSSHKeyExchangeInitDetails(data)
	if !ok {
		return "", "", false
	}
	return kex.EncryptionClientToServer, kex.EncryptionServerToClient, true
}

// nativeDPIMapEntry is the aggregator-side snapshot representation.
type nativeDPIMapEntry = nativeDPIEntry

func parseNativeDPIMapLine(line string, now int64) (string, nativeDPIMapEntry, bool) {
	fields := strings.Split(line, "\t")
	detectionGuessed := false
	if len(fields) >= 3 && fields[len(fields)-2] == nativeDPIMapFlagsMarker {
		if fields[len(fields)-1] != "1" {
			return "", nativeDPIMapEntry{}, false
		}
		detectionGuessed = true
		fields = fields[:len(fields)-2]
	}
	if len(fields) == 0 || fields[0] == "" {
		return "", nativeDPIMapEntry{}, false
	}
	app := cleanAppLabel(fields[1])
	if app == "" || app == "Unknown" || strings.ContainsAny(app, "\t\r\n") {
		return "", nativeDPIMapEntry{}, false
	}

	// Go428 persisted a risk bitmap between the protocol IDs and expiry.
	// The reader still accepts that column for upgrades, but deliberately
	// skips it without parsing or retaining any risk value.
	legacyRiskColumn := false
	switch app {
	case "SSH":
		legacyRiskColumn = len(fields) == 10 || len(fields) == 14
	case "Munin":
		legacyRiskColumn = len(fields) == 8
	case "Collectd", "Kerberos":
		legacyRiskColumn = len(fields) == 9
	case "FastCGI":
		legacyRiskColumn = len(fields) == 13
	default:
		legacyRiskColumn = len(fields) == 6
	}

	var protocolID, masterID uint64
	expiryField := 2
	if len(fields) != 3 {
		if len(fields) < 5 {
			return "", nativeDPIMapEntry{}, false
		}
		var err error
		protocolID, err = strconv.ParseUint(fields[2], 10, 16)
		if err != nil {
			return "", nativeDPIMapEntry{}, false
		}
		masterID, err = strconv.ParseUint(fields[3], 10, 16)
		if err != nil {
			return "", nativeDPIMapEntry{}, false
		}
		expiryField = 4
		if legacyRiskColumn {
			expiryField = 5
		}
		if info, ok := netifyProtocolForApp(app); ok && (uint16(info.ID) != uint16(protocolID) || uint16(info.MasterID) != uint16(masterID)) {
			return "", nativeDPIMapEntry{}, false
		}
	}
	if expiryField >= len(fields) {
		return "", nativeDPIMapEntry{}, false
	}
	expiry, err := strconv.ParseInt(fields[expiryField], 10, 64)
	if err != nil || expiry <= now {
		return "", nativeDPIMapEntry{}, false
	}

	parts := strings.Split(fields[0], "|")
	if len(parts) != 5 || !validNativeGTPProtocol(parts[0]) {
		return "", nativeDPIMapEntry{}, false
	}
	src, err := netip.ParseAddr(parts[1])
	if err != nil {
		return "", nativeDPIMapEntry{}, false
	}
	dst, err := netip.ParseAddr(parts[2])
	if err != nil {
		return "", nativeDPIMapEntry{}, false
	}
	sport, err1 := strconv.ParseUint(parts[3], 10, 16)
	dport, err2 := strconv.ParseUint(parts[4], 10, 16)
	if err1 != nil || err2 != nil {
		return "", nativeDPIMapEntry{}, false
	}
	key := tupleKey(parts[0], src.String(), dst.String(), int(sport), int(dport))
	if key == "" {
		return "", nativeDPIMapEntry{}, false
	}
	entry := nativeDPIMapEntry{App: app, ProtocolID: uint16(protocolID), MasterID: uint16(masterID), DetectionGuessed: detectionGuessed, ExpiryUnix: expiry}

	switch app {
	case "SSH":
		if len(fields) == 9 || len(fields) == 10 {
			clientHashIndex, serverHashIndex, clientAlgoIndex, serverAlgoIndex := 5, 6, 7, 8
			if legacyRiskColumn {
				clientHashIndex, serverHashIndex, clientAlgoIndex, serverAlgoIndex = 6, 7, 8, 9
			}
			entry.SSHClientHASSH, entry.SSHServerHASSH = fields[clientHashIndex], fields[serverHashIndex]
			clientAlgorithms, clientOK := decodeSSHMapField(fields[clientAlgoIndex])
			serverAlgorithms, serverOK := decodeSSHMapField(fields[serverAlgoIndex])
			if !clientOK || !serverOK || !validSSHStoredHASSH(entry.SSHClientHASSH, clientAlgorithms) || !validSSHStoredHASSH(entry.SSHServerHASSH, serverAlgorithms) {
				return "", nativeDPIMapEntry{}, false
			}
			entry.SSHClientAlgorithms, entry.SSHServerAlgorithms = clientAlgorithms, serverAlgorithms
		} else if len(fields) == 13 || len(fields) == 14 {
			markerIndex := 5
			clientHashIndex, serverHashIndex, clientAlgoIndex, serverAlgoIndex := 6, 7, 8, 9
			hostTypeIndex, fingerprintIndex, signatureIndex := 10, 11, 12
			if legacyRiskColumn {
				markerIndex = 6
				clientHashIndex, serverHashIndex, clientAlgoIndex, serverAlgoIndex = 7, 8, 9, 10
				hostTypeIndex, fingerprintIndex, signatureIndex = 11, 12, 13
			}
			if fields[markerIndex] != "S" {
				return "", nativeDPIMapEntry{}, false
			}
			entry.SSHClientHASSH, entry.SSHServerHASSH = fields[clientHashIndex], fields[serverHashIndex]
			clientAlgorithms, clientOK := decodeSSHMapField(fields[clientAlgoIndex])
			serverAlgorithms, serverOK := decodeSSHMapField(fields[serverAlgoIndex])
			if !clientOK || !serverOK || !validSSHStoredHASSH(entry.SSHClientHASSH, clientAlgorithms) || !validSSHStoredHASSH(entry.SSHServerHASSH, serverAlgorithms) {
				return "", nativeDPIMapEntry{}, false
			}
			entry.SSHClientAlgorithms, entry.SSHServerAlgorithms = clientAlgorithms, serverAlgorithms
			var hostTypeOK, fingerprintOK, signatureOK bool
			entry.SSHHostKeyType, hostTypeOK = decodeSSHMapField(fields[hostTypeIndex])
			entry.SSHHostKeySHA256, fingerprintOK = decodeSSHMapField(fields[fingerprintIndex])
			entry.SSHSignatureAlgorithm, signatureOK = decodeSSHMapField(fields[signatureIndex])
			if !hostTypeOK || !fingerprintOK || !signatureOK || !validSSHAlgorithmName([]byte(entry.SSHHostKeyType)) ||
				!validSSHHostKeyFingerprint(entry.SSHHostKeySHA256) || !validSSHAlgorithmName([]byte(entry.SSHSignatureAlgorithm)) {
				return "", nativeDPIMapEntry{}, false
			}
		} else if len(fields) != 5 && len(fields) != 6 {
			return "", nativeDPIMapEntry{}, false
		}
	case "Munin":
		// Go429 rows could append Munin's parsed hostname; older rows may
		// also contain Go428's legacy risk column. TrafficChart does not use
		// the hostname, so accept but discard those compatibility columns.
		if len(fields) != 5 && len(fields) != 6 && len(fields) != 7 && len(fields) != 8 {
			return "", nativeDPIMapEntry{}, false
		}
	case "Collectd":
		// Go429 rows could append collectd host/user data; keep accepting
		// those old shapes while deliberately dropping the metadata.
		if len(fields) != 5 && len(fields) != 6 && len(fields) != 8 && len(fields) != 9 {
			return "", nativeDPIMapEntry{}, false
		}
	case "Kerberos":
		// Kerberos identity fields are no longer extracted or retained.
		// Accept their Go429 map layout only for seamless upgrades.
		if len(fields) != 5 && len(fields) != 6 && len(fields) != 8 && len(fields) != 9 {
			return "", nativeDPIMapEntry{}, false
		}
	case "FastCGI":
		// Go429's extended FastCGI PARAMS metadata layout is accepted but
		// ignored; only the application label is required by TrafficChart.
		if len(fields) != 5 && len(fields) != 6 && len(fields) != 12 && len(fields) != 13 {
			return "", nativeDPIMapEntry{}, false
		}
	default:
		if len(fields) != 3 && len(fields) != 5 && len(fields) != 6 {
			return "", nativeDPIMapEntry{}, false
		}
	}
	return key, entry, true
}

func (a *Aggregator) loadNativeDPIMapAtEpoch(epochNow int64) {
	if a == nil {
		return
	}
	if snapshot := a.captureMetadataForPoll(); snapshot != nil && snapshot.NativeDPIPublished {
		if snapshot.NativeDPIVersion != a.nativeDPIMapVersion {
			a.nativeDPIMap = snapshot.NativeDPI
			a.nativeDPIMapVersion = snapshot.NativeDPIVersion
		}
		return
	}
	path := a.cfg.NativeDPIMap
	if path == "" && a.cfg.OutputDir != "" {
		path = filepath.Join(a.cfg.OutputDir, nativeDPIMapFile)
	}
	if path == "" {
		a.nativeDPIMap = make(map[string]nativeDPIMapEntry)
		a.nativeDPIMapVersion = ""
		return
	}
	version, present := readAWKMapVersion(path + ".ver")
	if present && version != "" && version == a.nativeDPIMapVersion {
		return
	}
	rows := make(map[string]nativeDPIMapEntry)
	if f, err := os.Open(path); err == nil {
		_ = forEachAWKLine(f, func(line string) {
			if len(rows) >= nativeDPIMaxEntries {
				return
			}
			key, entry, ok := parseNativeDPIMapLine(line, epochNow)
			if ok {
				if old, exists := rows[key]; !exists || entry.ExpiryUnix > old.ExpiryUnix {
					rows[key] = entry
				}
			}
		})
		_ = f.Close()
	}
	a.nativeDPIMap = rows
	if present && version != "" {
		a.nativeDPIMapVersion = version
	} else {
		a.nativeDPIMapVersion = ""
	}
}

func parseNativeGTPMapLine(line string, now int64) (string, nativeGTPMapEntry, bool) {
	fields := strings.Split(line, "\t")
	if len(fields) != 8 {
		return "", nativeGTPMapEntry{}, false
	}
	parts := strings.Split(fields[0], "|")
	if len(parts) != 5 || !validNativeGTPProtocol(parts[0]) {
		return "", nativeGTPMapEntry{}, false
	}
	src, err := netip.ParseAddr(parts[1])
	if err != nil {
		return "", nativeGTPMapEntry{}, false
	}
	dst, err := netip.ParseAddr(parts[2])
	if err != nil {
		return "", nativeGTPMapEntry{}, false
	}
	sport, err1 := strconv.ParseUint(parts[3], 10, 16)
	dport, err2 := strconv.ParseUint(parts[4], 10, 16)
	if err1 != nil || err2 != nil {
		return "", nativeGTPMapEntry{}, false
	}
	key := tupleKey(parts[0], src.String(), dst.String(), int(sport), int(dport))
	if key == "" {
		return "", nativeGTPMapEntry{}, false
	}
	version, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil || version != gtpV1Version {
		return "", nativeGTPMapEntry{}, false
	}
	outerIPVersion, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil || (outerIPVersion != 4 && outerIPVersion != 6) {
		return "", nativeGTPMapEntry{}, false
	}
	lowerIP, err := netip.ParseAddr(fields[3])
	if err != nil {
		return "", nativeGTPMapEntry{}, false
	}
	upperIP, err := netip.ParseAddr(fields[4])
	if err != nil {
		return "", nativeGTPMapEntry{}, false
	}
	if (outerIPVersion == 4 && (!lowerIP.Is4() || !upperIP.Is4())) ||
		(outerIPVersion == 6 && ((!lowerIP.Is6() || lowerIP.Is4In6()) || (!upperIP.Is6() || upperIP.Is4In6()))) {
		return "", nativeGTPMapEntry{}, false
	}
	lowerTEID, err1 := strconv.ParseUint(fields[5], 10, 32)
	upperTEID, err2 := strconv.ParseUint(fields[6], 10, 32)
	expiry, err3 := strconv.ParseInt(fields[7], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || expiry <= now {
		return "", nativeGTPMapEntry{}, false
	}
	return key, nativeGTPMapEntry{
		Version: uint8(version), OuterIPVersion: uint8(outerIPVersion),
		LowerIP: lowerIP, UpperIP: upperIP,
		LowerTEID: uint32(lowerTEID), UpperTEID: uint32(upperTEID), ExpiryUnix: expiry,
	}, true
}

func (a *Aggregator) loadNativeGTPMapAtEpoch(epochNow int64) {
	if a == nil {
		return
	}
	if snapshot := a.captureMetadataForPoll(); snapshot != nil && snapshot.NativeGTPPublished {
		if snapshot.NativeGTPVersion != a.nativeGTPMapVersion {
			a.nativeGTPMap = snapshot.NativeGTP
			a.nativeGTPMapVersion = snapshot.NativeGTPVersion
		}
		return
	}
	path := ""
	if a.cfg.OutputDir != "" {
		path = filepath.Join(a.cfg.OutputDir, nativeGTPMapFile)
	}
	if path == "" {
		a.nativeGTPMap = make(map[string]nativeGTPMapEntry)
		a.nativeGTPMapVersion = ""
		return
	}
	version, present := readAWKMapVersion(path + ".ver")
	if present && version != "" && version == a.nativeGTPMapVersion {
		return
	}
	rows := make(map[string]nativeGTPMapEntry)
	if f, err := os.Open(path); err == nil {
		_ = forEachAWKLine(f, func(line string) {
			if len(rows) >= nativeDPIMaxEntries*2 {
				return
			}
			key, entry, ok := parseNativeGTPMapLine(line, epochNow)
			if ok {
				if old, exists := rows[key]; !exists || entry.ExpiryUnix > old.ExpiryUnix {
					rows[key] = entry
				}
			}
		})
		_ = f.Close()
	}
	a.nativeGTPMap = rows
	if present && version != "" {
		a.nativeGTPMapVersion = version
	} else {
		a.nativeGTPMapVersion = ""
	}
}

func (a *Aggregator) lookupFlowNativeGTPEntry(f Flow, now int64) (nativeGTPMapEntry, bool) {
	if a == nil || len(a.nativeGTPMap) == 0 || !validNativeGTPProtocol(f.Protocol) {
		return nativeGTPMapEntry{}, false
	}
	var tupleBuf [2]flowAddrTuple
	tupleCount := flowAddrTuplesInto(f, &tupleBuf, false)
	var found nativeGTPMapEntry
	var keyBuf [160]byte
	for i := 0; i < tupleCount; i++ {
		tuple := tupleBuf[i]
		for direction := 0; direction < 2; direction++ {
			src, dst := tuple.client, tuple.server
			sport, dport := tuple.sport, tuple.dport
			if direction == 1 {
				src, dst = dst, src
				sport, dport = dport, sport
			}
			key := appendFlowTupleAddrKey(keyBuf[:0], f.Protocol, src, dst, sport, dport)
			entry, ok := a.nativeGTPMap[string(key)]
			if !ok || entry.ExpiryUnix <= now || entry.Version != gtpV1Version {
				continue
			}
			if found.Version != 0 && (found.OuterIPVersion != entry.OuterIPVersion ||
				found.LowerIP != entry.LowerIP || found.UpperIP != entry.UpperIP ||
				found.LowerTEID != entry.LowerTEID || found.UpperTEID != entry.UpperTEID) {
				return nativeGTPMapEntry{}, false
			}
			found = entry
		}
	}
	return found, found.Version != 0
}

func (a *Aggregator) lookupFlowNativeDPIEntry(f Flow, now int64) (nativeDPIMapEntry, bool) {
	if a == nil || len(a.nativeDPIMap) == 0 || (f.Protocol != "tcp" && f.Protocol != "udp") {
		return nativeDPIMapEntry{}, false
	}
	var tupleBuf [2]flowAddrTuple
	tupleCount := flowAddrTuplesInto(f, &tupleBuf, true)
	var found nativeDPIMapEntry
	var keyBuf [160]byte
	for i := 0; i < tupleCount; i++ {
		tuple := tupleBuf[i]
		for direction := 0; direction < 2; direction++ {
			src, dst := tuple.client, tuple.server
			sport, dport := tuple.sport, tuple.dport
			if direction == 1 {
				src, dst = dst, src
				sport, dport = dport, sport
			}
			key := appendFlowTupleAddrKey(keyBuf[:0], f.Protocol, src, dst, sport, dport)
			entry, ok := a.nativeDPIMap[string(key)]
			if !ok || entry.ExpiryUnix <= now || entry.App == "" {
				continue
			}
			if found.App != "" && (found.App != entry.App || found.ProtocolID != entry.ProtocolID || found.MasterID != entry.MasterID) {
				return nativeDPIMapEntry{}, false // pre-/post-NAT observations disagree.
			}
			if found.App != "" {
				if found.SSHClientHASSH != "" && entry.SSHClientHASSH != "" && found.SSHClientHASSH != entry.SSHClientHASSH ||
					found.SSHServerHASSH != "" && entry.SSHServerHASSH != "" && found.SSHServerHASSH != entry.SSHServerHASSH ||
					found.SSHHostKeySHA256 != "" && entry.SSHHostKeySHA256 != "" && found.SSHHostKeySHA256 != entry.SSHHostKeySHA256 {
					return nativeDPIMapEntry{}, false // conflicting SSH observations are ambiguous.
				}
				if found.SSHClientHASSH == "" {
					found.SSHClientHASSH, found.SSHClientAlgorithms = entry.SSHClientHASSH, entry.SSHClientAlgorithms
				}
				if found.SSHServerHASSH == "" {
					found.SSHServerHASSH, found.SSHServerAlgorithms = entry.SSHServerHASSH, entry.SSHServerAlgorithms
				}
				if found.SSHHostKeySHA256 == "" {
					found.SSHHostKeyType = entry.SSHHostKeyType
					found.SSHHostKeySHA256 = entry.SSHHostKeySHA256
					found.SSHSignatureAlgorithm = entry.SSHSignatureAlgorithm
				}
				continue
			}
			found = entry
		}
	}
	return found, found.App != ""
}

func (a *Aggregator) lookupFlowNativeDPI(f Flow, now int64) (string, bool) {
	entry, ok := a.lookupFlowNativeDPIEntry(f, now)
	return entry.App, ok
}
