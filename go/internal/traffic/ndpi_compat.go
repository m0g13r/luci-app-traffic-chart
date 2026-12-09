package traffic

import (
	"fmt"
	"strconv"
	"strings"
)

type ndpiProtocolID uint16

// netifyProtocolID is the stable Netify Agent protocol identifier, not the
// nDPI-internal detector ID. Netify keeps its own protocol namespace and maps
// nDPI's master/application pair into it before publishing flow telemetry.
// The inherited values include the Netify Agent 4.5.13 mapping subset. Go335's
// industrial-protocol IDs were checked against the currently published Netify
// protocol catalog; this does not assert source-tree parity with every Agent
// 5.2.0 plugin or adapter path.
type netifyProtocolID uint16

// ndpiProtoDOHDOT is the nDPI detector ID used by the 4.5.13 adapter for
// NDPI_PROTOCOL_DOH_DOT. Netify maps that detector to its DOQ label; its DOH
// label is produced only by the adapter ALPN refinement table.
const (
	ndpiProtoIPP          ndpiProtocolID = 6
	ndpiProtoMozilla      ndpiProtocolID = 125 // nDPI 4.14 generic Mozilla/Firefox content match; not Netify protocol ID 125
	ndpiProtoHTTP2        ndpiProtocolID = 349
	ndpiProtoWebSocket    ndpiProtocolID = 251
	ndpiProtoRTP          ndpiProtocolID = 87
	ndpiProtoRTCP         ndpiProtocolID = 165
	ndpiProtoLineCall     ndpiProtocolID = 316
	ndpiProtoIRC          ndpiProtocolID = 65
	ndpiProtoXMPP         ndpiProtocolID = 67
	ndpiProtoTruphone     ndpiProtocolID = 101
	ndpiProtoDOHDOT       ndpiProtocolID = 196
	ndpiProtoTelnet       ndpiProtocolID = 77
	ndpiProtoRSH          ndpiProtocolID = 294
	ndpiProtoDCERPC       ndpiProtocolID = 370
	ndpiProtoIPPGM        ndpiProtocolID = 296
	ndpiProtoIPPIM        ndpiProtocolID = 297
	ndpiProtoBGP          ndpiProtocolID = 13
	ndpiProtoBFD          ndpiProtocolID = 401
	ndpiProtoPTPv2        ndpiProtocolID = 358
	ndpiProtoRTPS         ndpiProtocolID = 359
	ndpiProtoDICOM        ndpiProtocolID = 438
	ndpiProtoOPCUA        ndpiProtocolID = 360
	ndpiProtoOpenFlow     ndpiProtocolID = 374
	ndpiProtoKafka        ndpiProtocolID = 377
	ndpiProtoSTOMP        ndpiProtocolID = 390
	ndpiProtoPFCP         ndpiProtocolID = 405
	ndpiProtoDLEP         ndpiProtocolID = 400
	ndpiProtoS7Comm       ndpiProtocolID = 249
	ndpiProtoS7Plus       ndpiProtocolID = 361
	ndpiProtoC1222        ndpiProtocolID = 397
	ndpiProtoCeph         ndpiProtocolID = 381
	ndpiProtoRoughtime    ndpiProtocolID = 383
	ndpiProtoKCP          ndpiProtocolID = 385
	ndpiProtoRadmin       ndpiProtocolID = 391
	ndpiProtoRaft         ndpiProtocolID = 392
	ndpiProtoGearman      ndpiProtocolID = 394
	ndpiProtoNFS          ndpiProtocolID = 11
	ndpiProtoXDMCP        ndpiProtocolID = 15 // nDPI 4.14 ndpi_protocol_ids.h
	ndpiProtoGnutella     ndpiProtocolID = 35
	ndpiProtoEDonkey      ndpiProtocolID = 36
	ndpiProtoBitTorrent   ndpiProtocolID = 37
	ndpiProtoHSRP         ndpiProtocolID = 282 // Netify HSRP is 276
	ndpiProtoSyncthing    ndpiProtocolID = 313 // Netify Syncthing is 312
	ndpiProtoTuyaLP       ndpiProtocolID = 331 // Netify Tuya LAN is 304
	ndpiProtoMumble       ndpiProtocolID = 387 // Netify Mumble is 356
	ndpiProtoRakNet       ndpiProtocolID = 286 // Netify RakNet is 291
	ndpiProtoSyslog       ndpiProtocolID = 17
	ndpiProtoMemcached    ndpiProtocolID = 40
	ndpiProtoModbus       ndpiProtocolID = 44
	ndpiProtoRTSP         ndpiProtocolID = 50
	ndpiProtoMongoDB      ndpiProtocolID = 60
	ndpiProtoUMAS         ndpiProtocolID = 364
	ndpiProtoNATS         ndpiProtocolID = 68
	ndpiProtoAMQP         ndpiProtocolID = 192
	ndpiProtoCassandra    ndpiProtocolID = 264
	ndpiProtoKerberos     ndpiProtocolID = 111
	ndpiProtoDNP3         ndpiProtocolID = 244
	ndpiProtoIEC60870     ndpiProtocolID = 245
	ndpiProtoHARTIP       ndpiProtocolID = 72
	ndpiProtoBACnet       ndpiProtocolID = 334
	ndpiProtoFINS         ndpiProtocolID = 362
	ndpiProtoIEC62056     ndpiProtocolID = 379
	ndpiProtoCAN          ndpiProtocolID = 352
	ndpiProtoCIP          ndpiProtocolID = 393
	ndpiProtoKNXnetIP     ndpiProtocolID = 410
	ndpiProtoProfinet     ndpiProtocolID = 371
	ndpiProtoEtherNetIP   ndpiProtocolID = 278
	ndpiProtoSOMEIP       ndpiProtocolID = 229
	ndpiProtoDiameter     ndpiProtocolID = 237
	ndpiProtoDNSCrypt     ndpiProtocolID = 208
	ndpiProtoH323         ndpiProtocolID = 158
	ndpiProtoSOCKS        ndpiProtocolID = 172
	ndpiProtoZMQ          ndpiProtocolID = 177
	ndpiProtoLISP         ndpiProtocolID = 236
	ndpiProtoZabbix       ndpiProtocolID = 248
	ndpiProtoMunin        ndpiProtocolID = 329
	ndpiProtoCollectd     ndpiProtocolID = 298
	ndpiProtoFIX          ndpiProtocolID = 230
	ndpiProtoDRDA         ndpiProtocolID = 227
	ndpiProtoZ3950        ndpiProtocolID = 260
	ndpiProtoFastCGI      ndpiProtocolID = 310
	ndpiProtoSonos        ndpiProtocolID = 430
	ndpiProtoDingTalk     ndpiProtocolID = 431
	ndpiProtoPaltalk      ndpiProtocolID = 432
	ndpiProtoMikroTik     ndpiProtocolID = 437
	ndpiProtoVivox        ndpiProtocolID = 441
	ndpiProtoDigitalOcean ndpiProtocolID = 442
	ndpiProtoRUTUBE       ndpiProtocolID = 443
	ndpiProtoLagoFast     ndpiProtocolID = 444
	ndpiProtoGearUP       ndpiProtocolID = 445
	ndpiProtoBlizzard     ndpiProtocolID = 213 // nDPI 4.14 Blizzard dissector; emits WoW as protocol ID 76
	ndpiProtoDiscordCall  ndpiProtocolID = 489 // nDPI 6.0 Discord encrypted voice/video discovery
	ndpiProtoFreeFire     ndpiProtocolID = 490 // nDPI 6.0 Free Fire mobile game traffic
)

const (
	netifyProtoUnknown         netifyProtocolID = 0
	netifyProtoDiscordCall     netifyProtocolID = 448 // Netify Agent protocol catalog: Discord Call
	netifyProtoIPP             netifyProtocolID = 6
	netifyProtoRTP             netifyProtocolID = 87
	netifyProtoRTCP            netifyProtocolID = 165
	netifyProtoLineCall        netifyProtocolID = 310
	netifyProtoFTP             netifyProtocolID = 1
	netifyProtoIRC             netifyProtocolID = 65
	netifyProtoXMPP            netifyProtocolID = 67
	netifyProtoTruphone        netifyProtocolID = 101
	netifyProtoPOP             netifyProtocolID = 2
	netifyProtoSMTP            netifyProtocolID = 3
	netifyProtoIMAP            netifyProtocolID = 4
	netifyProtoDNS             netifyProtocolID = 5
	netifyProtoHTTP            netifyProtocolID = 7
	netifyProtoHTTP2           netifyProtocolID = 326
	netifyProtoWebSocket       netifyProtocolID = 286
	netifyProtoMDNS            netifyProtocolID = 8
	netifyProtoNTP             netifyProtocolID = 9
	netifyProtoNETBIOS         netifyProtocolID = 10
	netifyProtoSSDP            netifyProtocolID = 12
	netifyProtoSNMP            netifyProtocolID = 14
	netifyProtoDHCP            netifyProtocolID = 18
	netifyProtoPostgres        netifyProtocolID = 19
	netifyProtoMySQL           netifyProtocolID = 20
	netifyProtoFTPS            netifyProtocolID = 21
	netifyProtoPOPS            netifyProtocolID = 23
	netifyProtoCoAP            netifyProtocolID = 27
	netifyProtoSMTPS           netifyProtocolID = 29
	netifyProtoSMBV1           netifyProtocolID = 16
	netifyProtoSMBV23          netifyProtocolID = 41
	netifyProtoFTPData         netifyProtocolID = 175
	netifyProtoRDP             netifyProtocolID = 88
	netifyProtoTLS             netifyProtocolID = 91
	netifyProtoRPC             netifyProtocolID = 127
	netifyProtoSSH             netifyProtocolID = 92
	netifyProtoTFTP            netifyProtocolID = 96
	netifyProtoSIP             netifyProtocolID = 100
	netifyProtoDHCPv6          netifyProtocolID = 103
	netifyProtoLDAP            netifyProtocolID = 112
	netifyProtoRADIUS          netifyProtocolID = 146
	netifyProtoLLMNR           netifyProtocolID = 154
	netifyProtoOpenVPN         netifyProtocolID = 159
	netifyProtoIMAPS           netifyProtocolID = 51
	netifyProtoSTUN            netifyProtocolID = 78
	netifyProtoRedis           netifyProtocolID = 182
	netifyProtoQUIC            netifyProtocolID = 188
	netifyProtoHTTPS           netifyProtocolID = 196
	netifyProtoWireGuard       netifyProtocolID = 206
	netifyProtoMQTT            netifyProtocolID = 222
	netifyProtoFTPSData        netifyProtocolID = 256
	netifyProtoSIPS            netifyProtocolID = 257
	netifyProtoMQTTS           netifyProtocolID = 258
	netifyProtoNNTPS           netifyProtocolID = 259
	netifyProtoDOT             netifyProtocolID = 260
	netifyProtoIRCS            netifyProtocolID = 279
	netifyProtoSyslogS         netifyProtocolID = 302
	netifyProtoTelnet          netifyProtocolID = 77
	netifyProtoRSH             netifyProtocolID = 293
	netifyProtoDOH             netifyProtocolID = 243
	netifyProtoDOQ             netifyProtocolID = 261
	netifyProtoIPVRRP          netifyProtocolID = 73
	netifyProtoIPSEC           netifyProtocolID = 79
	netifyProtoIPGRE           netifyProtocolID = 80
	netifyProtoIPICMP          netifyProtocolID = 81
	netifyProtoIPIGMP          netifyProtocolID = 82
	netifyProtoIPEG            netifyProtocolID = 83
	netifyProtoIPSCTP          netifyProtocolID = 84
	netifyProtoIPOSPF          netifyProtocolID = 85
	netifyProtoIPIP            netifyProtocolID = 86
	netifyProtoIPICMPv6        netifyProtocolID = 102
	netifyProtoIPPGM           netifyProtocolID = 298
	netifyProtoIPPIM           netifyProtocolID = 299
	netifyProtoBGP             netifyProtocolID = 13
	netifyProtoKafka           netifyProtocolID = 334
	netifyProtoBFD             netifyProtocolID = 336
	netifyProtoC1222           netifyProtocolID = 337
	netifyProtoDLEP            netifyProtocolID = 341
	netifyProtoOPCUA           netifyProtocolID = 359
	netifyProtoOpenFlow        netifyProtocolID = 360
	netifyProtoPTPv2           netifyProtocolID = 363
	netifyProtoRTPS            netifyProtocolID = 367
	netifyProtoS7Plus          netifyProtocolID = 368
	netifyProtoSTOMP           netifyProtocolID = 369
	netifyProtoPFCP            netifyProtocolID = 379
	netifyProtoS7Comm          netifyProtocolID = 282
	netifyProtoDICOM           netifyProtocolID = 430
	netifyProtoCeph            netifyProtocolID = 338
	netifyProtoKCP             netifyProtocolID = 354
	netifyProtoRadmin          netifyProtocolID = 364
	netifyProtoRaft            netifyProtocolID = 365
	netifyProtoRoughtime       netifyProtocolID = 366
	netifyProtoGearman         netifyProtocolID = 346
	netifyProtoNFS             netifyProtocolID = 11
	netifyProtoSyslog          netifyProtocolID = 17
	netifyProtoMemcached       netifyProtocolID = 40
	netifyProtoModbus          netifyProtocolID = 44
	netifyProtoRTSP            netifyProtocolID = 50
	netifyProtoMongoDB         netifyProtocolID = 280
	netifyProtoUMAS            netifyProtocolID = 372
	netifyProtoNATS            netifyProtocolID = 281
	netifyProtoAMQP            netifyProtocolID = 192
	netifyProtoCassandra       netifyProtocolID = 266
	netifyProtoKerberos        netifyProtocolID = 111
	netifyProtoDNP3            netifyProtocolID = 268
	netifyProtoIEC104          netifyProtocolID = 277
	netifyProtoBACnet          netifyProtocolID = 318
	netifyProtoFINS            netifyProtocolID = 344
	netifyProtoHARTIP          netifyProtocolID = 347
	netifyProtoIEC62056        netifyProtocolID = 350
	netifyProtoCAN             netifyProtocolID = 330
	netifyProtoCIP             netifyProtocolID = 339
	netifyProtoKNXnetIP        netifyProtocolID = 384
	netifyProtoProfinet        netifyProtocolID = 362
	netifyProtoEtherNetIP      netifyProtocolID = 270
	netifyProtoSOMEIP          netifyProtocolID = 229
	netifyProtoDiameter        netifyProtocolID = 237
	netifyProtoDNSCrypt        netifyProtocolID = 269
	netifyProtoH323            netifyProtocolID = 158
	netifyProtoSOCKS           netifyProtocolID = 172
	netifyProtoZMQ             netifyProtocolID = 177
	netifyProtoLISP            netifyProtocolID = 236
	netifyProtoZabbix          netifyProtocolID = 288
	netifyProtoMunin           netifyProtocolID = 311
	netifyProtoCollectd        netifyProtocolID = 171
	netifyProtoFIX             netifyProtocolID = 230
	netifyProtoDRDA            netifyProtocolID = 227
	netifyProtoZ3950           netifyProtocolID = 287
	netifyProtoFastCGI         netifyProtocolID = 308
	netifyProtoSonos           netifyProtocolID = 426
	netifyProtoDingTalk        netifyProtocolID = 427
	netifyProtoPaltalk         netifyProtocolID = 428
	netifyProtoMNDP            netifyProtocolID = 429
	netifyProtoXDMCP           netifyProtocolID = 15 // Netify catalog: "X-Windows Display"
	netifyProtoGnutella        netifyProtocolID = 35
	netifyProtoEDonkey         netifyProtocolID = 36
	netifyProtoBitTorrent      netifyProtocolID = 37
	netifyProtoHSRP            netifyProtocolID = 276
	netifyProtoSyncthing       netifyProtocolID = 312
	netifyProtoTuyaLAN         netifyProtocolID = 304
	netifyProtoMumble          netifyProtocolID = 356
	netifyProtoRakNet          netifyProtocolID = 291
	netifyProtoLagoFast        netifyProtocolID = 434
	netifyProtoGearUP          netifyProtocolID = 435
	netifyProtoWorldOfWarcraft netifyProtocolID = 76
	netifyProtoBlizzard        netifyProtocolID = 433
)

// isNativeNonTCPUDPProtocol reports IP protocol numbers handled by
// Netify's nDPI non_tcp_udp dissector. These classifications are selected by
// the IP protocol field and do not require TCP/UDP ports.
func isNativeNonTCPUDPProtocol(protocol uint8) bool {
	switch protocol {
	case ipProtoICMP, ipProtoIGMP, ipProtoIPIP, ipProtoEGP,
		ipProtoGRE, ipProtoESP, ipProtoAH, ipProtoICMPv6,
		ipProtoOSPF, ipProtoPIM, ipProtoVRRP, ipProtoPGM, ipProtoSCTP, ipProtoUDPLite:
		return true
	default:
		return false
	}
}

// nativeNonTCPUDPProtocolNumbers is the bounded set accepted directly by
// Netify's nDPI non_tcp_udp dissector and by the native packet filter.
var nativeNonTCPUDPProtocolNumbers = []uint8{
	ipProtoICMP, ipProtoIGMP, ipProtoIPIP, ipProtoEGP,
	ipProtoGRE, ipProtoESP, ipProtoAH, ipProtoICMPv6,
	ipProtoOSPF, ipProtoPIM, ipProtoVRRP, ipProtoPGM, ipProtoSCTP, ipProtoUDPLite,
}

// nativeDPIIPProtocolApplication maps an IP protocol number to the public
// Netify application label used by the non-TCP/UDP nDPI dispatcher.
func nativeDPIIPProtocolApplication(protocol uint8) string {
	switch protocol {
	case ipProtoESP, ipProtoAH:
		return "IPSEC"
	case ipProtoGRE:
		return "GRE"
	case ipProtoICMP:
		return "ICMP"
	case ipProtoIGMP:
		return "IGMP"
	case ipProtoEGP:
		return "EGP"
	case ipProtoSCTP:
		return "SCTP"
	case ipProtoOSPF:
		return "OSPF"
	case ipProtoIPIP:
		return "IPinIP"
	case ipProtoICMPv6:
		return "ICMPv6"
	case ipProtoPGM:
		return "PGM"
	case ipProtoPIM:
		return "PIM"
	case ipProtoVRRP:
		return "VRRP"
	default:
		return ""
	}
}

type netifyProtocolInfo struct {
	ID                    netifyProtocolID
	MasterID              netifyProtocolID
	DetectorID            ndpiProtocolID // underlying nDPI detector ID; distinct from Netify app/master IDs
	Name                  string
	Master                string
	ApplicationID         uint32
	ApplicationTag        string
	ApplicationCategoryID uint32
	ProtocolCategoryID    uint32
}

// netifyProtocolByApp ports the Netify protocol namespace for the Go-native
// dissectors. Application protocols that nDPI exposes as children retain a
// separate master protocol (IPP over HTTP, TLS/DNS children or PROFINET over
// RPC); all other registered protocols are their own master. Names match Traffic Chart labels.
var netifyProtocolByApp = map[string]netifyProtocolInfo{
	"IPP":             {ID: netifyProtoIPP, MasterID: netifyProtoHTTP, DetectorID: ndpiProtoIPP, Name: "IPP", Master: "HTTP"},
	"Discord Call":    {ID: netifyProtoDiscordCall, MasterID: netifyProtoDiscordCall, DetectorID: ndpiProtoDiscordCall, Name: "DISCORD_CALL", Master: "DISCORD_CALL", ApplicationID: 10287, ApplicationTag: "netify.discord", ApplicationCategoryID: 17, ProtocolCategoryID: 24},
	"HTTP/2":          {ID: netifyProtoHTTP2, MasterID: netifyProtoHTTP2, DetectorID: ndpiProtoHTTP2, Name: "HTTP/2", Master: "HTTP/2"},
	"WebSocket":       {ID: netifyProtoWebSocket, MasterID: netifyProtoHTTP, DetectorID: ndpiProtoWebSocket, Name: "WEBSOCKET", Master: "HTTP"},
	"Sonos":           {ID: netifyProtoSonos, MasterID: netifyProtoSonos, DetectorID: ndpiProtoSonos, Name: "SONOS", Master: "SONOS", ApplicationID: 10364, ApplicationTag: "netify.sonos", ApplicationCategoryID: 33, ProtocolCategoryID: 9},
	"DingTalk":        {ID: netifyProtoDingTalk, MasterID: netifyProtoDingTalk, DetectorID: ndpiProtoDingTalk, Name: "DINGTALK", Master: "DINGTALK", ApplicationID: 12112, ApplicationTag: "netify.dingtalk", ApplicationCategoryID: 5, ProtocolCategoryID: 24},
	"Paltalk":         {ID: netifyProtoPaltalk, MasterID: netifyProtoPaltalk, DetectorID: ndpiProtoPaltalk, Name: "PALTALK", Master: "PALTALK", ApplicationID: 12113, ApplicationTag: "netify.paltalk", ApplicationCategoryID: 17, ProtocolCategoryID: 24},
	"MNDP":            {ID: netifyProtoMNDP, MasterID: netifyProtoMNDP, DetectorID: ndpiProtoMikroTik, Name: "MNDP", Master: "MNDP", ProtocolCategoryID: 14},
	"BitTorrent":      {ID: netifyProtoBitTorrent, MasterID: netifyProtoBitTorrent, DetectorID: ndpiProtoBitTorrent, Name: "BITTORRENT", Master: "BITTORRENT", ProtocolCategoryID: 5},
	"Gnutella":        {ID: netifyProtoGnutella, MasterID: netifyProtoGnutella, DetectorID: ndpiProtoGnutella, Name: "GNUTELLA", Master: "GNUTELLA", ProtocolCategoryID: 5},
	"eDonkey":         {ID: netifyProtoEDonkey, MasterID: netifyProtoEDonkey, DetectorID: ndpiProtoEDonkey, Name: "EDONKEY", Master: "EDONKEY", ProtocolCategoryID: 5},
	"Syncthing":       {ID: netifyProtoSyncthing, MasterID: netifyProtoSyncthing, DetectorID: ndpiProtoSyncthing, Name: "SYNCTHING", Master: "SYNCTHING", ProtocolCategoryID: 5},
	"XDMCP":           {ID: netifyProtoXDMCP, MasterID: netifyProtoXDMCP, DetectorID: ndpiProtoXDMCP, Name: "X-WINDOWS_DISPLAY", Master: "X-WINDOWS_DISPLAY", ProtocolCategoryID: 18},
	"HSRP":            {ID: netifyProtoHSRP, MasterID: netifyProtoHSRP, DetectorID: ndpiProtoHSRP, Name: "HSRP", Master: "HSRP", ProtocolCategoryID: 14},
	"TuyaLAN":         {ID: netifyProtoTuyaLAN, MasterID: netifyProtoTuyaLAN, DetectorID: ndpiProtoTuyaLP, Name: "TUYA_LAN", Master: "TUYA_LAN", ProtocolCategoryID: 9},
	"Mumble":          {ID: netifyProtoMumble, MasterID: netifyProtoMumble, DetectorID: ndpiProtoMumble, Name: "MUMBLE", Master: "MUMBLE", ProtocolCategoryID: 20},
	"RakNet":          {ID: netifyProtoRakNet, MasterID: netifyProtoRakNet, DetectorID: ndpiProtoRakNet, Name: "RAKNET", Master: "RAKNET", ProtocolCategoryID: 7},
	"LagoFast":        {ID: netifyProtoLagoFast, MasterID: netifyProtoLagoFast, DetectorID: ndpiProtoLagoFast, Name: "LagoFast", Master: "LagoFast", ApplicationID: 12335, ApplicationTag: "netify.lagofast", ApplicationCategoryID: 12, ProtocolCategoryID: 7},
	"GearUP":          {ID: netifyProtoGearUP, MasterID: netifyProtoGearUP, DetectorID: ndpiProtoGearUP, Name: "GearUP", Master: "GearUP", ApplicationID: 12336, ApplicationTag: "netify.gearup", ApplicationCategoryID: 12, ProtocolCategoryID: 7},
	"WorldOfWarcraft": {ID: netifyProtoWorldOfWarcraft, MasterID: netifyProtoWorldOfWarcraft, DetectorID: ndpiProtoBlizzard, Name: "WORLDOFWARCRAFT", Master: "WORLDOFWARCRAFT", ProtocolCategoryID: 7},
	"Blizzard":        {ID: netifyProtoBlizzard, MasterID: netifyProtoBlizzard, DetectorID: ndpiProtoBlizzard, Name: "BLIZZARD", Master: "BLIZZARD", ProtocolCategoryID: 7},
	"RTP":             {ID: netifyProtoRTP, MasterID: netifyProtoRTP, DetectorID: ndpiProtoRTP, Name: "RTP", Master: "RTP"},
	"RTCP":            {ID: netifyProtoRTCP, MasterID: netifyProtoRTCP, DetectorID: ndpiProtoRTCP, Name: "RTCP", Master: "RTCP"},
	"LineCall":        {ID: netifyProtoLineCall, MasterID: netifyProtoLineCall, DetectorID: ndpiProtoLineCall, Name: "LINE_CALL", Master: "LINE_CALL"},
	"FTP":             {ID: netifyProtoFTP, MasterID: netifyProtoFTP, DetectorID: ndpiProtocolID(netifyProtoFTP), Name: "FTP_CONTROL", Master: "FTP_CONTROL"},
	"IRC":             {ID: netifyProtoIRC, MasterID: netifyProtoIRC, DetectorID: ndpiProtoIRC, Name: "IRC", Master: "IRC"},
	"XMPP":            {ID: netifyProtoXMPP, MasterID: netifyProtoXMPP, DetectorID: ndpiProtoXMPP, Name: "XMPP", Master: "XMPP"},
	"TruPhone":        {ID: netifyProtoTruphone, MasterID: netifyProtoTruphone, DetectorID: ndpiProtoTruphone, Name: "TRUPHONE", Master: "TRUPHONE"},
	"RPC":             {ID: netifyProtoRPC, MasterID: netifyProtoRPC, DetectorID: ndpiProtoDCERPC, Name: "RPC", Master: "RPC"},
	"BGP":             {ID: netifyProtoBGP, MasterID: netifyProtoBGP, DetectorID: ndpiProtoBGP, Name: "BGP", Master: "BGP"},
	"BFD":             {ID: netifyProtoBFD, MasterID: netifyProtoBFD, DetectorID: ndpiProtoBFD, Name: "BFD", Master: "BFD"},
	"PTPv2":           {ID: netifyProtoPTPv2, MasterID: netifyProtoPTPv2, DetectorID: ndpiProtoPTPv2, Name: "PTPV2", Master: "PTPV2"},
	"RTPS":            {ID: netifyProtoRTPS, MasterID: netifyProtoRTPS, DetectorID: ndpiProtoRTPS, Name: "RTPS", Master: "RTPS"},
	"DICOM":           {ID: netifyProtoDICOM, MasterID: netifyProtoDICOM, DetectorID: ndpiProtoDICOM, Name: "DICOM", Master: "DICOM"},
	"OPC UA":          {ID: netifyProtoOPCUA, MasterID: netifyProtoOPCUA, DetectorID: ndpiProtoOPCUA, Name: "OPC_UA", Master: "OPC_UA"},
	"OpenFlow":        {ID: netifyProtoOpenFlow, MasterID: netifyProtoOpenFlow, DetectorID: ndpiProtoOpenFlow, Name: "OPENFLOW", Master: "OPENFLOW"},
	"Kafka":           {ID: netifyProtoKafka, MasterID: netifyProtoKafka, DetectorID: ndpiProtoKafka, Name: "APACHE_KAFKA", Master: "APACHE_KAFKA"},
	"STOMP":           {ID: netifyProtoSTOMP, MasterID: netifyProtoSTOMP, DetectorID: ndpiProtoSTOMP, Name: "STOMP", Master: "STOMP"},
	"PFCP":            {ID: netifyProtoPFCP, MasterID: netifyProtoPFCP, DetectorID: ndpiProtoPFCP, Name: "PFCP", Master: "PFCP"},
	"DLEP":            {ID: netifyProtoDLEP, MasterID: netifyProtoDLEP, DetectorID: ndpiProtoDLEP, Name: "DLEP", Master: "DLEP"},
	"S7comm":          {ID: netifyProtoS7Comm, MasterID: netifyProtoS7Comm, DetectorID: ndpiProtoS7Comm, Name: "S7COMM", Master: "S7COMM"},
	"S7commPlus":      {ID: netifyProtoS7Plus, MasterID: netifyProtoS7Plus, DetectorID: ndpiProtoS7Plus, Name: "S7COMM_PLUS", Master: "S7COMM_PLUS"},
	"ANSI C12.22":     {ID: netifyProtoC1222, MasterID: netifyProtoC1222, DetectorID: ndpiProtoC1222, Name: "C1222", Master: "C1222"},
	"Ceph":            {ID: netifyProtoCeph, MasterID: netifyProtoCeph, DetectorID: ndpiProtoCeph, Name: "CEPH", Master: "CEPH"},
	"KCP":             {ID: netifyProtoKCP, MasterID: netifyProtoKCP, DetectorID: ndpiProtoKCP, Name: "KCP", Master: "KCP"},
	"Radmin":          {ID: netifyProtoRadmin, MasterID: netifyProtoRadmin, DetectorID: ndpiProtoRadmin, Name: "RADMIN", Master: "RADMIN"},
	"Raft":            {ID: netifyProtoRaft, MasterID: netifyProtoRaft, DetectorID: ndpiProtoRaft, Name: "RAFT", Master: "RAFT"},
	"Roughtime":       {ID: netifyProtoRoughtime, MasterID: netifyProtoRoughtime, DetectorID: ndpiProtoRoughtime, Name: "ROUGHTIME", Master: "ROUGHTIME"},
	"Gearman":         {ID: netifyProtoGearman, MasterID: netifyProtoGearman, DetectorID: ndpiProtoGearman, Name: "GEARMAN", Master: "GEARMAN"},
	"NFS":             {ID: netifyProtoNFS, MasterID: netifyProtoNFS, DetectorID: ndpiProtoNFS, Name: "NFS", Master: "NFS"},
	"Syslog":          {ID: netifyProtoSyslog, MasterID: netifyProtoSyslog, DetectorID: ndpiProtoSyslog, Name: "SYSLOG", Master: "SYSLOG"},
	"Memcached":       {ID: netifyProtoMemcached, MasterID: netifyProtoMemcached, DetectorID: ndpiProtoMemcached, Name: "MEMCACHED", Master: "MEMCACHED"},
	"Modbus":          {ID: netifyProtoModbus, MasterID: netifyProtoModbus, DetectorID: ndpiProtoModbus, Name: "MODBUS", Master: "MODBUS"},
	"MongoDB":         {ID: netifyProtoMongoDB, MasterID: netifyProtoMongoDB, DetectorID: ndpiProtoMongoDB, Name: "MONGODB", Master: "MONGODB"},
	"RTSP":            {ID: netifyProtoRTSP, MasterID: netifyProtoRTSP, DetectorID: ndpiProtoRTSP, Name: "RTSP", Master: "RTSP"},
	"UMAS":            {ID: netifyProtoUMAS, MasterID: netifyProtoModbus, DetectorID: ndpiProtoModbus, Name: "UMAS", Master: "MODBUS"},
	"NATS":            {ID: netifyProtoNATS, MasterID: netifyProtoNATS, DetectorID: ndpiProtoNATS, Name: "NATS", Master: "NATS"},
	"AMQP":            {ID: netifyProtoAMQP, MasterID: netifyProtoAMQP, DetectorID: ndpiProtoAMQP, Name: "AMQP", Master: "AMQP"},
	"Cassandra":       {ID: netifyProtoCassandra, MasterID: netifyProtoCassandra, DetectorID: ndpiProtoCassandra, Name: "CASSANDRA", Master: "CASSANDRA"},
	"Kerberos":        {ID: netifyProtoKerberos, MasterID: netifyProtoKerberos, DetectorID: ndpiProtoKerberos, Name: "KERBEROS", Master: "KERBEROS"},
	"BACnet":          {ID: netifyProtoBACnet, MasterID: netifyProtoBACnet, DetectorID: ndpiProtoBACnet, Name: "BACNET", Master: "BACNET"},
	"DNP3":            {ID: netifyProtoDNP3, MasterID: netifyProtoDNP3, DetectorID: ndpiProtoDNP3, Name: "DNP3", Master: "DNP3"},
	"IEC104":          {ID: netifyProtoIEC104, MasterID: netifyProtoIEC104, DetectorID: ndpiProtoIEC60870, Name: "IEC60870/5/104", Master: "IEC60870/5/104"},
	"IEC62056":        {ID: netifyProtoIEC62056, MasterID: netifyProtoIEC62056, DetectorID: ndpiProtoIEC62056, Name: "IEC62056", Master: "IEC62056"},
	"FINS":            {ID: netifyProtoFINS, MasterID: netifyProtoFINS, DetectorID: ndpiProtoFINS, Name: "FINS", Master: "FINS"},
	"HART-IP":         {ID: netifyProtoHARTIP, MasterID: netifyProtoHARTIP, DetectorID: ndpiProtoHARTIP, Name: "HART-IP", Master: "HART-IP"},
	"CAN":             {ID: netifyProtoCAN, MasterID: netifyProtoCAN, DetectorID: ndpiProtoCAN, Name: "CAN", Master: "CAN"},
	"CIP":             {ID: netifyProtoCIP, MasterID: netifyProtoCIP, DetectorID: ndpiProtoCIP, Name: "CIP", Master: "CIP"},
	"KNXnet/IP":       {ID: netifyProtoKNXnetIP, MasterID: netifyProtoKNXnetIP, DetectorID: ndpiProtoKNXnetIP, Name: "KNXNET_IP", Master: "KNXNET_IP"},
	"PROFINET":        {ID: netifyProtoProfinet, MasterID: netifyProtoRPC, DetectorID: ndpiProtoProfinet, Name: "PROFINET", Master: "RPC"},
	"EtherNet/IP":     {ID: netifyProtoEtherNetIP, MasterID: netifyProtoEtherNetIP, DetectorID: ndpiProtoEtherNetIP, Name: "ETHERNET_IP", Master: "ETHERNET_IP"},
	"SOME/IP":         {ID: netifyProtoSOMEIP, MasterID: netifyProtoSOMEIP, DetectorID: ndpiProtoSOMEIP, Name: "SOMEIP", Master: "SOMEIP"},
	"Diameter":        {ID: netifyProtoDiameter, MasterID: netifyProtoDiameter, DetectorID: ndpiProtoDiameter, Name: "DIAMETER", Master: "DIAMETER"},
	"DNSCrypt":        {ID: netifyProtoDNSCrypt, MasterID: netifyProtoDNSCrypt, DetectorID: ndpiProtoDNSCrypt, Name: "DNSCRYPT", Master: "DNSCRYPT"},
	"H323":            {ID: netifyProtoH323, MasterID: netifyProtoH323, DetectorID: ndpiProtoH323, Name: "H323", Master: "H323"},
	"SOCKS":           {ID: netifyProtoSOCKS, MasterID: netifyProtoSOCKS, DetectorID: ndpiProtoSOCKS, Name: "SOCKS", Master: "SOCKS"},
	"ZMQ":             {ID: netifyProtoZMQ, MasterID: netifyProtoZMQ, DetectorID: ndpiProtoZMQ, Name: "ZMQ", Master: "ZMQ"},
	"LISP":            {ID: netifyProtoLISP, MasterID: netifyProtoLISP, DetectorID: ndpiProtoLISP, Name: "LISP", Master: "LISP"},
	"Zabbix":          {ID: netifyProtoZabbix, MasterID: netifyProtoZabbix, DetectorID: ndpiProtoZabbix, Name: "ZABBIX", Master: "ZABBIX"},
	"Munin":           {ID: netifyProtoMunin, MasterID: netifyProtoMunin, DetectorID: ndpiProtoMunin, Name: "MUNIN", Master: "MUNIN"},
	"Collectd":        {ID: netifyProtoCollectd, MasterID: netifyProtoCollectd, DetectorID: ndpiProtoCollectd, Name: "COLLECTD", Master: "COLLECTD"},
	"FIX":             {ID: netifyProtoFIX, MasterID: netifyProtoFIX, DetectorID: ndpiProtoFIX, Name: "FIX", Master: "FIX"},
	"DRDA":            {ID: netifyProtoDRDA, MasterID: netifyProtoDRDA, DetectorID: ndpiProtoDRDA, Name: "DRDA", Master: "DRDA"},
	"Z3950":           {ID: netifyProtoZ3950, MasterID: netifyProtoZ3950, DetectorID: ndpiProtoZ3950, Name: "Z3950", Master: "Z3950"},
	"FastCGI":         {ID: netifyProtoFastCGI, MasterID: netifyProtoFastCGI, DetectorID: ndpiProtoFastCGI, Name: "FASTCGI", Master: "FASTCGI"},
	"IPSEC":           {ID: netifyProtoIPSEC, MasterID: netifyProtoIPSEC, DetectorID: ndpiProtocolID(netifyProtoIPSEC), Name: "IPSEC", Master: "IPSEC"},
	"GRE":             {ID: netifyProtoIPGRE, MasterID: netifyProtoIPGRE, DetectorID: ndpiProtocolID(netifyProtoIPGRE), Name: "GRE", Master: "GRE"},
	"ICMP":            {ID: netifyProtoIPICMP, MasterID: netifyProtoIPICMP, DetectorID: ndpiProtocolID(netifyProtoIPICMP), Name: "ICMP", Master: "ICMP"},
	"IGMP":            {ID: netifyProtoIPIGMP, MasterID: netifyProtoIPIGMP, DetectorID: ndpiProtocolID(netifyProtoIPIGMP), Name: "IGMP", Master: "IGMP"},
	"EGP":             {ID: netifyProtoIPEG, MasterID: netifyProtoIPEG, DetectorID: ndpiProtocolID(netifyProtoIPEG), Name: "EGP", Master: "EGP"},
	"SCTP":            {ID: netifyProtoIPSCTP, MasterID: netifyProtoIPSCTP, DetectorID: ndpiProtocolID(netifyProtoIPSCTP), Name: "SCTP", Master: "SCTP"},
	"OSPF":            {ID: netifyProtoIPOSPF, MasterID: netifyProtoIPOSPF, DetectorID: ndpiProtocolID(netifyProtoIPOSPF), Name: "OSPF", Master: "OSPF"},
	"IPinIP":          {ID: netifyProtoIPIP, MasterID: netifyProtoIPIP, DetectorID: ndpiProtocolID(netifyProtoIPIP), Name: "IPinIP", Master: "IPinIP"},
	"ICMPv6":          {ID: netifyProtoIPICMPv6, MasterID: netifyProtoIPICMPv6, DetectorID: ndpiProtocolID(netifyProtoIPICMPv6), Name: "ICMPv6", Master: "ICMPv6"},
	"PGM":             {ID: netifyProtoIPPGM, MasterID: netifyProtoIPPGM, DetectorID: ndpiProtoIPPGM, Name: "PGM", Master: "PGM"},
	"PIM":             {ID: netifyProtoIPPIM, MasterID: netifyProtoIPPIM, DetectorID: ndpiProtoIPPIM, Name: "PIM", Master: "PIM"},
	"VRRP":            {ID: netifyProtoIPVRRP, MasterID: netifyProtoIPVRRP, DetectorID: ndpiProtocolID(netifyProtoIPVRRP), Name: "VRRP", Master: "VRRP"},
	"FTP_DATA":        {ID: netifyProtoFTPData, MasterID: netifyProtoFTPData, DetectorID: ndpiProtocolID(netifyProtoFTPData), Name: "FTP_DATA", Master: "FTP_DATA"},
	"POP3":            {ID: netifyProtoPOP, MasterID: netifyProtoPOP, DetectorID: ndpiProtocolID(netifyProtoPOP), Name: "MAIL_POP", Master: "MAIL_POP"},
	"SMTP":            {ID: netifyProtoSMTP, MasterID: netifyProtoSMTP, DetectorID: ndpiProtocolID(netifyProtoSMTP), Name: "MAIL_SMTP", Master: "MAIL_SMTP"},
	"IMAP":            {ID: netifyProtoIMAP, MasterID: netifyProtoIMAP, DetectorID: ndpiProtocolID(netifyProtoIMAP), Name: "MAIL_IMAP", Master: "MAIL_IMAP"},
	"DNS":             {ID: netifyProtoDNS, MasterID: netifyProtoDNS, DetectorID: ndpiProtocolID(netifyProtoDNS), Name: "DNS", Master: "DNS"},
	"HTTP":            {ID: netifyProtoHTTP, MasterID: netifyProtoHTTP, DetectorID: ndpiProtocolID(netifyProtoHTTP), Name: "HTTP", Master: "HTTP"},
	"mDNS":            {ID: netifyProtoMDNS, MasterID: netifyProtoDNS, DetectorID: ndpiProtocolID(netifyProtoMDNS), Name: "MDNS", Master: "DNS"},
	"NTP":             {ID: netifyProtoNTP, MasterID: netifyProtoNTP, DetectorID: ndpiProtocolID(netifyProtoNTP), Name: "NTP", Master: "NTP"},
	"NETBIOS":         {ID: netifyProtoNETBIOS, MasterID: netifyProtoNETBIOS, DetectorID: ndpiProtocolID(netifyProtoNETBIOS), Name: "NETBIOS", Master: "NETBIOS"},
	"SSDP":            {ID: netifyProtoSSDP, MasterID: netifyProtoSSDP, DetectorID: ndpiProtocolID(netifyProtoSSDP), Name: "SSDP", Master: "SSDP"},
	"SNMP":            {ID: netifyProtoSNMP, MasterID: netifyProtoSNMP, DetectorID: ndpiProtocolID(netifyProtoSNMP), Name: "SNMP", Master: "SNMP"},
	"DHCP":            {ID: netifyProtoDHCP, MasterID: netifyProtoDHCP, DetectorID: ndpiProtocolID(netifyProtoDHCP), Name: "DHCP", Master: "DHCP"},
	"PostgreSQL":      {ID: netifyProtoPostgres, MasterID: netifyProtoPostgres, DetectorID: ndpiProtocolID(netifyProtoPostgres), Name: "POSTGRES", Master: "POSTGRES"},
	"MySQL":           {ID: netifyProtoMySQL, MasterID: netifyProtoMySQL, DetectorID: ndpiProtocolID(netifyProtoMySQL), Name: "MYSQL", Master: "MYSQL"},
	"CoAP":            {ID: netifyProtoCoAP, MasterID: netifyProtoCoAP, DetectorID: ndpiProtocolID(netifyProtoCoAP), Name: "COAP", Master: "COAP"},
	"SMBV1":           {ID: netifyProtoSMBV1, MasterID: netifyProtoNETBIOS, DetectorID: ndpiProtocolID(netifyProtoSMBV1), Name: "SMBV1", Master: "NETBIOS"},
	"SMBV23":          {ID: netifyProtoSMBV23, MasterID: netifyProtoNETBIOS, DetectorID: ndpiProtocolID(netifyProtoSMBV23), Name: "SMBV23", Master: "NETBIOS"},
	"RDP":             {ID: netifyProtoRDP, MasterID: netifyProtoRDP, DetectorID: ndpiProtocolID(netifyProtoRDP), Name: "RDP", Master: "RDP"},
	"RSH":             {ID: netifyProtoRSH, MasterID: netifyProtoRSH, DetectorID: ndpiProtoRSH, Name: "RSH", Master: "RSH"},
	"TELNET":          {ID: netifyProtoTelnet, MasterID: netifyProtoTelnet, DetectorID: ndpiProtoTelnet, Name: "TELNET", Master: "TELNET"},
	"TLS":             {ID: netifyProtoTLS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "TLS", Master: "TLS"},
	"SSH":             {ID: netifyProtoSSH, MasterID: netifyProtoSSH, DetectorID: ndpiProtocolID(netifyProtoSSH), Name: "SSH", Master: "SSH"},
	"TFTP":            {ID: netifyProtoTFTP, MasterID: netifyProtoTFTP, DetectorID: ndpiProtocolID(netifyProtoTFTP), Name: "TFTP", Master: "TFTP"},
	"SIP":             {ID: netifyProtoSIP, MasterID: netifyProtoSIP, DetectorID: ndpiProtocolID(netifyProtoSIP), Name: "SIP", Master: "SIP"},
	"STUN":            {ID: netifyProtoSTUN, MasterID: netifyProtoSTUN, DetectorID: ndpiProtocolID(netifyProtoSTUN), Name: "STUN", Master: "STUN"},
	"DOH":             {ID: netifyProtoDOH, MasterID: netifyProtoDOH, DetectorID: 0, Name: "DOH", Master: "DOH"},
	"DOQ":             {ID: netifyProtoDOQ, MasterID: netifyProtoDOQ, DetectorID: ndpiProtoDOHDOT, Name: "DOQ", Master: "DOQ"},
	"TURN":            {ID: netifyProtoSTUN, MasterID: netifyProtoSTUN, DetectorID: ndpiProtocolID(netifyProtoSTUN), Name: "STUN", Master: "STUN"},
	"DHCPv6":          {ID: netifyProtoDHCPv6, MasterID: netifyProtoDHCPv6, DetectorID: ndpiProtocolID(netifyProtoDHCPv6), Name: "DHCPV6", Master: "DHCPV6"},
	"LDAP":            {ID: netifyProtoLDAP, MasterID: netifyProtoLDAP, DetectorID: ndpiProtocolID(netifyProtoLDAP), Name: "LDAP", Master: "LDAP"},
	"RADIUS":          {ID: netifyProtoRADIUS, MasterID: netifyProtoRADIUS, DetectorID: ndpiProtocolID(netifyProtoRADIUS), Name: "RADIUS", Master: "RADIUS"},
	"LLMNR":           {ID: netifyProtoLLMNR, MasterID: netifyProtoDNS, DetectorID: ndpiProtocolID(netifyProtoLLMNR), Name: "LLMNR", Master: "DNS"},
	"OpenVPN":         {ID: netifyProtoOpenVPN, MasterID: netifyProtoOpenVPN, DetectorID: ndpiProtocolID(netifyProtoOpenVPN), Name: "OPENVPN", Master: "OPENVPN"},
	"Redis":           {ID: netifyProtoRedis, MasterID: netifyProtoRedis, DetectorID: ndpiProtocolID(netifyProtoRedis), Name: "REDIS", Master: "REDIS"},
	"QUIC":            {ID: netifyProtoQUIC, MasterID: netifyProtoQUIC, DetectorID: ndpiProtocolID(netifyProtoQUIC), Name: "QUIC", Master: "QUIC"},
	"HTTPS":           {ID: netifyProtoHTTPS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "HTTPS", Master: "TLS"},
	"WireGuard":       {ID: netifyProtoWireGuard, MasterID: netifyProtoWireGuard, DetectorID: ndpiProtocolID(netifyProtoWireGuard), Name: "WIREGUARD", Master: "WIREGUARD"},
	"MQTT":            {ID: netifyProtoMQTT, MasterID: netifyProtoMQTT, DetectorID: ndpiProtocolID(netifyProtoMQTT), Name: "MQTT", Master: "MQTT"},
	"FTPS":            {ID: netifyProtoFTPS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "FTPS", Master: "TLS"},
	"FTPS_DATA":       {ID: netifyProtoFTPSData, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "FTPS_DATA", Master: "TLS"},
	"POPS":            {ID: netifyProtoPOPS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "MAIL_POPS", Master: "TLS"},
	"SMTPS":           {ID: netifyProtoSMTPS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "MAIL_SMTPS", Master: "TLS"},
	"IMAPS":           {ID: netifyProtoIMAPS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "MAIL_IMAPS", Master: "TLS"},
	"MQTTS":           {ID: netifyProtoMQTTS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "MQTTS", Master: "TLS"},
	"NNTPS":           {ID: netifyProtoNNTPS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "NNTPS", Master: "TLS"},
	"DOT":             {ID: netifyProtoDOT, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "DOT", Master: "TLS"},
	"SIPS":            {ID: netifyProtoSIPS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "SIPS", Master: "TLS"},
	"IRCS":            {ID: netifyProtoIRCS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "IRCS", Master: "TLS"},
	"SYSLOGS":         {ID: netifyProtoSyslogS, MasterID: netifyProtoTLS, DetectorID: ndpiProtocolID(netifyProtoTLS), Name: "SYSLOGS", Master: "TLS"},
}

// netifyTLSServicePorts is the TLS->application remapping table used by the
// Netify nDPI adapter. Ports select a result only after a TLS ClientHello has
// passed record and handshake validation; a bare port number never labels a
// flow. The set is intentionally separate from the broader SNI capture list.
var netifyTLSServicePorts = map[uint16]string{
	53:   "DOT",
	443:  "HTTPS",
	465:  "SMTPS",
	563:  "NNTPS",
	585:  "IMAPS",
	587:  "SMTPS",
	853:  "DOT",
	989:  "FTPS_DATA",
	990:  "FTPS",
	993:  "IMAPS",
	995:  "POPS",
	1883: "MQTTS",
	5061: "SIPS",
	6514: "SYSLOGS",
	6697: "IRCS",
	8883: "MQTTS",
}

// netifyTLSALPNApplications ports Netify Agent 4.5.13's nd-tls-alpn.h.
// This table is applied to the server-selected ALPN, not the client's offered
// ALPN list. Several entries deliberately refine TLS to a different master
// protocol (for example ftp -> FTP_DATA, coap -> COAP, smb -> SMBV23).
var netifyTLSALPNApplications = map[string]string{
	"http/0.9": "HTTPS", "http/1.0": "HTTPS", "http/1.1": "HTTPS",
	"spdy/1": "QUIC", "spdy/2": "QUIC", "spdy/3": "QUIC",
	"stun.turn": "STUN", "stun.nat-discovery": "STUN",
	"h2": "HTTPS", "h2c": "HTTPS", "webrtc": "TLS", "c-webrtc": "TLS",
	"ftp": "FTP_DATA", "imap": "IMAPS", "pop3": "POPS", "managesieve": "TLS",
	"coap": "CoAP", "xmpp-client": "TLS", "xmpp-server": "TLS", "acme-tls/1": "TLS",
	"mqtt": "MQTTS", "dot": "DOH", "doq": "DOQ", "ntske/1": "TLS",
	"sunrpc": "TLS", "h3": "QUIC", "smb": "SMBV23", "irc": "IRCS",
}

func netifyTLSALPNApplication(alpn string) (string, bool) {
	app, ok := netifyTLSALPNApplications[alpn]
	return app, ok
}

func netifyTLSApplication(port uint16, selectedALPN string) string {
	// The Netify adapter first identifies the TLS master detector, then lets
	// ProcessALPN refine the application from the server-selected ALPN. The
	// TLS service-port map remains the fallback when no recognized selection
	// is visible (notably TLS 1.3, where EncryptedExtensions is encrypted).
	if app, ok := netifyTLSALPNApplication(selectedALPN); ok {
		return app
	}
	if app := netifyTLSServicePorts[port]; app != "" {
		return app
	}
	return "TLS"
}

func netifyProtocolForApp(app string) (netifyProtocolInfo, bool) {
	info, ok := netifyProtocolByApp[app]
	return info, ok
}

func netifyProtocolInfoByID(id uint16) (netifyProtocolInfo, bool) {
	return netifyProtocolByID(netifyProtocolID(id))
}

func parseNetifyProtocolSelector(raw string) (uint16, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	// Netify's adapter uses strtoul(..., base=0): decimal, 0x-prefixed
	// hexadecimal and leading-zero octal selectors are accepted.
	value, err := strconv.ParseUint(raw, 0, 16)
	return uint16(value), err == nil
}

// netifyProtocolPolicy mirrors the nDPI detection bitmask semantics used by
// Netify Agent: ALL establishes the default bitmask state and a Netify
// protocol selector is reverse-mapped to the underlying nDPI detector ID.
// This is not a label inheritance system: all TLS service-port remaps use the
// TLS detector bit, while mDNS and LLMNR have their own detector bits.
type netifyProtocolPolicy struct {
	defaultAllow  bool
	overrides     map[ndpiProtocolID]bool // underlying nDPI detector ID -> enabled
	nameOverrides map[string]bool         // name-only applications without public Netify IDs
}

func defaultNetifyProtocolPolicy() netifyProtocolPolicy {
	return netifyProtocolPolicy{defaultAllow: true, overrides: make(map[ndpiProtocolID]bool), nameOverrides: make(map[string]bool)}
}

// netifyProtocolSelectorID resolves a normalized Netify protocol selector
// against the canonical app registry. The reverse index used in earlier
// versions duplicated every app/display name in another startup map even
// though selectors are parsed only when configuration is loaded.
func netifyProtocolSelectorID(selector string) (netifyProtocolID, bool) {
	selector = strings.ToUpper(strings.TrimSpace(selector))
	switch selector {
	case "X-WINDOWS DISPLAY", "X-WINDOWS-DISPLAY":
		return netifyProtoXDMCP, true
	}
	for app, info := range netifyProtocolByApp {
		if selector == strings.ToUpper(app) || selector == strings.ToUpper(info.Name) {
			return info.ID, true
		}
	}
	return 0, false
}

// netifyDetectorByProtocolID is the supported subset of Netify's
// nd_ndpi_proto_find(unsigned netifyID) reverse mapping. Keys are Netify IDs;
// values are nDPI detector IDs. Only detectors implemented by the Go adapter
// are represented. In particular, synthetic TLS-port children are omitted.
var netifyDetectorByProtocolID = map[netifyProtocolID]ndpiProtocolID{
	netifyProtoIPP:             ndpiProtoIPP,
	netifyProtoHTTP2:           ndpiProtoHTTP2,
	netifyProtoWebSocket:       ndpiProtoWebSocket,
	netifyProtoSonos:           ndpiProtoSonos,
	netifyProtoDingTalk:        ndpiProtoDingTalk,
	netifyProtoPaltalk:         ndpiProtoPaltalk,
	netifyProtoMNDP:            ndpiProtoMikroTik,
	netifyProtoBitTorrent:      ndpiProtoBitTorrent,
	netifyProtoGnutella:        ndpiProtoGnutella,
	netifyProtoEDonkey:         ndpiProtoEDonkey,
	netifyProtoSyncthing:       ndpiProtoSyncthing,
	netifyProtoXDMCP:           ndpiProtoXDMCP,
	netifyProtoHSRP:            ndpiProtoHSRP,
	netifyProtoTuyaLAN:         ndpiProtoTuyaLP,
	netifyProtoMumble:          ndpiProtoMumble,
	netifyProtoRakNet:          ndpiProtoRakNet,
	netifyProtoLagoFast:        ndpiProtoLagoFast,
	netifyProtoGearUP:          ndpiProtoGearUP,
	netifyProtoWorldOfWarcraft: ndpiProtoBlizzard,
	netifyProtoBlizzard:        ndpiProtoBlizzard,
	netifyProtoRTP:             ndpiProtoRTP,
	netifyProtoRTCP:            ndpiProtoRTCP,
	netifyProtoLineCall:        ndpiProtoLineCall,
	netifyProtoFTP:             ndpiProtocolID(netifyProtoFTP),
	netifyProtoIRC:             ndpiProtoIRC,
	netifyProtoXMPP:            ndpiProtoXMPP,
	netifyProtoTruphone:        ndpiProtoTruphone,
	netifyProtoRPC:             ndpiProtoDCERPC,
	netifyProtoBGP:             ndpiProtoBGP,
	netifyProtoBFD:             ndpiProtoBFD,
	netifyProtoPTPv2:           ndpiProtoPTPv2,
	netifyProtoRTPS:            ndpiProtoRTPS,
	netifyProtoDICOM:           ndpiProtoDICOM,
	netifyProtoOPCUA:           ndpiProtoOPCUA,
	netifyProtoOpenFlow:        ndpiProtoOpenFlow,
	netifyProtoKafka:           ndpiProtoKafka,
	netifyProtoSTOMP:           ndpiProtoSTOMP,
	netifyProtoPFCP:            ndpiProtoPFCP,
	netifyProtoDLEP:            ndpiProtoDLEP,
	netifyProtoS7Comm:          ndpiProtoS7Comm,
	netifyProtoS7Plus:          ndpiProtoS7Plus,
	netifyProtoC1222:           ndpiProtoC1222,
	netifyProtoCeph:            ndpiProtoCeph,
	netifyProtoKCP:             ndpiProtoKCP,
	netifyProtoRadmin:          ndpiProtoRadmin,
	netifyProtoRaft:            ndpiProtoRaft,
	netifyProtoRoughtime:       ndpiProtoRoughtime,
	netifyProtoGearman:         ndpiProtoGearman,
	netifyProtoNFS:             ndpiProtoNFS,
	netifyProtoSyslog:          ndpiProtoSyslog,
	netifyProtoMemcached:       ndpiProtoMemcached,
	netifyProtoModbus:          ndpiProtoModbus,
	netifyProtoMongoDB:         ndpiProtoMongoDB,
	netifyProtoRTSP:            ndpiProtoRTSP,
	netifyProtoUMAS:            ndpiProtoModbus,
	netifyProtoNATS:            ndpiProtoNATS,
	netifyProtoAMQP:            ndpiProtoAMQP,
	netifyProtoCassandra:       ndpiProtoCassandra,
	netifyProtoKerberos:        ndpiProtoKerberos,
	netifyProtoBACnet:          ndpiProtoBACnet,
	netifyProtoDNP3:            ndpiProtoDNP3,
	netifyProtoIEC104:          ndpiProtoIEC60870,
	netifyProtoIEC62056:        ndpiProtoIEC62056,
	netifyProtoFINS:            ndpiProtoFINS,
	netifyProtoHARTIP:          ndpiProtoHARTIP,
	netifyProtoCAN:             ndpiProtoCAN,
	netifyProtoCIP:             ndpiProtoCIP,
	netifyProtoKNXnetIP:        ndpiProtoKNXnetIP,
	netifyProtoProfinet:        ndpiProtoProfinet,
	netifyProtoEtherNetIP:      ndpiProtoEtherNetIP,
	netifyProtoSOMEIP:          ndpiProtoSOMEIP,
	netifyProtoDiameter:        ndpiProtoDiameter,
	netifyProtoDNSCrypt:        ndpiProtoDNSCrypt,
	netifyProtoH323:            ndpiProtoH323,
	netifyProtoSOCKS:           ndpiProtoSOCKS,
	netifyProtoZMQ:             ndpiProtoZMQ,
	netifyProtoLISP:            ndpiProtoLISP,
	netifyProtoZabbix:          ndpiProtoZabbix,
	netifyProtoMunin:           ndpiProtoMunin,
	netifyProtoCollectd:        ndpiProtoCollectd,
	netifyProtoFIX:             ndpiProtoFIX,
	netifyProtoDRDA:            ndpiProtoDRDA,
	netifyProtoZ3950:           ndpiProtoZ3950,
	netifyProtoFastCGI:         ndpiProtoFastCGI,
	netifyProtoIPSEC:           ndpiProtocolID(netifyProtoIPSEC),
	netifyProtoIPGRE:           ndpiProtocolID(netifyProtoIPGRE),
	netifyProtoIPICMP:          ndpiProtocolID(netifyProtoIPICMP),
	netifyProtoIPIGMP:          ndpiProtocolID(netifyProtoIPIGMP),
	netifyProtoIPEG:            ndpiProtocolID(netifyProtoIPEG),
	netifyProtoIPSCTP:          ndpiProtocolID(netifyProtoIPSCTP),
	netifyProtoIPOSPF:          ndpiProtocolID(netifyProtoIPOSPF),
	netifyProtoIPIP:            ndpiProtocolID(netifyProtoIPIP),
	netifyProtoIPICMPv6:        ndpiProtocolID(netifyProtoIPICMPv6),
	netifyProtoIPPGM:           ndpiProtoIPPGM,
	netifyProtoIPPIM:           ndpiProtoIPPIM,
	netifyProtoIPVRRP:          ndpiProtocolID(netifyProtoIPVRRP),
	netifyProtoFTPData:         ndpiProtocolID(netifyProtoFTPData),
	netifyProtoPOP:             ndpiProtocolID(netifyProtoPOP),
	netifyProtoSMTP:            ndpiProtocolID(netifyProtoSMTP),
	netifyProtoIMAP:            ndpiProtocolID(netifyProtoIMAP),
	netifyProtoDNS:             ndpiProtocolID(netifyProtoDNS),
	netifyProtoHTTP:            ndpiProtocolID(netifyProtoHTTP),
	netifyProtoMDNS:            ndpiProtocolID(netifyProtoMDNS),
	netifyProtoNTP:             ndpiProtocolID(netifyProtoNTP),
	netifyProtoNETBIOS:         ndpiProtocolID(netifyProtoNETBIOS),
	netifyProtoSSDP:            ndpiProtocolID(netifyProtoSSDP),
	netifyProtoSNMP:            ndpiProtocolID(netifyProtoSNMP),
	netifyProtoDHCP:            ndpiProtocolID(netifyProtoDHCP),
	netifyProtoPostgres:        ndpiProtocolID(netifyProtoPostgres),
	netifyProtoMySQL:           ndpiProtocolID(netifyProtoMySQL),
	netifyProtoCoAP:            ndpiProtocolID(netifyProtoCoAP),
	netifyProtoSMBV1:           ndpiProtocolID(netifyProtoSMBV1),
	netifyProtoSMBV23:          ndpiProtocolID(netifyProtoSMBV23),
	netifyProtoRDP:             ndpiProtocolID(netifyProtoRDP),
	netifyProtoTLS:             ndpiProtocolID(netifyProtoTLS),
	netifyProtoSSH:             ndpiProtocolID(netifyProtoSSH),
	netifyProtoTFTP:            ndpiProtocolID(netifyProtoTFTP),
	netifyProtoSIP:             ndpiProtocolID(netifyProtoSIP),
	netifyProtoDHCPv6:          ndpiProtocolID(netifyProtoDHCPv6),
	netifyProtoLDAP:            ndpiProtocolID(netifyProtoLDAP),
	netifyProtoRADIUS:          ndpiProtocolID(netifyProtoRADIUS),
	netifyProtoLLMNR:           ndpiProtocolID(netifyProtoLLMNR),
	netifyProtoSTUN:            ndpiProtocolID(netifyProtoSTUN),
	netifyProtoDOQ:             ndpiProtoDOHDOT,
	netifyProtoOpenVPN:         ndpiProtocolID(netifyProtoOpenVPN),
	netifyProtoRedis:           ndpiProtocolID(netifyProtoRedis),
	netifyProtoQUIC:            ndpiProtocolID(netifyProtoQUIC),
	netifyProtoWireGuard:       ndpiProtocolID(netifyProtoWireGuard),
	netifyProtoMQTT:            ndpiProtocolID(netifyProtoMQTT),
	netifyProtoRSH:             ndpiProtoRSH,
	netifyProtoTelnet:          ndpiProtoTelnet,
}

// parseNetifyProtocolPolicy accepts a compact UCI/environment representation
// of Netify's [protocols] key/value section, e.g.
// "ALL=include,HTTP=exclude,HTTPS=include". Unknown protocol names are
// ignored, just as Netify's adapter ignores names it cannot resolve. Malformed
// actions or entries are returned as errors so capture can fail closed.
func parseNetifyProtocolPolicy(raw string) (netifyProtocolPolicy, error) {
	policy := defaultNetifyProtocolPolicy()
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return policy, nil
	}
	policy.overrides = make(map[ndpiProtocolID]bool)
	seenDirective := false
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		parts := strings.SplitN(token, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return netifyProtocolPolicy{}, fmt.Errorf("invalid nDPI protocol directive %q", token)
		}
		selector := strings.ToUpper(strings.TrimSpace(parts[0]))
		action := strings.ToLower(strings.TrimSpace(parts[1]))
		allow := false
		switch action {
		case "include":
			allow = true
		case "exclude":
			allow = false
		default:
			return netifyProtocolPolicy{}, fmt.Errorf("invalid nDPI protocol action %q for %q", action, selector)
		}
		seenDirective = true
		if selector == "ALL" {
			policy.defaultAllow = allow
			continue
		}
		if selector == "SMB" {
			// Netify accepts SMB as a family selector. It controls both
			// independently detected nDPI children (SMBV1 and SMBV23).
			for _, id := range []netifyProtocolID{netifyProtoSMBV1, netifyProtoSMBV23} {
				if detectorID, ok := netifyDetectorByProtocolID[id]; ok {
					policy.overrides[detectorID] = allow
				}
			}
			continue
		}
		if nameOnly, known := nativeNameOnlyApplicationSelector(selector); known {
			if policy.nameOverrides == nil {
				policy.nameOverrides = make(map[string]bool)
			}
			policy.nameOverrides[nameOnly] = allow
			continue
		}
		protocolID, known := netifyProtocolSelectorID(selector)
		if !known {
			if numeric, ok := parseNetifyProtocolSelector(selector); ok {
				protocolID = netifyProtocolID(numeric)
				_, known = netifyProtocolByID(protocolID)
			}
		}
		if !known {
			continue
		}
		detectorID, mapped := netifyDetectorByProtocolID[protocolID]
		if !mapped {
			// Netify recognizes the selector name, but its nDPI adapter cannot
			// turn it into a detector bit (for example synthetic HTTPS port map).
			continue
		}
		policy.overrides[detectorID] = allow
	}
	if !seenDirective {
		return netifyProtocolPolicy{}, fmt.Errorf("nDPI protocol policy contains no directives")
	}
	return policy, nil
}

func netifyProtocolByID(id netifyProtocolID) (netifyProtocolInfo, bool) {
	for _, info := range netifyProtocolByApp {
		if info.ID == id {
			return info, true
		}
	}
	return netifyProtocolInfo{}, false
}

// nativeNameOnlyApplications lists applications this port detects but for which
// no verified public Netify protocol ID is available. They are recorded with
// protocol/master ID 0 and can be controlled by name or by ALL policy.
var nativeNameOnlyApplications = map[string]bool{
	// These nDPI-6.0-derived detector/application labels have no verified Netify
	// protocol IDs in the public catalog. They remain name-only labels.
	"JSON":           true,
	"MessagePack":    true,
	"Meshtastic":     true,
	"SBE":            true,
	"Iris":           true,
	"NetMotion":      true,
	"Nebula":         true,
	"Yggdrasil":      true,
	"Discord":        true,
	"Free Fire":      true,
	"Github":         true,
	"AnyDesk":        true,
	"Libp2p":         true,
	"GithubCopilot":  true,
	"GithubPackages": true,
	"GithubActions":  true,
	"YouTubeKids":    true,
	"Proton":         true,
	"ProtonVPN":      true,
	"ProtonMail":     true,
	"ProtonPass":     true,
	"ProtonDrive":    true,
	"ProtonCalendar": true,
	"ProtonDocs":     true,
	"ProtonWallet":   true,
	"ProtonLumo":     true,
	"ProtonMeet":     true,
}

// nativeNameOnlyApplicationSelector resolves the configuration spelling of
// a name-only app without maintaining a second uppercase copy of the set.
// This lookup runs only while parsing configuration, not on the packet path.
func nativeNameOnlyApplicationSelector(selector string) (string, bool) {
	selector = strings.ToUpper(strings.TrimSpace(selector))
	for app := range nativeNameOnlyApplications {
		if selector == strings.ToUpper(app) {
			return app, true
		}
	}
	return "", false
}

func (policy netifyProtocolPolicy) Allows(app string) bool {
	info, known := netifyProtocolForApp(app)
	if !known {
		if !nativeNameOnlyApplications[app] {
			return false
		}
		if allow, exists := policy.nameOverrides[app]; exists {
			return allow
		}
		return policy.defaultAllow
	}
	if allow, exists := policy.overrides[info.DetectorID]; exists {
		return allow
	}
	return policy.defaultAllow
}
