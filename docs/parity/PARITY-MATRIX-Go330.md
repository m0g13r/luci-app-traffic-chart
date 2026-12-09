# Paritätsmatrix Go330 – sechs nDPI-4.14-Dissectoren plus UMAS

| Funktion | Go330-Stand | Grenze / Nachweis |
|---|---|---|
| NFS | Teilweise portiert | ONC-RPC CALL, RPC v2, NFS/MOUNT/Portmapper IDs, TCP last-fragment marker und UDP header; keine TCP record reassembly |
| Syslog | Teilweise portiert | PRI-/Header-Heuristik über TCP/UDP; keine komplette RFC-5424-/3164-Semantik |
| Memcached | Teilweise portiert | Textbefehle/-antworten, zwei Flow-Treffer, separater TCP-/UDP-Zähler; kein binäres Memcached-Protokoll |
| Modbus | Teilweise portiert | TCP/502 MBAP length + Protocol ID; keine vollständige Funktionscode-Semantik |
| UMAS | Portiert für Modbus-Funktionscode 0x5A | Netify-ID 372, nDPI-Protokoll-ID 364, Detector-Bit 44 (Modbus), Master 44; Policy-Bit mit Modbus geteilt |
| MongoDB | Teilweise portiert | 16-Byte-Header, erlaubte Opcode-Gruppen, OP_REPLY Flags; bis Payload-Paket 6; keine BSON-Strukturprüfung |
| RTSP | Teilweise portiert | Request-/Response-Zeilen, Tunnelmarker und begrenzte Gegenrichtungsheuristik; keine RTP-/RTCP-/RDT-Sessionkorrelation |
| Netify-/nDPI-ID-Trennung | Portiert | Netify-/nDPI-Protokoll-IDs getrennt; MongoDB 280/60, UMAS 372/364 und Detector-Bit 44 mit Master 44 |
| Policy-Selektoren | Portiert | Text-/numerische Protokollauswahl und Reverse-Zuordnung ergänzt |
| Linux-BPF | Portiert | TCP 111/2049/514/11211/502/27017/554, UDP 111/2049/514/11211/554 |
| Allgemeine TCP-Reassembly | Offen | Für NFS-, Syslog-, Modbus-, MongoDB- und RTSP-Payloads keine neue universelle Reassembly |
| Vollständige nDPI-/Netify-Parität | Offen | Weitere Dissectoren, Metadaten, Risiken, Kategorien, Give-up-/Pluginverhalten fehlen |
| Verifikation | Fokussiert | Go330-Erkennungs-, Flow-, Policy-, ID-, Parser- und BPF-Tests gezielt bestanden; paketweite und vollständige Tests noch nicht bestätigt |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
