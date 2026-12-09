# Paritätsmatrix Go334 – Kerberos-TGS-REP und Extra-Packet-Callback

| Funktion | Go334-Stand | Grenze / Nachweis |
|---|---|---|
| Kerberos TCP/UDP-Erkennung | Aus Go332 übernommen | Port 88, TCP-Längenpräfix, Body-Grenze und ASN.1-Nachrichtentypfenster |
| AS-REQ Realm / Domain / Username / Hostname | Aus Go333 übernommen | nDPI-Offset-/Markerpfad und bisheriges Go333-Feldlimit |
| TGS-REQ Realm / Domain | Aus Go333 übernommen | nDPI-Service-Principal-Realm-Offsetpfad |
| TGS-REP Domain / Realm | Portiert | nDPI `krb_parse()`-BER-Cursorfolge ab Offset 8; Stringinhalt ab Byte 2 |
| TGS-REP Hostname | Portiert | Principal-String ohne abschließendes `$`, sofern Flow-Hostname leer ist |
| TGS-REP Username | Portiert | Principal-String mit abschließendem `$`; bestehender Hostname-Zweig wie nDPI |
| AS-REQ Extra-Callback | Portiert | TCP und UDP; maximal fünf Callback-Aufrufe |
| TCP-TGS-REQ Extra-Callback | Portiert | nur TCP; maximal fünf Callback-Aufrufe |
| UDP-TGS-REQ Extra-Callback | Nicht installiert | nDPI setzt den Callback bei TGS-REQ nur ohne UDP |
| Callback-Ende | Portiert | erfolgreicher TGS-REP-Parse, AS-REP (`0x0E`), KRB-Error (`0x1E`) oder Fünf-Aufruf-Limit |
| Leere Callback-Pakete | Portiert | werden nicht dissektiert, zählen bei fortgesetztem Callback aber zum nDPI-Aufruflimit |
| TCP-Reassembly im Callback | Vorhandener Go-Stream-Reassembler | bounded, bidirektionale Streams; Sequenzduplikate werden nicht erneut verarbeitet |
| TCP-Retransmission-Flag | Nicht separat vorhanden | `networkPacket` transportiert kein nDPI-identisches `tcp_retransmission`-Feld |
| Callback-Zeitgrenze | Go-Adapter | vorhandene 8-Sekunden-TTL zusätzlich zum Fünf-Aufruf-Limit |
| `dpi.map` / Forward-Reverse | Aus Go333 übernommen und erweitert genutzt | TGS-REP-Metadaten in beiden Tuple-Richtungen |
| Flow JSON | Aus Go333 übernommen | optionale Felder `kerberos_domain`, `kerberos_hostname`, `kerberos_username` |
| Netify-/nDPI-ID-Mapping | Aus Go332 übernommen | Kerberos Netify-ID 111, Master-ID 111, nDPI-Detector-ID 111 |
| Policy / Capturefilter | Unverändert aus Go332 | Text-/numerische Policy, TCP/UDP 88 in IPv4/IPv6 |
| Vollständige ASN.1-/Kerberos-Semantik | Offen | keine RFC-4120-Vollvalidierung, Ticket-/Preauth-Prüfung oder Kryptografie |
| Verifikation | Fokussiert | Go333/Go334-Tests, native DPI-/Netify-/BPF-Regression, Testkompilierung, Build und Vet bestanden; Vollsuite und Race nicht als bestanden ausgewiesen |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
