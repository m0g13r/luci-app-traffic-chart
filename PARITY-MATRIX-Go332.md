# Paritätsmatrix Go332 – Kerberos aus nDPI 4.14

| Funktion | Go332-Stand | Grenze / Nachweis |
|---|---|---|
| Kerberos UDP | Teilweise portiert | Port 88, mehr als 64 Bytes, ASN.1-Markerfenster und fünf Nachrichtentypen; keine vollständige ASN.1-Prüfung |
| Kerberos TCP | Teilweise portiert | Port 88, Big-Endian-Längenpräfix, Body-Länge unter 12000 Bytes und bestehende sequenznummernbasierte TCP-Reassembly |
| TCP-Pufferbudget | Portiert für diesen Dissector | Maximal 12003 Bytes Streamdaten; globale Obergrenze anderer TCP-Dissektoren bleibt unverändert |
| Netify-/nDPI-ID-Trennung | Portiert | Kerberos Netify-ID 111, Master-ID 111, nDPI-Detector-ID 111 |
| Policy-Selektoren | Portiert | Text- und numerische Auswahl sowie Reverse-Mapping auf Detector-ID 111 |
| Linux-BPF | Portiert | TCP/UDP 88 für IPv4 und IPv6 als Kandidaten; Payload-Prüfung bleibt im Go-Dissector |
| Domain-/Hostname-/Username-Metadaten | Offen | nDPI-AS-REQ-/TGS-REP-Metadatenextraktion nicht portiert |
| Extra-Packet-Callback | Teilweise | TCP-Stream-Reassembly für initialen Frame; nDPI Kerberos-Callback-/Antwortsemantik nicht nachgebildet |
| Vollständige ASN.1-/Kerberos-Semantik | Offen | Keine vollständige RFC-4120-Decodierung, Ticket-/Preauth-Prüfung oder Kryptoanalyse |
| Verifikation | Paketweit teilweise geprüft | Go332-Fokus-/breite DPI-Regressions-, Testkompilierung, Build und Vet bestanden; vollständige `go test ./...` nicht ausgeführt |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
