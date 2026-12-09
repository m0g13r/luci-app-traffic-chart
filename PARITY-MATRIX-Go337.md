# Go337 – fünf nDPI-4.14-Dissektoren

| Funktion | Go337-Stand | Grenze |
|---|---|---|
| Diameter | Portiert | TCP-only, 20-Byte-Header, Version/Flags und acht nDPI-Command-Codes; originale Shift-Berechnung bleibt erhalten |
| DNSCrypt | Portiert | direkte v1-/Resolver-Ping-Signaturen und nDPI-Flowfenster; keine Entschlüsselung |
| H.323 | Portiert | H.245-/Q.931-TCP und H.225-RAS-UDP; keine dynamischen Medienkanäle |
| SOCKS | Portiert | SOCKS4-/SOCKS5-Handshake mit Richtungsstages und 10-Payload-Paketlimit |
| ZeroMQ | Portiert | nDPI-Zwei-Paket-Signaturen, maximal 10 Bytes gespeicherter Erst-Payload und 10-Paket-Fenster |
| Netify-/nDPI-ID-Mapping | Portiert | Diameter 237/237, DNSCrypt 269/208, H323 158/158, SOCKS 172/172, ZMQ 177/177 (Netify/nDPI) |
| Reverse-Mapping / Policy | Portiert | fünf Netify-IDs, Master-IDs und Text-/numerische Selektoren |
| Capturefilter | Erweitert | TCP 1080/1720/3868/5443/5555; UDP 1719/5443; 443 bereits vorhanden |
| TCP-Stream-Reassembly | Offen | keine allgemeine neue Reassembly für diese fünf Dissectoren |
| Vollständige nDPI-/Netify-Parität | Offen | RTP-/RTCP-Semantik, IPP-HTTP-Kindprotokoll, weitere Dissectoren, Metadaten, Risiken und Agent-Adapterpfade fehlen |
| Verifikation | Fokussiert | Go337-Tests, DPI-/Netify-/BPF-Regression, Testkompilierung aller Pakete, Build, Vet und `libinjection`-Pakettests bestanden; Vollsuite wegen Tool-Zeitlimit nicht bestätigt, Race nicht ausgeführt |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Die Netify-Protokoll-IDs sind gegen die veröffentlichte Agent-4.5.13-
Protokolltabelle abgeglichen. Die vollständige Netify-Agent-v5.2.0-Quellcode-
und Adapterparität ist damit nicht bestätigt.
