# Go338 – IPP, RTP und RTCP aus nDPI 4.14

| Funktion | Go338-Stand | Grenze |
|---|---|---|
| IPP | Portiert | HTTP-Kindprotokoll; POST `/ipp/`; Netify-ID 6, HTTP-Master-ID 7, nDPI-ID 6 |
| RTP | Teilportiert | UDP-/RFC4571-Header, CSRC-/Extension-Länge, 3-Paket-Stufe, Sequenzduplikat; LINE-/EpicGames-Interaktion, DTLS-Ausnahme, RTP-Metadaten und Extra-Callback offen |
| RTCP | Teilportiert | Payload-Types 192–213, Längenfeld und 4-Paket-Stufe |
| Netify-/nDPI-Mapping | Portiert | IPP 6/6 (Master HTTP 7), RTP 87/87, RTCP 165/165 (Netify/nDPI) |
| Reverse-Mapping / Policy | Portiert | drei Netify-IDs, Master-ID und Text-/numerische Selektoren; IPP erfordert zusätzlich erlaubten HTTP-Master |
| Capturefilter | Unverändert | IPP über HTTP-TCP-Kandidaten; dynamische RTP/RTCP-Medienports werden nicht pauschal geöffnet |
| Reassembly / Session-Metadaten | Offen | keine RFC4571-Reassembly; keine RTP-Payload-/Multimedia-Metadaten und keine RTP-Extra-Packet-Auswertung |
| Verifikation | Fokussiert | Go338-Tests, DPI-/Netify-/BPF-Regression, Paket-Testkompilierung, Build, Vet und `libinjection`-Tests bestanden; unselektierte `internal/traffic`-Tests überschritten Tool-Zeitlimit, Race nicht ausgeführt |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Die Netify-IDs sind gegen die veröffentlichte Agent-4.5.13-Protokolltabelle
abgeglichen. Vollständige Netify-Agent-v5.2.0-Quellcode- und Adapterparität
ist damit nicht bestätigt.
