# Go370 – WebSocket HTTP-Upgrade-Headerpfad

| Bereich | Go370-Stand | Grenze / Abnahme |
|---|---|---|
| nDPI HTTP-Headerpfad | Validierter HTTP/1.x-Header; `Upgrade:`-Zeile endet in `websocket` oder `Sec-WebSocket`-Headerpräfix | Rohe WebSocket-Frame-Erkennung nicht portiert |
| Headervergleich | ASCII-case-insensitive; Upgrade-Suffix wird ohne zusätzliches Trimmen verglichen | Entspricht den nDPI-`LINE_STARTS`-/`LINE_ENDS`-Makros |
| Netify / nDPI | WebSocket Netify 286, HTTP master 7, nDPI detector 251 | Gegen Netify Agent 4.5.13 und nDPI 4.14 Quellen geprüft |
| Flow-Verhalten | Bidirektionale Erstklassifikation, HTTP->WebSocket-Verfeinerung und Reassembly von über TCP-Segmente verteilten HTTP-Upgrade-Headern | Bestehende HTTP-Kandidatenports bleiben maßgeblich |
| Folgepaket-Filter | Request-Line-Erkennung umfasst Methode, Request-Target und HTTP/1.x-Version | Keine allgemeine HTTP-Parser-Neuschreibung |
| Policy | WebSocket wird als eigener Child-Selector gefiltert; HTTP muss für die Erkennung aktiv sein | Kein WebSocket bei deaktiviertem HTTP-Master |
| Risiken | Chisel-/SSH-in-WebSocket-Risiko nicht exportiert | Netify 4.5.13 mappt `NDPI_OBFUSCATED_TRAFFIC` nicht in `nd_ndpi_risks` |
| Verifikation | Header-Negativfälle, Mapping, Reverse-Mapping, Flow-Übergang und Policy-Filter gezielt getestet | Temporärer LibInjection-Compile-Stub; echte SQLi-Integration, echter OpenWrt-SDK/IPK-Build und Router-Hardwaretest nicht bestätigt |
| Release | OpenWrt 24.10 Mindestziel erhalten; Go 1.22 `go.mod`; Paketversion 370 | Keine vollständige nDPI-/Netify-Parität |

## Referenzen

- nDPI 4.14 WebSocket: https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/websocket.c
- nDPI 4.14 Protokoll-IDs: https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13 Protokoll-IDs: https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h
- Netify Agent 4.5.13 Risiko-Mapping: https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-risks.h
