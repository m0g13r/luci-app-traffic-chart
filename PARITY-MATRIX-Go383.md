# Paritätsmatrix Go383 – GTPv1-U-Tunneling

| Netify-Agent-4.5.13-Funktion | Go383-Port | Grenze |
|---|---|---|
| UDP/2152-GTPv1-Erkennung | Version 1 und G-PDU-Typ `0xff` erkannt | Andere GTP-Ports/Transportprofile offen |
| GTPv1-G-PDU-Parsing | Pflichtheader, Message-Length und optionale E/S/PN-Felder | GTPv2 nicht implementiert |
| Extension Header | E-Header-Kette wird bis zum nächsten Typ 0 durchlaufen | Seltene/proprietäre Extension-Inhalte werden nicht interpretiert |
| Innere IP-Pakete | IPv4/IPv6 inner packet geht an die Capture-/DPI-Engines | Beschränkungen des bestehenden IP-Parsers bleiben |
| Tunnel-Endpunkte | äußere IP-Version und sortierte äußere IP-Adressen | keine eigenen äußeren GTP-Portwerte, wie im Referenz-Encoder null |
| TEID-Richtung | Initiale und reverse TEID anhand Netify-Origin-/Richtungsregeln | Rekey-/Roaming-Sonderfälle nicht vollständig modelliert |
| GTP-Map | `gtp.map` und Versionsdatei; Vorwärts-/Rückrichtung | separater Sidecar statt interner nDPI-/Agent-Flowstruktur |
| Flow-Event | eigenes `gtp`-Objekt mit Version, IP-Version, Endpunkten und TEIDs | keine zusätzlichen GTP-C- oder Tunnel-Statistikfelder |
| Soft-Dissector | `tunnel_type == tunnel_gtp` / `tunnel_none` | Ausdrucksauswertung bleibt an bestehende Flow-Metadaten gebunden |
| `Apps=false` | GTP-Sidecar bleibt aktiv | keine App-/Protocol-Labelerzeugung bei abgeschalteter App-Erkennung |
| Innere Nicht-TCP/UDP-Protokolle | Flow-Zuordnung auch für Protokolle ohne Ports | keine zusätzlichen App-Labels nur aus der GTP-Kapselung |

Referenz: Netify Agent 4.5.13 `src/nd-capture.cpp`, `src/nd-flow.cpp`,
`include/nd-flow.h`, `src/nd-flow-parser.ypp` und `src/nd-flow-criteria.l`.

Keine Routertests oder Installation durchgeführt.
