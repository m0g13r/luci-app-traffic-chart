# Go328 – nDPI 4.14: vierzehn weitere TCP-/UDP-Protokolldissektoren

Go328 portiert einen zusammenhängenden Satz bisher fehlender
Anwendungsprotokoll-Detektoren aus dem öffentlichen nDPI-4.14-Quellstand in
den nativen Go-DPI-Pfad. Die Paketregeln wurden als Go-Prädikate umgesetzt;
`libndpi`, CGO und eingebetteter C-Quellcode werden nicht verwendet.

## Portierte Dissectoren und IDs

Netify-Protokoll-IDs und nDPI-interne Detector-IDs sind nicht identisch und
werden getrennt geführt. Die Tabelle nennt Netify-ID / nDPI-4.14-Detector-ID.

| Protokoll | Netify-ID | nDPI-ID | Transport |
|---|---:|---:|---|
| BGP | 13 | 13 | TCP |
| BFD | 336 | 401 | UDP |
| PTPv2 | 363 | 358 | UDP |
| RTPS | 367 | 359 | UDP |
| DICOM | 430 | 438 | TCP, IPv4 |
| OPC UA | 359 | 360 | TCP |
| OpenFlow | 360 | 374 | TCP |
| Apache Kafka | 334 | 377 | TCP |
| STOMP | 369 | 390 | TCP |
| PFCP | 379 | 405 | UDP |
| DLEP | 341 | 400 | TCP und UDP |
| S7comm | 282 | 249 | TCP |
| S7commPlus | 368 | 361 | TCP |
| ANSI C12.22 | 337 | 397 | TCP und UDP |

Die Paketprädikate folgen den nDPI-4.14-Dissectoren:

- **BGP:** TCP/179, 16-Byte-Marker aus `0xff`, Nachrichtentypbereich und
  Längenfeld.
- **BFD:** Control-Nachrichten an UDP-Zielport 3784 und Echo-Nachrichten an
  UDP-Zielport 3785 mit den jeweiligen Paketlängen-/Feldbedingungen.
- **PTPv2:** UDP, Quell- und Zielport jeweils 319 oder jeweils 320, Payload
  größer als 34 Byte und PTP-Version 2.
- **RTPS:** UDP, mindestens 16 Byte, `RTPS` oder `RTPX` sowie Major-/Minor-
  Versionsgrenzen.
- **DICOM:** IPv4-TCP-A-ASSOCIATE-PDU mit PDU-Länge, Protokollversion und
  Padding-Feldern.
- **OPC UA:** TCP-MessageChunk-Präfixe `HELF`, `ACKF`, `RHEF`, `OPNF`, `MSGF`,
  `ERRF` oder `CLOF` bei mindestens 16 Byte.
- **OpenFlow:** TCP-Header mit Versionbyte `0x06`, Nachrichtentyp unter 36
  und exakt passender Nachrichtenlänge.
- **Apache Kafka:** TCP-Request-Header mit vollständiger Frame-Länge,
  API-Key-/Versionsgrenzen sowie validierter druckbarer Client-ID.
- **STOMP:** TCP-`STOMP`-Clientpräfix; `CONNECTED` wird als Serverantwort
  akzeptiert, wenn die Clientrichtung aus dem beobachteten SYN oder dem
  erkannten Clientrequest bekannt ist.
- **PFCP:** UDP/8805, Version 1, zulässige Nachrichtentypen und passende
  PFCP-Längenangabe.
- **DLEP:** TCP/854 mit Versions-/Längenfeldern sowie UDP mit `DLEP`-Präfix.
- **S7comm / S7commPlus:** TCP/102 mit verifiziertem TPKT-Kopf und den
  S7-/S7commPlus-Magic- und Header-Feldern.
- **ANSI C12.22:** TCP oder UDP mit ASN.1-Tag, Längenbyte und C12.22-PDU-
  Kennzeichen.

## Capture und Policy

Der Linux-BPF-Filter nimmt die Standard-Serviceports der neuen Dissectoren in
IPv4 und IPv6 auf. Dazu zählen unter anderem TCP 102, 104, 179, 854, 4840,
4843, 61613/61614, 6633/6653 und 9092 sowie UDP 319/320, 854, 8805,
3784/3785 und die eingetragenen RTPS-Discovery-Ports. Die Go-Detektoren
validieren anschließend die jeweiligen Payloads; ein Porttreffer allein
vergibt kein Protokolllabel.

Die Text- und numerischen Protokollselektoren verwenden die Netify-ID und
werden vor der Policy-Prüfung auf die nDPI-Detector-ID zurückgeführt.
`dpi.map` speichert die Netify-Protokoll-ID und den Master für die erkannte
Anwendung.

## Grenzen

- Die Dissectoren arbeiten auf dem jeweils vorhandenen TCP-/UDP-Payload-
  Paket. Eine allgemeine TCP-Stream-Reassembly für diese neuen Protokolle
  wird nicht ergänzt.
- DICOM folgt dem nDPI-4.14-Pfad, der ein IPv4-Headerobjekt voraussetzt;
  IPv6-DICOM wird hier nicht klassifiziert.
- Kafka wird anhand eines passenden Request-Pakets klassifiziert; eine
  response-only-Erkennung und Kafka-Stream-Reassembly sind nicht enthalten.
- Bei STOMP kann `CONNECTED` nur mit bekannter Clientrichtung korrekt als
  Serverantwort eingeordnet werden. Bei reinem Midstream-Capture ohne SYN und
  ohne zuvor gesehenen Clientrequest bleibt diese Richtung unbekannt.
- Das Kernel-BPF bleibt ein Standardport-Kandidatenfilter. nDPI-Dissectoren,
  die selbst keinen Port erzwingen, können daher auf beliebigen Ports im
  Userspace-Prüfpfad erkannt werden, aber nicht auf beliebigen, vom BPF
  verworfenen Ports.
- Die weiteren nDPI-/Netify-Protokolle, Metadaten-, Risiko-, Give-up- und
  Pluginpfade sind nicht Teil dieses Blocks. Vollständige nDPI-4.14- oder
  Netify-Agent-v5.2-Parität ist nicht erreicht.

## Referenzen

- nDPI 4.14 Dissectoren:
  `https://github.com/ntop/nDPI/tree/4.14/src/lib/protocols`
- nDPI 4.14 Detector-IDs:
  `https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h`
- Netify-Protokollkatalog und öffentliche IDs:
  `https://www.netify.ai/documentation/agent/protocols/catalog`
- Netify DLEP-Ports: `https://www.netify.ai/documentation/agent/protocols/catalog/dlep`
- Netify OPC-UA-Ports: `https://www.netify.ai/documentation/agent/protocols/catalog/opc-ua`
- Netify S7comm-ID/Port: `https://www.netify.ai/documentation/agent/protocols/catalog/s7comm`

## Verifikation

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify' -count=1`
- `GOPROXY=off go test ./internal/traffic -run '^$' -count=1` (Testkompilierung)
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Die vollständige `go test ./...`-Suite, ein echter OpenWrt-SDK-/IPK-Build und
ein Routertest sind mit diesen Prüfungen nicht bestätigt. Die OpenWrt-
Paketversion bleibt `317`.
