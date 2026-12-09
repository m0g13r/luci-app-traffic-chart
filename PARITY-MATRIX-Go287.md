# Paritätsmatrix Go287 – eigenständige Netifyd-/nDPI-Ersatzimplementierung

Go287 korrigiert den nDPI-4.6-DNS-Kontrollfluss: `DNS_LARGE_PACKET` und
`DNS_FRAGMENTED` sind Response-/Extra-Packet-Risiken; fragmentierte Queries
lösen sie nicht aus. EDNS0 wird nur aus OPT-Records einer DNS-Response in den
Flow übernommen, nicht aus Queries. Die IPv4-/IPv6-Fragmentprovenienz bleibt
nach erfolgreicher Reassembly erhalten und Antwort-Risiken werden in beiden
Flow-Richtungen ausgegeben. Es werden keine Originalbibliotheken gelinkt oder
gewrappt; vollständige 1:1-Parität ist noch nicht erreicht.

## Funktionsmatrix

| Bereich | Go287-Stand | Grenze / Nachweis |
|---|---|---|
| Abhängigkeiten | Go-Standardbibliothek, CGO-frei; keine Drittanbieter-Go-Module | `go.mod`, Paketvalidator, Build-Prüfungen |
| Netify-Protokoll-/Master-ID | Teilmenge implementierter Go-Dissektoren; SMBV1 16, SMBV23 41, NETBIOS-Master 10 | Historischer öffentlicher Netify Agent 4.5.13 als Verhaltensreferenz; keine vollständige ID-Datenbank |
| nDPI-Detector-ID/Policy | Teilweise Netify-ID→nDPI-Detektor-Rückabbildung; SMB-Familienregel mit separaten SMBV1-/SMBV23-Overrides | Parser-, Mapping- und Policy-Tests |
| DPI-Engine-Registry | Zwei priorisierte unabhängige Go-Engines | Echter nDPI- und nativer Skeleton-Engine sowie originales Flow-/Eventmodell fehlen |
| TCP-Reassembly | Begrenzter richtungsspezifischer Reassembler für unterstützte Parser | Fragmentierungs-, Retransmit-, Gap- und TTL-Tests; kein vollständiger TCP-Stack |
| IP-Reassembly | IPv4-/IPv6-Fragment-Reassembly; das nDPI-DNS-Fragmentmerkmal wird am Transportpaket erhalten | IPv4-Fragmente; IPv6 nur mit festem IPv6-Header `Next Header = 44`, einschließlich Atomic Fragments; 30 s TTL, 128 Datagramme, 128 Fragmente pro Datagramm, 4 MiB global |
| SMB-Klassifikation | SMBV1/SMBV23 mit getrennten App-/Detector-IDs und NETBIOS-Master; TCP/445, vollständige RFC-1002 Session Frames | Strenger als nDPI-Paket-Prefix-Heuristik; TCP/139 und direkt gehostete Frames fehlen |
| SMB1-NEGOTIATE-Lifecycle | SMB1 `0x72` wird konsumiert, nicht klassifiziert; spätere SMB1-Kommandos auch nach initialer SMB-Erkennung | Kein vollständiger SMB Session-/Command-State-Machine-Ersatz |
| SMB-Risiko | nDPI-4.6 `SMB_INSECURE_VERSION` für validierte SMB1-Nicht-NEGOTIATE-Nachrichten auf TCP/445 | Keine weiteren SMB-spezifischen Risiken |
| SMB-Risikoausgabe | nDPI-Risk-Bit, Netify-Risk-ID, Severity-/Scorepfad und bidirektionale Flow-Map | Dialect-, Signing-, Encryption-, NTLMSSP-, Share-/Pipe-Metadaten und SMB2/3-Extra-Packet-Analyse fehlen |
| DNS/UDP | Port 53, erfolgreiche strikte DNS-Wire-Validierung; EDNS0-OPT-Größe wird aus Additional-Records einer DNS-Response übernommen und flow-scoped gehalten | Query-OPT wird wie im nDPI-4.6-Response-Zweig ignoriert; keine beliebigen Ports; kein vollständiger nDPI-DNS-State-Machine-Ersatz |
| DNS/TCP | Port 53, zweibyte-Längenpräfix und begrenzte Stream-Reassembly | Definierte maximale Stream-/Framegröße; vollständige Extra-Packet-State-Machine fehlt |
| DNS-Risiken | RCODE ungleich null; obsolete Antwort-RR-Typen aus nDPI-4.6-Liste (nur Response-Pfad und nur bis zum ersten verwertbaren PTR/A/AAAA-Record); `DNS_LARGE_PACKET` (UDP >512 Byte und >EDNS0-Limit) und `DNS_FRAGMENTED` (nDPI Bit 37 / Netify-ID 5) nur im Response-/Extra-Packet-Pfad; `INVALID_CHARACTERS` aus erstem QNAME (nDPI Bit 39 / Netify-ID 15) vor dem Query-Rücksprung; `MINOR_ISSUES` (nDPI Bit 49 / Netify-ID 50) bei Answer-RR-TTL=0, nur auf Responses | DGA, Domain-Reputation und weitere DNS-Risiken fehlen |
| DNS/IP-Fragmentierung | IPv4-Fragmente und IPv6 mit festem `Next Header = 44` bleiben nach Reassembly als Provenienz erhalten; `DNS_FRAGMENTED` wird bei validierten DNS-Responses über UDP/TCP und IPv6 Atomic Fragments gesetzt | Fragmentierte DNS-Queries erhalten das response-only Risiko nicht; IPv6-Fragment-Header erst hinter anderen Extension Headers löst das nDPI-4.6-Prädikat nicht aus; ungültige/unvollständige Fragmente werden verworfen |
| DNS-Risk-Score | `DNS_FRAGMENTED`: Medium, 50 Gesamt / 25 Client / 25 Server; `INVALID_CHARACTERS`: High, 100 Gesamt / 90 Client / 10 Server; `MINOR_ISSUES`: Low, 10 Gesamt / 1 Client / 9 Server; sofort in beiden Tuple-Richtungen | Nur Risiken mit validierter Paket-/Flow-Evidenz werden veröffentlicht |
| DNS-QNAME-Normalisierung | Erstes QNAME wie nDPI `ndpi_grab_dns_name()`; nicht druckbare Bytes -> `?` mit Risk, druckbare Nicht-Hostname-Zeichen -> `_` ohne Risk | Nur erster QNAME; komprimierter QNAME setzt dieses Risiko nicht |
| EDNS0 | UDP-Payload-Größe aus OPT-Record (Type 41) im Additional-Abschnitt einer DNS-Response wird flow-scoped gespeichert | Query-OPT aktualisiert den Flow-Wert nicht; nur Payloadgrößenfeld, keine vollständige RFC-6891-/EDNS-Optionsauswertung |
| HTTP/1.x-Struktur | Vollständige Headersektion vor Erkennung validiert; Status 100–509 | Kein HTTP/2-Frameparser, kein HTTP/3 |
| HTTP Request-Risiken | Numeric IPv4 Host, ausgewählte UA-/Crawler-/Bot-Regeln, verdächtige Header, PHP-/WebShell-/Dot-Path-Regeln | Nur validierte/reassemblierte HTTP/1.x-Nachrichten |
| HTTP Response-Risiken | Status 400–509; veraltetes Apache <2.4.0 und nginx <1.22.0; zusätzlich `HTTP_SUSPICIOUS_CONTENT` für Response-Content-Type-Werte >12 Byte mit `text/`, `/json` oder `x-www-form-urlencoded`; nur die ersten vier Body-Bytes, gzip-Magic `1f 8b 08 00` ausgenommen | Request-Bodies werden nicht geprüft; Antwortseite wird nach Request-Klassifikation begrenzt verarbeitet und aktualisiert beide Tuple-Richtungen; kein vollständiger Body-Stream-Parser |
| SSH-Erkennung | RFC-4253-Identifikationszeile auf TCP/22 und TCP/830 | Keine vollständige SSH-Sessionmaschine; Serviceportauswahl bleibt begrenzt |
| SSH-Risiken | Versionsregeln für OpenSSH, Apache MINA SSHD, FileZilla, Paramiko und Dropbear sowie sechs obsolete Cipher aus Client-/Server-KEXINIT | Kein HASSH, keine Host-Key-Fingerprints, keine vollständige SSH-KEX-State-Machine |
| nDPI Risk-Bitmap | Teilmenge nDPI 4.6; Netify-Risk-ID-Mapping und Severity-/Client-/Server-Scores; HTTP `SUSPICIOUS_CONTENT` (Risk-Bit 12 / Netify-ID 11, High 100 Punkte) | Andere HTTP-, DNS-, SSH-, SMB-, TLS-, ASN-, DGA- und Reputation-Risiken fehlen |
| TLS/QUIC Metadaten | ClientHello/SNI, ausgewählte TLS-Fingerprints, QUIC Initial und DoQ-ALPN | Keine vollständige TLS-/QUIC-Sessionmaschine |
| Weitere Protokolle | Eigenständige Parser für die im README dokumentierte Teilmenge | Nicht implementierte Protokolle, vollständige Signaturen, Kategorien und Breeds fehlen |
| Netifyd Integration | Teilweise Registry-/Lifecycle-/DPI-map-/Aggregator-Kopplung | Vollständiges Plugin-, Capture-, Conntrack- und Eventmodell nicht portiert |

## Verifikation Go287

- HTTP-`HTTP_SUSPICIOUS_CONTENT`-Positiv-/Negativtests (inklusive Request-only-
  Negativfall und Content-Type-Längengrenze): **PASS**.
- HTTP-Suspicious-Content-Integration nach initialer Request-Klassifikation,
  inklusive DPI-Map in beiden Richtungen und Netify-Risk-ID/Score: **PASS**.
- Beide neuen HTTP-Testgruppen mit `-race`: **PASS**.
- Ausgewählte native DPI-, DNS-, TLS-ALPN-, QUIC-/DoQ- und Registry-Regression:
  **PASS**.
- nDPI obsolete-Answer-RR-`found`-Gate: obsolete Typen vor PTR/A/AAAA werden
  erkannt; spätere Typen nach PTR/A/AAAA werden ignoriert: **PASS**.
- CNAME beendet die RR-Typprüfung nicht; A/AAAA mit unpassender RDATA-Länge
  beendet sie ebenfalls nicht: **PASS**.
- DNS-/native-DNS-Risikotests einschließlich Zero-TTL, RCODE, obsolete RR,
  EDNS0, QNAME-Normalisierung, Fragmentierung und bidirektionaler Netify-Ausgabe:
  **PASS**.
- Die neue RR-Reihenfolge-Testgruppe und der Zero-TTL-Bidirectional-Flow-Test
  jeweils einzeln mit `-race`: **PASS**.
- Paketkompilierung aller Pakete (`go test ./... -run '^$'`), `go vet`,
  `go build` und `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator: **PASS**.
- OpenWrt-Build/Prepare/Compile-Mock: Legacy-Go, versionierter Go-Compiler
  und R7800-ARMv7 **PASS**; kein IPK erzeugt.
- R7800-SDK-Orchestrierungsmock: **PASS** (kein echter SDK-Build).
- Statische CGO-freie Cross-Builds `linux/amd64`, `linux/arm64`,
  `linux/arm`/ARMv7 und `linux/mipsle`/softfloat: **PASS**.
- Vollständige `go test ./... -count=1`-Suite wurde in Go287 nicht erneut
  ausgeführt. Beim vorherigen Go286-Baseline-Lauf wurde das 300-s-Zeitlimit
  erreicht: `cmd/trafficchartd` bestand, `internal/traffic` blieb unvollständig.
  Die vollständige Testsuite bleibt ein offenes Abnahme-Gate.
- Echter OpenWrt-SDK-/IPK-Build, Routerinstallation und NSS/PPE-Hardwareabnahme:
  separate Abnahme-Gates.

## Ziel

Weiterer Ersatz von nDPI-/Netifyd-Verhalten in eigenständigem Go, nicht Linken
oder Wrappen der Originalbibliotheken. Jeder portierte Detektor soll einen
festgelegten Referenzstand, begrenzte Zustandsverwaltung, positive und
negative Wire-Tests sowie eine Verifikation der Flow-Metadaten erhalten.


## Go287 – DNS Answer-RR Zero-TTL-Risiko

Go287 ergänzt die nDPI-4.6-Regel `NDPI_MINOR_ISSUES`: Ein Resource Record in der
DNS-Answer-Sektion mit TTL `0` setzt `MINOR_ISSUES` (nDPI Risk-Bit 49,
Netify-Risk-ID 50). Die Regel wird nur auf DNS-Responses angewandt. TTL=0 in
Query-Records, Authority-Records oder Additional-Records löst sie nicht aus.

Der Flow-Risk-Score folgt der nDPI-Tabelle: Low-Severity = 10 Punkte,
Client-Zuordnung 10 %, somit 10 gesamt / 1 Client / 9 Server. Risiko-Bitmap,
Netify-Risk-ID und Score werden in beiden Tuple-Richtungen veröffentlicht.

Tests decken Antwort-TTL 0, Antwort-TTL ungleich 0, Query-Negativfall,
Authority-/Additional-Section-Negativfälle sowie die bidirektionale Flow-Metadaten- und
Score-Ausgabe ab. Vollständige nDPI-Risk-Parität bleibt offen.


## Go287 – DNS obsolete Answer-RR-Prüfung mit nDPI-found-Gate

Der DNS-Wire-Decoder bildet jetzt auch die Reihenfolge der nDPI-4.6-
Answer-Record-Auswertung für `DNS_SUSPICIOUS_TRAFFIC` nach. `ndpi_check_dns_type()`
prüft Answer-Typen nur solange der lokale `found`-Zustand noch false ist. Ein
verwertbarer PTR-Record, ein A-Record mit vier RDATA-Bytes oder ein AAAA-Record
mit 16 RDATA-Bytes beendet diese Typ-Prüfung für alle folgenden Answer-Records.
CNAME und A/AAAA mit abweichender RDATA-Länge beenden sie nicht. Die aktuelle
Go-Ausgabe verwendet deshalb `answerTypesBeforeAddress` statt alle
Answer-Typen pauschal zu prüfen.

Zusätzliche Positiv-/Negativtests decken obsolete Records vor und nach A/AAAA/PTR,
nach CNAME und nach einem A-Record mit ungültiger RDATA-Länge ab. Diese Regel
ändert weder Netify-Risk-ID noch Scoremapping; sie verhindert ausschließlich
Risiko-Fehlalarme nach dem ersten vom nDPI-Dissector als gefunden gewerteten
Antwort-Record.

Referenz: https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/dns.c
(Funktion `ndpi_check_dns_type()` und `found`-Lebenszyklus in der
Answer-Schleife).


## Go287 – HTTP_SUSPICIOUS_CONTENT

Go287 ergänzt die native HTTP-Risikoprüfung nach nDPI 4.6 `http.c`.
`ndpi_validate_http_content()` untersucht nur auf der Response-Seite und bei
Content-Type-Werten mit mehr als zwölf Bytes einen vier Byte langen Body-Präfix,
wenn der Content-Type einen der case-sensitiven Marker `text/`, `/json` oder
`x-www-form-urlencoded` enthält und mindestens vier Body-Bytes im aktuellen
Paket verfügbar sind. Der Präfix wird als verdächtig bewertet, sobald mindestens
ein Byte nicht druckbar ist (nDPI-Ausnahme: Tab, CR und LF gelten als druckbar).
Das exakte gzip-Kennzeichen `1f 8b 08 00` ist ausdrücklich ausgenommen.

Die Go-Prüfung läuft nur auf validierten HTTP/1.x-Antworten: Der nDPI-4.6-
Aufrufpfad setzt `flow->http.content_type` nur beim Response-Header und ruft
`ndpi_http_check_content()` dann nur bei einem Content-Type-Wert länger als
`sizeof("application")` (12 Bytes) auf. Request-Bodies werden nicht geprüft.
Antworten werden auch nach abgeschlossener Request-Klassifikation weiter
verarbeitet. Das Risiko wird über
nDPI Risk-Bit 12 auf Netify-Risk-ID 11 abgebildet und in beide Tuple-Richtungen
ausgegeben. Ein vollständiger HTTP-Body-Reassembler, Content-Decoding und
weitere MIME-/Binary-Transfer-Heuristiken sind nicht Bestandteil dieses
Inkrements.

Referenz: https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
(Funktionen `ndpi_http_check_human_redeable_content()` und
`ndpi_validate_http_content()`).
