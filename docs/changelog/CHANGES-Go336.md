# Go336 – Sechs Industrie-/Automatisierungsprotokolle aus nDPI 4.14

Go336 ergänzt sechs native, paketbasierte Dissectoren anhand der öffentlichen
nDPI-4.14-Quellen: CAN, CIP, KNXnet/IP, PROFINET/IO, EtherNet/IP und SOME/IP.
Netify-Protokoll-IDs, nDPI-Detector-IDs und Master-IDs bleiben getrennte
Namensräume. Es wurden weder CGO noch `libndpi` oder neue Laufzeitabhängigkeiten
eingeführt.

## Portierte Paketprüfungen

| App | nDPI-Detector-ID | Netify-ID / Master | Quellregel |
|---|---:|---:|---|
| CAN | 352 | 330 / 330 | TCP oder UDP; mindestens 10 Byte; exakt `ISO11898` in den ersten 8 Bytes; Versionbyte `1` erwartet |
| CIP | 393 | 339 / 339 | UDP, Quell- und Zielport beide 2222; Payload 12 bis 63 Byte; zweites Byte `0`; Itemanzahl und little-endian Itemlängen müssen den Payload exakt verbrauchen; nDPI-`u_int8_t offset` mit modulo-256-Überlauf bleibt erhalten |
| KNXnet/IP | 410 | 384 / 384 | TCP oder UDP; mindestens 10 Byte; Header `06 10`; gültige Servicefamilie/-kennung; deklarierte Länge exakt oder der nDPI-TCP-Folgemeldungscheck am ersten Längenoffset |
| PROFINET/IO | 371 | 362 / 127 (RPC) | UDP-DCE/RPC; Payload länger als 43 Byte; Object UUID `DEA00000-6C97-11D1` gemäß Data-Representation-Endianness |
| EtherNet/IP | 278 | 270 / 270 | TCP und Quell- oder Zielport 44818; mindestens 24 Byte; little-endian Encapsulation-Länge plus 24 entspricht dem Payload |
| SOME/IP | 229 | 229 / 229 | TCP oder UDP; mindestens 16 Byte; Längenfeld, Protokollversion, Message-Type und Return-Code geprüft; Magic-Cookie-Request/-ACK zusätzlich mit den nDPI-Konstanten validiert |

### Quellgetreue Details und Grenzen

- CAN wird bei passender `ISO11898`-Signatur klassifiziert. Ein Versionsbyte
  ungleich `0x01` verwirft die Klassifizierung nicht, sondern setzt wie im
  nDPI-Dissector `NDPI_MALFORMED_PACKET`.
- KNXnet/IP unterstützt die sechs im nDPI-Dissector akzeptierten Service-
  familien: Core, Management, Tunneling, Routing, Remote Diagnostics/Config
  und Security. Es wird keine vollständige KNX-Nutzdatenanalyse vorgenommen.
- PROFINET/IO bleibt ein UDP-Dissector mit DCE/RPC als Master. Die Netify-
  Master-ID ist deshalb RPC `127`, während die App-ID `362` bleibt.
- EtherNet/IP folgt dem nDPI-TCP-Dissector: UDP/44818 wird nicht zusätzlich
  als EtherNet/IP klassifiziert.
- SOME/IP-SD wird durch die gemeinsame SOME/IP-Kopfprüfung nicht speziell
  dekodiert; die nDPI-Quelle markiert `0xffff8100` ebenfalls nur als derzeit
  nicht speziell unterstützt und klassifiziert den gültigen SOME/IP-Header.
- Alle sechs Prädikate untersuchen einzelne Transport-Payloads. Es wird keine
  neue allgemeine TCP-Reassembly ergänzt. Die KNX-TCP-Regel für eine weitere
  Meldung im selben Payload ist die begrenzte Quelllogik aus nDPI.

## Netify-/nDPI-Identität

| App | Netify-ID | Netify-Master-ID | nDPI-4.14-Detector-ID |
|---|---:|---:|---:|
| CAN | 330 | 330 | 352 |
| CIP | 339 | 339 | 393 |
| KNXnet/IP | 384 | 384 | 410 |
| PROFINET/IO | 362 | 127 (RPC) | 371 |
| EtherNet/IP | 270 | 270 | 278 |
| SOME/IP | 229 | 229 | 229 |

Vorwärtszuordnung, `netifyDetectorByProtocolID`-Reverse-Mapping sowie
Text-/numerische Policy-Selektoren sind ergänzt. IDs wurden gegen den aktuell
veröffentlichten Netify-Protokollkatalog geprüft; daraus wird keine vollständige
Quellcodeparität des Agent-v5.2.0-Adapters abgeleitet.

## Capturefilter

Der IPv4-/IPv6-BPF-Kandidatenfilter wurde erweitert:

- TCP: 3671 (KNXnet/IP), 44818 (EtherNet/IP) und 34962–34964 (PROFINET-
  Kandidaten; der nDPI-4.14-PROFINET-Dissector bleibt UDP-only).
- UDP: 2222 (CIP-Kandidat), 3671 (KNXnet/IP), 30490 (SOME/IP-Service-
  Discovery-Kandidat) und 34962–34964 (PROFINET).
- CAN besitzt in diesem Dissector keinen festen Portgate und deshalb keinen
  dedizierten Standardport im BPF. Es wird nur gesehen, wenn der konkrete
  Transportport bereits anderweitig im Capturefilter freigegeben ist oder
  zusätzliche Captureports konfiguriert wurden.
- SOME/IP kann auf anwendungsspezifischen Ports laufen. Der Standard-BPF
  berücksichtigt nur UDP/30490 als Service-Discovery-Kandidat; andere Ports
  werden nicht pauschal geöffnet.
- Der BPF ist ein Capture-Vorfilter, kein zusätzlicher Klassifizierer. Bei CIP
  kann bereits ein einzelner Endpunktport 2222 den Capturefilter passieren;
  der Dissector verlangt weiterhin beide UDP-Endpunkte auf 2222.

## Tests und Verifikation

Neue Go336-Tests prüfen die sechs Dissectoren über `processPacket`, Netify-
Vorwärts-/Rückwärtszuordnung, Master-IDs, Text-/numerische Policy-Include und
Exclude, fehlerhafte Header, SOME/IP Magic Cookie, CIP-Offset-Wrap gemäß nDPI-`u_int8_t`, CAN-Risiko, PROFINET-DCE/RPC-
UUID und TCP-/UDP-Transportgrenzen. Linux-BPF-Tests prüfen die neuen
IPv4-/IPv6-Portkandidaten.

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIIdentifiesGo336|TestNetifyGo336|TestNativeDPIGo336|TestNativeCaptureBPFIncludesGo336' -count=1`
- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts|TestNativeCaptureBPFIncludesGo33' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1`
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Der unselektierte `GOPROXY=off go test ./... -count=1 -timeout=150s`-Lauf
überschritt das Tool-Zeitlimit. Er gilt nicht als bestanden. Race-Test und
echter OpenWrt-SDK-/IPK-Build bzw. Routertest sind ebenfalls nicht als
bestanden bestätigt; die Paketversion bleibt `317`.

## Referenzen

- nDPI 4.14 Dissectoren:
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/can.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/cip.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/knxnet_ip.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/profinet_io.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/ethernet_ip.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/someip.c
- nDPI 4.14 Protokoll-IDs:
  https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify-Protokollkatalog:
  https://www.netify.ai/documentation/agent/protocols/catalog
- KNX Association, KNXnet/IP-Standardport 3671:
  https://support.knx.org/hc/de/articles/4402353231762-Verbindungsmanager-detailliert
- IANA / EtherNet/IP TCP 44818 und UDP 2222:
  https://www.iana.org/assignments/service-names-port-numbers/
