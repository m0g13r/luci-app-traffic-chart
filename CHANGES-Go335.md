# Go335 – Sechs Industrieprotokolle aus nDPI 4.14

Go335 ergänzt sechs packetbasierte Dissectoren aus nDPI 4.14 im bestehenden
nativen Go-DPI-Pfad: BACnet, DNP3, IEC 60870-5-104, IEC 62056, FINS und HART-IP.
Die bestehende Erkennung anderer Protokolle wurde nicht refaktoriert. Die
neuen Prädikate untersuchen einzelne Transport-Payloads wie die jeweiligen
nDPI-4.14-Dissectoren; für diese sechs Protokolle wird keine allgemeine TCP-
Stream-Reassembly ergänzt.

## Portierte Paketprüfungen

| App | nDPI-4.14-Detector-ID | Auswahl und Erkennung |
|---|---:|---|
| BACnet | 334 | UDP, BVLC-Typ `0x81`, Funktion bis `0x0b`, BVLC-Länge exakt gleich Payload-Länge |
| DNP3 | 244 | TCP, mindestens 10 Byte, Startmarker `05 64` |
| IEC 104 | 245 | TCP, ein oder mehrere APDUs mit Start `0x68`; die vom Dissector durchlaufenen Längen müssen das Payload-Ende exakt treffen |
| IEC 62056 | 379 | TCP oder UDP, HDLC-Start `7e a0`, Endmarker `7e`, CRC-16/X-25 auf denselben Bytebereich wie `ndpi_crc16_x25()` |
| FINS | 362 | TCP ab 20 Byte mit ASCII-Magic `FINS`; UDP mit den nDPI-geprüften ICF-, Reserved-, GCT-, DNA/SNA- und DA2/SA2-Werten |
| HART-IP | 72 | TCP oder UDP, Version 1/2, Payload-Länge gleich Headerlänge, nDPI-Prüfung von Message-Type-Nibble und Message-ID |

Die Paketprädikate sind an die nDPI-4.14-C-Dissektoren angelehnt. DNP3,
IEC 104, IEC 62056, FINS und HART-IP erhalten von diesen Quell-Dissektoren
keine zusätzliche Portprüfung. Die nDPI-Selektion schränkt BACnet dagegen
explizit auf UDP ein.

## Netify-ID und Policy

Netify-Protokoll-IDs und nDPI-Detector-IDs sind weiterhin getrennte
Namensräume. Die Netify-IDs wurden gegen den aktuell veröffentlichten
Netify-Protokollkatalog geprüft; Master-ID ist bei diesen sechs eigenständigen
Protokollen jeweils die eigene Netify-ID.

| App | Netify-ID / Master-ID | nDPI-Detector-ID |
|---|---:|---:|
| BACnet | 318 | 334 |
| DNP3 | 268 | 244 |
| IEC 104 | 277 | 245 |
| IEC 62056 | 350 | 379 |
| FINS | 344 | 362 |
| HART-IP | 347 | 72 |

Vorwärtszuordnung, Reverse-Mapping und Text-/numerische Policy-Selektoren sind
für alle sechs Protokolle ergänzt.

## Capturefilter

Der Linux-BPF-Kandidatenfilter wurde für IPv4 und IPv6 erweitert:

- TCP: 20000 (DNP), 2404 (IEC 104), 4059 (DLMS/COSEM), 5094 (HART-IP),
  9600 (üblicher FINS-Port) und 47808 (BACnet-Kandidat laut Netify-Katalog).
- UDP: 4059 (DLMS/COSEM), 47808 (BACnet), 5094 (HART-IP), 9600 (FINS)
  und 20000 (DNP-Kandidat).

Das sind Capture-Kandidaten, keine zusätzlichen Portbedingungen in den
Dissector-Prädikaten. Zwei Unterschiede sind ausdrücklich beibehalten:

- Der aktuelle Netify-Katalog dokumentiert BACnet auf TCP und UDP/47808;
  nDPI 4.14 registriert den hier portierten BACnet-Dissector jedoch nur für
  UDP. TCP/47808 wird vom BPF als Kandidat zugelassen, aber in Go335 nicht als
  BACnet klassifiziert.
- IANA registriert DNP auf TCP und UDP/20000; der nDPI-4.14-DNP3-Dissector
  prüft jedoch nur TCP. UDP/20000 wird vom Capturefilter zugelassen, aber vom
  Go335-DNP3-Prädikat nicht klassifiziert.

FINS wird vom nDPI-Dissector signaturbasiert ohne Portgate erkannt. Der
Capturefilter enthält den üblichen TCP-/UDP-Port 9600 als Kandidat; andere
Ports bleiben mit dem Standard-BPF-Vorfilter außerhalb des erfassten Satzes.

## Tests und Verifikation

Neue Go335-Tests prüfen die sechs Erkennungen über `processPacket`, Netify-
Vorwärts- und Rückwärtszuordnung, Master-IDs, Policy-Include/Exclude,
fehlerhafte/abgeschnittene Header, HART-IP-Längengrenze, IEC-62056-CRC sowie
den CRC-16/X-25-Referenzvektor `123456789` → `0x906e`. BPF-Tests prüfen die
neuen TCP-/UDP-Kandidaten für IPv4 und IPv6.

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIIdentifiesGo335|TestNetifyGo335|TestNativeDPIGo335|TestNativeCaptureBPFIncludesGo335' -count=1`
- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts|TestNativeCaptureBPFIncludesGo335' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1`
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Ein kombinierter Prüfaufruf überschritt das Zeitlimit nach der erfolgreichen
Paket-Testkompilierung; `go build` und `go vet` wurden danach separat gestartet
und erfolgreich beendet. Die vollständige `go test ./...`-Testsuite und ein
Race-Lauf sind in dieser Runde nicht als bestanden ausgewiesen. OpenWrt-SDK-/
IPK-Build und Routertest wurden nicht durchgeführt; die Paketversion bleibt
`317`.

## Noch offen

- Kein allgemeiner TCP-Stream-Reassembler für diese neuen Dissectoren. IEC104-
  APDU-Verkettung gilt nur, wenn die Frames im selben Payload liegen.
- BACnet-TCP-Klassifizierung aus dem aktuellen Netify-Katalog, die über die
  UDP-Selektion von nDPI 4.14 hinausgeht.
- DNP3-UDP-Klassifizierung aus dem IANA-Porteintrag, die nicht Teil des
  nDPI-4.14-C-Dissektors ist.
- Vollständige nDPI-4.14-/Netify-Agent-v5.2-Parität ist weiterhin nicht
  erreicht: weitere Dissectoren, Metadaten, Risiken, Give-up-/Extra-Packet-
  Callbacks und Adapter-/Pluginpfade sind noch offen.

## Referenzen

- nDPI 4.14 Dissectoren:
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/bacnet.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/dnp3.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/iec60870-5-104.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/iec62056.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/fins.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/hart-ip.c
- nDPI 4.14 IDs: https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- nDPI CRC-16/X-25: https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_analyze.c
- Aktueller Netify-Protokollkatalog und IDs:
  https://www.netify.ai/documentation/agent/protocols/catalog
- Netify-Protokolldetails: https://www.netify.ai/documentation/agent/protocols/catalog/bacnet ; https://www.netify.ai/documentation/agent/protocols/catalog/dnp3 ; https://www.netify.ai/documentation/agent/protocols/catalog/fins ; https://www.netify.ai/documentation/agent/protocols/catalog/hart-ip ; https://www.netify.ai/documentation/agent/protocols/catalog/iec-104
- IANA-Portregistry (DNP, TCP/UDP 20000):
  https://www.iana.org/assignments/service-names-port-numbers/?search=dnp
- IEC 62056-4-7, registrierte DLMS/COSEM-Ports TCP/UDP 4059:
  https://www.iteh.fr/catalog/standards/iec/307f0dbd-404f-4984-a287-f84087515030/iec-62056-4-7-2015
