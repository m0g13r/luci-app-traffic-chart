# Go338 – IPP, RTP und RTCP aus nDPI 4.14

Go338 ergänzt drei weitere nDPI-4.14-Protokollpfade in den nativen Go-DPI-
Pfad: IPP als HTTP-Kindprotokoll sowie die flow-stufige RTP-/RTCP-Erkennung.
Netify-Protokoll-ID, nDPI-Detector-ID und Master-ID bleiben getrennte
Namensräume. Es wurden weder CGO noch `libndpi` oder neue Laufzeitabhängigkeiten
eingeführt.

## Portierte Funktionen

| App | Netify-ID / Master | nDPI-Detector-ID | Quellregel |
|---|---:|---:|---|
| IPP | 6 / HTTP 7 | 6 | HTTP-Kindprotokoll; HTTP POST mit Request-Target beginnend `/ipp/`; HTTP-Master und IPP-Detektor müssen erlaubt sein |
| RTP | 87 / 87 | 87 | UDP oder TCP/RFC4571; RTP v2, Payload-Type 0–34 oder 96–127, Header-/CSRC-/Extension-Längen; drei erkannte RTP-Pakete und richtungsbezogene erste Sequenznummer |
| RTCP | 165 / 165 | 165 | UDP oder TCP/RFC4571; RTP-Versionbits, RTCP-Payload-Type 192–213 und RTCP-Längenfeld; vier erkannte RTCP-Pakete |

## Quellgetreue Details und Grenzen

- IPP wird nur nach erfolgreicher HTTP-Erkennung als Kindprotokoll erkannt.
  Ein POST auf `/ipp/` ergibt Netify IPP ID 6 mit HTTP als Master (ID 7);
  andernfalls bleibt die Klassifizierung HTTP. Der HTTP-Master-Selektor muss
  ebenso erlaubt sein wie der IPP-Selektor.
- RTP prüft statische Payload Types 0–34 und dynamische Payload Types 96–127.
  CSRC- und Extension-Headerlängen werden begrenzt geprüft. Die flowweite
  RTP-Stufe verlangt drei RTP-Pakete; eine doppelte Sequenznummer in der
  Richtung des ersten RTP-Pakets schließt den RTP-Dissector aus.
- RTCP akzeptiert Pakettypen 192–213 und prüft `(length + 1) * 4` gegen die
  sichtbare Payloadlänge. Die RTCP-Stufe klassifiziert nach vier RTCP-Paketen,
  solange zuvor keine RTP-Stufe begonnen hat.
- RTP über TCP folgt RFC 4571 mit einem zweibyte langen Längenpräfix. Der
  Präfixwert muss exakt zur Payloadlänge des aktuellen TCP-Pakets passen;
  fragmentierte RFC4571-Frames werden nicht reassembliert.
- UDP-RTP übernimmt die nDPI-Ausschlüsse für Quell-/Zielport 30303 sowie
  Zielport 5355, 5353, 9600 und Zielports bis einschließlich 1023.
- Nicht vollständig portiert sind die nDPI-Interaktionen mit LINE- und
  Epic-Games-Flowstufen, die STUN/DTLS-Interleaving-Ausnahme, die optionale
  `rtp_search_again`-Extra-Packet-Auswertung sowie `get_rtp_info()`-Payload-Type-
  und Multimedia-Stream-Metadaten. Daher ist die RTP-/RTCP-Portierung auf
  Erkennung und die genannten Paket-/Flow-Grenzen beschränkt.
- Der Standard-BPF wurde nicht pauschal für beliebige RTP-Medienports geöffnet.
  RTP auf dynamisch per SIP/SDP ausgehandelten UDP-Ports wird deshalb nicht
  automatisch erfasst, solange die Ports nicht bereits anderweitig im
  Capturefilter enthalten sind. IPP nutzt die bestehenden HTTP-TCP-Kandidaten.

## Netify-/nDPI-Identität

| App | Netify-ID | Netify-Master-ID | nDPI-4.14-Detector-ID |
|---|---:|---:|---:|
| IPP | 6 | 7 (HTTP) | 6 |
| RTP | 87 | 87 | 87 |
| RTCP | 165 | 165 | 165 |

Vorwärtszuordnung, `netifyDetectorByProtocolID`-Reverse-Mapping sowie
Text-/numerische Policy-Selektoren sind ergänzt. Die Netify-ID-Referenz ist die
veröffentlichte Agent-4.5.13-Protokolltabelle (`nd-protos.h`); daraus wird
keine vollständige Quellcodeparität des Agent-v5.2.0-Adapters abgeleitet.

## Tests und Verifikation

Neue Go338-Tests prüfen IPP-Erkennung als HTTP-Kind, Master-/App-Policy,
RTP-/RTCP-Stufenschwellen über UDP und TCP/RFC4571, IPv6-RTCP, doppelte
Sequenznummern, ungültige Längen, UDP-Portausschlüsse und RTP-Extension-
Grenzen.

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIIdentifiesGo338|TestNativeDPIGo338|TestNetifyGo338' -count=1`
- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts|TestNativeCaptureBPFIncludesGo33' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1`
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`
- `GOPROXY=off go test ./internal/traffic/libinjection -count=1`

Der unselektierte `GOPROXY=off go test ./internal/traffic -count=1
-timeout=90s`-Lauf wurde versucht, überschritt aber das Tool-Zeitlimit und
lieferte kein Abschlussresultat. Die vollständige `internal/traffic`-Suite
gilt somit nicht als bestanden. Race-Test und echter OpenWrt-SDK-/IPK-Build
bzw. Routertest sind ebenfalls nicht als bestanden bestätigt; die Paketversion
bleibt `317`.

## Referenzen

- nDPI 4.14 Dissectoren:
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/ipp.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/rtp.c
  - https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13-Protokolltabelle:
  - https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h
