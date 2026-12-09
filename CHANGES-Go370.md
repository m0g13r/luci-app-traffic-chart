# Go370 – WebSocket-HTTP-Upgrade als Kindprotokoll

Go370 ergänzt den HTTP-Headerpfad des nDPI-4.14-WebSocket-Dissektors. Nach
Validierung des HTTP/1.x-Headerblocks wird `WebSocket` erkannt, wenn eine
`Upgrade:`-Headerzeile mit `websocket` endet oder eine Headerzeile mit
`Sec-WebSocket` beginnt. Headervergleiche sind ASCII-case-insensitive und
orientieren sich an `LINE_STARTS`/`LINE_ENDS` aus `ndpi_private.h`.

Die Netify-Zuordnung lautet WebSocket 286 mit HTTP-Master 7; die nDPI-
Detector-ID ist 251. Der Protokollname ist im Registry- und Reverse-Mapping
verankert. Ein gültiger Upgrade-Request wird bidirektional in `dpi.map`
veröffentlicht. Ein späterer Upgrade-Request kann einen bereits als HTTP
erkannten Flow auf WebSocket umklassifizieren. Die Protokollrichtlinie prüft
den WebSocket-Child-Eintrag; der HTTP-Master muss für die Erkennung aktiv sein.

Zusätzlich wurde `looksLikeHTTPPrefix` repariert: HTTP/1.x-Requests mit
Request-Target wie `GET /chat HTTP/1.1` werden für Folgepaket-/Extra-
Dissector-Prüfungen korrekt erkannt. Die vorherige Prüfung betrachtete den
gesamten Präfix vor ` HTTP/1.` irrtümlich als Methoden-Token und verwarf
übliche Request-Targets mit `/`, `?` oder `:`.

## Grenzen

- Portiert ist nur der HTTP-Headerpfad. Die separate rohe WebSocket-Frame-
  Signaturprüfung aus `websocket.c` ist noch nicht umgesetzt.
- Der vorhandene HTTP-Parser bleibt auf die bereits unterstützten
  HTTP-Kandidatenports begrenzt; dies ist keine generische HTTP-Erkennung auf
  beliebigen TCP-Ports.
- Die nDPI-Risikomeldung `NDPI_OBFUSCATED_TRAFFIC` bei Chisel-/SSH-in-
  WebSocket wird nicht exportiert. Netify Agent 4.5.13 führt dafür keinen
  entsprechenden Eintrag in `nd_ndpi_risks`.
- Es wird keine vollständige HTTP/WebSocket-, Netify-Agent- oder nDPI-Parität
  behauptet.

## Verifikation

Gezielte Tests prüfen Header-Semantik und Negativfälle, Netify-/nDPI-ID-Paare,
Reverse-Mapping, bidirektionale Erstklassifikation, fragmentierte
Upgrade-Header über TCP-Segmente, HTTP-zu-WebSocket-Verfeinerung,
HTTP/2-Abgrenzung und Policy-Filter. Zusätzlich liefen die gezielten Tests
mit `-race`; `go vet` für das Traffic-Paket und der Daemon-Compile bestanden. Die Tests wurden mit einem temporären
Compile-Stub für die externe `libinjection-go`-API ausgeführt; dieser Stub
kehrt immer `false` zurück, verifiziert also weder SQLi-Erkennung noch die
echte LibInjection-Integration und wird nicht in das Release aufgenommen.

OpenWrt 24.10 bleibt Mindestziel. `go.mod` bleibt auf Go 1.22; die
OpenWrt-24.10-Hosttoolchain wird nicht angehoben. Der neue Paketstand ist 370.
Ein echter SDK-/IPK-Build sowie Router-/Hardwaretests sind nicht nachgewiesen.

Referenzen:

- nDPI 4.14 `websocket.c`: https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/websocket.c
- nDPI 4.14 `ndpi_protocol_ids.h`: https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13 `nd-protos.h`: https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h
- Netify Agent 4.5.13 `nd-risks.h`: https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-risks.h
