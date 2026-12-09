# Go271 – Redis RESP3-Serverantworten und bidirektionale DPI

## Umsetzung

- Redis-Erkennung erweitert: Client-to-Server-Kommandos bleiben auf RESP-Arrays
  aus Bulk-Strings mit bekannter Befehlsfamilie und Mindestargumentzahl
  beschränkt; `HELLO` für RESP3-Verhandlung ist ergänzt.
- Serverseitig werden RESP2-/RESP3-Werte am TCP-Quellport 6379 geprüft, bevor
  die Gegenrichtung als Redis veröffentlicht wird.
- Parser deckt Simple Strings/Errors, Integer bis einschließlich signiertem
  64-Bit-Bereich, Bulk Strings/null, Arrays, RESP3 Null/Boolean/Double/Big
  Number, Blob Error, Verbatim String, Map, Set, Push und Attribute ab.
- Rekursive Frames sind auf 4096 Bytes, 8 Verschachtelungsebenen und ein
  begrenztes Elementbudget eingeschränkt. Längen, CRLF-Endmarker, Verbatim-
  Formatkennung, Aggregate und Attribut-Folgewerte werden validiert.
- TCP-Reassembly bleibt richtungs- und tuplegebunden; segmentierte Serverantworten
  werden erst nach vollständiger Validierung klassifiziert.
- IPv4-/IPv6-AF_PACKET-BPF unverändert: TCP/6379 war bereits Kandidatenport;
  der neue Server-Rückkanal benötigt keinen breiteren Capture-Filter.
- OpenWrt-Paketversion, Release-Marker, Build-Mocks, README und Paritätsmatrix
  auf Go271 aktualisiert.

## Grenzen

- Client-Kommandos werden nicht semantisch vollständig dekodiert; unbekannte
  Befehle und Inline-Kommandos bleiben absichtlich ohne positive Signatur.
- RESP3-Streaming-Formen (`$?`, `*?`, Chunked Strings/Aggregates) sind nicht
  implementiert. Die Prüfung umfasst jeweils einen vollständigen ersten Wert;
  nachfolgende gepipeline-te Werte werden nicht einzeln klassifiziert.
- Kein Redis-Schlüssel-/Datenmodell, keine ACL-/Auth-Semantik und kein
  vollständiger Befehlssatz. Port 6379 bleibt ein Kandidat, kein Beweis.
- Vollständige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build,
  Routerinstallation, Service-Lifecycle und NSS/PPE-Hardwareabnahme bleiben
  eigenständige offene Gates. Vollständige funktionale 1:1-Parität bleibt Ziel.

## Regressionstests

- RESP2: Simple String, Error, Integer, signed-64-bit-Grenzwerte, Bulk String,
  Null Bulk String und Array.
- RESP3: Null, Boolean, Double, Big Number, Blob Error, Verbatim String,
  Map, Set, Push und Attribute mit anschließendem Antwortwert.
- Negative Frames: ungültige Boolean-/Double-/Big-Number-Syntax, falsche Bulk-
  Länge/Terminatoren, ungültige Verbatim-Kennung, ungerade Maps, negative
  Set-Längen, unvollständige Pushes/Attribute, unbekannte Typen, zu große Werte,
  ungültige Integer und überschrittene Tiefen-/Bytebudgets.
- Bidirektionale DPI: bekannte `HELLO 3`-Anfrage, segmentierte RESP3-Antwort
  vom TCP/6379-Server, Ablehnung von Server-Signaturen in Client-Richtung und
  ungültigen Antwortframes.
- Bestehende MySQL-/PostgreSQL-/Redis-Parser-, TCP-Reassembly- und BPF-Tests.

## Verifikation in dieser Arbeitsumgebung

- Redis RESP2/RESP3-Parser, bidirektionale DPI, Reassembly und Reverse-Tuple-
  Lookup: PASS.
- Gezielte `TestNativeDPI|TestNativeCaptureBPF`-Gruppe und Race-Lauf: PASS.
- Paketweite Testkompilierung, `go vet ./...`, `go build ./...` und
  `go mod verify`: PASS.
- Statische Linux-Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE/softfloat: PASS.
- OpenWrt-Rezept-/Layout-, Legacy-/versionierter-Go-, R7800-ARMv7- und
  R7800-SDK-Helfermocks: PASS; kein echtes IPK generiert.
- Shell- und LuCI-JavaScript-Syntax sowie `gofmt`: PASS.
- `go test ./... -count=1`: nach 300 Sekunden abgebrochen. `cmd/trafficchartd`
  meldete PASS; `internal/traffic` wurde nicht vollständig abgeschlossen und
  gilt nicht als bestanden.
- Echter SDK/IPK-Build, Installation, Service-Lifecycle sowie NSS/PPE-
  Hardwaretests bleiben offen.

Alle Einzelergebnisse und offenen Abnahme-Gates stehen in
`PARITY-MATRIX-Go271.md`.
