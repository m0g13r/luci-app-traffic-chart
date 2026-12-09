# Go272 – Redis RESP3-Streaming und striktes Pipeline-Framing

## Umsetzung

- RESP3-Streaming-Strings (`$?`) werden mit unsigned Chunk-Längen, CRLF-
  Terminatoren und abschließendem `;0\r\n` validiert.
- Gestreamte RESP3-Arrays (`*?`), Maps (`%?`) und Sets (`~?`) werden bis zum
  `.\r\n`-Endmarker geparst. Gestreamte Maps müssen eine gerade Anzahl von
  Key-/Value-Elementen enthalten.
- Streamed Pushes werden nicht akzeptiert: Die RESP3-Spezifikation definiert
  gestreamte Arrays, Maps und Sets, nicht aber Push-Aggregates.
- Client-to-server Redis-Requests werden jetzt als vollständige Sequenz
  bekannter RESP-Array-Kommandos validiert. Pipelining ist erlaubt; ein
  unbekanntes Kommando oder beliebige Restbytes machen die gesamte Sequenz
  ungültig.
- Server-to-client RESP2-/RESP3-Antworten werden ebenfalls als vollständige
  Sequenz von RESP-Werten validiert. Dadurch werden gepipelinete Antworten und
  Push-Nachrichten zwischen Antworten akzeptiert, während angehängte
  unvollständige/ungültige Bytes nicht mehr ignoriert werden.
- Simple Strings und Simple Errors lehnen eingebettete CR-/LF-Bytes ab;
  leere Push-Aggregates sind ungültig.
- Vorhandene Größen-, Verschachtelungs- und Elementbudgets bleiben wirksam;
  gestreamte Blob-Chunks und Aggregate teilen dieselben Parserbudgets.
- OpenWrt-Paketversion, Build-Mocks, README, Release-Marker und Paritätsmatrix
  auf Go272 aktualisiert.

## Grenzen

- Die Erkennung validiert RESP-Framing und bekannte Client-Befehlsfamilien,
  implementiert aber keine vollständige Redis-Befehlssemantik, ACL-/Auth-
  Semantik, Schlüssel-/Datenmodelle oder vollständige Befehlstabelle.
- RESP3 Push-Nachrichten müssen als begrenzte Aggregate vollständig sein;
  Streaming ist für diese Form nicht definiert.
- Die Parsergrenze bleibt 4096 Bytes, maximal 8 Verschachtelungsebenen und ein
  begrenztes Element-/Framebudget. Größere legitime RESP-Werte werden nicht
  klassifiziert.
- Redis sendet regulär keine RESP3-Streaming-Frames; die generische RESP3-
  Unterstützung ist für Module/kompatible Implementierungen relevant.
- Vollständige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build,
  Routerinstallation, Service-Lifecycle und NSS/PPE-Hardwareabnahme bleiben
  eigenständige offene Gates. Vollständige funktionale 1:1-Parität bleibt Ziel.

## Regressionstests

- RESP3 streamed blob string mit mehreren Chunks und Nullterminator.
- Gestreamte Arrays, Maps, Sets sowie geschachtelte streamed Strings.
- Ablehnung fehlender String-/Aggregate-Endmarker, negativer Chunk-Längen,
  falscher CRLF-Endmarker, ungerader gestreamter Maps, gestreamter Pushes,
  leerer Pushes und eingebetteter CR-/LF-Bytes in Simple Strings/Errors.
- Gültige gepipelinete Clientkommandos und Serverantworten.
- Ablehnung unbekannter Folgekommandos, beliebiger Restbytes und
  unvollständiger angehängter Serverframes.
- Bestehende Redis-, Datenbank-DPI-, TCP-Reassembly- und Capture-BPF-Tests.

## Verifikation in dieser Arbeitsumgebung

- Gezielte Redis-/Datenbank-Parser- und DPI-Tests: PASS.
- Vollständige gezielte native-DPI-/Capture-BPF-Gruppe einschließlich
  Race-Lauf: PASS.
- Testkompilierung aller Pakete, `go vet ./...`, `go build ./...` und
  `go mod verify`: PASS.
- Statische Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE/softfloat: PASS.
- OpenWrt-Rezept/Layout-, Toolchain-, R7800-ARMv7- und SDK-Helfermocks: PASS;
  kein echtes IPK gebaut.
- Shell-/LuCI-JavaScript-Syntax und `gofmt`: PASS.
- Vollständiges `go test ./... -count=1`: nach 300 Sekunden abgebrochen;
  `cmd/trafficchartd` meldete PASS, die vollständige `internal/traffic`-Suite
  wurde nicht abgeschlossen und gilt nicht als bestanden.
- Echter OpenWrt-SDK/IPK-Build, Routerinstallation, Service-Lifecycle und
  NSS/PPE-Hardwareabnahme bleiben offen. Details: `PARITY-MATRIX-Go272.md`.
