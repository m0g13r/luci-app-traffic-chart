# Go434 – redundante DPI-Flow-Lookups und Tuple-Zwischenslices entfernen

Go434 reduziert wiederholte Arbeit und temporäre Datenstrukturen zwischen der
Native-DPI-Ergebnisauflösung und dem Flow-Aggregator. Die Bereinigung ändert
weder Erkennungsregeln noch Flow-/Persistenzformate.

## Entfernt bzw. zusammengeführt

- `resolveLabels` löst den tuple-basierten Native-DPI-Map-Eintrag nur noch
  einmal pro Flow/Poll auf. Dieselbe Beobachtung versorgt sowohl den
  Native-DPI-App-Fallback als auch die Protokoll-/Master-ID-Felder, die der
  spätere Netify-Soft-Dissector benötigt. Ein konkretes DNS-/Netify-App-Label
  behält weiterhin Vorrang; die DPI-Protokoll-IDs bleiben trotzdem verfügbar.
- `lookupFlowNativeDPIEntry` iteriert direkt über den festen 2-Slot-Stackpuffer
  der NAT-Tuple-Ansichten. Temporäre Tuple-Slices und zusätzliche
  `[]string`-Key-Slices entfallen.
- `lookupFlowNativeGTPEntry` verwendet denselben festen Tuple-Puffer und baut
  Keys richtungsweise auf, statt eine separate `flowNativeGTPtuples`-Slice
  samt zusätzlicher Key-Slice zu erzeugen. Die Port-Semantik bleibt erhalten:
  GTP akzeptiert gültige Adress-Tuples auch dann, wenn der Zielport 0 ist.
- `lookupFlowTLSFingerprint` verwendet `flowSNITuplesInto` mit dem bereits
  vorhandenen Stackpuffer statt die rückgebende Slice-Hilfsfunktion zu nutzen.
- `flowForwardTuplesInto` bündelt die gemeinsame Vorwärts-Tuple-Erzeugung.
  SNI/TLS/Native-DPI verlangen weiterhin einen Zielport ungleich 0; GTP
  verwendet ausdrücklich die bisherige Adress-valid-only-Regel.

## Unverändert

- App- und Protokollerkennung sowie ihre Reihenfolge und Prioritäten.
- Netify-/nDPI-Protokoll- und Master-IDs sowie Soft-Dissector-Eingaben.
- NAT-Sichtweisen: Original-Tuple und aus dem Conntrack-Reply abgeleitetes
  übersetztes Forward-Tuple.
- GTP-Version, TEIDs, äußere IP-Version und Ablaufzeit-Prüfung.
- DNS-Namen, SNI, TLS-Fingerprints, Flow-State, Netify-Events und persistierte
  `dpi.map`-/GTP-Map-Formate.

Es ist keine Daten- oder UCI-Migration erforderlich. Der zusätzliche
`flow_lookup_benchmark_test.go`-Benchmark dient als reproduzierbarer
Diagnosepunkt; es liegt kein belastbarer Vorher-/Nachher-Benchmark auf einem
Router vor. Aus dieser Quellcodebereinigung wird daher kein CPU-Gewinn
behauptet.

## Build- und Paketprüfung

`go build ./...` und `go vet ./...` bestehen. Der OpenWrt-Rezept-Verifier,
Dependency-Verifier, SDK-Wrapper-Mocktest und Paket-Build-Mocktest bestehen.
Der SDK-Mock erzeugt IPK-Dateien für sein konfiguriertes MIPSel-Ziel; der
Paket-Build-Mocktest durchläuft Legacy-Host-Go/AMD64 und versionierten
Host-Go/ARM, ist aber kein echter IPK-Build. Der statische ARMv7-Cross-Build
mit `GOARM=7` besteht. Die finale Testpaket-Kompilierung mit dem neu
hinzugefügten GTP-Port-0-Einzeltest überschritt das äußere Zeitlimit; die
Vollsuite und ein Router-Live-Test sind nicht abgenommen.
