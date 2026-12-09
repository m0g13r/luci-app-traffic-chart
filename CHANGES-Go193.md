# Go193 – Persistence-Startretry und finaler Shutdown-Attach

Go193 setzt die differentielle Persistence-Portierung fort und korrigiert zwei
Abweichungen im Lebenszyklus zwischen dem Go-Backend und den ausgelieferten
`trafficchart-agg`-AWK-Funktionen.

## Startup: Attach-Fehler behalten die 300-Sekunden-Frist

`attachHistoryTarget()` klassifiziert einen fehlgeschlagenen Datei-/Archiv-Check
als `state=err` mit Retry nach 300 Sekunden, wie
`persist_attach1()` -> `persist_fail(..., "fs", 300)`.
`InitPersistence()` hat diesen vom Attach-Pfad gesetzten Wert anschliessend
pauschal auf 60 Sekunden ueberschrieben. Das war die Retry-Frist eines spaeteren
Schreibfehlers, nicht eines Attach-Fehlers.

Die Initialisierung delegiert jetzt an `initPersistenceAt(now)` und bewahrt den
vom Attach-Pfad gesetzten Zustand samt Frist. Der Test
`TestPersistenceInitialAttachFailureRetryMatchesShippedBusyBoxAWK` fuehrt die
Originalfunktionen `persist_attach1()`, `persist_fail()` und `persist_tick()`
unter BusyBox-AWK aus und vergleicht den Startfehler mit dem realen Go-
`InitPersistence`-Pfad. Ein vorhandenes, beschreibbares Ziel mit einem
nicht-regulaeren History-Archiv muss `err` und 300 Sekunden ergeben.

## Finaler Flush: Mount-Wait und Filesystem-Fehler unterscheiden

Das Original `hist_final()` versucht vor dem finalen Flush jedes nicht
angehaengte Ziel erneut, ausser `p_why == "fs"` gilt:

- Ein Ziel im Mount-Wait wird beim Shutdown sofort erneut geprueft, ohne auf
  den regulaeren 30-Sekunden-Retry-Timer zu warten.
- Ein Ziel mit vorherigem Filesystem-/Schreibfehler wird beim finalen Shutdown
  nicht erneut angehaengt, auch wenn seine normale 60-/300-Sekunden-Frist
  bereits abgelaufen ist.

Go hat zuvor in beiden Faellen den regulaeren Retry-Timer angewendet. Der
finale `FlushPersistence`-Pfad bildet jetzt `hist_final()` nach: `state=wait`
uebergeht die normale Frist; `state=err` wird nicht erneut angehaengt. Der Test
`TestFinalPersistenceFlushAttachRulesMatchShippedBusyBoxAWK` fuehrt das
unveraenderte `hist_final()` unter BusyBox-AWK aus und vergleicht die
Attach-Entscheidungen mit Go.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'History|Persistence|Persist' -count=1`
- `go test -race ./internal/traffic -run '^(TestPersistenceInitialAttachFailureRetryMatchesShippedBusyBoxAWK|TestFinalPersistenceFlushAttachRulesMatchShippedBusyBoxAWK)$' -count=1`
- `go test ./cmd/trafficchartd -count=1`
- `go vet ./internal/traffic ./cmd/trafficchartd`
- `go build ./...`
- `make verify-layout`
- `sh -n ../openwrt/trafficchart`

Nicht als bestanden ausgewiesen:

- `go test ./internal/traffic -count=1` ueberschritt das 120-Sekunden-Limit.
- Der breite Race-Lauf fuer `History|Persistence|Persist` ueberschritt das
  120-Sekunden-Limit; die beiden neuen Differentialtests bestehen separat mit
  Race Detector.
- `make cross` baute amd64, wurde aber waehrend arm64 vom Zeitlimit beendet;
  arm64-/armv7- und MIPSLE-Cross-Builds sind fuer Go193 nicht vollstaendig
  abgenommen.
- Reale OpenWrt-/procd-/USB-/NAS-/Dateisystem- und NSS-/PPE-Hardwaretests sind
  weiterhin offen.

Go193 ist ein weiterer nachgewiesener Paritaetsschritt, keine Abnahme
vollstaendiger funktionaler 1:1-Paritaet.
