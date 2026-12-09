# Go232 – Persistenz-Attach: Future-Klassifizierung folgt `wall_ok`

## Abweichung

Das unveränderte `persist_attach1(i, t)` in `trafficchart-agg` klassifiziert
Archivzeilen nur dann als potentiell zukünftig, wenn `wall_ok` gesetzt ist.
Der Vergleich lautet exakt `ht > wall_ep(t) + 5`. Ist die gecachte Wallclock
wegen eines High-Water-Mark-/NTP-Zustands blockiert, wird dieselbe Zeile normal
in den RAM-Verlauf gemerged; sie wird weder übersprungen noch als `pfuture`
markiert.

Go leitete diese Entscheidung bisher aus `now.Unix()` ab. Dadurch konnte eine
plausible Systemzeit eine Zeile als „future“ aussortieren, obwohl die gecachte
Wallclock noch `wall_ok=0` meldete. Das ist eine echte Abweichung, weil die
Systemzeit und der Wallclock-Guard absichtlich unterschiedliche Zustände
abbilden können.

## Korrektur

- Start-Attach und Retry-Attach erhalten jetzt explizit den `wall_ok`-Status
  sowie den `wall_ep(t)`-Wert des zugehörigen Startup-/Poll-Uptime-Samples.
- JSONL-Archivzeilen werden nur bei `wall_ok=1` und `stamp > wallEpoch+5` als
  `future` markiert und vom aktuellen Merge ausgeschlossen.
- Bei `wall_ok=0` werden gültige Archivzeilen normal übernommen; `future` und
  `futureMax` bleiben unverändert.
- Die Runtime-History-Dateien werden beim Attach nach derselben expliziten
  Wallclock-Regel gefiltert, statt einen unabhängigen `time.Now()`-Wert als
  Ersatz für den gecachten Shell-Wallclock-Zustand zu verwenden.
- Der bisherige time-only Hilfsreader bleibt für vorhandene Validator-/Test-
  Aufrufer kompatibel; der produktive Attach-Pfad verwendet den neuen
  kontextbewussten Reader.

## Differentialtest

`TestPersistenceAttachFutureRowsAreGatedByWallOKLikeShippedAWK` extrahiert die
unveränderten Funktionen `persist_attach1()` und `persist_fail()` aus
`trafficchart-agg`, führt sie mit BusyBox-AWK aus und vergleicht den Go-Attach-
Pfad für dieselbe gültige JSONL-Zeile:

- `wall_ok=0`: Zeile wird gemerged, `future=0`, `futureMax=0`.
- `wall_ok=1`: Der inklusive Grenzfall `wall_ep(t)+5` wird noch gemerged;
  erst eine Zeile bei `wall_ep(t)+6` wird nicht gemerged und als `future` mit
  dem originalen Maximalzeitstempel gespeichert.

## Verifikation

- History-/Persistenz-Fokusgruppe: bestanden.
- Dieselbe Fokusgruppe unter `-race`: bestanden.
- `go test ./... -run '^$'`: alle Pakete kompilieren.
- `go vet ./...` und `go build ./...`: bestanden.
- `make verify-layout`, Init-Shell- und beide LuCI-JavaScript-Syntaxchecks:
  bestanden.
- Statische CGO-freie Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat
  bestanden.
- OpenWrt-Install-Staging mit `make -j1 install`: bestanden; Binary,
  Init-Skript, LuCI-Assets, ACL/Menu-Metadaten und SQM-Dateien wurden im
  separaten `DESTDIR` installiert.

Die vollständige Laufzeittestsuite sowie Race-Gesamtlauf und reale
OpenWrt-/NSS-/PPE-Hardwaretests sind nicht als bestanden ausgewiesen.
Vollständige funktionale 1:1-Gesamtsystemparität bleibt unbewiesen.
