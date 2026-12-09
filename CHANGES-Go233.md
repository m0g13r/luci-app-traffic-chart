# Go233 – `hist_load()` und `wall_refresh()` an die AWK-Zeitbasis angeglichen

## Gefundene Abweichungen

Der Abgleich der unveränderten `trafficchart-agg`-Funktionen `hist_load()`,
`hist_prune_future()` und `wall_refresh()` hat drei weitere Unterschiede
gezeigt:

1. `hist_load(T)` berechnet für jedes Tier separat
   `wall_ok ? wall_ep(uptime()) : 0`. Go verwendete bisher einen gemeinsamen
   `time.Now().Unix()`-Grenzwert für alle drei Tiers. Bei langsamen oder großen
   History-Dateien kann der frische Uptime-Sample eines späteren Tiers bereits
   in die nächste gerundete Epoch-Sekunde fallen.
2. Wenn `wall_refresh()` ein Datum unterhalb `1700000000` erkennt, setzt das
   Original nur `wall_ok=0`. Es lädt die History nicht erneut und verändert
   `last_t` nicht. Go las die Runtime-Dateien erneut und konnte dadurch einen
   vorherigen High-Water-Mark absenken.
3. `hist_load()` liest und validiert jede JSON-Zeile unabhängig. Go dekodierte
   bisher das komplette Runtime-Array mit `json.Unmarshal`; eine einzelne
   beschädigte Zeile ließ dadurch alle gültigen Zeilen desselben Tiers
   verschwinden. Dasselbe Problem trat beim Future-Pruning auf.

## Korrekturen

- Der Startup-Ablauf unterscheidet jetzt den frühen `ht0[1]`-Sample, den
  anschließenden `date`-Sample und den separaten Uptime-Sample in
  `wall_refresh()`. `wall_at` und `persist_attach1()` behalten `ht0[1]`; der
  gecachte Offset verwendet den späteren Wall-Refresh-Sample.
- Startup-`hist_load()` erhält danach je Tier einen frischen
  `/proc/uptime`-Centisecond-Sample und berechnet die Grenze aus dem gecachten
  Wallclock-Offset mit derselben Rundung wie `wall_ep(uptime())`.
- Ein fehlgeschlagener `/proc/uptime`-Read wird wie die AWK-Numerikkoerzierung
  des leeren Felds als `0` behandelt, statt die Wallclock-Initialisierung
  vollständig auszulassen.
- Ist `wall_ok=0`, wird kein Uptime-Sample angefordert und keine gültige Zeile
  allein wegen ihres Zeitstempels als future verworfen.
- Bei einer späteren unplausiblen Systemzeit wird nur `wall_ok` gelöscht;
  `historyLastT` bleibt unverändert wie das globale AWK-`last_t`.
- Runtime-Mirror-Dateien werden zeilenweise gelesen. Eine ungültige Zeile
  beeinflusst die übrigen Zeilen nicht. Beim Future-Pruning werden nur
  tatsächlich zukünftige gültige Zeilen entfernt; falls ein Rewrite nötig ist,
  werden die verbleibenden gültigen RAM-Zeilen wie `hist_write()` neu
  serialisiert.
- Der produktive Startup-Pfad übergibt `ReadUptimeCentiseconds` als Sample-
  Reader. Der bestehende deterministische API-/Testpfad verwendet weiter den
  injizierten Startup-Sample.

## Differential- und Regressionstests

- `TestHistoryLoadUsesFreshUptimePerTierAndSalvagesValidLinesLikeAWK`
  extrahiert die Originalfunktionen `hist_load()`, `hist_valid()` und deren
  Validator-Helfer, führt sie unter BusyBox-AWK aus und vergleicht den
  High-Water-Mark mit Go. Der Test enthält drei unterschiedliche Uptime-Samples
  sowie eine beschädigte Zeile zwischen zwei gültigen Datensätzen.
- `TestHistoryWallRefreshBelowPlausibleEpochPreservesLastTLikeAWK` führt die
  unveränderte `wall_refresh()`-Funktion mit einer kontrollierten `date`-
  Ausgabe aus und vergleicht den erhaltenen `last_t`-Wert.
- `TestHistoryWallStartupKeepsSeparateHt0DateAndWallRefreshSamples` prüft die
  getrennten Startup-/Date-/Refresh-Samples, `wall_at`, `wall_off` und den
  `persist_attach1()`-Zeitwert.
- `TestHistoryFuturePruneSalvagesAndRewritesRowsLikeAWK` führt die originalen
  `hist_load()`, `hist_prune_future()` und `hist_write()` aus und vergleicht
  den neu geschriebenen Runtime-Mirror bytegenau mit Go. Der Fixture enthält
  sowohl eine beschädigte als auch eine zukünftige Zeile.

## Verifikation

- 16 gezielte History-/Persistenztests: bestanden.
- Dieselben 16 Tests mit `-race`: bestanden.
- `go test ./... -run '^$'`: alle Pakete kompilieren.
- `go vet ./...` und `go build ./...`: bestanden.
- `make verify-layout`, Init-Shellsyntax und beide LuCI-JavaScript-
  Syntaxprüfungen: bestanden.
- Statische CGO-freie Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat
  bestanden. Der MIPSLE-Build wurde separat erfolgreich abgeschlossen.
- OpenWrt-Install-Staging mit `make -j1 install` in ein separates `DESTDIR`:
  bestanden; Binary, Init-Skript, Konfiguration, SQM-Dateien, LuCI-Assets,
  RPCD-ACL und Menü-Metadaten wurden installiert.

Die vollständige Laufzeittestsuite sowie Race-Gesamtlauf und reale
OpenWrt-/NSS-/PPE-Hardwaretests sind nicht als bestanden ausgewiesen.
Vollständige funktionale 1:1-Gesamtsystemparität bleibt unbewiesen.
