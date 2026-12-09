# Go229 – Persistenzziele: Cross-Tier-Merge folgt `_seen2`

## Abweichung

`trafficchart-agg` bereinigt zunächst jede Tier-Liste unabhängig mit `_clean()`.
Dort werden vorhandene Symlink-Aliase bereits anhand ihres aufgelösten Pfads
innerhalb dieser Liste dedupliziert. Danach erstellt der Shell-Code
`PERSIST_TARGETS` und dedupliziert mit `_seen2` ausschließlich anhand des
exakten bereinigten Pfadworts:

```sh
PERSIST_TARGETS=""; _seen2=" "
for _w in $PERSIST_DIR $PERSIST_DIR_5M $PERSIST_DIR_1H $PERSIST_DIR_1D; do
    case "$_seen2" in *" $_w "*) continue ;; esac
    _seen2="$_seen2$_w "
    ...
done
```

Go hatte vor Go229 über alle Tiers hinweg nochmals kanonische Verzeichnis-
Identitäten zusammengeführt. Bei zwei verschiedenen Symlink-Schreibweisen in
unterschiedlichen Tier-Listen wurden dadurch zwei Shell-Ziele zu einem Go-Ziel
verschmolzen. Dies ist eine messbare Funktionsabweichung, auch wenn das
Shell-Verhalten wegen doppelter Bucket-Anhänge unerwünscht erscheint. Für die
geforderte 1:1-Portierung wird das beobachtete Originalverhalten übernommen.

## Korrektur

- `loadHistoryTargets()` verwendet für den finalen Cross-Tier-Merge exakt den
  bereinigten Pfadstring als Map-Schlüssel.
- `cleanPersistList()` bleibt unverändert und dedupliziert weiterhin Aliase
  innerhalb einer einzelnen Liste wie `_clean()`.
- Identische Schreibweisen in mehreren Tiers werden weiterhin zu einem Ziel mit
  kombinierter Tier-Maske zusammengefasst.
- Die nicht mehr verwendete Cross-Tier-Identitätsfunktion wurde entfernt.

## Regressionen

- `TestHistoryTargetsMergeCrossTierByConfiguredSpellingLikeShell` prüft einen
  realen Symlink: reale Schreibweise in 5m und Alias-Schreibweise in 1h/1d
  müssen zwei Ziele bleiben; der Alias muss seine beiden Tiers kombinieren.
- `TestHistoryTargetsKeepUnavailableMountByLexicalPath` prüft die Zusammen-
  führung derselben Schreibweise über 5m und 1h auch dann, wenn das Ziel noch
  nicht existiert (z. B. ein noch nicht eingehängtes Wechselmedium).

Diese Änderung schließt nur die konkrete Cross-Tier-Pfadidentitätsabweichung.
Die vollständige Projekttestsuite und reale OpenWrt-/NSS-/PPE-Abnahme sowie die
Gesamtsystem-1:1-Parität sind weiterhin nicht nachgewiesen.

## Verifikation

Bestanden:
- `TestHistoryTargetsMergeCrossTierByConfiguredSpellingLikeShell`
- `TestHistoryTargetsKeepUnavailableMountByLexicalPath`
- `TestHistoryTargetsFinalMergeMatchesShippedShell` (direkter BusyBox-
  Differentialvergleich des unveränderten `PERSIST_TARGETS`-Shellblocks)
- `TestCleanPersistListMatchesShippedShellClean`
- Race-Lauf der vier fokussierten Persistenz-/Differentialtests
- `go test ./... -run '^$'` (alle Pakete/Testdateien kompilieren)
- `go test ./cmd/trafficchartd`, `go vet ./...`, `go build ./...`
- `make verify-layout`, beide `node --check`-Prüfungen, `sh -n`
- Linux Cross-Builds amd64, arm64, armv7 und mipsle/softfloat

Die vollständige `go test -p 1 ./... -count=1 -timeout=240s`-Ausführung wurde
nach 240 Sekunden im bestehenden Aggregator-Seed-Sequenztest
`TestAggregatorSeedTotalsMatchShippedTrafficchartAggUnderBusyBox` vom Go-
Testzeitlimit beendet. Bis dahin gab es keine fehlgeschlagene Assertion; die
Gesamtsuite ist dennoch nicht als bestanden zu werten. OpenWrt-/NSS-/PPE-
Hardwaretests und vollständige Systemparität bleiben offen.
