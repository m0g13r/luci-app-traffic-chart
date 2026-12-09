# Go188 – Persistence-Retry-Timer aus `persist_tick()` portiert

Go188 trennt im produktiven Go-History-Store die Wiederanbindung externer
Persistenzziele vom periodischen Persistenz-Flush. Das Shell-Original fuehrt
`persist_tick()` bei jedem Aggregator-Poll aus; `PERSIST_SEC` steuert darin
nur den periodischen `persist_flush()`-Aufruf. Go187 hatte dagegen die gesamte
Zielverarbeitung hinter dem `PERSIST_SEC`-Guard ausgefuehrt. Ein nach 30
Sekunden wieder verfuegbares NAS konnte deshalb bei `PERSIST_SEC=3600` fast
eine Stunde unentdeckt bleiben.

## Produktivcode

- Mount fehlt: Wiederanbindung nach 30 Sekunden (`persist_fail(..., "mount", 30)`).
- Verzeichnispruefung oder Lesen des Archivs fehlgeschlagen: erneuter Attach nach
  300 Sekunden (`persist_fail(..., "fs", 300)`).
- Flush/Append/Replace fehlgeschlagen: erneuter Attach nach 60 Sekunden
  (`persist_flush_one()`-Fehlerpfad).
- Retry-Pruefungen laufen bei jedem `FlushPersistence()`-Aufruf, unabhaengig
  von `PERSIST_SEC`.
- `PERSIST_SEC` taktet nur den periodischen Flush bereits verbundener Ziele.
- Nach erfolgreichem Attach wird sofort `flushHistoryTarget()` ausgefuehrt,
  wie `persist_tick()` unmittelbar nach `persist_attach1()` `persist_flush_one()`
  aufruft.
- Das Catch-up fuer zukunftsdatierte Archivzeilen wird ebenfalls bei jedem
  Maintenance-Poll geprueft und kann eine sofortige erneute Anbindung ausloesen.

## Differential- und Regressionstests

`TestPersistenceRetryCadenceMatchesShippedBusyBoxAWK` extrahiert die
unveraenderte `persist_tick()`- und `persist_fail()`-Implementierung aus dem
mitgelieferten `trafficchart-agg` und fuehrt sie unter BusyBox-AWK mit einem
kuenstlich auf eine Stunde gesetzten `PERSIST_SEC` aus. Damit werden
Wiederholungsversuch vor Ablauf des Flushintervalls, sofortiger Flush nach
Attach sowie die Originalfristen 30/300 Sekunden nachgewiesen.

Drei Go-Regressionsfaelle pruefen ausserdem:

- Mount-Retry nach 30 Sekunden trotz einstuendigem `PERSIST_SEC`;
- Attach-/Filesystem-Retry nach 300 Sekunden, nicht vorher und trotz
  einstuendigem `PERSIST_SEC`;
- Schreibfehler-Retry nach 60 Sekunden.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'TestPersistence(MountRetry|AttachFilesystemFailure|WriteFailure|RetryCadence)' -count=1`
- `go test ./internal/traffic -run 'History|Persist|Mount|Calibration' -count=1`
- derselbe History-/Persistence-Filter mit `-race`
- `go test ./... -run '^$' -count=1` (alle Pakete kompilieren)
- `go vet ./...`
- statische Cross-Builds Linux amd64, arm64, armv7 und MIPSLE softfloat
- OpenWrt-Layout- und Shell-Syntax-Pruefung

Nicht als bestanden ausgewiesen:

- uneingeschraenkter Projekt-Testlauf; dieser wurde in dieser Revision nicht
  vollstaendig ausgefuehrt.
- reale OpenWrt-/NSS-/PPE-Hardwarevalidierung.

Go188 schliesst die beschriebene Persistence-Retry-Abweichung. Es ist keine
vollstaendige funktionale 1:1-Abnahme des Gesamtsystems.
