# Go192 – atomarer Persistence-Attach und physische JSONL-Zeilenzaehlung

Go192 setzt die funktionale 1:1-Portierung im Persistence-Lebenszyklus fort.
Es korrigiert zwei reproduzierte Abweichungen zwischen dem Go-Backend und den
mitgelieferten `trafficchart-agg`-AWK-Funktionen.

## Attach/Restore: alle Archive vor dem ersten Merge lesen

Das Shell-Original `persist_attach1()` liest die aktivierten 5m-/1h-/1d-Archive
zunaechst vollstaendig in temporaere AWK-Arrays. Erst wenn alle Leseoperationen
erfolgreich waren, werden die Tiers nacheinander mit `persist_merge()` in die
Runtime-History uebernommen.

Go hat zuvor jedes Tier unmittelbar nach dem Lesen gemerged. Wenn etwa das
5m-Archiv lesbar war, das danach gelesene 1h-Archiv aber ein Verzeichnis, ein
Symlink oder anderweitig nicht lesbar war, blieb die 5m-Runtime-History bereits
veraendert, obwohl der Attach insgesamt fehlschlug. Das verhaelt sich anders als
das Original und kann einen spaeteren Retry beeinflussen.

`attachHistoryTarget()` arbeitet jetzt in Phasen: (1) alle aktivierten externen
Archive lesen und validieren, (2) alle benoetigten Runtime-History-Dateien
lesen, (3) erst danach die Tier-Merges committen. Der neue
`TestPersistenceAttachReadsAllEnabledArchivesBeforeMerging` extrahiert die
ausgelieferten `persist_attach1()`- und `persist_fail()`-Funktionen, fuehrt sie
unter BusyBox-AWK aus und vergleicht den Fehlerfall mit dem produktiven Go-Pfad.
Fixture: gueltiges 5m-Archiv, anschliessend ein nicht lesbares 1h-Archiv. Beide
Implementierungen muessen mit `err` und 300-Sekunden-Retry fehlschlagen, ohne
irgendeinen Tier-Merge vorzunehmen.

## Flush/Append: physische Zeilenanzahl getrennt von Zeitstempelmarkern

Das Original fuehrt zwei verschiedene Groessen:

- `hpfile[i,T]`: Anzahl physischer JSONL-Datensaetze auf dem Ziel;
- `psv[i,T,t]`: Menge der bereits gespeicherten Zeitstempel.

Ein Archiv kann nach einem Crash oder Retry mehrere gueltige Zeilen mit
identischem Zeitstempel enthalten. Go hat nach einem Append bisher
`target.rows` mit `len(savedTime)` ueberschrieben und damit die physische
Zeilenanzahl auf die Anzahl eindeutiger Zeitstempel reduziert. Das kann spaeter
die Kompaktierungsschwelle `target.rows + pending > 2*keep + 16` verschieben.

Go behaelt jetzt beim Append die physische Anzahl bei und addiert die Zahl der
tatsaechlich geschriebenen Datensaetze. Bei `replace` wird sie auf die Anzahl
der Datensaetze im neuen Archiv gesetzt. Ein Kommentar am Feld dokumentiert
diese Trennung. `TestPersistenceAppendRetainsPhysicalJSONLRowCountLikeShippedAWK`
vergleicht `persist_flush_one()` unter BusyBox-AWK mit dem Go-Flush: 20
physische Archivzeilen mit einem einzigen Zeitstempel plus ein neuer Bucket
muessen anschliessend als 21 physische Zeilen und zwei Zeitstempelmarker
verbucht sein.

## Verifikation

Bestanden:

- beide neuen BusyBox-AWK-Differentialtests;
- `go test ./internal/traffic -run 'History|Persistence|Persist' -count=1`;
- `go test ./cmd/trafficchartd -count=1`;
- `go vet ./internal/traffic ./cmd/trafficchartd`;
- `go build ./...`;
- `make verify-layout`;
- `sh -n ../openwrt/trafficchart`.

Nicht als bestanden ausgewiesen: `go test ./... -count=1`. Der projektweite
Lauf ueberschritt das aeussere 120-Sekunden-Limit; der fokussierte
History-/Persistence-Testfilter einschliesslich des vorhandenen konfigurierten
Restore-Differentials war erfolgreich. Ein kompletter Race-Test wurde in
Go192 nicht ausgefuehrt.

## Weiter offene Paritaetsarbeit

Go192 belegt weder einen vollstaendigen Schreib-/Flush-/Retry-/Remount-Zyklus
fuer alle Target-Konfigurationen noch reale Dateisystem-, OpenWrt-, NSS- und
PPE-Hardwareparitaet. Als naechster Persistence-Schritt sind insbesondere
Target-Abwesenheit waehrend eines Mehr-Tier-Flushes, teilweiser Erfolg ueber
mehrere Targets, Remount/Target-Ersatz und abschliessende Flushes differential
gegen das ausgelieferte Original zu pruefen.

Go192 ist ein weiterer Paritaetsschritt, **keine Abnahme vollstaendiger
funktionaler 1:1-Paritaet**.
