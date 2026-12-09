# Go220 – alle originalen `glog_msg()`-Diagnosepfade teilen ein Budget

Go220 schliesst eine offene Diagnose-Paritaetsluecke aus Go219. Der Shell-
Aggregator `trafficchart-agg` hat zehn tatsaechliche `glog_msg()`-Aufrufstellen.
In Go waren WLAN- und Table-full-Meldungen bereits verbunden; die uebrigen
Aufrufstellen verwendeten zuvor keinen gemeinsamen Logger bzw. waren nicht
vollstaendig portiert. Jetzt laufen alle zehn Aufrufstellen ueber denselben
`Aggregator.glogMessage()`-Pfad und dessen daemonlebenslangen 50-Meldungen-
Zaehler.

## 1. Vollstaendige Call-Site-Zuordnung

| Originalstelle | Nachricht/Verhalten | Go220-Umsetzung |
|---|---|---|
| `trafficchart-agg:681` | temporaer IP-gebundenes Device nach Adressaufloesung in MAC-Key mergen | `mergeDeviceIdentity()` loggt nach Abschluss des Merges |
| `:745` | Wi-Fi-Station-Counter-Ausfall, maximal einmal je 60s | bestehender Wi-Fi-Warnpfad nutzt denselben `glogMessage()`-Zaehler |
| `:973` | Table voll, kein inaktiver Eintrag zum Verwerfen | `tableFullLog()` nutzt denselben Zaehler; die separate Poll-Rate-Limitierung bleibt erhalten |
| `:2289` | Counter-Rueckgang bei langem Flow mit den vier vorzeichenbehafteten Deltas melden | `aggregate.go` formatiert Bytes und `d1/d2/q1/q2` wie AWK mit `%.0f` |
| `:2300` | grossen, erstmals gesehenen Flow als Baseline uebernehmen und melden | Adopt-Zweig meldet vor dem Nullsetzen der Deltas |
| `:2397` | kurzen Conntrack-Pass nur melden, wenn der naechste vollstaendige Pass mindestens 80% des vorherigen Flowstands erreicht | `shortDropCount/shortDropFrom` bilden die ein-passige AWK-Markerlogik ab |
| `:3230` | Reset von Historie und kumulativen Zaehlern melden | `Reset()` meldet nach dem Reset; der globale Logzaehler wird nicht zurueckgesetzt |
| `:3347` | erfolgreich verfuegbares Persistence-Ziel melden | Meldung nach erfolgreichem Attach |
| `:3392` | fehlgeschlagenen externen History-Schreibvorgang melden | Meldung nur bei fehlgeschlagenem `append`-/`replace`-Helper |
| `:3767` | fuenften aufeinanderfolgenden Poll am Intervallmaximum ueber Budget melden | `SaturationLogDue()`-Pfad nutzt denselben Logger und denselben 50er-Zaehler |

Alle Meldungen behalten das Praefix `guard: `, den Syslog-Tag `trafficchart`
und best-effort-Fehlerverhalten. Der Zaehler wird auch durch `reset_history`
nicht zurueckgesetzt. Wi-Fi- und Table-full-spezifische Rate-Limits bleiben
zusaetzlich bestehen.

## 2. Praezisierung des Persistence-Fehlerpfads

Der Shell-Aufruf `glog_msg("cannot write history ...")` erfolgt nur, wenn der
externe `sh_t("append"|"replace", ...)`-Schreibhelfer fehlschlaegt. Ein lokaler
JSON-Lesefehler oder ein Fehler beim Erstellen/Schreiben der lokalen
Tempdatei ist nicht derselbe Zweig. Go markiert deshalb Fehler aus dem
`append`-/`replace`-Helper explizit mit `persistenceWriteError`; nur dieser
Fehlertyp erzeugt die Shell-Diagnose. Andere Flush-Fehler koennen weiterhin
das Ziel in den Fehlerzustand setzen und den Retry planen, loesen aber nicht
diese spezifische Meldung aus.

## 3. Neue Tests

`aggregator_glog_parity_test.go` deckt die bislang fehlenden Meldungen ab:

- `TestFlowCounterAndAdoptionDiagnosticsMatchOriginalGlog`
- `TestShortConntrackRecoveryDiagnosticMatchesOriginalGlog`
- `TestResolvedDeviceMergeEmitsOriginalGlogDiagnostic`
- `TestResetAndLoadSaturationUseSharedOriginalGlogBudget`
- `TestPersistenceAvailabilityAndWriteFailureEmitOriginalGlogDiagnostics`

Der Persistence-Test prueft jetzt beide Seiten der Fehlergrenze: ein kaputtes
lokales JSON-Array emittiert **keine** "cannot write history"-Meldung; ein
absichtlich mit Exitstatus 17 fehlschlagender externer `append`-Helper emittiert
sie exakt einmal.

Zusaetzlich wurden bestehende Flow-Rollback-, TCP-State-Reset-, Device-Merge-,
Persistence-Retry-, Wi-Fi-Guard-, Logger-Streams- und Poll-Scheduler-Tests
erneut ausgefuehrt.

## 4. In diesem Lauf tatsaechlich verifiziert

Bestanden:

- 15 gezielt ausgewaehlte neue und bestehende Flow-/Device-/Reset-/Persistence-/Wi-Fi-/Scheduler-Tests;
- `TestRPCResetHistoryEndToEndMatchesUnmodifiedShell` (alle 8 Subtests);
- fokussierter `go test -race`-Lauf fuer alle neuen `glog_msg()`-Diagnosepfade;
- `go test ./... -run '^$'` (alle Go-Testpakete kompilieren);
- `go vet ./...`;
- `CGO_ENABLED=0 go build ./...`;
- `make cross` (Linux amd64, arm64, armv7);
- `make cross-mipsle` (Linux MIPSLE softfloat);
- `make verify-layout`;
- `sh -n ../openwrt/trafficchart`;
- frisches `make install DESTDIR=...`-Staging mit `trafficchartd`, init-Skript,
  LuCI-/rpcd-Dateien sowie beiden erwarteten rpcd-/Updater-Symlinks;
- formatierte Go-Quellen (`gofmt`).

Nicht abgeschlossen / nicht nachgewiesen:

- die vollstaendige `go test ./...`-Laufzeitsuite; ein kombinierter breiter
  Lauf wurde durch das aeussere Ausfuehrungslimit beendet, deshalb wird er
  nicht als bestanden gewertet;
- reale Router-, ath11k-, Qualcomm-NSS- und PPE-Hardwaretests;
- vollstaendige Systemparitaet ausserhalb der in der Paritaetsmatrix
  beschriebenen und getesteten Pfade.

Go220 schliesst die zehn urspruenglichen Aggregator-`glog_msg()`-Aufrufstellen
im Go-Diagnosepfad an einen gemeinsamen 50-Meldungen-Zaehler an. Dies ist ein
konkreter Paritaetsschritt, kein Nachweis vollstaendiger funktionaler
1:1-Paritaet.
