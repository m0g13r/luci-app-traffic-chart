# Go425 – Einordnung des Go424-Routerprofils

## Profilbefunde

Das Go424-Profil hatte 30,10 Sekunden Dauer und 8,09 Sekunden Samples. Der größte konkrete Verwaltungs-Hot-Path war:

`TickHistoryAtPollMidpoint` → `pruneFutureHistoryFiles` → `runtimeHistoryRows` → `validHistoryRowShape` → `encoding/json.Unmarshal`.

Die History-Bereinigung verbrauchte 2,87 Sekunden kumulativ. Innerhalb dieser Kette entfielen unter anderem 2,49 Sekunden kumulativ auf JSON-Unmarshal-Funktionen. Die wiederholten Decoder-Aufrufe erzeugten zudem einen großen Teil der GC-Arbeit (`runtime.scanobject`, `runtime.mallocgc`).

Ein zweiter Hot-Path lag in `captureStateFingerprint` / `captureIPAddresses`: Beim Formatieren einer RTM_NEWADDR-Nachricht wurde `net.InterfaceByIndex(ifindex)` aufgerufen. Die Standardbibliothek kann dabei die System-Interface-Tabelle erneut per Netlink abrufen. Da das für jede IP-Adresse geschah, wurde der gleiche Interface-Index wiederholt aufgelöst. Die Profildaten zeigen 1,32 Sekunden kumulativ in dieser Interface-/Netlink-Kette.

## Go425-Änderungen

- Der normale History-Validator ist ein kompakter Byte-Parser ohne pro Zeile allokierte JSON-Maps und -Slices. Doppelte Schlüssel und übergroße Maps gehen auf den alten Validator zurück.
- Timestamp-Extraktion liest das feste erste Feld direkt.
- Interface-Namen werden vor Verarbeitung des Adress-Dumps einmal aus sysfs geladen; der Fallback zu `net.InterfaceByIndex` wird pro Index gecacht.

## Verifikationsgrenzen

Der lokale Mikrobenchmark reduziert die Kosten des History-Validators deutlich. Entscheidend bleibt eine erneute 60-Sekunden-CPU-Messung und ein 30-Sekunden-Profil auf demselben D4-Router nach Installation von Go425. Die Go424-Messwerte werden nicht als Go425-Ergebnis ausgegeben.
