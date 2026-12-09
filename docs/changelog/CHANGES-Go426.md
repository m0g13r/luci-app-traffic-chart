# Go426 – Jahres-History mit größerer Tages-Kandidatenmenge und gemeinsamer Qdisc-Abfrage

## Anlass

Die Go425-Routermessung ergab 8,05 % Prozess-CPU über 60 Sekunden. Das 30-Sekunden-pprof enthielt 1,02 Sekunden CPU-Samples (3,40 %). Im Profil war der frühere History-JSON-/Fingerprint-Hot-Path nicht mehr auffällig. Im verbleibenden Profil entfielen rund 0,12 Sekunden kumuliert auf `TCCollector.Sample` → `readQdisc` → `net.InterfaceByIndex`/`NetlinkRIB`.

Unabhängig davon zeigte die Jahresansicht viele `(other)`-Einträge, obwohl Woche und Monat gut aussahen. Die UI lädt für Woche/Monat `1h`-Buckets, für das Jahr `1d`-Buckets. Alle Stufen wurden bislang bereits beim Schließen jedes einzelnen Buckets auf 12 Apps, 8 Geräte und 12 Ziele reduziert. Bei täglichen Buckets wurde dadurch eine Anwendung, die an einem einzelnen Tag nicht in den Top 12 lag, irreversibel in `(other)` gefaltet, bevor die Jahresansicht die Summe über 365 Tage bilden konnte.

## Änderungen

1. `history_1d.json` speichert jetzt bis zu 64 reguläre Anwendungen und Ziele (jeweils bis zu acht Warn-Kandidaten zusätzlich) sowie 32 reguläre Geräte pro Tages-Bucket. Bei Geräten bleiben ebenfalls bis zu acht Warn-Geräte außerhalb des regulären Top-K erhalten; dadurch können maximal 40 einzelne Gerätezeilen gespeichert werden.
2. Die `5m`- und `1h`-Buckets behalten unverändert ihre bisherigen Grenzen: 12 Apps, 8 reguläre Geräte plus bis zu 8 Warn-Geräte und 12 Ziele.
3. Das History-JSON-Schema, RPC-Antworten, Zeitstempel, Tagesfenster und die LuCI-Jahresaggregation bleiben unverändert. Die UI zeigt weiterhin ihre bisherigen globalen Top-Einträge; die größere Tagesmenge verbessert nur die Datenbasis für die Jahresaggregation.
4. Bereits gespeicherte `(other)`-Summen können nicht nachträglich auf einzelne Apps/Geräte/Ziele aufgeteilt werden. Die genauere Jahresansicht entsteht für Tages-Buckets, die nach Installation von Go426 neu geschrieben werden. Eine History-Rücksetzung ist dafür nicht erforderlich.
5. Die Original-Shell verwendet weiterhin 12 Apps, 8 Geräte und 12 Ziele für alle drei Stufen. Die größere `1d`-Kandidatenmenge ist daher eine bewusste Go426-Funktionsverbesserung gegenüber der historischen Shell-Top-K-Grenze; die Datenstruktur und RPC-Schnittstelle bleiben jedoch kompatibel.
6. Für einen TC-Sampling-Zyklus wird ein gemeinsamer Qdisc-Netlink-Snapshot gelesen und anschließend pro Gerät gefiltert, statt einen vollständigen Qdisc-Dump für jedes Gerät einzeln anzufordern. Die Interface-Indizes des Dumps werden zunächst über eine einmal pro Dump geladene Sysfs-Zuordnung aufgelöst; `net.InterfaceByIndex` bleibt als gecachter Fallback für nicht in sysfs gefundene Indizes erhalten.

## Validierungsstand

Gezielte Jahres-History- und Stunden-/Tages-Fenster-Regressionen, `go build ./...`, `go vet ./...`, OpenWrt-Paketverifier und Dependency-Verifier bestanden. Der statische ARMv7-EABI5-Build wird mitgeliefert. Vollständige Go-Suite, echter OpenWrt-SDK-/IPK-Build und Router-Live-Abnahme der neuen Qdisc-Abfrage sind nur dann als bestanden zu werten, wenn sie separat im jeweiligen Zielsystem gelaufen sind.
