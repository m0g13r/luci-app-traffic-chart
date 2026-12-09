# Go424 – Capture- und DNS-Runtime-Hot-Path

## Änderungen anhand des Go423-Routerprofils

Das Profil vom 4. Dezember 2026 zeigte in 30 Sekunden 4,71 Sekunden Samples. Der größte kumulierte Anteil im laufenden Capture lag in:

- `captureStateFingerprint` / `captureFingerprintFromState` (29,94 % kumuliert), einschließlich Interface-/Netlink-Abfragen;
- `dnsObserver.flush` und `dnsObserver.ensureEntryOrder`;
- `dnsObserver.flushOld`-Pfad bei eingehenden DNS-Paketen;
- Garbage Collection (`runtime.scanobject`, `runtime.mallocgc`).

Go424 ändert deshalb:

1. Capture-Topologie-Fingerprinting wird nur noch alle 10 Sekunden durchgeführt, nicht bei jedem 1-Sekunden-Housekeeping-Tick. Änderungen an Routen, Interfaces oder lokalen Adressen werden damit spätestens beim nächsten Poll erkannt.
2. DNS-Map-Expiry-Scans folgen der Shell-Referenz und laufen höchstens alle fünf Sekunden.
3. `dns.map` wird nur bei dirty state und frühestens zwei Sekunden nach dem letzten Flush neu aufgebaut. `map_fexp`-Semantik wird über `liveFileExpiry` abgebildet: neue/klassifikationsgeänderte Zeilen und eine Verlängerung über den zuletzt geschriebenen Ablaufzeitpunkt plus 30 Sekunden markieren die Map als dirty.
4. Der `dns.old`-Pfad prüft die 60-Sekunden-Grenze vor `retainedEntries()`; damit wird nicht für jedes DNS-Paket die ganze Map durchlaufen.
5. `ensureEntryOrder()` kehrt bei konsistenten, produktiv inkrementell gepflegten Indizes nach einer O(1)-Längenkontrolle zurück. Der Reparaturpfad für Legacy-/Test-Aufrufer, die Maps direkt befüllen, bleibt bestehen.

Die Paket-, Protokoll-, App-, SNI- und DNS-Erkennungsregeln wurden nicht entfernt. Die Änderungen reduzieren Verwaltungs-/Snapshot-Arbeit, nicht Erkennungsumfang.

## Abnahmegrenzen

Gezielte DNS-Regressionsprüfungen, Build/Vet, OpenWrt-Verifier und ARMv7-Cross-Build sind separat zu dokumentieren. Eine vollständige Testsuite und eine Router-Live-Abnahme werden nicht behauptet, bevor die jeweiligen Läufe erfolgreich sind. Die Router-CPU-Ersparnis muss mit einer neuen Messung nach Installation bestätigt werden.
