# Go423 – DNS-Restore/App-Klassifizierung beschleunigt

Go423 behebt einen nachgewiesenen CPU-Hot-Path aus dem Go422-Routerprofil. Das Profil zeigte 27,47 s kumulierte CPU-Zeit in `dnsObserver.loadExisting()` innerhalb eines 30,10-s-Fensters (97,38 % kumuliert); die Arbeit lief über `forEachAWKLine` und `classifyDomain`.

Die vorherige Go-Implementierung prüfte beim Wiederherstellen jeder `dns.map`-/`dns.old`-Zeile die komplette Domain-Regeltabelle zweimal: einmal für den App-Namen und einmal für die Gruppen. Das Original `trafficchart-dns` verwendet dafür bereits indizierte AWK-Arrays und begrenzte 4.096-Einträge-Caches.

Go423 portiert diese Struktur:

- Exakte Hostregeln und Domain-Suffixe werden beim Laden einmalig in Maps indiziert.
- Doppelte Exact-/Suffix-Schlüssel behalten ihre bisherige Go-Semantik: letzte Exact-Zeile für den App-Namen, erste Suffix-Zeile für den App-Namen; Gruppen berücksichtigen alle passenden Zeilen in Quelldatei-Reihenfolge.
- Keyword- und Regex-Regeln bleiben separate kompakte Listen und werden nur für diese Regeltypen gescannt.
- App-Name und Gruppen werden gemeinsam klassifiziert und pro Hostname in einem begrenzten 4.096-Einträge-Cache gespeichert. Ein erfolgreicher Regel-Reload baut den Index neu und leert den Cache.
- `dns.map` und `dns.old` werden direkt über `bytes.Reader` eingelesen, ohne vorher `[]byte` in einen zusätzlichen String zu kopieren.
- Beim Restore wird einmalig die Zahl der gelesenen/klassifizierten Zeilen, die Regelanzahl und die Restore-Dauer protokolliert, damit die Verbesserung auf dem Router messbar ist.

Ein synthetischer AMD64-Benchmark mit 50.000 Domainregeln ergab auf dem lokalen Xeon 1.532 ns/Hostname für den indexierten Pfad gegenüber 2.003.867 ns/Hostname für den bisherigen linearen Referenzpfad (ca. 1.308-fach schneller im Fixture; 0 B/op und 0 allocs/op). Dieser Wert ist kein Router-Benchmark und keine Aussage über die dauerhaft anfallende Paket-CPU.

Keine nDPI-Protokollfunktionen wurden entfernt oder verändert. Der Eingriff betrifft nur das Laden/Klassifizieren bereits gespeicherter DNS-Zeilen und den dazugehörigen Rule-Index.
