# Abnahme Go423

## Änderung

Gezielte Optimierung des durch Go422-pprof nachgewiesenen DNS-Restore-Hot-Paths in `dnsObserver.loadExisting()` / `classifyDomain()`.

## Lokal bestanden

- Indexed-vs-linear Differentialtest für Exact-, Suffix-, Keyword- und Regex-Regeln einschließlich Duplikaten und Gruppenreihenfolge.
- Cache-Limit und Cache-Invalidierung nach Rule-Refresh.
- DNS-Standardtests für IPv6/CNAME und Exact-/Suffix-/Keyword-/Gruppenklassifikation.
- Restore-Regressionsprüfungen für Duplikate, Rohfelder, Expiry, lange Zeilen und Versionmarker.
- `go build ./...`.
- `go vet ./...`.
- Compile-only aller drei Go-Pakete.
- Synthetischer 50k-Regel-Benchmark: indexiert 1.532 ns/op; lineare Referenz 2.003.867 ns/op, lokale AMD64-/Xeon-Messung.

## Nicht als bestanden beansprucht

- Vollständige Go-Testsuite nach Go423.
- Vollständige OpenWrt-Architekturmatrix.
- Echter OpenWrt-SDK-/IPK-Build.
- ARMv7-Liveprofil und CPU-Vergleich auf dem Zielrouter.
- Dauerhafte System-CPU-Reduktion unter normalem Router-Traffic.

Die Router-Abnahme erfordert nach Installation eine neue Restore-Logzeile mit Zeilenzahl/Regelanzahl/Dauer und ein neues pprof-Profil nach Ende des Restore-Pfads.
