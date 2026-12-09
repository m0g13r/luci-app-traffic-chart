# Go375 – aktuelle Paritäts- und Abnahmematrix

| Bereich | Go375-Verhalten | Verifikation / Grenze |
|---|---|---|
| Reverse-DNS-Sortierung | Numeric-prefix-/Dezimal-/Exponentialschlüssel wie im getesteten BusyBox-`sort -n`-Pfad | Differentialtest besteht; Ziel-BusyBox selbst nicht in diesem Container vorhanden |
| SSH-Detektion | `max_detection_pkts` begrenzt den zusätzlichen Erkennungspfad einschließlich des ersten SSH-Pakets | Regressionstest für Budget 1 besteht |
| Flow-Kategorien | Fehlende Kategorie-Metadaten bleiben im JSON nicht vorhanden | Aggregator-/AWK-Differentialtest besteht |
| TLS-Fingerprint-Map | Serverseitige TLS-Version, Cipher Suite und ECH werden im 15-Feld-Testformat geprüft | Regressionstest besteht |
| Domain-Updater | Fetch-Notiz, atomare Publikation und Unterbrechung zwischen Publikationen | Gezielte Tests bestehen; NUL-Grep-Sonderfall nur auf BusyBox 1.36.1 ausführbar |
| Laufzeit | Ein nativer Go-Capture-Prozess für App-/DNS-/SNI-Erkennung; kein Netifyd-Laufzeitpfad | Gezielte Init-/Startup-Tests bestehen |
| DPI | Eigenständige Go-Engine mit portierten/nDPI-inspirierten Regeln | Kein `libndpi`-Link; keine vollständige nDPI-/Netify-Agent-Parität behauptet |
| Build / Static Check | Go-Daemon build und `go vet` | Temporärer Compile-Stub für LibInjection; kein Nachweis echter SQLi-Erkennung |
| OpenWrt-Paket | Paket- und Dependency-Validierung; 24.10.6-SDK-Orchestrierungs-Fixture | Fixture erzeugt Test-IPKs; kein echter SDK-/IPK-Compilerlauf; Multiarch-Mockbuild lief in Timeout |
| Plattform | OpenWrt 24.10 Mindestziel; `go.mod` `go 1.22` | Versions- und Paketmetadaten synchronisiert |

Details der Go375-Änderungen: `CHANGES-Go375.md`. Die vorherige
Runtime-Entkopplung von Netifyd ist in `CHANGES-Go374.md` dokumentiert.
