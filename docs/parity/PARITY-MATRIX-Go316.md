# Paritaetsmatrix Go316 – DNS/TCP Tombstone-Eviction

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| Tombstone vor aktivem Stream evicten | Verifiziert | 255 aktive Streams plus ein geschlossener Tombstone; neuer Flow entfernt den Tombstone. |
| Aeltester aktiver Stream bleibt erhalten | Verifiziert | Trotz aelterem Zeitstempel wird kein aktiver Stream entfernt, solange Tombstones existieren. |
| LRU-Verhalten ohne Tombstones | Verifiziert | Bei 256 aktiven Streams wird weiterhin der aelteste aktive Stream entfernt. |
| Harte Streamgrenze | Verifiziert | Nach dem Ersatz bleibt die Streamtabelle bei 256 Eintraegen. |
| FIN-/RST-/SYN-Lifecycle | Unveraendert | Die Go315-Regressionen bleiben bestehen; die Zustandsregeln wurden nicht geaendert. |
| IPv4-/IPv6-End-to-End-Differential | Unveraendert | Bestehende BusyBox-Vergleiche aus Go315 werden weiterverwendet; Go316 aendert nur Eviction. |
| OpenWrt-Zielauswahl ab 24.10 | Unveraendert | Aktive OpenWrt-Go-Feed-Allowlist `GO_ARCH_DEPENDS`; keine Boardbindung. |
| Direkte Runtime-Abhaengigkeiten | Unveraendert | `luci-base`, `sqm-scripts`, `kmod-nft-core`. |
| DNS/TCP-Regressionen inkl. bisheriger FIN-Tombstone-Tests | Verifiziert | Fokussierte DNS/TCP-Testfamilie inkl. BusyBox-Differential fuer IPv4/IPv6. |
| `go build ./...`, `go vet ./...`, Testkompilierung | Verifiziert | Alle drei Kommandos bestanden; `-run '^$'` fuehrt die Tests nicht aus. |
| OpenWrt-Layout-/Dependency-/Paketverifier | Verifiziert | `make verify-layout verify-openwrt-dependencies` und Paketverifier bestanden. |
| Paket-Build-Mock | Verifiziert | Legacy amd64 und versioniertes ARM/GOARM=5; kein IPK erstellt. |
| SDK-Orchestrierungs-Mock | Verifiziert | SDK 24.10.6 und SNAPSHOT; Version-310-Fixture-IPKs, keine echten Paketinhalte. |
| Architektur-Cross-Builds | Teilweise | 9/11 bestaetigt; `mips64el` Timeout, `mipsel` nicht ausgefuehrt. |
| Vollstaendige Testsuite / echte SDK-IPKs / Hardware | Nicht bestaetigt | `go test ./...`, echter SDK/IPK-Build und Live-Capture-Hardwaretests nicht ausgefuehrt. |
