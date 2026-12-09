# PARITY-MATRIX-Go250

| Bereich | Ergebnis | Nachweis / Einschränkung |
|---|---|---|
| Direkte OpenWrt-Abhängigkeiten | Unverändert zu Go249 | `luci-base`, `sqm-scripts`, `kmod-nft-core` plus Go-Architekturfilter |
| GitHub-Release-JSON | Go-intern | `encoding/json`; kein `jsonfilter` im Go-Updater erforderlich |
| SHA-256-Prüfung | Go-intern | `crypto/sha256`; kein `sha256sum`- oder `awk`-Aufruf im Go-Updater erforderlich |
| String-Asset-IDs | Erhalten | führende Nullen werden nicht normalisiert |
| Doppelte Asset-Treffer | Fail-closed | IDs bleiben newline-separiert und bestehen die Ziffernvalidierung nicht |
| Großgeschriebene Prüfsumme | Weiterhin abgelehnt | Vergleich mit kleingeschriebenem SHA-256-Hexwert |
| Update ohne `jsonfilter`, `sha256sum`, `awk` | PASS | gezielter Unit-/Updater-Test mit entsprechend reduziertem `PATH` |
| Shell-E2E-Parität | PASS, gezielt | erfolgreicher Run, Fetch-Abbruch, Backup- und Publish-/Rollback-Fehlerpfade |
| Vollständige Go-Gesamttestsuite | PASS | `make test-isolated`; `internal/traffic` 107,614 s, Kommando-Paket 0,008 s |
| Gezielte Race-Tests | PASS | neue JSON-/SHA-/Applet-freie Update-Pfade; vollständige Race-Suite nicht erneut ausgeführt |
| OpenWrt-Paket-Mock | PASS | beide Go-Toolchainpfade und R7800 ARMv7 `Build/Prepare`/`Build/Compile`; kein IPK |
| R7800-SDK-Orchestrator-Mock | PASS | Feed-Pinning, IPK-Erkennung, Cleanup und `feeds.conf`-Restore |
| Vet / Build / ARMv7 | PASS | `go vet ./...`, `go build ./...`, statischer ARMv7-Cross-Build |
| Syntaxprüfungen | PASS | Shell-Skripte, init-/SQM-Adapter und LuCI-JavaScript |
| Echter OpenWrt 24.10.6 SDK/IPK-Build | Offen | erfordert den passenden offiziellen SDK-Baum |
| Qualcomm NSS/PPE-Hardware | Offen | erfordert Live-Validierung auf dem R7800 |
| Projektweite Lizenz | Release-Blocker | `PKG_LICENSE:=NOASSERTION` bleibt, bis Lizenzrechte geklärt sind |
