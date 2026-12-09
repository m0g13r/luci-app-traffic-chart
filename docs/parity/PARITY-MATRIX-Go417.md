# DPI-/Build-Paritätsmatrix Go417

| Bereich | Stand | Beleg / Grenze |
|---|---|---|
| Native App-/Protokollerkennung | Go416-Features erhalten | JSON, MessagePack, Meshtastic, SBE, Iris, NetMotion, Nebula, Yggdrasil, Discord Call, Free Fire sowie SNI-/ALPN-Regeln; keine vollständige nDPI-Appdatenbank |
| All-Port-Capture-Default | PASS | Leerer Export fällt auf UCI/Default zurück; ungültiger nichtleerer Wert bleibt invalid |
| DNS/TCP 40 Seeds | PASS | Alle deterministischen Seeds/Modes behalten; BusyBox-Orakel gebündelt |
| Domain-Updater-E2E | PASS | Lokaler Testserver; Produktions-API unverändert; Quellenmetadaten auf V2Fly-URL |
| nDPI-Risiko-Bitmap | PASS | nDPI-6.0-Risk-Bits bis `NDPI_MAX_RISK-1`; Out-of-range-Test setzt Bit 61 |
| Full Go test | PASS | `go test ./... -count=1 -timeout=160s`, `internal/traffic` 140,812 s |
| Build/Vet | PASS | `go build ./...`, `go vet ./...` |
| ARMv7 | PASS | Linux ARM EABI5, static, stripped |
| OpenWrt recipe/deps | PASS | Beide lokalen Verifiers; kein SDK/IPK |
| Netify v5 live signatures | Offen | Keine echte installierte Community-v5-Datei als Testfixture |
| Router live capture / SDK IPK | Offen | Nicht ausgeführt |

## IDs und Lizenz-/Paritätsgrenzen

Netify-App-IDs, Netify-Protokoll-IDs und nDPI-Detektor-IDs bleiben getrennte Namensräume. Für nicht verifizierte neue Netify-Risiken oder Protokolle werden keine numerischen Werte erfunden. Der Go-DPI-Stack bleibt eine eigenständige pure-Go-Implementierung und kein eingebundenes `libndpi`.
