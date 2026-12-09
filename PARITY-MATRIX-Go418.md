# DPI-/Build-Paritätsmatrix Go418

| Bereich | Ergebnis | Grenze |
|---|---|---|
| All-Port-Capture-Default | Default aus (`0`) | Explizites UCI-/Environment-Override `1` bleibt möglich |
| Bekannte Dienst-Port-Kandidaten | BPF-Kompatibilitätsmodus bleibt aktiv | Dynamische/nicht standardisierte Ports werden nicht generell inspiziert |
| Go-Config / Capture-Config | Beide verwenden denselben Default `0` | Bestehende explizite UCI-Einstellungen bleiben unverändert |
| LuCI / Beispielkonfiguration | Default und Beschreibung auf CPU-schonenden Modus angepasst | LuCI-Laufzeittest auf Router offen |
| Router-CPU A/B | Offen | Keine reale Vorher-/Nachher-Messung behauptet |
| OpenWrt SDK/IPK | Offen | Lokale Paket-Rezept-Prüfung ist kein IPK-Build |

| Release-Prüfung | Ergebnis |
|---|---|
| Vollständige Go-Suite | PASS – `go test ./... -count=1 -timeout=180s` (internal/traffic 134,126 s) |
| Build / Vet | PASS – `go build ./...`, `go vet ./...` |
| ARMv7 EABI5 | PASS – statisch, stripped |
| OpenWrt recipe / dependencies | PASS – beide lokalen Verifiers |
| Router-CPU A/B | Offen – keine Live-Messung, daher keine Prozentangabe |
