# Go250 – Domain-Updater mit nativer JSON- und SHA-256-Verarbeitung

Go250 übernimmt die direkten OpenWrt-Paketabhängigkeiten aus Go249 und entfernt
zusätzlich drei externe Applet-Aufrufe aus dem Go-Domainlisten-Updater.

## Änderungen

- GitHub-Release-Metadaten werden direkt mit `encoding/json` ausgewertet. Der
  Updater benötigt für die Asset-ID-Ermittlung kein `jsonfilter` mehr.
- SHA-256 wird mit `crypto/sha256` berechnet und als kleingeschriebener
  Hex-String formatiert. Der Aufruf `sha256sum | awk` entfällt.
- Die bestehende Textprüfung der Prüfsumme bleibt case-sensitive: Großgeschriebene
  SHA-256-Textwerte werden weiterhin abgelehnt.
- String-Asset-IDs bleiben unverändert, auch wenn sie führende Nullen enthalten.
  Mehrere gleichnamige Assets werden wie mehrere `jsonfilter`-Ausgabewerte
  newline-separiert und anschließend von der bestehenden Ziffernvalidierung
  abgelehnt.
- E2E-Fixtures entfernen beim Go-Updater `jsonfilter`, `sha256sum` und `awk`.
  Der unveränderte Shell-Referenz-Updater erhält seine benötigten Fixtures
  weiterhin separat.
- Paketversion, Mock-Buildpfade und R7800-SDK-Mock wurden auf Go250 gehoben.
- `openwrt/r7800/DEPENDENCIES.md` dokumentiert die reduzierten
  Laufzeit-Applet-Anforderungen.

## Weiterhin vorhandene Systemintegration

Go250 macht den gesamten Domain-Updater nicht vollständig syscall-only. Für
HTTPS-Downloads wird weiterhin `uclient-fetch` bevorzugt, danach kommen die
konfigurierten Fallback-Downloader zum Einsatz. Weitere Systemintegration
verwendet unter anderem `/bin/sh`, `logger`, `sleep`, `wc` und BusyBox-Datei-
Applets für Publish/Rollback. Reverse DNS verwendet `nslookup` bzw. optionale
Resolver. `gawk` wird höchstens für den historischen Fortschrittstext ermittelt;
der Parser selbst ist Go-Code.

Die direkten Paketabhängigkeiten bleiben `luci-base`, `sqm-scripts` und
`kmod-nft-core` plus Go-Architekturfilter. `rpcd` und `kmod-nf-conntrack` bleiben
transitiv; `sqm-scripts` bleibt wegen der gelieferten NSS-SQM-Plugin-ABI direkt.

## Verifikation in dieser Arbeitskopie

- Neue JSON-/SHA-Tests: PASS.
- Update-Lauf ohne `jsonfilter`, `sha256sum` und `awk`: PASS.
- Shell-Differentialtests für vollständiges Update, ungültige Fetch-Konfiguration,
  Backup-Fehler und Rename-/Rollback-Fehler: PASS.
- `make test-isolated` – PASS; `go test ./... -count=1` lief im privaten
  User-/Network-Namespace durch. `internal/traffic`: 107,614 s; `cmd/trafficchartd`:
  0,008 s.
- Gezielte Race-Detector-Tests für JSON-Parsing, SHA-256 und den Update-Lauf
  ohne die entfernten Applets – PASS. Der vollständige Race-Suite-Lauf wurde
  in Go250 nicht ausgeführt.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und der statische
  `GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`-Build – PASS.
- `make verify-layout`, `make test-openwrt-package-build` und
  `make test-r7800-sdk-script` – PASS. Der Build-Mock prüft beide Go-Toolchain-
  Layouts und erstellt das R7800-ARMv7-Binary; er generiert kein IPK.
- Shell- und JavaScript-Syntaxprüfungen – PASS.
- Echter OpenWrt-24.10.6-SDK-/IPK-Build und Qualcomm-NSS/PPE-Hardwareabnahme
  bleiben offen. `PKG_LICENSE:=NOASSERTION` bleibt bestehen, bis eine
  projektweite Lizenz bestätigt ist.
