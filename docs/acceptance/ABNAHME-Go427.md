# Go427 – Abnahme

## Implementiert

- Netify-Flow-JSON mit `detected_application_name: "0"` verwendet den erkannten Protokollnamen als App-Fallback.
- `0`, `netify.0` und die warnmarkierte Sentinel-Variante werden nicht als gültige App-Bezeichnung behandelt.
- Netify-Signaturdatensätze `app`/`dom`/`net` mit Application-ID 0 werden verworfen; App-Datensätze mit dem Label `0` ebenfalls.
- Bereits vorhandene `apps.map`-Zeilen mit App `0` werden beim Laden als `Unknown` behandelt.
- Flow-Auflösung, Anzeige, Accounting und erzeugte Netify-Flow-Events geben den reservierten Sentinel nicht als Anwendungsnamen aus.
- Release-/OpenWrt-Paketversion, `VERSION` und Capture-Build-Kennung sind auf Go427 angehoben.

## Lokal bestanden

- Gezielte Regressionen: AppStream-Protokollfallback und Unknown-Fallback, `cleanAppLabel`, Legacy-`apps.map`-Sanitierung und Netify-Signaturparser.
- Regression `TestResolveLabelsClearsReservedZeroApplication`.
- `go build ./...`.
- `go vet ./...`.
- `go/scripts/verify-openwrt-package.sh`.
- `go/scripts/verify-openwrt-dependencies.sh`.
- `go/scripts/test-openwrt-sdk-script.sh` (SDK-Wrapper-Mocktest; erzeugte Mock-IPKs, kein echter SDK-Build).
- ARMv7 EABI5, statisch und CGO-frei: `bin/trafficchartd-go427-armv7`.

ARMv7-SHA-256: `02001f8ab18fb2b4615bbdc26f7a23c23d1ba364914222d0e27ff38f8012d419`.

## Nicht als bestanden ausgewiesen

- Vollständige `go test ./... -count=1 -timeout=180s`-Suite: der äußere Ausführungslauf wurde beendet, bevor die gesamte Suite abgeschlossen war. Die gezielten App-/Netify-Regressionen liefen separat erfolgreich.
- Echter OpenWrt-SDK-/IPK-Build.
- Live-Abnahme auf einem betroffenen Router.
- Rückwirkende Umschreibung bereits gespeicherter History-Buckets. Vor Go427 archivierte `history*.json`-Zeilen mit App-Schlüssel `0` bleiben erhalten; neu erzeugte App-Maps und History-Buckets übernehmen den korrigierten Labelpfad.


