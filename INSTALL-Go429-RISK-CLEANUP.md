# Go429 – Upgrade- und Installationshinweise

## Inhalt

Go429 entfernt die komplette DPI-Risk-/Security-Inspection-Schicht und ihre
LibInjection-Go-Abhängigkeit. App-/Protokollerkennung, DNS-Namen,
TLS-Fingerprints/SNI/ALPN, QUIC sowie SSH-HASSH-/Host-Key-Metadaten bleiben
aktiv. Neue Installationen erhalten keine `dpi_risks`-UCI-Option.

## OpenWrt-Paket aktualisieren

1. Das Traffic-Chart-Paket Go429 (Paketversion 429) über den normalen,
   zur Firmware passenden OpenWrt-SDK-/Feed-Prozess bauen und installieren.
2. Nach dem Upgrade sicherstellen, dass die Konfiguration erhalten blieb:

   ```sh
   uci show trafficchart
   ```

3. Eine noch vorhandene, inzwischen ignorierte Altoption optional entfernen:

   ```sh
   uci -q delete trafficchart.global.dpi_risks
   uci commit trafficchart
   ```

4. Den Dienst neu starten:

   ```sh
   /etc/init.d/trafficchart restart
   ```

Die Bereinigung aktiviert keine DNS-Umleitung oder andere Traffic-Interception.
Bestehende Einstellungen für Capture, DNS-Namen, TLS-Fingerprints, Apps und
SQM bleiben unabhängig davon erhalten.

## Bestehende `dpi.map`-Dateien

Go429 kann Go428-Legacy-Zeilen weiter einlesen. Die alte Risk-Spalte wird beim
Laden ignoriert und verworfen. Ein manuelles Löschen der `dpi.map` ist für das
Upgrade nicht erforderlich. Neue Zeilen werden ohne Risk-Bitmap geschrieben.

## Go429 lokal bauen

Im Verzeichnis `go/`:

```sh
GOPROXY=off GOSUMDB=off go build ./...
GOPROXY=off GOSUMDB=off go vet ./...
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 \
  GOPROXY=off GOSUMDB=off \
  go build -trimpath -buildvcs=false -ldflags='-s -w' \
  -o build/trafficchartd ./cmd/trafficchartd
```

Go429 verwendet keine direkten externen Go-Module. Ein Moduldownload oder
`go mod download` ist nicht erforderlich.

## Grenzen

Die vollständige Go-Testsuite und die vollständige OpenWrt-Architekturmatrix
wurden durch das äußere Laufzeitlimit nicht abgeschlossen. Ein echter
OpenWrt-SDK-/IPK-Build und ein Router-Live-Test sind nicht Bestandteil dieser
Abnahme. Einzelheiten stehen in `ABNAHME-Go429.md`.
