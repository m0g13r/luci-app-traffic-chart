# Go430 – Upgrade- und Installationshinweise

## Änderung

Go430 verkleinert ausschließlich das JSON-Objekt `top_flows`. Die TrafficChart-
Live-Flow-Tabelle und der CSV-Export behalten alle verwendeten Felder. Die
zusätzlichen Netify-/DPI-Metadaten (SSH, Kerberos, FastCGI, Munin, Collectd,
GTP, DPI-Protokoll-IDs und Kategorien) werden nicht mehr in `top_flows`
mitgeschickt. Die Erkennung, `dpi.map`, App-Signaturen, Soft-Dissector-Regeln
und der optionale Netify-Event-Socket bleiben aktiv.

## OpenWrt-Paket aktualisieren

1. Das Traffic-Chart-Paket Go430 (Paketversion 430) mit dem zur Firmware
   passenden OpenWrt-SDK-/Feed-Prozess bauen und installieren.
2. Konfiguration und persistierte Maps müssen nicht gelöscht werden.
3. Den Dienst neu starten:

   ```sh
   /etc/init.d/trafficchart restart
   ```

## Kompatibilität

Das reduzierte `top_flows`-Schema ist für die mitgelieferte TrafficChart-
Oberfläche rückwärtskompatibel im Sinne aller dort verwendeten Felder.
Externe Verbraucher, die optionale Netify-/DPI-Felder aus `top_flows`
verwendet haben, erhalten diese dort nicht mehr. Die Metadaten bleiben im
optionalen Netify-Event-Socket verfügbar, sofern dieser konfiguriert ist.
Es ist keine Migration oder Löschung von `dpi.map`, `apps.map`, DNS- oder
History-Daten erforderlich.

## Lokal bauen

Im Verzeichnis `go/`:

```sh
GOPROXY=off GOSUMDB=off go build ./...
GOPROXY=off GOSUMDB=off go vet ./...
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 \
  GOPROXY=off GOSUMDB=off \
  go build -trimpath -buildvcs=false -ldflags='-s -w' \
  -o ../bin/trafficchartd-go430-armv7 ./cmd/trafficchartd
```

## Prüfgrenzen

Siehe `ABNAHME-Go430.md`. Der Compile-only-Lauf aller Testpakete wurde durch
das äußere Zeitlimit beendet; ein vollständiger Testlauf, ein echter
OpenWrt-SDK-/IPK-Build und ein Router-Live-Test sind nicht abgenommen.
