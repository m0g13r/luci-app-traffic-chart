# Go444 – mehr Einzelanwendungen in der Jahres-History

## Anlass

Die Tages-History enthält seit Go426 bis zu 64 reguläre App-/Zielkandidaten je
Tag (zuzüglich gesonderter Warn-Kandidaten). Die LuCI-History summierte diese
Kandidaten über den gewählten Zeitraum, zeigte danach aber in jeder Zeitspanne
nur die globalen Top 8 als eigene Serien. Im Jahresmodus wurden damit viele
Anwendungen trotz größerer täglicher Kandidatenmenge erneut unter `Other`
zusammengefasst.

## Änderungen

1. Die Jahresansicht (`365d`) zeigt jetzt die 24 global größten Anwendungen,
   Geräte oder Ziele als eigene Serien. Übrige Schlüssel bleiben in `Other`.
2. 24-Stunden-, Wochen- und Monatsansicht behalten unverändert ihre bisherigen
   8 eigenen Serien.
3. Backend, History-JSON-Schema, RPC-Schnittstelle und gespeicherte Dateien
   werden nicht verändert. Es findet keine Migration oder Rücksetzung statt.
4. Bereits in älteren Tages-Buckets gespeicherte `(other)`-Summen können nicht
   auf einzelne ursprüngliche Einträge zurückverteilt werden. Die breitere
   Jahresansicht zeigt die bereits einzeln gespeicherten Kandidaten; sie kann
   frühere verlustbehaftete Zusammenfassungen nicht rekonstruieren.
5. Paketversion auf `1.2.1-r1` erhöht, damit das Paket ein Upgrade gegenüber
   dem installierten `1.2.0-r1` ist. `VERSION`, OpenWrt-Rezept und
   Versionsprüfung verwenden jetzt dieselbe SemVer-/Release-Logik.

## Regressionstest

`go/scripts/test-history-year-topk.js` prüft die Jahresgrenze 24, die Grenze 8
für die übrigen Zeiträume und die Aufteilung in sichtbare Serien plus `Other`.

## Abgrenzung

Dies ist eine LuCI-/Paketänderung. Der Go-Daemon-Code bleibt gegenüber Go443
unverändert. Ein echter OpenWrt-SDK-/IPK-Build und ein Router-Live-Test sind
nicht Bestandteil dieser lokalen Abnahme.


## Nachtrag: Sprachpaket-Build

Die bisher getrennte Sprachpaket-Erzeugung ist jetzt in beide Release-Wege
integriert:

- `build-all.sh` baut nach den architekturspezifischen App-Paketen einmal alle
  `luci-i18n-traffic-chart-*`-Pakete als `Architecture: all`.
- `openwrt/build-sdk.sh` baut dieselben Sprachpakete nach dem SDK-App-Paket in
  `dist/` (Ausgabe über `I18N_OUT` änderbar).
- `BUILD_I18N=0` schaltet den zusätzlichen Sprachpaket-Schritt bei beiden
  Release-Skripten ausdrücklich ab.
- `build-i18n.sh` kann mit `BUILD_MAIN=0` nur die Sprachpakete bauen; dadurch
  wird das bereits gebaute Hauptpaket in Multi-Arch- und SDK-Releases nicht
  doppelt erzeugt.
- `package-i18n.conf` leitet Version und Release aus `VERSION` ab; der alte
  feste Fallback `1.1.0-r1` ist entfernt.
- `po/README.md` beschreibt jetzt den tatsächlich verwendeten `package.mk`-
  und `mkpkg.sh`-Workflow statt einer nicht eingebundenen `luci.mk`-Integration.
