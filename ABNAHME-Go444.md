# Abnahme Go444

## Geänderte Funktion

- Jahres-History (`365d`): 24 global gerankte Serien.
- 24h / 7d / 30d: weiterhin 8 Serien.
- Übrige Einträge bleiben in `Other`; vorhandene gespeicherte `(other)`-Summen
  werden nicht verändert oder rekonstruiert.
- Paketversion `1.2.1-r1`, als Upgrade gegenüber `1.2.0-r1`.

## Prüfungen

| Prüfung | Status | Hinweis |
|---|---|---|
| `go/scripts/test-history-year-topk.js` | Bestanden | 365d=24, übrige Bereiche=8, Rest bleibt in Other |
| `node --check openwrt/traffic_chart.js` | Bestanden | JavaScript-Syntax |
| `node --check go/scripts/test-history-year-topk.js` | Bestanden | Test-Syntax |
| `go/scripts/verify-openwrt-package.sh` | Bestanden | VERSION, PKG_VERSION/RELEASE, Rezept und Abhängigkeiten |
| `make -C go test-history-year-topk` | Bestanden | Make-Target für den UI-Regressionstest |
| `mkpkg.sh list` mit `ARCH=mipsel_24kc` | Bestanden | Manifest ergibt `1.2.1-r1` |
| OpenWrt Build-Mock amd64 | Bestanden | Legacy-Host-Go-Pfad, tatsächlicher Go-Paketbuild |
| OpenWrt Build-Mock ARMv5 | Nicht abgeschlossen | Prüf-Session endete wegen Zeitlimit; kein Compilerfehler ausgegeben |
| OpenWrt SDK-Wrapper-Mock | Bestanden | SDK 24.10.6-Mock erzeugte erwartete Paketpfade; kein echter SDK-Build |
| vollständige Go-Testsuite | Nicht ausgeführt | Go-Backend blieb unverändert |
| echter OpenWrt SDK-/IPK-Build | Nicht ausgeführt | benötigt das reale Ziel-SDK |
| Router-Live-Test | Nicht ausgeführt | benötigt Installation und Prüfung am Router |

## Datenintegrität

Keine Router-History-Datei wurde gelesen, verändert, gelöscht oder migriert.
Der Patch ändert die LuCI-Seriengrenze für `365d` und Paket-/Testmetadaten.


## Nachtrag: Sprachpaket-Build

| Prüfung | Status | Hinweis |
|---|---|---|
| `make -C go test-i18n-build` | Bestanden | Zwei echte PO-Kataloge kompiliert und zwei echte IPKs mit `1.2.1-r1`, `Architecture: all` gebaut; zusätzlich Versionsweitergabe und Release-Integration geprüft |
| Vollständiger `build-i18n.sh`-Lauf | Bestanden | Alle 17 vorhandenen Sprachen kompiliert und als `luci-i18n-traffic-chart-*` IPKs mit `1.2.1-r1` gebaut |
| `build-all.sh` Integration | Bestanden | Sprachpaket-Build einmalig nach den App-/Meta-Paketen; per `BUILD_I18N=0` abschaltbar |
| `openwrt/build-sdk.sh` Integration | Bestanden | SDK-Wrapper-Mock hat alle 17 Sprachpakete mit Version/Release und `Architecture: all` aufgerufen; Ausgabe standardmäßig in `dist/`, per `I18N_OUT` änderbar |
| `build-all.sh` Integration | Bestanden | Multi-Arch-Orchestrator-Mock baut App, DNS-Metapaket und Sprachpakete in der korrekten Reihenfolge; Sprachpakete nur einmal als `all` |

Die 17 erzeugten Sprachpaket-IPKs sind eigenständige Artefakte. Ein echter
OpenWrt-SDK-Build und ein Router-Installations-/LuCI-Live-Test wurden weiterhin
nicht durchgeführt.
