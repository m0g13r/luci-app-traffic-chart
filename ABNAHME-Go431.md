# Abnahme Go431

## Produktionscode

- `GOPROXY=off GOSUMDB=off go build ./...` – bestanden.
- `GOPROXY=off GOSUMDB=off go vet ./...` – bestanden.
- Gezielte `internal/traffic`-Regressionen – bestanden: Native-DPI-Erkennung,
  Kerberos/FastCGI/Munin/Collectd, DNS-/TLS-/SSH-Metadaten, Netify-Events,
  FlowRow-/Poll-/Sortierungspfad und BusyBox-Parität für Netify-gelabelte Flows.
- Legacy-`dpi.map`-Regressionen – bestanden: Go429-Metadatenlayouts sowie
  Go428-Zeilen mit Risk-Spalte bleiben lesbar; entfernte Identitäts-/Detailfelder
  werden nicht mehr in den neuen Zustand übernommen.

## OpenWrt

Paket-Rezept-Verifier, Dependency-Verifier, SDK-Wrapper-Mocktest und
Paket-Build-Mocktest wurden nach Umstellung auf Paketversion 431 ausgeführt.
Sie prüfen die Rezept-/Abhängigkeitsintegration und die Mock-Buildpfade; sie
ersetzen keinen echten OpenWrt-SDK-/IPK-Build.

## ARMv7

Statischer Linux/ARMv7-EABI5-Cross-Build mit `CGO_ENABLED=0` wurde aus dem
Go431-Quellstand erstellt. Größe und SHA-256 sind im Release-Paket bzw. in der
mitgelieferten `.sha256`-Datei dokumentiert.

## Nicht abgenommen / Grenzen

- Der vollständige Compile-only-Lauf aller Testpakete bzw. die gesamte
  Testsuite wurde in dieser Runde nicht als bestanden gewertet; frühere breite
  Testläufe überschritten das äußere Laufzeitlimit.
- Kein echter OpenWrt-SDK-/IPK-Build.
- Kein Router-Live-Test.
- Kein CPU- oder Laufzeitgewinn wird ohne Routermessung behauptet.
