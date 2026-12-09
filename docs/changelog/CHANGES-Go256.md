# Go256 – DNS-Redirect-Ausnahmen wie im NSS-Shellskript

Go256 setzt die Portierung von Go255 fort und korrigiert die Validierung von
`dns_redirect_exclude` in der NSS-SQM-Regelgenerierung.

## Portierte Semantik

Das unveränderte `nss-trafficchart.qos` prüft die durch Shell-Word-Splitting
erzeugten Ausschluss-Tokens ausschließlich mit dem Zeichenmuster
`[A-Za-z0-9._-]`. Es gibt dort keine zusätzliche Längenprüfung auf 15 Bytes.
Go255 hatte eine solche Go-spezifische Grenze eingeführt und überlange, aber
zeichenkonforme Tokens vor der nftables-Generierung still verworfen. Go256
entfernt diese Zusatzregel: dieselben Tokens gelangen jetzt in die generierte
`iifname`-Menge wie im Shell-Original. Eine spätere Ablehnung durch `nft` wird
nicht vorweggenommen oder in eine abweichende Go-Konfiguration umgewandelt.

Die Zeichensatzprüfung, Shell-IFS-Aufteilung, Reihenfolge und bestehende
Deduplizierung bleiben unverändert.

## Regressionstest

`TestNSSQoSDNSRedirectExcludeDoesNotAddAnInterfaceLengthLimit` führt den
Zeichenklassen-Check unter BusyBox `sh` aus, prüft die Übernahme eines
16-Byte-Tokens in die Go-Konfiguration und stellt sicher, dass der Token auch
im tatsächlich generierten DNS-Redirect-Regelsatz erscheint.

## Verifikation

Nach der letzten Codeänderung erfolgreich:

- Vollständige NSS-Testgruppe `go test ./internal/traffic -run 'TestNSS' -count=1`: PASS.
- Beide DNS-Exclusion-Regressionstests mit BusyBox-Shellreferenz: PASS.
- Paket-Testkompilierung `go test ./... -run '^$'`: PASS.
- `go vet ./...` und `go build ./...`: PASS.
- `make verify-layout`: PASS; Paketversion 256 und OpenWrt-Layout erkannt.
- `make test-r7800-sdk-script`: PASS.
- `make test-openwrt-package-build`: Legacy- und versionierter Host-Go-amd64-
  Build bestanden; der anschließende ARMv7-Schritt wurde vom äußeren
  Ausführungslimit beendet, daher ist der vollständige Mock-Lauf nicht PASS.
- Der NSS-`-race`-Lauf und `make cross` wurden beim Aufbau/Erstellen der
  instrumentierten bzw. Cross-Build-Artefakte vom Ausführungslimit beendet;
  daraus liegt kein bestandenes Ergebnis vor.

Die vollständige normale Projekttestsuite, der vollständige Race-Lauf, alle
Cross-Architekturen sowie ein echter OpenWrt-SDK/IPK-Build und die NSS/PPE-
Hardwareabnahme sind für Go256 nicht vollständig abgenommen.

## Weiterhin offen

- Vollständige Projekttestsuite und vollständiger Race-Gesamtlauf.
- Echter OpenWrt-24.10.6-SDK-/IPK-Build und Installation auf dem R7800.
- Live-Abnahme der DNS-FIB-/REDIRECT-Funktion sowie Qualcomm-NSS/PPE auf
  Zielhardware.
- Projektweite Lizenzklärung und vollständige funktionale 1:1-Parität des
  Gesamtsystems.
