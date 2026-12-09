# Go257 – NSS-DNS-Redirect-Ausnahmen mit Shell-Pathname-Expansion

Go257 setzt auf Go256 auf und schliesst eine weitere Luecke bei der Auswertung
von `dns_redirect_exclude` in `nss-trafficchart.qos`.

## Portierte Semantik

Das Shell-Original verwendet `for x in $(uci -q get ...)`. Nach dem Default-IFS-
Word-Splitting erfolgt daher auch POSIX-Pathname-Expansion im aktuellen
Arbeitsverzeichnis, bevor die Zeichenklassenpruefung
`[A-Za-z0-9._-]` ausgefuehrt wird. Go256 hatte nur die Wortteilung portiert und
Muster wie `wg*` direkt als ungueltige Zeichenfolge verworfen.

Go257 bildet diesen konkreten Shell-Schritt jetzt mit BusyBox `ash` nach, aber
nur wenn der Konfigurationswert Glob-Metazeichen enthaelt. Der unveraenderte
Rohwert wird als Positionsparameter uebergeben und nicht als Shell-Programm
interpretiert. Damit bleiben auch BusyBox-spezifische POSIX-Musterregeln
identisch, darunter:

- sortierte Expansion passender Dateinamen im Prozess-Arbeitsverzeichnis;
- keine implizite Expansion auf versteckte Dateien;
- `[!...]` und `[^...]` als negierte Zeichenklassen;
- nicht passende oder syntaktisch unvollstaendige Muster bleiben literal;
- erst nach der Expansion wird jeder entstandene Token anhand von
  `[A-Za-z0-9._-]` akzeptiert oder verworfen.

Werte ohne Glob-Metazeichen verwenden weiterhin den direkten Go-Word-Split,
so dass der normale Konfigurationspfad keinen zusaetzlichen Shell-Prozess
startet. OpenWrt stellt BusyBox als Systemkomponente bereit.

## Regressionstest

`TestNSSQoSDNSRedirectExcludePathnameExpansionMatchesBusyBoxAsh` fuehrt die
unveraenderte Shell-Expansion gegen temporaere Dateinamen aus und vergleicht
Validierungsresultate und Warnungen mit `nssQoSConfigFromOptions`. Der Test
behandelt Dateinamen mit Leerzeichen, explizite Dotfile-Muster, nicht passende
Muster und beide Formen der negierten Zeichenklasse.

## Verifikation

Nach der letzten Aenderung bestehen:

- `go test ./internal/traffic -run '^TestNSS' -count=1`;
- die drei gezielten Pathname-/IFS-/Laengensemantiktests mit `-race`;
- `go test ./... -run '^$'` (Testkompilierung aller Pakete);
- `go vet ./...` und `go build ./...`;
- statische Linux-Builds fuer amd64, arm64, ARMv7 und MIPSLE/softfloat;
- `make verify-layout` und `make test-r7800-sdk-script`;
- `make test-openwrt-package-build`, einschliesslich Legacy-Go, versionierter
  Go-Toolchain und R7800-ARMv7 `Build/Prepare`-/`Build/Compile`-Mock.

Der Paket-Build-Mock fuehrt echte Build-Makros und Cross-Compilierung aus,
erzeugt aber kein IPK. Die vollstaendige Laufzeittestsuite und der vollstaendige
projektweite Race-Lauf sind fuer Go257 nicht als abgeschlossen bestaetigt.
Ein echter SDK/IPK-Build und NSS/PPE-Hardwareabnahme werden nicht durch lokale
Mocks ersetzt.

## Weiterhin offen

- Vollstaendige Laufzeittestsuite und vollstaendiger projektweiter Race-Lauf.
- Echter OpenWrt-24.10.6-SDK-/IPK-Build und Installation auf dem R7800.
- Live-Abnahme der DNS-FIB-/REDIRECT-Funktion sowie Qualcomm-NSS/PPE auf
  Zielhardware.
- Projektweite Lizenzklaerung und vollstaendige funktionale 1:1-Paritaet des
  Gesamtsystems.
