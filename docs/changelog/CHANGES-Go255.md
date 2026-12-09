# Go255 – NSS-SQM-WAN-Wartepfad wie `check_wan()`

Go255 setzt die Go254-Typkorrektur fort und schließt weitere konkrete
Abweichungen des nativen NSS-SQM-WAN-Wartepfads gegenüber der unveränderten
`check_wan()`-Funktion aus `traffic-chart_original/nss-trafficchart.qos`.

## Portierte Semantik

- `up` wird nun für denselben Diagnosezweig wie im Shell-Original verwendet.
  Maßgeblich ist ausschließlich der nach JSON-Filterung und
  Command-Substitution verbleibende Text `true`; boolesche JSON-Werte,
  Stringwerte und nicht passende Typen werden entsprechend ihrer Textausgabe
  behandelt. Groß-/Kleinschreibung wird nicht normalisiert.
- Die Ready-Diagnose gibt die ersten IPv4-/IPv6-Adresswerte selbst aus, mit
  `none` für leere Werte, statt nur boolesche Präsenzindikatoren auszugeben.
  Die bestehende Readiness-Entscheidung bleibt unverändert: das erste Element
  von IPv4 oder IPv6 genügt; `up` ist kein Readiness-Gate.
- Jeder erfolglose Versuch wird von einer fünfsekündigen Pause gefolgt – auch
  der 24. Versuch. Das bildet die Shell-Schleife mit 24 Prüfungen und 24
  `sleep 5`-Aufrufen ab. Bei einer erfolgreichen Prüfung wird nicht geschlafen.
- Fehlerausgaben von `ubus` und JSON-Filterung bleiben wie bei den
  Shell-Umleitungen still und werden als fehlender Status behandelt. Go gibt
  dafür keine zusätzlichen `invalid status`- oder `status query failed`-
  Diagnosen aus.
- Die Warte- und Timeout-Diagnosetexte sind als eigene Funktionen abgebildet
  und gegen die aus dem unveränderten Shellskript extrahierten Funktionspfad
  geprüft.

## Differential- und Regressionstests

- `TestNSSWANWaitDiagnosticsAndFinalSleepMatchShippedShell` führt die echte
  `check_wan()`-Funktion mit BusyBox `ash` und kompatiblen `ubus`,
  `jsonfilter`, `head`- und `sleep`-Stubs aus. Verglichen werden die
  Diagnosezeilen, die Zahl der Statusabfragen und die Zahl der Sleeps für
  `up=true`, `up=false`, String-/LF-Varianten und IPv4-/IPv6-Ready-Fälle.
- `TestNSSNetworkStatusUpFlagMatchesShellTextComparison` deckt die exakte
  Textsemantik von bool, String, abschließendem LF, Großschreibung, Zahl,
  `null`, fehlendem Wert und Objekt ab.
- `TestWaitForNSSWANAddressSleepsAfterEveryFailedAttempt` verlangt 24
  Abfragen und 24 Sleeps einschließlich nach dem letzten Fehlschlag.
- `TestWaitForNSSWANAddressReturnsWithoutSleepingWhenReady` stellt sicher,
  dass eine vorhandene Adresse sofort zurückkehrt.
- `TestWaitForNSSWANAddressTreatsQueryErrorsAsSilentNotReady` prüft, dass
  ubus-Fehler wie im Shell-Original als leerer Status weiterlaufen und nicht
  als zusätzlicher Go-spezifischer Fehlertext erscheinen.
- Die Go254-Differentialtests für unabhängige IPv4-/IPv6-Abfragen,
  `[0].address`, `jsonfilter`-Textkonvertierung, `up` als Nicht-Gate und
  Whitespace-/LF-Grenzen bleiben erhalten.

## Verifikation

Nach der letzten Codeänderung erfolgreich:

- NSS-Testgruppe inklusive BusyBox-ash-Differentialtests: PASS.
- Dieselbe NSS-Testgruppe mit Race Detector: PASS.
- Vollständige Paket-Testkompilierung `go test ./... -run '^$'`: PASS.
- `go vet ./...`, `go build ./...` und `gofmt` für die geänderten Go-Dateien:
  PASS.
- Statische CGO-freie Cross-Builds: Linux amd64, arm64, ARMv7 (`GOARM=7`)
  und MIPSLE/softfloat: PASS.
- `make verify-layout`, `make test-openwrt-package-build` (Legacy- und
  versioniertes Host-Go plus R7800-ARMv7 `Build/Prepare`/`Build/Compile`) und
  `make test-r7800-sdk-script`: PASS. Diese Mocks erzeugen kein echtes IPK.
- POSIX-/BusyBox-Shellsyntax und `node --check` für beide LuCI-JavaScript-
  Dateien: PASS.

Die vollständige normale `go test ./...`-Suite und der vollständige
projektweite Race-Lauf wurden für Go255 nicht abgeschlossen bzw. nicht
abgenommen. Die Testkompilierung aller Pakete ist kein Ersatz für diese Läufe.

## Weiterhin offen

- Vollständige Projekttestsuite und vollständiger Race-Gesamtlauf für Go255.
- Echter OpenWrt-24.10.6-SDK-/IPK-Build und Installation auf dem R7800.
- Live-Abnahme der DNS-FIB-/REDIRECT-Funktion sowie Qualcomm-NSS/PPE auf
  Zielhardware.
- Projektweite Lizenzklärung und vollständige funktionale 1:1-Parität des
  Gesamtsystems.
