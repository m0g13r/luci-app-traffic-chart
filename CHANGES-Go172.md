# Go172 – BusyBox-AWK-Formatierung der TC-Shaper-Metadaten

Go172 korrigiert zwei weitere Unterschiede in `trafficchart-common::tc_dev_stats()`.

## `flows`: BusyBox-`%d` statt unsigned 64-bit

Das Original formatiert das `flows`-Feld aus dem Qdisc-Header mit
`sprintf(..., "%d", fl[lf] + 0)`. Go hatte den AWK-Wert bislang als `uint64`
behandelt. Damit waren negative, gebrochene und ausserhalb des vorzeichen-
behafteten 32-bit-`int` liegende Werte nicht identisch.

`tcAWKIntCount()` bildet jetzt die beobachtete BusyBox-Umwandlung nach:
Nachkommastellen werden gegen null abgeschnitten, das Ergebnis ist ein
vorzeichenbehafteter 32-bit-Wert, und Out-of-range-Konvertierungen ergeben
wie im ausgelieferten BusyBox-Build `INT_MIN`.

Differentialfälle:
- `flows 2147483648` -> BusyBox-AWK und Go geben `-2147483648` aus;
- `flows -5` bleibt negativ statt zu `0` zu werden;
- `flows 1.9` wird wie `%d` zu `1` abgeschnitten.

## Konfigurierte Fallback-Rate: AWK-`%g`-Präzision

Wenn die Qdisc keine Rate bereitstellt, formatiert das Original die konfigurierte
Rate mit `sprintf("%gMbit", CFG / 1000)`. AWK-`%g` verwendet standardmaessig
sechs signifikante Stellen. Go nutzte zuvor die kuerzeste Float-Darstellung
(`FormatFloat(..., 'g', -1, ...)`) und gab z. B. `12345.678Mbit` statt
`12345.7Mbit` aus.

Go verwendet jetzt dieselbe sechsstellige `%g`-Formatierung. Differentialtests
pruefen sowohl die gerundete Dezimaldarstellung (`12345.7Mbit`) als auch die
wissenschaftliche Notation (`1.23457e+06Mbit`).

## Multi-WAN-Absicherung

Der `trafficchart-tc`-Shell/Go-Differentialtest enthält zusaetzlich den Fall,
dass WAN 1 seine RX-Bytes raw aus sysfs liest und erst WAN 2 einen aktiven
IFB-Download-Shaper besitzt. Der Root-`shaper.rx`-Eintrag muss aus dem ersten
wirklichen `RX_DEVS`-Element stammen; ein Raw-RX-WAN darf nicht als RX-Shaper
erscheinen. Die bestehende Go-Logik besteht diesen Vergleich, daher war dafuer
keine Produktionsaenderung erforderlich.

Ein weiterer Parserfall dokumentiert die genaue AWK-Praefixregel fuer CAKE-
`marks`: Die Quellregex verlangt einen Ziffern-Praefix, nicht zwingend ein
vollstaendig dezimales Feld.

## Differentialtests und Verifikation

- `TestTCDevStatsMatchesShippedAWK` fuehrt die unveraenderte
  `tc_dev_stats()`-AWK-Funktion unter BusyBox aus; alle handgeschriebenen und
generierten Qdisc-Faelle bestehen einschliesslich neuer `%d`-/`%g`-Grenzen.
- `TestTCSampleMatchesShippedTrafficchartTC/multi-WAN_first_raw_RX_then_shaped_RX`
  vergleicht die echte Shell-Ausgabe mit `TCCollector.Sample()`.
- Breiter TC-/Resolver-/History-/Wi-Fi-/Reset-/Link-Testfilter: bestanden.
- Derselbe Filter mit `-race`: bestanden.
- Projektweiter Test-Compile `go test -run '^$' ./...`: bestanden.
- `go test ./cmd/trafficchartd -count=1`: bestanden.
- `go vet ./...`: bestanden.
- `make verify-layout` und `sh -n ../openwrt/trafficchart`: bestanden.
- Statische Linux-Builds amd64, arm64 und armv7: bestanden.

Nicht als abgeschlossen ausgewiesen: die uneingeschraenkte vollstaendige
`go test ./...`-Gesamtsuite sowie reale OpenWrt-/NSS-/PPE-/WLAN-Hardwaretests.
Go172 belegt die genannten TC-Formatierungs- und Multi-WAN-Semantiken, nicht
die vollstaendige funktionale 1:1-Paritaet des Gesamtsystems.
