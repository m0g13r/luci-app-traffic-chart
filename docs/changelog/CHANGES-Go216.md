# Go216 – TC-Ratenfelder folgen exakter AWK-Feldsuche

Go216 setzt auf Go215 auf und korrigiert zwei konkrete Abweichungen zwischen
`trafficchart-common` und dem nativen TC-Port.

## `tc_dev_rate_kbit()` – exakte Feld- und Keyword-Semantik

Das unveraenderte Shell-Original durchsucht die Ausgabe von `tc qdisc show`
und `tc class show` in Datensatzreihenfolge mit:

```awk
{ for (i = 1; i < NF; i++) if (($i == "bandwidth" || $i == "rate") && $(i + 1) ~ /^[0-9]/) { print int(kbit($(i + 1))); exit } }
```

Go verwendete bislang eine case-insensitive Regex. Dadurch wurden z. B.
`Bandwidth 50Mbit` und `Rate 90Mbit` akzeptiert, obwohl das Original nur die
exakten, case-sensitiven AWK-Felder `bandwidth` und `rate` erkennt. Ausserdem
konnte ein Regex-Teiltreffer ein Feld matchen, das AWK nicht als vollstaendiges
Feld erkennt.

`firstTCConfiguredRateToken()` verwendet jetzt `forEachAWKLine()` und
`awkFields()`, prueft die beiden exakten Feldnamen und akzeptiert den ersten
Folgewert nur dann, wenn dessen erstes Byte eine ASCII-Ziffer ist. Das Ergebnis
wird anschliessend mit der vorhandenen AWK-kompatiblen `rateToKbit()`-
Konvertierung verarbeitet.

## `tc_dev_stats()` – Shaper-Rate aus Qdisc-Headern

Das Original merkt sich den ersten nichtleeren `bandwidth`-Wert im gesamten
Qdisc-Dump (`bw == ""`) und liest `rate` fuer `nsstbl`-Qdiscs. Der Go-Parser
hatte davor einen case-insensitiven Regex-Vorlauf, der auch falsch geschriebene
Keywords uebernahm; ausserdem ueberschrieb er wiederholte `bandwidth`-Felder
innerhalb eines Headers.

Der Regex-Vorlauf ist entfernt. Der Parser verarbeitet jetzt nur exakte
AWK-Felder, behaelt den ersten `bandwidth`-Wert je Qdisc-Header (die
anschliessende Auswahl des ersten nichtleeren Qdisc-Werts bildet die globale
`bw`-Variable nach) und setzt `rate` nur bei `nsstbl`.
Die Header-Schleife bildet zudem `i <= NF` nach: Ein Schluessel im letzten
Feld liest `$(NF+1)` als leeren Wert und kann ein zuvor gesetztes `target`,
`limit`, `flows` oder `nsstbl rate` zuruecksetzen.

## Differential- und Regressionstests

- `TestFirstTCConfiguredRateTokenMatchesBusyBoxAWK` fuehrt die originale
  AWK-Feldsuche unter BusyBox aus. Faelle: lowercase/uppercase, vollstaendige
  Felder gegen Teilstrings, erster gueltiger Wert, wiederholte Werte,
  Space/Tab, NBSP, CR und ungueltige Zahlenpraefixe.
- `TestTCDevRateKbitMatchesBusyBoxAWK` vergleicht weiterhin die
  `kbit()`-/`int()`-Konvertierung fuer normale und adversariale Zahlentokens.
- `TestTCDevStatsMatchesShippedAWK` enthaelt neue End-to-End-Fixtures fuer
  `Bandwidth` (muss ignoriert werden), wiederholte `bandwidth`-Felder (erster
  Wert gewinnt), `Rate` in einer NSS-`nsstbl`-Zeile (muss ignoriert werden)
  sowie ein abschliessendes `target`-/`rate`-Feld mit AWK-`$(NF+1)`-Semantik.

## Verifikation Go216

Bestanden:

- fokussierte Ratenfeld-, `tc_dev_stats()`-, `Sample()`- und WAN-Resolver-
  Differentialtests;
- dieselben neuen Rate-/Qdisc-Differentialtests mit `-race`;
- Testkompilierung aller Pakete (`go test -p 1 ./... -run '^$'`);
- `go vet ./...` und `go build ./...`;
- statische CGO-freie Linux-Cross-Builds fuer amd64, arm64, armv7 und
  MIPSLE-softfloat;
- `make verify-layout`, `sh -n ../openwrt/trafficchart` und frisches
  `make install DESTDIR=...`-Staging einschliesslich rpcd- und
  Domain-Updater-Symlinks.

Die vollstaendige `go test -p 1 ./... -count=1 -timeout=180s`-Laufzeitsuite
wurde gestartet, aber durch das aeussere Ausfuehrungslimit vor Abschluss des
`internal/traffic`-Pakets beendet; sie ist deshalb nicht als bestanden
ausgewiesen. Reale Router-/NSS-/PPE-Hardwaretests bleiben offen. Go216 ist ein
weiterer konkreter Paritaetsschritt, keine vollstaendige funktionale
1:1-Systemabnahme.
