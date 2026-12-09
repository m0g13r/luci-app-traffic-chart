# Go204 – Domain-Updater: unabhaengige AWK-Pipelines und Parser-Randfaelle

Go204 setzt auf Go203 auf und vertieft die Portierung von
`trafficchart-domains-update` gegen das unveraenderte Shell-Original.

## Drei unabhaengige Parser-Pipelines

Der Shell-Updater wertet dieselbe YAML-Datei dreimal mit unterschiedlichen
Eingabestroemen und Parserzustaenden aus:

1. `tr 'A-Z' 'a-z' | p1.awk` verarbeitet die physischen Zeilen mit exakten
   Byte-Praefixen und erzeugt App- sowie Domain-/Full-/Keyword-Regeln.
2. Ein `grep`-gefilterter Originaltext wird an `re.awk` gegeben und verarbeitet
   Kategorie-Namen sowie Regex-Regeln.
3. Ein eigener AWK-Aufruf extrahiert die verfuegbaren Kategoriegruppen.

`compileDomainList()` haelt getrennte Zustaende fuer alle drei logischen
Pipelines. Es wird bewusst kein allgemeiner YAML-Parser eingesetzt, weil die
historischen AWK-Programme Einrueckung, Zeilentyp und Quotes unterschiedlich
behandeln.

`scanDomainAWKLines()` entfernt nur LF. Ein CR vor LF bleibt im physischen
AWK-Record erhalten und wird nur von den jeweiligen Whitespace-Regeln der
spaeteren Parserstufe entfernt. Das entspricht dem Original und vermeidet die
abweichende CR-Normalisierung von `bufio.ScanLines`.

## Neu gefundene Parserabweichungen

### AWK-Zahlenkonvertierung fuer `length:`

`p1.awk` wertet `substr($0, 13) + 0` mit BusyBox-AWK aus und formatiert danach
mit `%06d`. Die Konvertierung akzeptiert einen numerischen Praefix (auch wenn
anschliessend Kommentar- oder sonstiger Text folgt), Dezimal- und
Hexadezimalzahlen, Exponenten sowie `Inf`/`NaN`. Die `%d`-Konvertierung ist
unter BusyBox eine signed-32-bit-Konvertierung, auch wenn der Go-Test auf einem
64-bit-Host laeuft.

Go bildet jetzt die BusyBox-Ergebnisse fuer `0x10`, Hex-Floats, `Inf`, `NaN`,
Unter-/Ueberlauf und negative Werte nach. Das ist relevant, weil die
sechsstelligen Werte anschliessend lexikografisch durch `sort -u` geordnet
werden; der Vergleich darf deshalb nicht durch einen blossen numerischen
Minimumvergleich ersetzt werden.

Nachweis: `TestAWKDomainLengthMatchesShippedBusyBoxAwk` und
`domains_parity_15.yml` samt aus BusyBox-AWK erzeugter `.tsv`-/`.groups`-
Golden-Dateien.

### Unterschiedliches Quote-/Whitespace-Verhalten der Namensparser

`p1.awk` entfernt mit `gsub(/^['"]|['"][ \t]*$/, "", n)` die fuehrende Quote
und eine schliessende Quote samt nachfolgenden Leerzeichen/Tabs. Bei einem
unquoted `name:`-Wert bleiben abschliessende Leerzeichen und Tabs dagegen
Bestandteil des App-Labels. Go hatte diese End-Whitespace bisher auch bei
unquoted Namen entfernt.

Die Gruppen- und Regex-Pipelines verwenden andere AWK-Ausdruecke und trimmen
Whitespace auch ohne abschliessende Quote. Diese Unterschiede werden jetzt
getrennt beibehalten.

Nachweis: `domains_parity_16.yml` prueft unquoted Namen mit End-Leerzeichen,
quoted Namen mit nachfolgenden Leerzeichen und Kategorie-Namen, deren
Gruppenextraktion trotzdem getrimmt wird.

## Retry-Steuerung des Downloaders

Das Original setzt `FETCH_TRIES="${FETCH_TRIES:-3}"`. Go liest `FETCH_TRIES`
jetzt ebenfalls zur Laufzeit: unset/leer ergibt drei Versuche, eine numerische
Vorgabe wird uebernommen. Die zusaetzliche Go-only-Variable
`TC_DOMAIN_FETCH_TIMEOUT_SEC` wurde entfernt; ein nativer HTTP-Versuch hat
wieder die feste 100-Sekunden-Grenze des Shell-Skripts.

Nachweis: `TestDomainFetchAttemptsMatchesBusyBoxShell` vergleicht die
Retry-Zaehlung direkt mit einer BusyBox-Shell-Schleife.

## Differential- und Regressionstests

- `TestCompileDomainListMatchesShippedAWKReference`: elf Fixtures werden
  gegen die aus dem ausgelieferten Shell-Skript extrahierten
  `p1.awk`-/`agg.awk`-/`re.awk`-Bloecke unter BusyBox-AWK ausgefuehrt.
- `TestCompileDomainListMatchesShellPipelineGolden`: Bytevergleich aller elf
  Referenzdateipaare (`.tsv` und `.groups`).
- `TestAWKDomainLengthMatchesShippedBusyBoxAwk`: numerische Praefix-, Hex-,
  Inf-/NaN-, Exponenten- und 32-bit-Grenzfaelle gegen BusyBox-AWK.
- `TestDomainUpdaterFullRunMatchesShippedShell`: vollstaendiger isolierter
  Shell-vs.-Go-Updaterlauf einschliesslich Cache-/State-Dateien.
- `TestDomainFetchAttemptsMatchesBusyBoxShell`: `FETCH_TRIES` und feste
  100-Sekunden-Grenze.
- `TestDomainUpdateDownloadsVerifiesAndSkipsRecentSuccess`: HTTP-Update mit
  gueltigem Original-Listenformat.

## Verifikation Go204

Bestanden:

- Vollstaendiger fokussierter Domain-Updater-Testblock
  (`go test ./internal/traffic -run 'Test(Domain|CompileDomain|AWK|ParseYAML|Normalize)'`),
  einschliesslich aller elf BusyBox-AWK-Differentialfixtures und Golden-Dateien.
- `TestDomainUpdaterFullRunMatchesShippedShell`.
- Gezielter Race-Lauf fuer Parser-/AWK-Tests und den vollstaendigen
  Domain-Updater-E2E-Test.
- `go vet ./...`.
- `go test ./... -run '^$'` (Testkompilierung aller Pakete).
- `go build ./...`.
- Statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout`, POSIX-`sh -n` und BusyBox-`ash -n` fuer das Init-Skript.
- `make install` in einen frischen `DESTDIR`-Staging-Root; Binary,
  `trafficchart-domains-update`-Symlink, `rpcd/luci.trafficchart`-Symlink und
  installiertes Init-Skript wurden geprueft.

Nicht vollstaendig nachgewiesen:

- Die vollstaendige `go test ./...`-Suite und der vollstaendige interne
  Paket-Testlauf wurden nicht abgeschlossen. Ein kombinierter Sammellauf
  ueberschritt das aeussere Zeitlimit; die fokussierten Updater- und Parser-
  Testgruppen liefen erfolgreich.
- Der breite Race-Lauf der gesamten Paketsuite wurde nicht abgeschlossen;
  der gezielte Parser-/Updater-Race-Lauf bestand.
- Reale OpenWrt-/Router-/NSS-Hardwaretests stehen weiterhin aus.

## Noch offene Downloader-Paritaet

Go verwendet weiterhin den nativen `net/http`-Client. Das Shell-Original
versucht je nach verfuegbaren Programmen nacheinander `uclient-fetch`, `wget`
und `curl` (fuer Asset-Downloads `uclient-fetch` und `curl`) und formt deren
stderr-/Exit-Diagnosen mit `fetch_note()` um. Diese Tool-Fallback-Reihenfolge
und die vollstaendige Byte-Paritaet der Downloader-Fehlerdiagnosen sind noch
nicht portiert. Go204 gleicht `FETCH_TRIES` und die 100-Sekunden-Grenze an,
behauptet aber keine vollstaendige Netzwerk-/Downloader-Paritaet.

Go204 ist ein Zwischenstand, keine abgeschlossene funktionale 1:1-Abnahme.
