# Go306 – DNS: CNAME-/SVCB-Ziel nach dem Kleinschreiben validieren

## Abweichung

Der Wire-Dekoder (`decodeDNSResource`) prueft ein CNAME-Ziel und ein SVCB/HTTPS-
AliasMode-Ziel mit `validDNSName` auf dem **rohen** Namen. `validDNSName` erwartet
aber, wie `validname()` im Skript, einen bereits mit `cleanDNSName` (`cleanname()`)
bereinigten, kleingeschriebenen Namen. Enthielt das Ziel einen Grossbuchstaben
(DNS-Namen sind gross-/kleinschreibungsunabhaengig; Server liefern sie so), wurde
der CNAME-Eintrag verworfen. Folge: Eine normale Antwort `A? name -> CNAME Ziel ->
A` verlor die Zuordnung Abfragename -> Adresse; das Original schreibt die Zeile.

## Korrigiert (`dns_wire.go`)

`validDNSName(cleanDNSName(target))` fuer CNAME und SVCB/HTTPS-Alias.

## Test

Neu: `dns_seed_e2e_parity_test.go`. 60 Seeds mit 3-7 Transaktionen: Abfrage
(teils fehlend), Antwort mit zufaelligen Namen (Gross-/Kleinschreibung, Bindestriche,
1-6 Labels), CNAME-Ketten, A/AAAA (auch entgegen dem Abfragetyp, fremder Owner),
TTL 0 bis 2^32-1, nicht passende Antwort-ID. Jede Transaktion wird einmal als
tcpdump-Text fuer das unveraenderte `trafficchart-dns` (BusyBox-awk) und einmal als
Wire-Nachricht fuer `dnsObserver` erzeugt; `dns.map` wird verglichen (Zeilenmenge und
Reihenfolge). Vor der Korrektur wichen 32 von 60 Seeds ab, danach keiner.

Eine zweite Variante (`TestDNSSeedCompressedMapMatches...`) kodiert dieselben
Antworten mit RFC-1035-Namenszeigern (ein schon geschriebener Name wird durch einen
Zeiger ersetzt, wie echte Resolver senden); sie stimmt ebenfalls ueberein.

## Verifikation

`gofmt`, `go vet` (amd64, arm, mipsle, arm64) sauber; `go test ./...` mit dem vom
Repo-Skript gebauten BusyBox 1.36.1: `internal/traffic` und `cmd/trafficchartd`
bestehen, die BusyBox-Datei ist nach dem Lauf unveraendert.

## Nicht abgedeckt

- TTL 1: Ob eine Ein-Sekunden-Zeile in `dns.map` landet, haengt vom periodischen
  Flush-Zeitplan (`FLUSH_S`) des Skripts ab, nicht vom Parser; der Seed-Test
  bildet diesen Zeitplan nicht nach und laesst TTL 1 aus.
- IPv6-Clients/-Server, HTTPS/SVCB, TXT/MX, TCP-DNS, abgeschnittene Nachrichten: nicht im Seed-Test (teils in bestehenden Tests).
Keine vollstaendige 1:1-Paritaet behauptet.
