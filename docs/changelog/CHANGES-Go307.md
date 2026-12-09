# Go307 – HTTPS/SVCB-Seed-Differential und Flush-Zeitplan des DNS-Lesers

Go307 aendert **keinen Produktivcode** gegenueber Go306.

## Test

Neu: `dns_https_seed_e2e_parity_test.go`, 50 Seeds mit 2-4 HTTPS-Abfragen und -Antworten:
Prioritaet 0 (AliasMode) und 1/2/16 (ServiceMode), Ziel `.`, derselbe oder ein anderer
Name, `ipv4hint` und `ipv6hint` mit 1-3 bzw. 1-2 Adressen in beiden Reihenfolgen oder
fehlend, danach teils eine A-Antwort fuer das Ziel (Alias-Weitergabe). Text fuer das
unveraenderte `trafficchart-dns`, Wire fuer `dnsObserver`; `dns.map` wird verglichen
(Zeilenmenge und Reihenfolge). Keine Abweichung gefunden. Mit rueckgaengig gemachter
Go306-Korrektur schlagen 23 Seeds des A/CNAME-Tests und 2 Seeds dieses Tests fehl.

## Befund: Flush-Zeitplan (kein Portierungsbedarf)

Das Skript schreibt `dns.map` nach jeder Eingabezeile, sobald etwas geaendert wurde und
`FLUSH_S` (`INTERVAL/2`, mindestens 2) seit dem letzten Flush vergangen ist, bezogen auf
den **Paketzeitstempel**; Go flusht im Daemon ueber einen Wanduhr-Ticker. Im Live-Betrieb
sind beide gleich (Zeitstempel ~ Wanduhr). Nur beim Abspielen kuenstlicher Zeitstempel
haengt es vom Zeitplan ab, ob ein Eintrag mit TTL 1 in der Datei landet. Der Seed-Test
verwendet deshalb keine TTL von 1 Sekunde; das ist kein Produktverhalten, das angeglichen
werden muss.

## Nicht abgedeckt

IPv6-Clients/-Server, TXT/MX, TCP-DNS, abgeschnittene Nachrichten, `alpn`/`port`/`ech`-
Parameter im Text der HTTPS-Antworten (das Skript wertet nur die Hints aus).
Keine vollstaendige 1:1-Paritaet behauptet.
