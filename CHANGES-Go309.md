# Go309 – DNS-over-TCP Seed-Differential

Go309 aendert **keinen Produktivcode** gegenueber Go308. Es schliesst eine
Differentialtest-Luecke auf der DNS/TCP-Reader-/Wire-Grenze.

## Test

Neu: `dns_tcp_seed_e2e_parity_test.go` mit
`TestDNSOverTCPSeedMapMatchesShippedTrafficchartDNSUnderBusyBox`.

Der Test fuehrt 40 deterministische Seeds in acht Kombinationen aus:

- IPv4 und IPv6 (Client und Server jeweils aus derselben Adressfamilie),
- unkomprimierte und RFC-1035-komprimierte DNS-Antwortnamen,
- DNS-Transaktions-ID im tcpdump-aehnlichen Text sichtbar oder ausgelassen.

Das sind 320 Seed-/Darstellungslaeufe. Jeder Lauf enthaelt drei bis sieben
aufeinanderfolgende Query-/Response-Paare auf derselben TCP-Verbindung. Die
TCP-Sequenznummern werden entsprechend der Laenge des zweibyte-laengenpraefixierten
DNS/TCP-Frames fortgeschrieben. Auf der Textseite wird der unveraenderte
BusyBox-`trafficchart-dns`-Leser auf tcpdump-aehnliche TCP-Zusammenfassungen
angesetzt. Auf der Go-Seite werden echte IPv4-/IPv6-TCP-Pakete mit DNS/TCP-Frames
ueber `parseNetworkPacket`, `processNativeCapturePacket`, den
`dnsTCPAssembler` und den `dnsObserver` verarbeitet.

Fuer jede Kombination werden `dns.map`-Zeilenmenge und Schreibreihenfolge
verglichen. Alle 320 Laeufe stimmen ueberein.

## Grenzen

Jeder DNS/TCP-Frame liegt in diesem Differential in genau einem TCP-Segment;
mehrere Transaktionen laufen sequenziell, nicht gepipelined. Der neue Test
beweist daher keine Paritaet fuer aufgeteilte Frames, zusammengefasste Frames,
Out-of-Order-Segmente, Retransmits, Paketverluste oder konkurrierende offene
DNS-Transaktionen. Dafuer vorhandene Reassembly-/Lifecycle-Einzeltests bleiben
ein separater Nachweis. TXT-/MX-Adresszuordnungen und vollstaendige DNS-1:1-
Paritaet sind ebenfalls nicht behauptet.

## Verifikation

- DNS/TCP-Seed-Differential (40 Seeds x 2 IP-Versionen x 2 Kompressionsmodi x 2 ID-Modi): **PASS**.
- DNS/TCP-Regressionsgruppe (`go test ./internal/traffic -run 'TestDNSOverTCP|TestNativeDNSOverTCP|TestParseDNSTCPFrame|TestDNSTCP' -count=1`): **PASS**.
- `go build ./...` und `go vet ./...`: **PASS**.
- Kompilierung der Traffic-Testdateien (`go test ./internal/traffic -run '^$'`): **PASS**.
- OpenWrt-Dependency- und Paketverifier: **PASS**.
- Shell-Syntax aller Projekt-Skripte und OpenWrt-Start-/SDK-Skripte: **PASS**.
- Ein abschliessender breiter DNS-Regex-Lauf (`-run 'DNS'`) ueberschritt das 300-Sekunden-Zeitlimit und wird nicht als bestanden gewertet.
- Vollstaendige `go test ./...`-Suite, realer SDK/IPK-Build und Live-Hardwaretests: nicht ausgefuehrt.

Da Go309 ausschliesslich Tests und Dokumentation ergaenzt, bleibt die OpenWrt-
`PKG_VERSION` bei `305`; `VERSION` bezeichnet den Projekt-/Paritaetsstand
`Go309`.
