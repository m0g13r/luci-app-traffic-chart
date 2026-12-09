# Go308 – DNS-Seed-Differential mit IPv6-Endpunkten

Go308 aendert **keinen Produktivcode** gegenueber Go307.

## Test

Neu: `dns_ipv6_seed_e2e_parity_test.go`. Die 60 DNS-Seed-Transaktionsfolgen aus
Go306 werden mit IPv6-Client- und Serveradressen erneut gegen den unveraenderten
BusyBox-`trafficchart-dns`-Leser verglichen. Jede Folge laeuft in zwei Varianten:
mit unkomprimierten DNS-Namen und mit RFC-1035-Kompressionszeigern (insgesamt
120 Seed-/Wire-Varianten). Die tcpdump-Textseite verwendet `IP6`; der Go-Pfad
bekommt IPv6-Endpunkte und die entsprechenden DNS-Wire-Nachrichten. Geprueft
werden `dns.map`-Zeilenmenge und Schreibreihenfolge. Keine Abweichung gefunden.

Damit ist die im Go307-Bericht genannte Luecke fuer IPv6-Client-/Serverendpunkte
auf der DNS-Reader-/Observer-Grenze abgedeckt. Die vorhandenen IPv6-Paket- und
Fragmenttests bleiben davon getrennte Nachweise.

## Nicht abgedeckt

Kein neuer Differentialtest fuer DNS-over-TCP als vollstaendige tcpdump-Text-
gegen-Wire-Transaktion, keine TXT-/MX-Mappings (der Shell-Leser verarbeitet sie
nicht als Adress-RRs), keine abgeschnittenen DNS-Nachrichten und keine vollstaendige
1:1-Paritaet.

## Verifikation

- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- DNS-Testfamilie (`go test ./internal/traffic -run 'DNS' -count=1`): **PASS**.
- OpenWrt-Dependency- und Paketverifier: **PASS**.
- Shell-Syntax aller Projekt-Skripte und OpenWrt-Start-/SDK-Skripte: **PASS**.
- `go test ./... -run '^$'`: lief im 300-Sekunden-Zeitfenster in ein Timeout; ein kompletter Paket-/Test-Kompilierlauf wird nicht als bestanden behauptet.
- Vollständige `go test ./...`-Suite und Live-Hardwaretests: nicht ausgeführt.

Da Go308 ausschliesslich Tests und Dokumentation ergaenzt, bleibt die OpenWrt-
`PKG_VERSION` bei `305`; `VERSION` bezeichnet den Projekt-/Paritaetsstand `Go308`.
