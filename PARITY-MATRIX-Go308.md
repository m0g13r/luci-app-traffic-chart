# Paritaetsmatrix Go308 – DNS-IPv6-Endpunkte

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| IPv6-Client-/Serverendpunkte im DNS-Reader | Differential-verifiziert | 60 Seedfolgen, jeweils mit IPv6-Client und IPv6-Server, gegen BusyBox-AWK. |
| IPv6-DNS-Wire mit unkomprimierten Namen | Differential-verifiziert | `IP6`-tcpdump-Text gegen `dnsObserver`; `dns.map`-Zeilen und Reihenfolge identisch. |
| IPv6-DNS-Wire mit RFC-1035-Kompressionszeigern | Differential-verifiziert | Dieselben Seedfolgen mit komprimierten Antwortnamen; keine Abweichung. |
| A-/AAAA- und CNAME-Antwortfolgen | Im Seedumfang | Die wiederverwendeten Seedfolgen enthalten A, AAAA, CNAME-Ketten und nicht passende Antwort-IDs. |
| Produktivcode | Unveraendert | Go308 ergaenzt ausschliesslich Differentialtests und Dokumentation. |
| DNS-over-TCP Ende-zu-Ende-Differential | Offen | Reassembly-/Lifecycle-Einzeltests existieren; kein gleichartiger Text-gegen-Wire-Seedlauf. |
| TXT-/MX-Adresszuordnung | Nicht Teil des Shell-Vertrags | `trafficchart-dns` verarbeitet A, AAAA, CNAME, HTTPS und SVCB fuer Adresszuordnungen. |
| Vollstaendige DNS-1:1-Paritaet | Nicht behauptet | Weitere Randbedingungen und Live-Capture-Verhalten bleiben separat zu pruefen. |

## Verifikation Go308

- IPv6-Seed-Differential (60 Seeds × unkomprimiert/komprimiert): **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- DNS-Testfamilie (`go test ./internal/traffic -run 'DNS' -count=1`): **PASS**.
- OpenWrt-Dependency- und Paketverifier: **PASS**.
- Shell-Syntaxpruefungen: **PASS**.
- `go test ./... -run '^$'`: Timeout nach 300 Sekunden; nicht als bestanden gewertet.
- Vollstaendige `go test ./...`-Suite und Live-Hardwaretests: nicht ausgefuehrt.

`VERSION` ist `Go308`. Die OpenWrt-`PKG_VERSION` bleibt `305`, weil der
Produktivcode unveraendert ist und Go308 nur Tests/Dokumentation ergaenzt.
