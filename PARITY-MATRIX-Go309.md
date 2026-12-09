# Paritaetsmatrix Go309 – DNS-over-TCP Text-gegen-Wire

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| DNS/TCP auf IPv4 | Differential-verifiziert | 40 deterministische Seeds gegen den unveraenderten BusyBox-Parser. |
| DNS/TCP auf IPv6 | Differential-verifiziert | IPv6-Client und -Server, 40 Seeds. |
| Unkomprimierte DNS-Antworten | Differential-verifiziert | DNS/TCP-Wire gegen tcpdump-aehnliche Textdarstellung. |
| RFC-1035-komprimierte Antwortnamen | Differential-verifiziert | Komprimierte Wire-Antworten gegen dieselben Text-RRs. |
| DNS-Transaktions-ID | Differential-verifiziert | ID sichtbar und ausgelassen; beide BusyBox-Textpfade verglichen. |
| Persistente TCP-Verbindung | Differential-verifiziert | Drei bis sieben sequentielle Query-/Response-Paare mit fortgeschriebenen Sequenznummern pro Seed. |
| `dns.map`-Zeilen und Reihenfolge | Differential-verifiziert | 320 Seed-/Darstellungslaeufe ohne Abweichung. |
| Aufgeteilte oder zusammengefasste TCP-Frames | Nicht durch diesen Differentialtest abgedeckt | Jeder DNS/TCP-Frame wird als ein TCP-Segment eingespeist; bestehende Reassembly-Einzeltests sind separat. |
| Out-of-Order, Retransmits und konkurrierende Transaktionen | Nicht durch diesen Differentialtest abgedeckt | Nur sequenzielle Query-/Response-Paare auf einem Flow. |
| Produktivcode | Unveraendert | Go309 ergaenzt nur Tests und Dokumentation. |
| Vollstaendige DNS-1:1-Paritaet | Nicht behauptet | Weitere DNS-Randbedingungen, TCP-Verlustverhalten und Live-Capture bleiben offen. |

## Verifikation Go309

- DNS/TCP-Differential: **PASS** (40 x 2 IP-Versionen x 2 Kompressionsmodi x 2 ID-Modi = 320 Laeufe).
- DNS/TCP-Regressionsgruppe: **PASS**.
- `go build ./...` und `go vet ./...`: **PASS**.
- Traffic-Paket-/Testdatei-Kompilierung: **PASS**.
- OpenWrt-Dependency- und Paketverifier: **PASS**.
- Shell-Syntaxpruefungen: **PASS**.
- Ein abschliessender breiter DNS-Regex-Lauf (`-run 'DNS'`) ueberschritt das 300-Sekunden-Zeitlimit und wird nicht als bestanden gewertet.
- Vollstaendige `go test ./...`-Suite, realer SDK/IPK-Build und Live-Hardwaretests: nicht ausgefuehrt.

`VERSION` ist `Go309`. Die OpenWrt-`PKG_VERSION` bleibt `305`, weil
Produktivcode und Paketverhalten unveraendert sind.
