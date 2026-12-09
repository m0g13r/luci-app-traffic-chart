# Paritaetsmatrix Go310 – DNS/TCP-Stream-Reassembly

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| DNS/TCP ueber IPv4 | Differential-verifiziert | Sechs Transaktionen auf einer persistenten Verbindung; `dns.map` stimmt mit BusyBox-Referenz ueberein. |
| DNS/TCP ueber IPv6 | Differential-verifiziert | Derselbe Test mit IPv6-Client und -Server. |
| Koaleszierte DNS/TCP-Frames | Differential-verifiziert | Zwei Frames und danach drei Frames liegen jeweils in einem TCP-Segment. |
| Aufgeteilter DNS/TCP-Frame | Differential-verifiziert | Ein Frame wird ueber drei TCP-Segmente geliefert. |
| Out-of-Order-Segment | Differential-verifiziert | Tail trifft vor dem fehlenden Mittelteil ein; Reassembly wird nach Lueckenschluss fortgesetzt. |
| Identische Retransmission | Differential-verifiziert | Erstes Teilsegment wird bytegleich erneut gesendet und darf keine doppelte DNS-Nachricht erzeugen. |
| A-/AAAA-Queries | Differential-verifiziert | Abwechselnde A- und AAAA-Anfragen und passende Antworten. |
| Komprimierte DNS-Antworten | Differential-verifiziert | Antwort-Kompression alterniert mit unkomprimierter Antwort. |
| DNS/TCP-Text/Wire-Map | Differential-verifiziert | Zeilenmenge und Reihenfolge der `dns.map`-Ausgabe stimmen. |
| TCP-Text-Reassembly im BusyBox-Parser | Nicht behauptet | Referenzseite erhaelt bereits dekodierte tcpdump-aehnliche Transaktionszeilen, nicht rohe Teilsegmente. |
| Konfligierende Overlaps, Sequenz-Wraparound, SYN/FIN/RST | Separat unit-getestet | Nicht Teil des neuen End-to-End-Differentials. |
| Verlust, konkurrierende Flows, Live-Capture | Offen | Nicht durch diesen Test belegt. |

## Verifikation Go310

- `TestDNSOverTCPReassemblySeedMapMatchesShippedBusyBoxReader`: **PASS** (IPv4 und IPv6).
- Der Test nutzt die produktive `parseNetworkPacket`- und
  `processNativeCapturePacket`-Pipeline samt `dnsTCPAssembler` und
  `dnsObserver`.
- Produktivcode und OpenWrt-Paketinhalt sind unveraendert; `PKG_VERSION` bleibt
  305.

## Weitere Go310-Pruefungen

- DNS/TCP-Regressionsgruppe: **PASS**.
- `go build ./...`, `go vet ./...` und `go test ./... -run '^$'`: **PASS**.
- OpenWrt-Paket-/Dependency-Verifier: **PASS**.
- Paket-Build-Mock fuer Legacy- und versionierten Go-Hostcompiler: **PASS**;
  kein echtes IPK erstellt.
- SDK-Orchestrierungs-Mock: **PASS**; die dort erzeugten IPKs sind Testfixtures.
- Shell-Syntaxpruefungen: **PASS**.
- Cross-Build-Matrix mit elf Architektur-Selektoren: in Go310 nicht abgeschlossen
  (300-Sekunden-Limit beim ersten aarch64-Build); Go305 war der letzte vollstaendige
  PASS-Lauf.
- Vollstaendige Test-Suite, echter SDK/IPK-Build und Hardwaretests: nicht
  ausgefuehrt.
