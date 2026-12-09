# Go310 – DNS/TCP-Differential mit Stream-Segmentierung und Retransmits

Go310 aendert keinen Produktivcode. Neu ist
`go/internal/traffic/dns_tcp_reassembly_seed_e2e_parity_test.go` mit dem Test
`TestDNSOverTCPReassemblySeedMapMatchesShippedBusyBoxReader`.

## Abdeckung

Der Test fuehrt sechs DNS-Transaktionen auf einer persistenten TCP-Verbindung
ueber IPv4 und nochmals ueber IPv6 aus. Der native Pfad erhaelt dieselben
DNS/TCP-Wire-Nachrichten in TCP-Segmenten:

- Jeweils die ersten zwei DNS-Frames sind in einem TCP-Segment zusammengefasst.
- Ein weiterer DNS-Frame ist in drei Teile segmentiert.
- Das letzte Segment trifft vor dem fehlenden Mittelteil ein (Out-of-Order).
- Das erste Teilsegment wird identisch retransmittiert.
- Die restlichen drei DNS-Frames werden wiederum pro Richtung in einem
  TCP-Segment zusammengefasst.
- A- und AAAA-Abfragen sowie komprimierte und unkomprimierte Antworten werden
  abwechselnd verwendet.

Auf der Referenzseite wird der unveraenderte `trafficchart-dns`-Parser unter
BusyBox mit tcpdump-aehnlichen, bereits dekodierten DNS-Transaktionszeilen
versorgt. Die Text-Zeitstempel sind auf die Sekunde der Segmentverarbeitung
normalisiert: Bei koaleszierten Frames erhalten die von einem Segment
freigegebenen DNS-Nachrichten denselben Empfangszeitpunkt. Verglichen werden
`dns.map`-Zeilenmenge und Schreibreihenfolge.

Ergebnis: IPv4 und IPv6 bestehen ohne Abweichung.

## Verifikation und Grenzen

- Neuer IPv4-/IPv6-Stream-Differentialtest: **PASS**.
- Der Test belegt die Reassembly von koaleszierten Frames, einem dreiteilig
  segmentierten Frame, Out-of-Order-Eingang und identischer Retransmission.
- Der Referenzvergleich ist auf der Textseite transaktionsorientiert. Er
  behauptet nicht, dass tcpdump selbst TCP-Streams reassembliert oder dass
  `trafficchart-dns` beliebige rohe TCP-Teilstuecke aus Text rekonstruieren
  koennte.
- Widerspruechliche Overlaps, Sequenznummern-Wraparound, SYN/FIN/RST-Lifecycle
  und Reassembly-Limits bleiben durch separate Unit-Tests abgedeckt; dieser
  neue Differential faehrt diese Faelle nicht erneut.
- TXT-/MX-Zuordnungen, Paketverlust, konkurrierende TCP-Verbindungen und echte
  Live-Captures sind nicht Teil dieses Tests.

Go310 ist ein Test-/Dokumentationsschritt. `VERSION` wird auf `Go310` gesetzt;
die OpenWrt-Paketversion bleibt `PKG_VERSION:=305`, da sich der installierte
Runtime-/IPK-Inhalt nicht geaendert hat. Die neue `_test.go`-Datei wird nicht
mitinstalliert.

Ausgefuehrte Verifikationen in Go310:

- Neuer IPv4-/IPv6-Stream-Differentialtest: **PASS**.
- DNS/TCP-Regressionsgruppe (`TestDNSOverTCP`, `TestNativeDNSOverTCP`,
  `TestParseDNSTCPFrame`, `TestDNSTCP`): **PASS**.
- `go build ./...` und `go vet ./...`: **PASS**.
- Kompilierung aller Pakete/Testdateien (`go test ./... -run '^$'`): **PASS**.
- OpenWrt-Paket- und Dependency-Verifier: **PASS**.
- Generischer OpenWrt-Paket-Build-Mock (Legacy- und versionierter Host-Go-Pfad):
  **PASS**; es wurde kein echtes IPK gebaut.
- OpenWrt-SDK-Orchestrierungs-Mock: **PASS**; Mock-IPKs sind Fixtures und
  kein echter SDK-/Firmware-Build.
- Shell-Syntax aller Projekt-Shellskripte: **PASS**.
- Der erneute 11-Architektur-Cross-Build-Matrixlauf wurde nach Beginn des
  ersten `aarch64`-Builds durch das 300-Sekunden-Zeitlimit beendet. Er wird
  in Go310 deshalb **nicht** als bestanden gewertet; die letzte vollstaendige
  Matrix-PASS-Meldung stammt aus Go305.
- Vollstaendige `go test ./...`-Suite, echter OpenWrt-SDK/IPK-Build und
  Live-Hardwaretests: nicht ausgefuehrt.
