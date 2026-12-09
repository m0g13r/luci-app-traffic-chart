# Go311 – DNS/TCP: wiederholtes SYN ohne Streamverlust

Go311 korrigiert einen Produktivfehler im DNS-over-TCP-Reassembler. Bisher
wurde bei jedem SYN-Bit der Streamzustand fuer das Richtungs-Tuple neu angelegt.
Ein retransmittiertes SYN mit derselben Initial Sequence Number (ISN) konnte
dadurch bereits empfangene DNS-Frame-Bytes und gepufferte Out-of-Order-Segmente
verwerfen.

Der Reassembler merkt sich nun, ob ein Stream mit einem SYN begonnen hat und
speichert dessen ISN. Ein weiteres SYN mit derselben ISN gilt als SYN-
Retransmission und behaelt Receive-Cursor, bereits zusammengebaute Bytes und
Reorder-Puffer bei. Ein SYN mit anderer ISN startet weiterhin eine neue
Verbindungsinkarnation. Der syn-Sequence-Offset fuer Nutzdaten bleibt wie
bisher bei +1.

## Regressionstest

`TestNativeDNSOverTCPRetransmittedSYNPreservesPartialStream` prueft:

- initiales SYN mit ISN 1000;
- erstes Frame-Drittel wird zusammenhaengend empfangen;
- letztes Frame-Drittel trifft out of order ein und wird gepuffert;
- retransmittiertes SYN mit derselben ISN;
- Erhalt von Receive-Cursor, bereits empfangenen Bytes und Reorder-Puffer;
- mittleres Frame-Drittel schliesst die Luecke und vervollstaendigt genau eine
  DNS-Nachricht;
- erneute Uebertragung des ersten Drittels erzeugt keine zweite Nachricht.

Der bestehende Lifecycle-Test prueft weiterhin, dass ein SYN mit anderer ISN
einen alten Stream ersetzt und dass FIN/RST den Richtungszustand freigeben.

## Verifikation und Grenzen

- Neue SYN-Retransmission-Regression sowie DNS/TCP-Reassembly-/Lifecycle-
  Regressionen: **PASS** (`go test ./internal/traffic -run 'Test.*DNS.*TCP|Test.*DNSTCP' -count=1`).
- `go build ./...`, `go vet ./...` und `go test ./... -run '^$'`: **PASS**.
- OpenWrt-Paket- und Dependency-Verifier: **PASS**.
- `test-openwrt-package-build.sh`: der Legacy-x86_64-Teil wurde durchlaufen;
  der anschliessende versionierte ARM/GOARM=5-Mockbuild ueberschritt das
  300-Sekunden-Zeitlimit; dieser Teil wird **nicht als PASS gewertet**.
- OpenWrt-SDK-Orchestrierungs-Mock: **PASS** (24.10.6, SNAPSHOT und neueres
  Release-SNAPSHOT; erzeugte IPKs sind Test-Fixtures, kein echter SDK-Build).
- Shell-Syntaxpruefungen aller Projekt-Shellskripte: **PASS**.
- Vollstaendige `go test ./...`, Architektur-Cross-Build-Matrix, echter
  SDK/IPK-Build und Live-Hardwaretests: nicht ausgefuehrt.

Da sich der installierte DNS/TCP-Reassembler geaendert hat, wird die OpenWrt-
Paketversion von 305 auf `PKG_VERSION:=306` angehoben. Der Quellstand traegt
`VERSION=Go311`.
