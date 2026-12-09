# Paritaetsmatrix Go311 – DNS/TCP-SYN-Retransmission

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| Erster DNS/TCP-SYN | Verifiziert | Stream startet mit `next = ISN + 1`. |
| SYN-Retransmission mit identischer ISN | Verifiziert | Receive-Cursor, Streamdaten und Reorder-Puffer bleiben bestehen. |
| SYN mit anderer ISN auf gleichem Richtungs-Tuple | Verifiziert | Startet eine neue Streaminkarnation und ersetzt den alten Zustand. |
| DNS-Frame ueber SYN-Retransmission hinweg | Verifiziert | Erstes und letztes Frame-Drittel (letzteres Out-of-Order) vor SYN-Retry; das mittlere Drittel schliesst danach die Luecke. Genau eine DNS-Nachricht. |
| Doppelte Nutzdaten nach Frame-Abschluss | Verifiziert | Bereits konsumierte Bytes erzeugen keine zweite Nachricht. |
| FIN/RST-Lifecycle | Separat unit-getestet | FIN verarbeitet Payload und loescht Stream; RST loescht sofort. |
| IPv4-/IPv6-Stream-Differential aus Go310 | Unveraendert vorhanden | Textreferenz bekommt dekodierte DNS-Transaktionszeilen, keine rohen TCP-Segmente. |
| Verlust, konkurrierende Flows, Live-Capture | Offen | Durch diesen Regressionstest nicht belegt. |

## Verifikation Go311

- `TestNativeDNSOverTCPRetransmittedSYNPreservesPartialStream`: **PASS**.
- SYN-Restart/FIN/RST- und DNS/TCP-Segmentierungsregressionen: **PASS**.
- `go build ./...`, `go vet ./...`, `go test ./... -run '^$'`: **PASS**.
- OpenWrt-Paketverifier und Dependency-Verifier: **PASS**.
- OpenWrt-Paket-Build-Mock: beim zweiten ARM-Mockbuild Zeitlimit; nicht PASS.
- Vollstaendige Test-Suite, 11-Architektur-Matrix, echter SDK/IPK-Build und
  Hardwaretests: nicht ausgefuehrt.

Go311 aendert den installierten DNS/TCP-Reassembler. Die OpenWrt-Paketversion
ist daher `306` (Release `1`).
