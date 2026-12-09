# Paritätsmatrix Go300 – HTTP Numeric Host / Destination

Go300 portiert den nDPI-4.6-Abgleich eines numerischen `Host:`-Werts mit der
IPv4-Zieladresse des aktuellen Pakets. Bei einer Abweichung wird
`HTTP_SUSPICIOUS_HEADER` gesetzt (nDPI Bit 14 / Netify-ID 12); kombiniert
mit `HTTP_NUMERIC_IP_HOST` ergibt das 110/95/15 Risiko-Punkte. Vorher trennt `ndpi_http_parse_subprotocol()`
den Hostnamen am ersten Doppelpunkt; Go übernimmt dies auch für den später im
Flow verwendeten Hostnamen und damit für die `.windowsupdate.com`-Ausnahme.

Der Go-Abgleich verwendet `netip.ParseAddr()` und bildet kanonische IPv4-
Literale ab. Libcs historische `inet_addr()`-Sondernotationen (Oktal, Hex,
verkürzte Schreibweisen usw.) sind nicht vollständig nachgebildet. Der Vergleich
ist IPv4-only wie `packet->iph` im nDPI-Quelltext.

Die Paketinitialisierung in nDPI 4.6 setzt `packet->http_check_content` bei
jedem Paket auf null. Die Body-Prüfung wird deshalb nicht als Flow-Pending-
Flag portiert. Go überprüft wie bisher die ersten vier Bodybytes, wenn sie im
selben reassemblierten Response-Paket verfügbar sind.

## Tests und Verifikation

- IPv4 Host/Destination gleich bzw. verschieden, Port, Domain und IPv6:
  **PASS**.
- Bidirektionale Flow-Map und Netify-Risikoliste:
  **PASS**.
- Windows-Update-Ausnahme mit Host-Port:
  **PASS**.
- Keine verzögerte `HTTP_SUSPICIOUS_CONTENT`-Prüfung über ein separates
  body-only Paket:
  **PASS**.
- Vollständige fokussierte HTTP-Regressionsfamilie und Race-Lauf:
  **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`:
  **PASS**.
- Vollständige Paket-Test-Suite:
  nicht ausgeführt.

Referenzen:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_main.c
