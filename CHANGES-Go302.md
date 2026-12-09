# Go302 – exakte Aufrufbedingungen für `HTTP_NUMERIC_IP_HOST`

Go302 verfeinert die separate nDPI-4.6-Risikoprüfung `HTTP_NUMERIC_IP_HOST`.
Go301 hatte die Textgleichheit zu `inet_ntoa(inet_addr(host))` bereits durch
kanonisches IPv4-Parsing approximiert, verwendete dafür aber den getrimmten
Headerwert und führte die Prüfung ohne die vollständigen Bedingungen des
nDPI-Aufruforts aus.

## Referenzverhalten

In `check_content_type_and_change_protocol()` wird `ndpi_check_numeric_ip()`
nur ausgeführt, wenn alle folgenden Bedingungen erfüllt sind:

1. `flow->http.url == NULL`: Auf dem Flow wurde noch keine HTTP-URL gespeichert.
2. `packet->http_url_name.len > 0`: Das Request-Target ist nicht leer.
3. `packet->host_line.len > 0`: Der Parser hat einen Host-Wert erfasst.
4. `isdigit(packet->host_line.ptr[0])`: Das erste Byte des erfassten, nicht
   zusätzlich getrimmten Host-Werts ist eine ASCII-Ziffer.
5. `packet->host_line.len < 21`: Die Länge des vollständigen rohen Host-Werts
   liegt strikt unter 21 Bytes; die Portzeichen zählen vor dem Abschneiden mit.

`ndpi_check_numeric_ip()` kopiert genau diesen Host-Wert in `buf[22]`, schneidet
am ersten Doppelpunkt ab und setzt `HTTP_NUMERIC_IP_HOST` nur, wenn
`strcmp(inet_ntoa(inet_addr(buf)), buf) == 0`. Das verlangt die kanonische
Punkt-Dezimal-IPv4-Schreibweise. Ein gültiger numerischer Host mit führendem
Leerzeichen, nachgestelltem Leerzeichen, nicht-kanonischen Oktaltexten oder
einem rohen Wert ab 21 Bytes setzt dieses separate Risiko daher nicht.

Davon unabhängig bleibt der in Go301 portierte `HTTP_SUSPICIOUS_HEADER`-
Abgleich Host gegen Paket-Zieladresse: Er verwendet seine eigene vierteilige
`sscanf`-Bedingung und musl-`inet_addr()`-Semantik. Beispielsweise kann eine
nicht-kanonische bzw. ungültige numerische Hostform weiterhin einen
Destination-Mismatch auslösen, auch wenn sie kein `HTTP_NUMERIC_IP_HOST`
setzt.

## Go-Änderung

- Neue Funktion `ndpi46HTTPNumericIPHostRisk()` bildet die Bedingungen des
  Aufruforts einschließlich des Flowspeichers `priorURL` nach.
- Die Prüfung verwendet `hostLine` (den vom Parser erfassten Rohwert) statt
  `strings.Trim()`-Headerinhalt.
- Sie prüft Request-Target, erstmalige URL-Zusammensetzung, erstes Hostbyte und
  die strikte Längengrenze `< 21` vor der Portabschneidung.
- Nach dem Abschneiden am ersten Doppelpunkt muss ein IPv4-Parse den gleichen
  kanonischen Text wiedergeben. Dadurch bleiben Nicht-IPv4- und
  Nichtcanonical-Formen ausgeschlossen.
- Der unabhängige Host-/Paket-Zieladress-Risikopfad aus Go301 bleibt unverändert.

## Regressionen

Abgedeckt sind kanonische IPv4-Hosts ohne Port und mit Port, Host-Werte mit
führendem oder nachgestelltem Leerzeichen, rohe Hostlängen 20/21/22 Bytes,
leeres Request-Target, fehlender Host sowie ein Flow, dessen URL bereits
belegt ist. Zusätzliche Pakettests prüfen, dass ein passendes Paket-Ziel die
separaten Hostvalidierungsrisiken nicht mit dem Numeric-IP-Risk verwechselt.

## Verifikation

- `TestNDPI46HTTPNumericIPHostRiskCallSiteGuards`: **PASS**.
- Flow-Integration `TestNativeDPIHTTPNumericIPHostRiskRunsOnlyBeforeFirstStoredURL`:
  **PASS**.
- Gesamte fokussierte HTTP-Regression (`TestNDPI46HTTP|TestNativeDPIHTTP`):
  **PASS**.
- `go build ./...`, `go vet ./...` und `go mod verify`: **PASS**.
- `go test ./... -run '^$'` (alle Pakete/Testdateien kompilieren): **PASS**.
- `go test ./...`: nicht vollständig abgeschlossen; nach 300 Sekunden Timeout.
  Der separat fokussierte HTTP-Testlauf ist davon unabhängig erfolgreich.
- Race-Lauf: für Go302 nicht ausgeführt.

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c`, `ndpi_check_numeric_ip()` und
  `check_content_type_and_change_protocol()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c

Go302 ist weiterhin ein inkrementeller Teilport. HTTP/2/3, LibInjection-XSS/
SQLi, optionale PCRE-RCE-Regeln und die vollständige nDPI-Parser-/Flow- und
Extra-Packet-Lebensdauer sind nicht dadurch abgedeckt.
