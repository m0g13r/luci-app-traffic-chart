# Paritätsmatrix Go302 – nDPI-4.6-HTTP-Numeric-Host-Risk

Go302 korrigiert die eigenständige `HTTP_NUMERIC_IP_HOST`-Prüfung anhand ihrer
Aufrufbedingungen im nDPI-4.6-HTTP-Parser. Es ist keine vollständige nDPI-
Parität.

| Teilbereich | Go302-Abdeckung | Grenze / offener Punkt |
|---|---|---|
| `HTTP_NUMERIC_IP_HOST` | Host-Rohwert, erstes ASCII-Ziffernbyte, `Host`-Länge `< 21`, nichtleeres Request-Target und noch nicht gespeicherte Flow-URL; Port wird erst nach Längenprüfung am ersten Doppelpunkt abgeschnitten; kanonische `inet_ntoa(inet_addr())`-Textgleichheit | Die Libc-Textgleichheit ist als kanonisches IPv4-Parsing modelliert; kein vollständiger nDPI-HTTP-Flowparser |
| Host-Whitespace | Zusätzliche führende und abschließende Spaces werden nicht vor der Numeric-IP-Prüfung entfernt | Die separaten Hostvaliditäts- und Destination-Mismatch-Risiken können trotzdem gesetzt werden |
| Aufrufhäufigkeit | Risk nur beim erstmaligen Speichern der Flow-URL, solange `priorURL` leer ist | Flow-Lifecycle bleibt auf die unterstützten reassemblierten HTTP/1.x-Nachrichten begrenzt |
| Host-vs-Destination | Go301-`sscanf`-Gate plus musl `inet_addr()`-Semantik bleibt unverändert | Eigenständige Prüfung, nicht mit `HTTP_NUMERIC_IP_HOST` gleichzusetzen |
| HTTP-Versionen | Validierte/reassemblierte HTTP/1.x-Nachrichten | Kein HTTP/2-Frameparser und kein HTTP/3/QUIC-HTTP-Parser |

## Verifikation Go302

- Numeric-IP-Host-Aufrufbedingungen und Flow-Integration: **PASS**.
- Fokussierte HTTP-Regression (`TestNDPI46HTTP|TestNativeDPIHTTP`): **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`: **PASS**.
- `go test ./... -run '^$'` (Kompilation aller Pakete und Tests): **PASS**.
- `go test ./...`: nach 300 Sekunden nicht vollständig abgeschlossen.
- ZIP-Integrität und eingebettete Versionsdatei: separat beim Archiv-Build
  geprüft.

## nDPI-Referenz

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
