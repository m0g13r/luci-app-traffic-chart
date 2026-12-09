# Go297 – nDPI-4.6-Binary-Application-Transfer-Risiko für HTTP-Responses

Go297 portiert den ausführbaren-MIME- und `Content-Disposition`-Teil von
`ndpi_http_check_content()` aus nDPI 4.6 `src/lib/protocols/http.c`.

## Verhalten

- Nur das erste geparste HTTP-Response-`Content-Type`-Feld des Flows wird
  ausgewertet. Request-`Content-Type`-Felder und spätere Response-Felder
  aktualisieren diese Flow-Metadaten nicht.
- Die nDPI-4.6-MIME-Prüfung verwendet den festen Offset `sizeof("application")`,
  den `app_len_avail > 3`-Guard und die case-sensitive Dispatch-Auswahl über
  das erste Suffix-Byte. Die anschließenden MIME-Vergleiche sind begrenzte,
  case-insensitive `strncasecmp()`-Äquivalente.
- Erkannt werden `exe`, `java-vm`, `vnd.ms-cab-compressed`,
  `vnd.microsoft.portable-executable`, `x-msdownload` und `x-dosexec` nach
  genau dieser C-Prüfung. Das Verhalten ist bewusst nicht zu einer allgemeinen
  MIME-Erkennung erweitert.
- Die getrennten `download_file_mimes_*`-Einträge (zum Beispiel `octet-stream`
  und `x-tar`) setzen in nDPI nur die Download-Kategorie. Sie kehren nicht
  vorzeitig zurück, sondern laufen weiter in `ndpi_validate_http_content()`;
  deshalb bleiben dort etwaige Missing-User-Agent- und Content-Prefix-Prüfungen
  aktiv. Diese MIME-Typen setzen nicht selbst `BINARY_APPLICATION_TRANSFER`.
- Wenn kein ausführbarer MIME-Typ erkannt wurde, wird der nDPI-4.6-Byteoffset
  der `Content-Disposition`-Prüfung nachgebildet. Der Vergleich der letzten
  drei Bytes gegen `exe`, `msi` und `cab` bleibt case-sensitive.
- `ndpi_set_binary_application_transfer()` unterdrückt das Risiko bei
  Hostnamen mit Suffix `.windowsupdate.com`. Der Host wird aus dem Flow-Hostfeld
  und nicht aus der Authority einer absoluten Request-URL genommen.
- Das Risiko wird als `BINARY_APPLICATION_TRANSFER` (nDPI Bit 4, Netify-ID 2)
  ausgegeben. Die vorhandene Mapping-Tabelle setzt Severity `Severe` und den
  Score 150 / 75 Client / 75 Server.

## Regressionen

- Alle sechs ausführbaren MIME-Typen und die exakten Dispatch-/Längenregeln.
- Download-MIME-Werte, die nur die Kategorie setzen, aber in die Content-
  Validierung weiterlaufen.
- `Content-Type` mit Parametern, Case-Randfälle und NUL-terminierte
  `strncasecmp()`-Vergleiche.
- `Content-Disposition`-Dateiendungen `exe`/`msi`/`cab`, quoted/unquoted und
  case-sensitive Negativfälle.
- Windows-Update-Ausnahme einschließlich abweichender Authority in einer
  absoluten Request-URL.
- Request-Content-Type wird nicht als Response-Content-Type gewertet.
- Flow-Test: erstes Response-Content-Type wird beibehalten; ein späterer
  ausführbarer Content-Type ändert die erste Content-Type-Klassifikation nicht.
- Bidirektionale DPI-Map, Netify-Risk-ID und Severity-/Scoreausgabe.

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c`: `ndpi_http_check_content()` und
  `ndpi_set_binary_application_transfer()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- nDPI 4.6 `src/lib/ndpi_main.c`: HTTP-Header-Parsing und Flow-Hostnormalisierung:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_main.c

## Verifikation

- Fokussierte HTTP-Binary-Transfer-Regressionen: **PASS**.
- Dieselben Tests mit Race Detector: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: in diesem Inkrement nicht abgeschlossen und
  daher nicht als bestanden ausgewiesen.

## Noch offen

LibInjection-XSS-/SQLi und optionale PCRE-RCE-URL-Klassifikation einschließlich
Priorität vor `HTTP_SUSPICIOUS_URL`; außerdem weitere HTTP-/HTTP2-Details.
Go297 beansprucht keine vollständige nDPI-1:1-Parität.
