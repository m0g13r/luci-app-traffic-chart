# Go303 – HTTP-CONNECT-URL-Aufbau nach nDPI 4.6

Go303 korrigiert die URL, die der HTTP-Risikopfad für CONNECT-Flows speichert.
Der bisherige Go-Code verwendete auch bei CONNECT `Host + Request-Target`.
nDPI 4.6 behandelt CONNECT dagegen über den separaten Protokollpfad
`NDPI_PROTOCOL_HTTP_CONNECT` und kopiert für `flow->http.url` ausschließlich
das Request-Target.

## Referenzverhalten

`src/lib/protocols/http.c` erkennt den CONNECT-Einstieg über das
case-insensitive Präfix `CONNECT ` (mit der entsprechenden Startposition des
Targets), setzt `NDPI_PROTOCOL_HTTP_CONNECT` und ruft anschließend
`check_content_type_and_change_protocol()` auf. Bei der URL-Zusammensetzung
verzweigt diese Funktion anhand des bereits gesetzten Protokollstacks:

- **HTTP_CONNECT:** `packet->http_url_name` wird direkt als Flow-URL kopiert.
  Der erfasste Host-Header wird nicht davorgehängt.
- **Übrige HTTP-Flows:** Ein nicht absolutes `http://`-Target wird wie bisher
  mit dem erfassten Host-Wert zusammengesetzt; absolute HTTP-Targets bleiben
  eigenständig.

Die äußere Aufrufbedingung verlangt weiterhin ein nichtleeres Request-Target
und einen erfassten Host-Wert, selbst im CONNECT-Zweig. Anschließend wird die
URL mit `ndpi_validate_url()` geprüft. Deren literaler `..`-Fallback betrachtet
daher bei CONNECT nur das Request-Target und nicht den Host-Header.

## Go-Änderung

- `ndpi46HTTPStoredURL()` erhält nun auch die HTTP-Methode.
- Für `CONNECT` wird die Zielzeichenfolge ohne Host-Präfix zurückgegeben.
  Der Methodenvergleich ist ASCII-case-insensitive und folgt damit dem
  case-insensitive CONNECT-Erkennungspfad in nDPI.
- Der Risk-Pfad und die gespeicherten Flow-Metadaten verwenden denselben
  URL-Aufbau. Damit greifen auch spätere Response-Prüfungen auf dieselbe
  CONNECT-URL zu.
- Die bestehenden C-String-NUL-Grenzen, die Anforderung eines vorhandenen
  Host-Headers sowie die bisherige Zusammensetzung normaler HTTP- und
  Absolute-form-URLs bleiben erhalten.

## Regressionen

- `Host: example..test` bei sicherem CONNECT-Target setzt nicht allein deshalb
  `HTTP_SUSPICIOUS_URL`.
- `..` im CONNECT-Target löst weiterhin `HTTP_SUSPICIOUS_URL` aus.
- Der URL-Aufbau wird für `CONNECT` und `connect` geprüft.
- Flow-Integration prüft die gespeicherte URL `tunnel.example:443` und das
  Ausbleiben des Host-bedingten URL-Risikos.
- Normale HTTP-URL- und NUL-Grenztests bleiben bestehen.

## Verifikation

- `go test ./internal/traffic -run 'TestNDPI46HTTP|TestNativeDPIHTTP' -count=1`:
  **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- `go test ./... -run '^$'`: **PASS** (Kompilierung aller Pakete und Tests,
  keine Ausführung der Tests).
- Vollständige `go test ./...`-Suite: für Go303 nicht ausgeführt.
- Race-Test: für Go303 nicht ausgeführt.

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c` (CONNECT-Erkennung und URL-Aufbau):
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- nDPI 4.6 `src/lib/ndpi_utils.c` (`ndpi_validate_url()`):
  https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_utils.c

Go303 korrigiert nur den CONNECT-spezifischen URL-Aufbau im bestehenden
HTTP/1.x-Risikopfad. Die HTTP_CONNECT-Protokollklassifikation als eigene
Netify-App-ID, HTTP/2/3, LibInjection-XSS/SQLi, optionale PCRE-RCE-Regeln und
die vollständige nDPI-Flow-/Extra-Packet-Lebensdauer sind dadurch nicht
vollständig portiert.
