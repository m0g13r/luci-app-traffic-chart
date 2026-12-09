# Go298 – HTTP Binary-Content-Signaturen

Go298 portiert `ndpi_analyze_content_signature()` und den dazugehörigen
HTTP-Extra-Packet-Aufrufpfad aus nDPI 4.6 `src/lib/protocols/http.c`.

## Verhalten

Bei einer validierten HTTP-Response mit bekanntem Flow-Host wird der Body-Präfix
nach dem Headerterminator auf die ersten acht Bytes begrenzt und mit den
nDPI-Signaturen verglichen:

- `MZ` (mindestens zwei Bytes): DOS-/Windows-Executable.
- `7f 45 4c 46`: Linux ELF.
- `cf fa ed fe`: Mach-O; nDPI bezeichnet diesen Treffer selbst als „Linux Exe“.
- `#!/`: Unix-Script.
- `64 65 78 0a 30 33 35 00`: Android-Dex-Executable.

Jeder Treffer setzt dasselbe `BINARY_APPLICATION_TRANSFER`-Risiko wie die
MIME-/Attachment-Prüfung. Der Flow-Host mit Suffix `.windowsupdate.com`
unterdrückt den Treffer über dieselbe nDPI-Ausnahme. Ein Request-Body allein
setzt dieses Response-Risiko nicht.

Die Portierung wertet den im reassemblierten HTTP-Response-Buffer unmittelbar
verfügbaren Body-Präfix aus. Sie bildet noch nicht nDPIs vollständige
Extra-Packet-/Body-Speicherlebensdauer nach, falls die Signaturbytes erst in
einem separaten späteren TCP-Segment eintreffen oder ein früherer Paket-Body
im Flow gespeichert bleibt. Diese Grenze ist bewusst dokumentiert und wird
nicht als vollständige Body-Stream-Parität ausgegeben.

## Regressionen

- MZ, ELF, Mach-O, Unix-Shebang und Android-Dex-Positivfälle.
- Kürzeste erlaubte Signaturlängen sowie fast passende Negativfälle.
- Begrenzung auf die ersten acht Bytes.
- `.windowsupdate.com`-Ausnahme und Apex-Domain-Negativfall.
- Response mit bekanntem Flow-Host, Response ohne gespeicherten Host und
  Request-Body-Negativfall.
- Flow-Integration in beiden Tuple-Richtungen einschließlich Netify-Risk-ID 2
  und Score 150 / 75 / 75.

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c`:
  `ndpi_analyze_content_signature()`,
  `ndpi_search_http_tcp_again()` und
  `ndpi_set_binary_application_transfer()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- nDPI 4.6 `src/include/ndpi_typedefs.h`: acht Byte `initial_binary_bytes`:
  https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_typedefs.h

## Verifikation

- HTTP-Regressionen (`TestNDPI46HTTP|TestNativeDPIHTTP`): **PASS**.
- Dieselben fokussierten Tests mit Race Detector: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: in diesem Inkrement nicht abgeschlossen und
  daher nicht als bestanden ausgewiesen.

## Noch offen

LibInjection 3.9.2-XSS-/SQLi und optionale PCRE-RCE-URL-Klassifikation
(einschließlich Vorrang vor `HTTP_SUSPICIOUS_URL`), vollständige
HTTP-Extra-Packet-/Body-Stream-Semantik und HTTP/2-/HTTP/3-Parsing.
Go298 beansprucht keine vollständige nDPI-1:1-Parität.
