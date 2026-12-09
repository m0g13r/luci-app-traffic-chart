# Go290 – nDPI 4.6 HTTP Missing-User-Agent-Risiko

Go290 ergänzt die HTTP-Response-Risikoprüfung um die nDPI-4.6-Regel für
fehlende bzw. leere `User-Agent`-Metadaten. Die Referenz setzt
`HTTP_SUSPICIOUS_USER_AGENT` innerhalb von `ndpi_validate_http_content()`,
nicht pauschal für jede HTTP-Nachricht. Der Aufruf erfolgt aus
`ndpi_http_check_content()` nur bei Content-Type-Werten länger als
`sizeof("application")`, wenn der MPEG-Sonderfall bzw. die bekannten
Download-/Binary-MIME-Ausnahmen nicht greifen.

Die Go-Portierung bildet deshalb den Aufruf-Gate einschließlich der
case-sensitiven MIME-Tabellen-Auswahl und der `strncasecmp()`-Längenwirkung
nach. Das Risiko wird nicht allein anhand einer Response betrachtet:
nDPI hält den User-Agent im Flow. Go speichert den aus einer validierten
HTTP-Nachricht gelesenen Wert im `nativeDPIDetectionFlowState` und verwendet
ihn bei späteren Responses. Ein Request mit vorhandenem User-Agent darf
somit nicht fälschlich ein Missing-User-Agent-Risiko auslösen; fehlt er im
gesamten Flow, wird das Risiko bei einer Response ausgelöst, deren
Content-Type den Referenz-Aufrufpfad erreicht.

## Referenzen

- nDPI 4.6 `src/lib/protocols/http.c`: `ndpi_http_check_content()` und
  `ndpi_validate_http_content()`
  (https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c)

## Verifikation

- Call-Gate: fehlender Content-Type, kurze `text/plain`-Angabe,
  `application/json`, MPEG-Ausnahme, Binary-MIME-Ausnahme,
  case-sensitive MIME-Auswahl und vorhandener User-Agent: **PASS**.
- Flow-State: User-Agent aus Request wird bei späterer Response berücksichtigt;
  fehlender User-Agent setzt das Risiko erst auf dem Response-Pfad: **PASS**.
- HTTP-Risk-/Flow-Regressionsgruppe: **PASS**.
- Race-Test für die neuen Tests wurde gestartet, aber wegen des
  Laufzeitlimits nicht abgeschlossen; daher nicht als bestanden gewertet.
- Vollständige `go test ./...`, echter OpenWrt-SDK-/IPK-Build und
  Router-/NSS-/PPE-Hardwareabnahme bleiben offene Abnahme-Gates.
