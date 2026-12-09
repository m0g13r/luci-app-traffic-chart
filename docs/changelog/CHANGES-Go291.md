# Go291 – nDPI-4.6 User-Agent-Crawler-Marker exakt abgeglichen

Go291 korrigiert die Crawler-/Bot-Erkennung in
`ndpi46HTTPUserAgentRiskBits()`. nDPI 4.6 verwendet in
`ndpi_check_user_agent()` die case-sensitiven Teilstrings `+http:` und
` http:`. Go290 hatte stattdessen die breiteren Marker `+http` und ` http`
verwendet. Dadurch konnten User-Agent-Werte wie `Agent (+http-version)` oder
`Agent report http-version` fälschlich `HTTP_CRAWLER_BOT` auslösen.

Die Go-Prüfung verwendet jetzt dieselben beiden vollständigen Marker. Die
separate Crawler-/Bot-Erkennung für `Crawler` und `Bot` bleibt
case-insensitiv, entsprechend `ndpi_strncasestr()` in der Referenz. Auch die
URL-/Scheme-Prüfung des User-Agent bleibt davon unabhängig; beispielsweise
kann ein User-Agent mit einem nicht erlaubten `://`-Vorgänger weiterhin
`HTTP_SUSPICIOUS_USER_AGENT` auslösen, ohne dadurch ein Crawler-Risiko zu
setzen.

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c`, Funktion `ndpi_check_user_agent()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c

## Verifikation

- Exakte Positivfälle `+http:` und ` http:`: **PASS**.
- Negativfälle ohne Doppelpunkt (`+http-version`, `http-version`): **PASS**.
- Case-Sensitivity des Markers: **PASS**; unabhängige UA-Scheme-Regel bleibt aktiv.
- Gezielte HTTP-Tests: **PASS**.
- Gezielte HTTP-Tests mit `-race`: **PASS**.
- Vollständiger Lauf `go test ./internal/traffic` wurde im verfügbaren Laufzeitfenster
  nicht abgeschlossen; daher nicht als bestanden gewertet.
- Paketweiter Build, Vet, vollständige Testsuite, OpenWrt-SDK-/IPK-Build und
  Router-/NSS-/PPE-Hardwareabnahme bleiben offene Abnahme-Gates.
