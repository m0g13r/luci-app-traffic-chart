# Go457 – Jahres-History speichert alle verfügbaren Tages-Identitäten

Paketversion: `1.2.1-r12`.

## Behobener Fehler

Go449 hatte die beim Tagesabschluss gespeicherten Year-Kandidaten erneut auf
64 Apps, 32 Geräte und 64 Ziele reduziert. Damit wurde ein Teil der Daten
bereits beim Schreiben jedes `history_1d.json`-Buckets unwiederbringlich in
`(other)` verschoben, obwohl der Tages-Akkumulator die einzelnen Identitäten
noch kannte. Die Jahresansicht konnte sie deshalb auch mit einer korrekten
globalen Top-24-Rangfolge nicht mehr berücksichtigen.

Das widersprach dem mit Go445/Go446 dokumentierten Verhalten, nach dem die
Tages-Buckets alle noch im begrenzten Tages-Akkumulator verfügbaren
Identitäten speichern und erst die Jahresansicht global auf Top 24 reduziert.

## Änderung

- `history_1d.json` speichert jetzt alle Tages-Identitäten, die im separaten
  bounded Daily-Akkumulator vorhanden sind: bis zu 1.024 Apps, 1.024 Geräte und
  1.024 Ziele pro Bucket; ein zusätzliches `(other)` nimmt nur den Rest oberhalb
  dieser Sicherheitsgrenze auf.
- 5-Minuten- und Stunden-Buckets behalten ihre bisherigen Top-K-Grenzen.
- Die sichtbare LuCI-Rangfolge bleibt Top 10 / 12 / 16 / 24 für 24h / Woche /
  Monat / Jahr. Die 1.024 sind eine Speicherkandidaten-Grenze pro Tages-Bucket,
  keine Änderung an der Zahl der Diagrammserien.
- `history_1d.json` wird weder gelöscht noch rückwirkend umgeschrieben. Bereits
  gespeicherte `(other)`-Summen bleiben mangels ursprünglicher Schlüssel
  unverändert. Neue Tages-Snapshots und abgeschlossene Tages-Buckets behalten
  künftig alle im Akkumulator vorhandenen Einzelidentitäten.

## Regressionen

- Der Backend-Test verwendet 194 Identitäten und prüft, dass alle in einem
  Tages-Bucket serialisiert werden. Gegen Go456 schlägt derselbe Test mit
  65/33/65 Zeilen (inklusive `(other)`) fehl.
- Ein separater Test prüft die Sicherheitsgrenze: erst Identitäten jenseits
  der 1.024er-Grenze werden in `(other)` zusammengefasst.
- Kurze 5-Minuten- und Stunden-Buckets behalten ihre bisherigen Grenzen.
- Der Year-Top-24-Frontendtest bleibt bestehen.
