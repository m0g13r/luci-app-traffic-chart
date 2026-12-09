# Paritätsmatrix Go297 – HTTP Binary Application Transfer

Go297 ergänzt den nDPI-4.6-Response-Content-Type-Pfad für ausführbare MIME-Typen
und die `Content-Disposition`-Dateiendungsprüfung. Die Regel ist flow-scoped:
Nur der erste geparste Response-Content-Type wird ausgewertet. Request-
Content-Type, weitere Response-Content-Types und nicht passende MIME-Werte
werden nicht zu binären Übertragungsrisiken verallgemeinert.

## Paritätsumfang

| Teilbereich | Go297 | Grenze |
|---|---|---|
| Ausführbare MIME-Typen | `exe`, `java-vm`, `vnd.ms-cab-compressed`, `vnd.microsoft.portable-executable`, `x-msdownload`, `x-dosexec` nach nDPI-Offset-, Längen- und Dispatch-Semantik | Keine vollständige MIME-/Download-Kategorisierung |
| Download-MIME-Typen | `bz`, `bz2`, `octet-stream`, `x-tar`, `x-zip`, `x-bzip` setzen kein Binary-Transfer-Risiko; die Content-Validierung läuft weiter | Download-Kategorie selbst ist in diesem Go-Schritt nicht modelliert |
| MIME-Vergleich | Case-insensitive begrenzter Vergleich mit C-NUL-Terminierung | Nur die hier verwendete `strncasecmp()`-Semantik |
| Content-Disposition | nDPI-4.6-Offsetberechnung und case-sensitive `exe`/`msi`/`cab`-Prüfung | Keine allgemeine Dateinamensnormalisierung |
| Hostausnahme | Flow-Host-Suffix `.windowsupdate.com` unterdrückt `BINARY_APPLICATION_TRANSFER` | Kein Portstrippen; Hostnormalisierung folgt dem nDPI-Flow-Hostwert |
| Flow-Lifecycle | Erster geparster Response-Content-Type wird flow-scoped beibehalten | Kein vollständiger HTTP-Nachrichten-/Body-Reassembler jenseits der existierenden Streamgrenzen |
| Risikoabbildung | nDPI Bit 4 / Netify-ID 2; Severity Severe; Score 150 / 75 / 75 | Andere HTTP-Risiken bleiben separat begrenzt |

## Noch fehlende Parität

- LibInjection 3.9.2: XSS-/SQLi-Query-Value-Prüfung und deren Reihenfolge.
- Optionale PCRE-RCE-Prüfung und Signaturtabellen.
- Vorrang der Query-Validatoren vor dem `..`-Fallback.
- Vollständiger HTTP/2-/HTTP/3- und Body-Stream-Parser.

## Verifikation

Fokussierte MIME-, Content-Disposition-, Hostausnahme-, Flow-Lifecycle- und
Risikomapping-Tests bestehen; Race-Variante ebenfalls. Build, Vet und
Modulprüfung bestehen. Die vollständige Paket-Test-Suite ist nicht als
bestanden ausgewiesen.
