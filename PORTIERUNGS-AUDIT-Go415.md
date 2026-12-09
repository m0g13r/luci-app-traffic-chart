# Portierungs- und DPI-Audit Go415

Stand: 4. Dezember 2026.

## Änderungen

Go415 ergänzt die vorhandene native DPI-Engine um die Protokoll- und App-Regeln
aus `CHANGES-Go415.md`. Die neuen Payload-Prüfer sind größen-, tiefen- und
frame-begrenzt. TLS-App-Zuordnungen laufen nur nach erfolgreichem ClientHello-
Parsing. SNI-Regeln verwenden DNS-Labelgrenzen; ALPN-Regeln prüfen bekannte
Präfixe. Neue Labels ohne verifizierte Netify-ID werden als name-only behandelt.

Go414s All-Port-Capture- und SNI-/QUIC-Korrekturen bleiben enthalten. Die
Netify-`nsd`-Auswertung wird im aktuellen Bericht korrekt wiedergegeben: der
unterstützte Ausdruckssubset wird in der Laufzeit ausgewertet, vollständige
Agent-v5-Kompatibilität ist aber nicht bewiesen.

## Prüfungen

| Prüfung | Status |
|---|---|
| Neue Protokoll-Positiv-/Negativtests | Bestanden |
| TLS-Host-/ALPN-Positiv-/Negativtests | Bestanden |
| TLS-ClientHello-Integrationstest | Bestanden |
| Name-only / `ALL=exclude` Policy-Tests | Bestanden |
| Netify-Soft-Dissector-Regressionen | Bestanden |
| Gesamte `go test ./...`-Suite | In der Umgebung nicht abgeschlossen; Zeitlimit überschritten, kein Pass behauptet |
| `go test ./... -run '^$'` (alle Testpakete kompilieren) | Bestanden |
| Native DPI- und Netify-Soft-Dissector-Gesamttestgruppe | Bestanden |
| `go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| ARMv7 EABI5 statisch | Bestanden |
| OpenWrt Paket-/Dependency-Verifier | Bestanden |
| OpenWrt SDK/IPK-Build | Nicht behauptet |
| Privilegierter AF_PACKET-Live-Test auf Router | Nicht behauptet |
| Echter Netify Agent v5 Community-Datensatz | Nicht vorhanden / nicht live getestet |

Die vollständige Testsuite war im isolierten Runner nicht abschließbar. In den
Testlogs erscheinen Shell-/Downloader-Paritätstests mit `curl` gegen
`example.invalid` und langen Netzwerk-Timeouts. Auch nach Ausschluss der
`TestDomain*`-Tests wurde kein kompletter Suite-Abschluss erreicht; deshalb
wird ausschließlich der erfolgreiche Kompilier-, DPI-/Soft-Dissector- und
Build-/Verifier-Umfang ausgewiesen.

ARMv7-Artefakt: `bin/trafficchartd-go415-armv7` (Linux ARM EABI5, statisch).
SHA-256: `0c28c58345da212668ba2d7db908791146e93f2d0ba63e89f7c57648c4596b6d`.

## Upstream-Grenze

Die Umsetzung ist kein `libndpi`-Wrapper und übernimmt nicht den vollständigen
nDPI-6.0-Katalog, die volle Risk- und Fingerprint-Engine, das externe Dissector-
ABI oder alle Netify-Agent-v5-Updates/Signaturoperatoren. Sie stellt einen
explizit abgegrenzten Teilport mit Regressionstests bereit.

Siehe `UPSTREAM-PARITY-Go415.md` und `PARITY-MATRIX-Go415.md`.
