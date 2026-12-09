# Abnahme Go416

## Abgenommene Änderungen

- SlowDoS-Risikobit mit TCP-3WH-Zeitprüfungen und Slowloris-HTTP-Regel.
- Discord Call auf Netify Protocol 448 / nDPI Detector 489 / Discord App 10287.
- Free Fire UDP-/TCP-Dissektoren und Free Fire App 12213.
- SNI-Matches für Discord und GitHub mit DNS-Labelgrenzen.
- Ende-zu-Ende-Flow-Map-Publikation für Free Fire UDP inklusive Rückwärtstupel.
- Versionsabgleich Quelle/OpenWrt auf Go416 / 416.

## Verifizierte lokale Prüfungen

- fokussierte Go416-/Go415-Regressionsgruppen bestanden
- `go build ./...` bestanden
- `go vet ./...` bestanden
- `go test ./... -run '^$' -count=1` bestanden (Testdateien kompiliert, keine Testfunktionen ausgeführt)
- statischer ARMv7 EABI5-Build bestanden (SHA-256: `7d077a5a8d9ebe1487d4b4f83e9ef4af071104eb7a594ee71c917c3b4ec7a452`)
- beide OpenWrt-Verifierskripte bestanden (kein SDK/IPK-Build)
- Vollständige Testsuite **nicht bestanden / nicht abgeschlossen**: im zeitbegrenzten Diagnose-Lauf fiel `TestLoadCaptureConfigDefaultsToAllPortDPIAndHonorsOverrides` durch; außerdem hing `TestDNSSeedCompressedMapMatchesShippedTrafficchartDNSUnderBusyBox` im Test-Fixture-Pfad.
- OpenWrt SDK/IPK-Kompilierung nicht behauptet
- Router-Live-Capture nicht behauptet
- Netify-v5-Live-Datendatei war nicht verfügbar

## Freigabestatus

Go416 ist ein getesteter Quell-/Buildstand mit gezielten DPI-Verbesserungen. Nicht als vollständige nDPI-/Netifyd-Parität oder vollständiger Systemtest freigegeben.
