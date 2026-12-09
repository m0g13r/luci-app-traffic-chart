# Go414 – Abnahmestatus

**Status: lokaler DPI-Regressionstestkandidat; keine vollständige Hardware- oder Upstream-Paritätsfreigabe.**

## Bestätigt

- All-port SNI reload auf einem nicht standardmäßigen Port wird korrekt
  behandelt, wenn die Option aktiviert ist.
- QUIC/SNI-Zuordnung auf UDP 49152 läuft durch den Labeler, wenn All-Port aktiv ist.
- Signaturdatei-Auswahl priorisiert eine explizite Konfiguration und kennt den
  dokumentierten Netify Agent Community-Pfad.
- Go-Testdateien aller Pakete kompilieren.
- Statischer ARMv7-EABI5-Daemon gebaut; SHA-256 steht neben dem Binary.
- OpenWrt-Paket- und Abhängigkeitsverifier bestanden.
- Fokussierte DPI-/Capture-/SNI-/QUIC-/Signaturtests, Go-Build und Vet sind grün.

## Nicht bestätigt

- Vollständige `go test ./...` Testsuite.
- Parsing mit einer realen Netify Agent v5 `netify-apps.dat` Datei.
- 1:1-Funktionalität zu nDPI 6.0 oder Netify Agent v5.
- Echter OpenWrt SDK-/IPK-Build, privilegierter Live-Capture und Zielroutertest.
