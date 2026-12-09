# Go415 – Abnahmestatus

Stand: 4. Dezember 2026.

Go415 enthält weitere begrenzte Protokoll- und TLS-App-Erkennung gemäß
`CHANGES-Go415.md`. Die fokussierten Tests für JSON, MessagePack, Meshtastic,
SBE, NetMotion, Nebula, Yggdrasil, Iris, Discord Call, TLS-SNI, ALPN,
Name-only-Policy und Netify-Soft-Dissector sind im lokalen Lauf bestanden.

Ein erfolgreicher Volltest, vollständiger Router-Live-Capture, vollständiger
OpenWrt-SDK/IPK-Build und Live-Test mit einer echten Netify-v5-Signaturdatei
werden erst nach eigener Ausführung als bestanden markiert.


Verifiziert: `go test ./... -run '^$'` (Testpakete kompilieren), alle nativen
DPI- und Netify-Soft-Dissector-Tests, `go build ./...`, `go vet ./...`, der
statische Linux/ARM/EABI5-Build und beide OpenWrt-Verifierskripte. Die
vollständige Testsuite wurde nach Zeitlimit nicht abgeschlossen und wird nicht
als bestanden ausgewiesen. SHA-256 des ARMv7-Binaries:
`0c28c58345da212668ba2d7db908791146e93f2d0ba63e89f7c57648c4596b6d`.
