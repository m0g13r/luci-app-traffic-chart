# PARITY-MATRIX-Go265

| Verhalten | Go265-Portierung | Nachweis / Grenze |
|---|---|---|
| TCP ClientHello JA3/JA4 | Bestehender Pfad | Vorhandene Parser-/Referenztests |
| QUIC Client Initial JA3/JA4 | QUIC v1/v2 | RFC- und Regressionstests aus Vorversion |
| TCP ServerHello JA3S/JA4S | Serverantwort an beobachteten TCP-Client-Flow gebunden | TCP Capture-/Reassembly-/Persistenztests |
| QUIC Server Initial JA3S/JA4S | QUIC v1/v2, `server in`-Secrets aus Initial-Key-DCID | RFC 9001 A.3 und RFC 9369 A.3 |
| QUIC Retry v1/v2 | RFC-Integrity-Tag, ODCID, Reverse-Tuple, Version und Client-SCID geprüft | RFC 9001 A.4 und RFC 9369 A.4; negative ODCID-/CID-Tests |
| Retry-Token | Tokenlänge + SHA-256-Fingerprint; nachfolgende Client Initials müssen dieselben Tokenbytes enthalten | Positive und negative Token-/Retry-Tests |
| Retry-Key-Wechsel | Initial-Secrets wechseln auf Retry-SCID; ODCID bleibt für Flow/Integrity erhalten | Server-Initial-v1/v2-E2E nach Retry |
| CID-Wechsel im Initial-Handshake | Client DCID folgt zuerst Retry-SCID und nach erstem Server Initial der Server-SCID; Schlüssel bleiben unverändert | Positive/negative CID-Wechseltests |
| In-flight Initial bei Capture-Reordering | Unmittelbar vorherige DCID bleibt für bereits gesendete Pakete kurzzeitig zugeordnet; nach Retry wird nicht auf die ODCID zurückgefallen | Reordering-Tests mit und ohne Retry; AEAD-/Client-SCID-Prüfung bleibt aktiv |
| Client-SCID / Server-SCID | Jeweils separat gebunden; unerwartete Änderung wird verworfen | CID- und Reverse-Tuple-Tests |
| Packet Number nach Retry | Packet Number Space wird nicht zurückgesetzt | Retry-Regressionstest und RFC 9000 §17.2.5.3 |
| QUIC Retry Null-SCID | Null-Längen-Retry-SCID wird unterstützt | Dedizierter Regressionstest |
| QUIC 1-RTT CID-Rotation/Migration | Nicht implementiert | Benötigt 1-RTT-Schlüssel und geschützte Frame-Auswertung |
| Conntrack-/Traffic-Zählung | Nicht verändert | Keine Änderung an Byte-/Paket-Zählern |
| Netify-Ersatz | Netify bleibt optionale Vergleichs-/DPI-Quelle | Coverage-, False-Positive- und False-Negative-Vergleich offen |
| OpenWrt-Version | Paketversion Go265 | Rezept- und Paket-Mocks |

## Verifikation

- Gezielte QUIC Retry-/CID-Tests: PASS.
- Gesamte gezielte QUIC-/TLS-/Native-Capture-Gruppe: PASS.
- Race-Lauf derselben Gruppe: PASS.
- Testkompilierung aller Pakete: PASS.
- `go vet ./...`, `go build ./...`, `go mod verify`: PASS.
- Vier statische Cross-Builds AMD64, ARM64, ARMv7/GOARM=7 und MIPSLE/softfloat: PASS.
- OpenWrt-Rezept/Layout, Legacy-/versionierter Paketmock, R7800-ARMv7-Paketmock und SDK-Helfermock: PASS.
- Shell- und LuCI-JavaScript-Syntax: PASS.
- Vollständiger Lauf `go test ./internal/traffic -count=1`: extern nach 240 s beendet; kein PASS.
- Vollständige Laufzeittestsuite: nicht als bestanden ausgewiesen.
- Echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme: offen.

Vollständige funktionale 1:1-Parität bleibt das verbindliche Ziel.
