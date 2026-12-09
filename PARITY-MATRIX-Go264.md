# PARITY-MATRIX-Go264

| Verhalten | Go264-Portierung | Nachweis / Grenze |
|---|---|---|
| TCP ClientHello JA3/JA4 | Bestehender Pfad | Vorhandene Parser-/Referenztests |
| QUIC Client Initial JA3/JA4 | QUIC v1/v2 | RFC- und Regressionstests aus Vorversion |
| TCP ServerHello JA3S/JA4S | Serverantwort an beobachteten TCP-Client-Flow gebunden | TCP Capture-/Reassembly-/Persistenztests |
| QUIC Server Initial JA3S/JA4S | v1/v2, `server in`-Schluessel aus urspruenglichem Client Initial DCID | RFC 9001 A.3 und RFC 9369 A.3 geschuetzte Server-Initial-Testpakete |
| QUIC Reverse-Zuordnung | Reverse-5-Tupel, Version und Server-Initial-DCID gegen gespeicherte Client-SCID | Positive und negative CID-/Tuple-Tests |
| QUIC Server CRYPTO | Separater Server-Paketnummernraum und CRYPTO-Reassembly | ServerHello-E2E-Tests |
| QUIC Capture | BPF laesst UDP-Serverport-Kandidaten zu; Userspace-Gate nur bei beobachtetem ClientHello | Native-Capture-Allow-/Deny-Tests |
| JA4S-Regeln | Einzelregel und JA4+JA4S-Paar funktionieren auch fuer Transport `q` | Aggregator-End-to-End-Test |
| TLSFP-Map | 12 Spalten; alte 10-/11-Spalten-Dateien und Go263-12-Spalten-Format lesbar | Map-Parser-/Roundtrip-Tests |
| Conntrack-/Traffic-Zaehlung | Nicht veraendert | Keine Aenderung an Byte-/Paket-Zaehlern |
| Netify-Ersatz | Netify bleibt optionale Vergleichs-/DPI-Quelle | Vollstaendiger Coverage-, False-Positive- und False-Negative-Vergleich offen |
| Lizenz / Paket | JA4S-License-Notice bleibt installiert | Kommerzielle Verwendung separat klaeren |

## Verifikation

- Gezielte QUIC-/TLS-/Capture-Tests: PASS.
- Gezielte Race-Tests derselben Gruppen: PASS.
- Testkompilierung aller Pakete: PASS.
- `go vet ./...`, `go build ./...` und `go mod verify`: PASS.
- Statische Linux-Builds AMD64, ARM64, ARMv7 und MIPSLE/softfloat: PASS.
- OpenWrt-Rezept/Layout, Legacy-/versionierte Go-Mocks und R7800-ARMv7-Paketmock: PASS.
- R7800-SDK-Helfermock sowie Shell-/LuCI-Syntax: PASS.
- Vollstaendige Laufzeittestsuite: nicht als bestanden ausgewiesen.
- Echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme: offen.

Vollstaendige funktionale 1:1-Paritaet bleibt das verbindliche Ziel.
