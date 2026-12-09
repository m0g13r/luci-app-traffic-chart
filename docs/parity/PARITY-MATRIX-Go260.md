# PARITY-MATRIX-Go260

| Erkennungs-/Systemverhalten | Go260-Portierung | Nachweis / Grenze |
|---|---|---|
| JA3 ClientHello-Fingerprint | legacy_version, Ciphers, Extensions, Supported Groups und EC Point Formats; GREASE wird ausgeschlossen | Salesforce-Referenzvektor |
| JA4 ClientHello-Fingerprint | Transport, Version, SNI, Cipher-/Extension-Anzahlen, ALPN und beide Hashteile | FoxIO-Referenzvektor |
| TLS ueber TCP und QUIC Initial | gleicher Parser mit `t`-/`q`-Unterscheidung | TCP-/QUIC-Parser-Tests; QUIC CRYPTO nutzt den bestehenden RFC-9001/v2-Pfad |
| ClientHello ohne SNI | JA3/JA4 wird trotzdem pro Flow gespeichert | Capture-/Persistenztest ohne SNI-Eintrag |
| Fingerprint -> App | nur exakte JA3-/JA4-Treffer in lokaler Signaturdatei; JA4 vor JA3 | Aggregator-End-to-End ohne Netify |
| App-Namensprioritaet | Netify-DPI und bekannte DNS-/SNI-Domainregeln bleiben vor Fingerprint-Fallback | Netify- und YouTube-Domain-Prioritaetstests |
| Signaturreload | atomarer Reload; entfernte Datei nimmt alte Labels zurueck | Reload-/Removal-Tests |
| Flow-/NAT-Konsistenz | widerspruechliche Pre-/Post-NAT-Fingerprints werden verworfen | NAT-Konflikttest |
| Conntrack-Lifecycle | Tuple-Invalidierung sperrt alte Fingerprint-Eintraege auch vor Map-Flush aus | Invalidationstest |
| Runtime-Persistenz | atomare `tlsfp.map`- und `.ver`-Dateien unter `OUT_DIR` | Map-Roundtrip und Capture-Neustarttest |

## Noch nicht portiert / nicht vollstaendig abgedeckt

- Automatisch gepflegte, verifizierte App-Signaturen fuer JA3/JA4.
- JA4S/JA4H/JA4X, QUIC-Handshake-/1-RTT-Fingerprints und weitere verschluesselte Protokollmerkmale.
- Vollstaendige DPI-Protokoll-/App-Signaturen wie in Netifyd.
- Vollstaendige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme.
- Empirischer Vergleich von App-Abdeckung, false positives und false negatives gegen Netifyd.

Go260 ergaenzt standardisierte ClientHello-Fingerprints als vorsichtigen, opt-in App-Fallback. Es behauptet keine vollstaendige DPI-Paritaet. Vollstaendige funktionale 1:1-Paritaet bleibt Ziel.

## Verifikation

- Gezielte TLSFP-/JA3-/JA4-/QUIC-/Labeltests und derselbe Testblock mit Race Detector: bestanden.
- `go test ./... -run '^$' -count=1`, `go vet ./...`, `go build ./...`: bestanden.
- Statische Linux-Builds amd64, arm64, ARMv7 und MIPSLE/softfloat: bestanden.
- OpenWrt-Rezept, Paket-Build-Mocks (einschliesslich R7800 ARMv7), SDK-Helfermock, Layout- und Syntaxpruefungen: bestanden.
- `go test ./... -count=1`: nach 240 Sekunden extern beendet; kein erfolgreicher Gesamtlauf.
- Echter OpenWrt-SDK/IPK-Build, vollstaendiger projektweiter Race-Lauf und Hardwareabnahme: offen.
