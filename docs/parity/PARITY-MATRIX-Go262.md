# PARITY-MATRIX-Go262

| Erkennungs-/Systemverhalten | Go262-Portierung | Nachweis / Grenze |
|---|---|---|
| JA3 ClientHello-Fingerprint | legacy_version, Ciphers, Extensions, Supported Groups und EC Point Formats; GREASE wird ausgeschlossen | Salesforce-JA3-Referenzvektor |
| JA4 ClientHello-Fingerprint | Transport, Version, SNI, Cipher-/Extension-Anzahlen, ALPN und beide Hashteile | FoxIO-JA4-Referenzvektor |
| JA3S ServerHello-Fingerprint | TLS legacy_version, ausgewaehlter Cipher und Extension-IDs in Wire-Reihenfolge; GREASE wird entfernt | eigene ServerHello-Raw-/MD5-Tests; TCP-ServerHello-Reassembly |
| TCP-Serverantwort zu ClientHello | Reverse-Tuple wird nur akzeptiert, wenn vorher fuer denselben Flow ein ClientHello-Fingerprint vorliegt | End-to-End Capture-Test; nicht angeforderte ServerHello-Pakete werden ignoriert |
| TLSFP-Persistenz | 11. Spalte `JA3S`; alter 10-Spalten-Stand bleibt lesbar | Map-Roundtrip und Legacy-Reader-Test |
| JA3S App-Regeln | exakte `ja3s`-Regel sowie staerkere kombinierte `ja3s-pair`-Regel (`JA3:JA3S`) | Rule-loader-, Prioritaets- und Aggregator-E2E-Tests |
| Fingerprint-Prioritaet | Domain-/Hostzuordnung vor TLSFP; innerhalb TLSFP Paar > JA4 > JA3 > JA3S | Label-Prioritaets- und Aggregator-Tests |
| NAT-Mehrdeutigkeit | unterschiedliche Fingerprints werden verworfen; identische JA3/JA4-Eintraege koennen eine beobachtete JA3S-Antwort zusammenfuehren | NAT-Konflikt- und Merge-Regressionstests |
| Conntrack-Lifecycle | Tuple-Invalidierung sperrt alte Fingerprint-Eintraege; Serverstream wird bei Invalidierung verworfen | Invalidation-Tests |
| Capture | AF_PACKET BPF laesst TCP-Serverport-Antwortkandidaten zu; Go begrenzt auf bekannte ClientHello-Tuples | Linux-BPF- und user-space filter tests |
| QUIC | JA3/JA4 ClientHello aus QUIC Initial bleibt enthalten | RFC-9001/v2 Tests; JA3S aus QUIC Server Initial ist noch offen |
| Netify-Ersatz | Netify-DPI bleibt optionale Vergleichs-/Zusatzquelle und hat Vorrang | kein vollstaendiger Abdeckungs-/Fehlervergleich vorhanden |

## Noch nicht portiert / nicht vollstaendig abgedeckt

- JA3S aus QUIC Server Initial (die Initial-Schluessel sind ableitbar, der bidirektionale Capture-/Reassembly-Pfad ist noch nicht implementiert).
- Automatisch gepflegte, verifizierte App-Signaturen fuer JA3/JA4/JA3S; Regeln bleiben opt-in und lokal administriert.
- JA4S/JA4H/JA4X; die FoxIO License 1.1 beschraenkt die Nutzung und Verteilung der dort gelisteten JA4+-Varianten auf nicht-kommerzielle Zwecke.
- Vollstaendige DPI-Protokoll-/App-Signaturen wie in Netifyd und empirischer Vergleich von App-Abdeckung, false positives und false negatives.
- Vollstaendige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme.

Go262 ergaenzt JA3S als TCP-Serverantwort-Fingerprint und eine optionale kombinierte JA3+JA3S-App-Regel. JA3S allein identifiziert keine Anwendung sicher; ohne exakte lokale Regel wird kein App-Name vergeben. Vollstaendige funktionale 1:1-Paritaet bleibt Ziel.

## Verifikation

- Gezielte JA3S-Parser-, GREASE-, malformed-input-, TCP-Reassembly-, Capture-, Persistenz-, NAT- und App-Klassifizierungstests: bestanden.
- Gezielte Race-Tests der neuen JA3S-/Serverstream-Pfade: bestanden.
- Testkompilierung aller Pakete, `go vet ./...` und `go build ./...`: bestanden.
- Statische Linux-Builds: AMD64, ARM64, ARMv7 und MIPSLE/softfloat bestanden.
- OpenWrt-Rezept, alle drei Paket-Build-Mocks und R7800-SDK-Helfermock: bestanden.
- `go test ./... -count=1`: vom externen 240-Sekunden-Ausfuehrungslimit beendet; Gesamtlauf nicht bestaetigt.
- Echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme: offen.
