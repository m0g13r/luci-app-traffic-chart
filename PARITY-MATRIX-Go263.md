# PARITY-MATRIX-Go263

| Erkennungs-/Systemverhalten | Go263-Portierung | Nachweis / Grenze |
|---|---|---|
| JA3 ClientHello | TCP und QUIC Initial; GREASE ausgeschlossen | Salesforce-Referenztest |
| JA4 ClientHello | TCP und QUIC Initial; strukturierter `a_b_c`-Fingerprint | FoxIO-Referenztest |
| JA3S ServerHello | TCP-ServerHello, non-GREASE Extensions | Salesforce-Raw-/MD5-Referenztest |
| JA4S ServerHello | TCP-ServerHello; Version, Extension-Anzahl, RFC-7301-selektiertes ALPN, Cipher, geordneter Extension-Hash; GREASE bleibt erhalten | FoxIO-Beispielfingerprint `t130200_1301_a56c5b993250` und ALPN-Wireformat-Tests |
| Serverantwort-Zuordnung | Antwort nur zu zuvor beobachtetem, nicht abgelaufenem TCP-ClientHello-Tuple | Capture-, unsolicited-packet- und expiry-Tests |
| TLSFP-Persistenz | 12. Spalte `JA4S`; 10-Spalten-Altformat und 11-Spalten-Go262 bleiben lesbar | Map-Roundtrip und Legacy-Reader-Tests |
| JA4S-App-Regeln | `ja4s` sowie `ja4s-pair` (`JA4:JA4S`) | Rule-loader-, Prioritaets- und Aggregator-E2E-Tests |
| Kombinierte Regeln | JA4+JA4S-Paar > JA3+JA3S-Paar > JA4 > JA3 > JA4S > JA3S | Exakte Regeltests |
| Erkennung ohne Netify | Lokale exakte Regeln koennen Flow auf App labeln | Aggregator-End-to-End-Test |
| NAT-/Conntrack-Lifecycle | Widerspruechliche Serverfingerprints werden verworfen; identische Werte koennen zusammengefuehrt werden; Invalidierung sperrt alte Eintraege | NAT-/Invalidierungs-Regressionstests |
| QUIC Server Initial | JA3S/JA4S werden noch nicht aus QUIC-Serverantworten extrahiert | Offener Portierungspunkt |
| Netify-Ersatz | Netify-DPI bleibt optionale Vergleichs-/Zusatzquelle | Vollstaendiger DPI-Coverage-/False-positive-/False-negative-Vergleich offen |
| Lizenz / Paket | JA4S-Hinweis und FoxIO-License-URL werden im Paket installiert | Keine Rechtsbewertung; kommerzielle Nutzung separat klaeren |

## Noch offen

- JA3S/JA4S aus QUIC Server Initial (QUIC Handshake-Key-Recovery und bidirektionale
  CRYPTO-Reassembly).
- Vollstaendige DPI-Protokoll-/App-Signaturen wie in Netifyd und empirischer
  Vergleich der Erkennungsqualitaet.
- Vollstaendiger Lauf der gesamten Laufzeittestsuite, echter OpenWrt-SDK/IPK-
  Build und NSS/PPE-Hardwareabnahme.
- Klärung, ob der konkrete Einsatz unter FoxIO License 1.1 fällt oder eine
  gesonderte OEM-/kommerzielle Lizenz benötigt.

## Verifikation in Go263

- Gezielte JA3S-/JA4S-Parser-, Referenz-, GREASE-, ALPN-, Persistenz-, Rule-
  Loader- und Aggregator-E2E-Tests: bestanden.
- Gezielte Race-Tests der neuen Serverfingerprint- und Aggregator-Pfade: bestanden.
- Testkompilierung aller Pakete, `go vet ./...`, `go build ./...` und `go mod verify`:
  bestanden.
- Statische Linux-Builds fuer AMD64, ARM64, ARMv7 und MIPSLE/softfloat: bestanden.
- OpenWrt-Rezept-/Layoutpruefung, alle drei Paket-Build-Mocks und R7800-SDK-
  Helfermock: bestanden.
- Vollstaendige Laufzeittestsuite: in diesem Release nicht als bestanden
  ausgewiesen; ein frueherer Gesamtlauf wurde am externen 240-Sekunden-Limit
  beendet.

Vollstaendige funktionale 1:1-Paritaet bleibt das verbindliche Ziel.
