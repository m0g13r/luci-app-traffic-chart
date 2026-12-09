# PARITY-MATRIX-Go259

| Shell-/Systemverhalten | Go259-Portierung | Nachweis / Grenze |
|---|---|---|
| QUIC v1 Initial-SNI aus sichtbarem TLS ClientHello | Initial-Key-Derivation, Header-Protection, AES-128-GCM und CRYPTO-Reassembly | RFC 9001 Appendix A.2 und Key-Vektoren |
| QUIC v2 Initial-SNI | Versionsspezifischer Salt, Labels und Packet-Type-Mapping | RFC 9369 Key-Vektoren und generierter v2 Handshake-Test |
| Fragmentierte/Out-of-Order CRYPTO-Daten | Offset-basierte Reassembly mit Duplikat- und Konfliktpruefung | `TestQUICV2InitialExtractsSNIAcrossOutOfOrderCryptoFrames` |
| QUIC-SNI soll App-/Host-/Flow-Zuordnung erreichen | Vorhandener `sni.map`- und Aggregatorpfad wird wiederverwendet | `TestQUICSNIFlowsIntoNativeAppAndHostTotals` |
| AF_PACKET soll benoetigte UDP-Pakete akzeptieren | IPv4-/IPv6-Filter fuer Zielport 443 und 8443 erweitert | `TestNativeCaptureBPFRestrictsDirectTransportPorts` |
| Parserzustand darf unbegrenzt wachsen | 64 Flow States, 32 KiB CRYPTO je Flow, 2 MiB Bufferbudget und 30-s-TTL | Speicher- und TTL-Regressionstests |

## Noch nicht portiert / nicht vollstaendig abgedeckt

- QUIC-Versionen ausser v1/v2 und Handshake-/1-RTT-Schluessel.
- QUIC auf nicht konfigurierten UDP-Zielports.
- JA3/JA4- bzw. TLS-/QUIC-Fingerprint-App-Signaturen.
- Allgemeine DPI-Signaturen fuer Apps ohne sichtbare Domain.
- ECH, DoH/DoT, IP-only und mehrdeutige CDN-Verbindungen.
- Vergleichsmessung gegen Netifyd sowie vollstaendige Netify-DPI-Paritaet.
- Vollstaendige Projektlaufzeittestsuite, echter OpenWrt-SDK/IPK-Build und
NSS/PPE-Hardwareabnahme.

Go259 ist ein nachgewiesener nativer QUIC-v1/v2-Initial-SNI-Schritt und keine
Gesamtsystemabnahme. Vollstaendige funktionale 1:1-Paritaet bleibt Ziel.
