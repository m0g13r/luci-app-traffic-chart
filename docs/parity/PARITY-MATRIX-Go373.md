# Go373-Paritätsmatrix – nDPI 4.14 / Netify

| Funktion | Go373-Stand | Grenze / Abnahme |
|---|---|---|
| Sonos (nDPI 430) | IPv4/UDP: 48-Byte-Paket mit Port 12301 oder Zielport 7080 mit den nDPI-Längenfenstern | `ndpi_is_public_ipv4` wird mit Go `netip`-Private/Loopback/Link-Local-Regeln angenähert; keine identische Public-IPv4-Tabelle behauptet |
| DingTalk (nDPI 431) | TCP-Signatur `payload > 90`, Startbyte `0x10`, vier feste Big-Endian-Felder | Flowlokaler Ausschluss bei ungültigem erstem Kandidaten; keine Dienstportbindung |
| Paltalk (nDPI 432) | Zwei exakte TCP-Formate (20/22 Byte) | Flowlokaler Ausschluss bei ungültigem erstem Kandidaten; keine Dienstportbindung |
| MikroTik/MNDP (nDPI 437) | UDP/5678, IPv4-Limited-Broadcast oder IPv6 `ff02:0000::/32`, Payload >=8 | Äußeres Erkennungsgate portiert; TLV-Gerätefelder noch nicht exportiert |
| Netify-Protokolle | Sonos 426, DingTalk 427, Paltalk 428, MNDP 429; jeweils Master=Protokoll-ID | nDPI-Detector-ID und Netify-ID werden getrennt geführt |
| Netify-App-Metadaten | Sonos 10364, DingTalk 12112, Paltalk 12113 inklusive Tags/Kategorien | MNDP ohne erfundene App-ID |
| TCP-Retransmission | Acht SHA-256-Segment-Fingerprints je Richtung, Seq + Länge + Digest | Nur exakte Segment-Duplikate; keine umfassende TCP-Reassembly |
| Flow / Policy | Generic TCP-/UDP-Dispatch, `dpi.map`, Reverse-Mapping und Policy-Selektoren | Application IDs/Kategorien werden nur für katalogisierte Apps veröffentlicht |
| Verifikation | Gezielte Positiv-/Negativ-, Flow-, Policy-, Mapping-, Kategorie- und Race-Tests | Vollsuite mit echter LibInjection, realer SDK/IPK-Build und Router-Hardwaretest nicht bestätigt |
| Plattform | OpenWrt 24.10 Mindestziel; `go.mod` Go 1.22 | Mindestversion nicht erhöht |

## Abnahmehinweise

- Go373 hat vier konkrete Erkennungsregeln implementiert; es ist keine Vollportierung aller nDPI-4.14-Protokolle.
- Sonos übernimmt die Bedingungen des nDPI-Dissektors, aber die nDPI-Hilfsfunktion `ndpi_is_public_ipv4` nicht mit einer bitgenauen vollständigen Adressliste.
- MikroTik/MNDP wird anhand Broadcast-Ziel, UDP-Zielport und Mindestlänge klassifiziert. Die TLV-Attribute werden noch nicht in Flow-Events serialisiert.
- DingTalk/Paltalk haben keine nDPI-Dienstportbindung; der Erkennungsfilter arbeitet flowlokal und wird über die Netify-Policy gesteuert.
- Go-Tests und Builds verwenden für dieses isolierte Prüfumfeld einen temporären API-Stub für die externe LibInjection-Abhängigkeit. Das verifiziert keine SQLi-Erkennung.
- SDK-Orchestrierungstests nutzen Fixture-Artefakte. Es ist kein realer IPK-Build und kein Router-/NSS-Hardwaretest bestätigt.
