# Go263 – JA4S TLS-Serverfingerprints und kombinierte Signaturregeln

## Umsetzung

- JA4S wird aus sichtbaren TCP-TLS-ServerHello-Nachrichten berechnet.
- Das JA4S-Feldformat folgt FoxIO `a_b_c`: Transport, ausgehandelte TLS-Version,
  Extension-Anzahl, ausgewaehltes ALPN, Server-Cipher und geordneter
  Extension-Hash.
- JA4S behaelt GREASE-Extension-IDs in Anzahl und Hashreihenfolge; JA3S behaelt
  weiterhin die Salesforce-Regel ohne GREASE.
- Die ServerHello-ALPN-Erweiterung wird als RFC-7301-`ProtocolNameList` mit
  zweibyte-langer Vektorgroesse und genau einem ausgewaehlten Protokollnamen
  validiert; leere, abgeschnittene oder mehrdeutige Werte werden abgewiesen.
- `tlsfp.map` erhaelt eine 12. Spalte fuer JA4S. Der Reader akzeptiert sowohl
  historische 10-Spalten-Dateien als auch Go262-Dateien mit 11 Spalten.
- Der Regel-Loader bewahrt die beiden case-sensitiven ALPN-Endzeichen in JA4/JA4S;
  nur Protokollpraefix und Hex-Hashes werden normalisiert.
- Regeldatei unterstuetzt `ja4s` und `ja4s-pair` (`<JA4>:<JA4S>`). Ein exaktes
  JA4+JA4S-Paar ist die spezifischste TLSFP-Regel; JA3+JA3S bleibt kompatibel.
- TCP-Serverantworten werden nur an zuvor beobachtete, nicht abgelaufene
  TCP-ClientHello-Tuples gebunden. QUIC-only-Eintraege koennen keine TCP-
  Serverantwort erhalten.
- Retransmittierte ClientHello-Nachrichten loeschen bereits gelernte JA3S/JA4S
  nicht. NAT-Merge verwirft widerspruechliche Serverfingerprints.
- Paketversion, Build-Mocks, README, Paritaetsmatrix und OpenWrt-Hinweise sind
  auf Go263 aktualisiert.
- `openwrt/JA4S-LICENSE-NOTICE.txt` dokumentiert die FoxIO License 1.1 und wird
  im Hauptpaket unter `/usr/share/licenses/luci-app-traffic-chart/` installiert.

## Regeldateiformat

```text
ja4s	<JA4S>	<App-Name>
ja4s-pair	<JA4>:<JA4S>	<App-Name>
```

Prioritaet innerhalb der TLSFP-Regeln: JA4+JA4S-Paar, JA3+JA3S-Paar, JA4,
JA3, JA4S, JA3S. Domain-/Hostregeln und konkrete Netify-DPI-Labels behalten
Vorrang vor TLSFP-Fallbacks.

## Referenz und Lizenz

Der Algorithmus wurde unabhaengig in Go implementiert und gegen den
veroeffentlichten FoxIO-Beispielfingerprint `t130200_1301_a56c5b993250`
getestet. Die FoxIO-Referenz fuehrt JA4S als TLS-Serverantwort-/Session-
Fingerprint und listet JA4S unter FoxIO License 1.1. Der Lizenztext gestattet
Nutzung/Weitergabe nur fuer nicht-kommerzielle Zwecke; internal-business use ist
nur ohne direkte Monetarisierung eingeschlossen. Fuer monetarisierte Produkte,
Hosted Services oder andere kommerzielle Bereitstellung ist eine separate
Genehmigung/OEM-Lizenz zu klaeren. Siehe
[FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE).
Das Projekt enthaelt einen Drittanbieterhinweis und gibt den Lizenzlink im
installierten Paket weiter. Dies ist keine Rechtsberatung.

JA4S aus QUIC Server Initial bleibt offen; Go263 erfasst JA4S nur aus TCP-
ServerHello. Eine JA4S-Regel ist ein exakter, administrativ gepflegter Fallback
und identifiziert ohne validierte Regel nicht automatisch eine Benutzer-App.

## Verifikation

- FoxIO JA4S-Beispielfingerprint: bestanden.
- TLS 1.2/1.3, RFC-7301-ServerHello-ALPN, Extension-Reihenfolge, GREASE,
  Empty-Extensions und Transport-Prefix: gezielte Tests bestanden.
- JA3S bleibt beim JA4S-Ausbau unveraendert: Referenzhash-Test bestanden.
- TCP-ServerHello-Erkennung, persistierte JA4S-Spalte, Rule-Loader,
  JA4+JA4S-/JA3+JA3S-Prioritaet, Aggregator-End-to-End ohne Netify: bestanden.
- Retransmit-Erhalt, TCP-/QUIC-Tuple-Trennung, NAT-Merge und Race-Tests der
  neuen Serverfingerprint-Pfade: bestanden.
- Gezielte JA3S-/JA4S-Parser-, Referenz-, GREASE-, ALPN-, Persistenz-, Rule-
  Loader- und Aggregator-E2E-Tests: bestanden.
- Gezielte Race-Tests der neuen Serverfingerprint- und Aggregator-Pfade: bestanden.
- Testkompilierung aller Pakete, `go vet ./...`, `go build ./...` und `go mod verify`:
  bestanden.
- Statische Linux-Builds: AMD64, ARM64, ARMv7 und MIPSLE/softfloat bestanden.
- OpenWrt-Rezept-/Layoutpruefung, Paket-Build-Mocks (Legacy-Go, versionierte
  Toolchain und R7800-ARMv7) sowie R7800-SDK-Helfermock: bestanden.
- `go test ./... -count=1`: in diesem Release nicht vollstaendig bestaetigt;
  der vorherige Gesamtlauf wurde am externen 240-Sekunden-Limit beendet.
- Echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme bleiben separate
  Abnahme-Gates.
