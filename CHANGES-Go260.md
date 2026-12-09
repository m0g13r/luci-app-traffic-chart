# Go260 – JA3/JA4 TLS ClientHello-Fingerprints

## Ziel

Die native Go-App-Erkennung aus Go259 wird um standardisierte TLS-ClientHello-Fingerprints erweitert. Die Parser laufen fuer TCP-TLS und fuer ClientHello-Nachrichten aus QUIC-Initial-CRYPTO-Frames. Conntrack-Zaehler, DNS-/SNI-Labelpfad und konkrete Netify-DPI-Prioritaet bleiben erhalten.

## Implementierung

- TLS ClientHello wird aus TCP-TLS-Records und QUIC-Initial-CRYPTO-Nachrichten mit strikten Laengen- und Vektorgrenzen dekodiert.
- JA3 wird nach der Salesforce-Definition aus legacy_version, Ciphers, Extensions, Supported Groups und EC Point Formats gebildet; GREASE-Werte werden wie spezifiziert ausgeschlossen.
- JA4 wird nach der FoxIO-Definition mit Transportkennung (`t`/`q`), hoechster sichtbarer Supported Version, SNI-Indikator, Cipher-/Extension-Anzahlen, ALPN-Token und den getrennten SHA-256-Teilfingerprints gebildet.
- JA4-Cipher- und Extension-Listen werden sortiert; Signature Algorithms bleiben in ClientHello-Reihenfolge. SNI-/ALPN-Extension gehen in die Anzahlen ein, werden aber aus dem JA4-c-Extensionhash ausgeschlossen.
- TCP/QUIC-Transport ist Teil des persistierten Fingerprint-Datensatzes. `tlsfp.map` wird atomar mit Versionsdatei publiziert; Client/Server/Ports, Fingerprints, ALPN, TTL und Lernzeit werden pro beobachtetem Flow gespeichert.
- Fingerprints werden nur aus exakt passenden, lokal gepflegten Regeln in App-Namen umgewandelt. JA4 hat Vorrang vor JA3. Ohne Regel bleibt die bisherige Domain-/Protokollklassifizierung bestehen; es werden keine App-Namen aus allgemeinen TLS-Clientprofilen geraten.
- Regeln werden alle drei Sekunden geprueft und atomar neu geladen. Entfernen/Deaktivieren der Datei entfernt bisherige Fingerprint-Klassifizierungen; ein temporaerer Lesefehler behaelt die letzte vollstaendige Generation.
- Prioritaet: konkrete Netify-DPI-Erkennung und bekannte Ziel-Domain-/Hostregeln bleiben vor JA3/JA4. Fingerprints sind nur ein Fallback, etwa wenn kein sichtbarer Hostname klassifiziert werden kann.
- SNI-Tuple-Invalidierungen werden sowohl beim Map-Laden als auch beim Flow-Lookup respektiert.
- Die Runtime-Datei `tlsfp.map` liegt fest unter `OUT_DIR` (`/var/run/trafficchart/tlsfp.map` im Standardbetrieb), damit Capture-Schreiber und Aggregator dieselbe Datei verwenden.

## Lokale Signaturdatei

Standardpfad: `/etc/trafficchart/tls-fingerprints`.

Tab-getrennte Zeilen:

```text
ja4<TAB><exakter-ja4-fingerprint><TAB><App-Name>
ja3<TAB><exakter-ja3-hash><TAB><App-Name>
```

Kommentare beginnen mit `#`. Hashes werden kleingeschrieben normalisiert. App-Namen mit Steuerzeichen oder mehr als 128 Bytes werden ignoriert. Es werden bewusst keine generischen Standardzuordnungen mitgeliefert: JA3/JA4 beschreibt das ClientHello-/TLS-Clientprofil und beweist nicht automatisch die Zielanwendung.

## Tests

- Salesforce-JA3-Referenzvektor `ada70206e40642a3e4461f35503241d5`.
- FoxIO-JA4-Referenzvektor `t13d1516h2_8daaf6152771_e5627efa2ab1`.
- GREASE-Filterung, TCP-/QUIC-Prefix, ALPN, Supported Versions und fehlerhafte Laengenvektoren.
- Speicherung von TLS-Fingerprints auch ohne SNI, Neustart-Laden und Map-Roundtrip.
- JA4-Prioritaet gegenueber JA3, Regelreload/-entfernung und Ablehnung von Steuerzeichen in App-Namen.
- Exakte TLSFP-App-Zuordnung ohne Netify, Domain-vor-Fingerprint-Prioritaet und Netify-DPI-Prioritaet.
- Original-/NAT-Tuple-Konflikte und SNI-Tuple-Invalidierung.
- Gezielter Race-Lauf der neuen TLSFP-/Native-App-Tests.

## Grenzen / verbleibende Arbeit

- JA3/JA4 sind Fingerprints von ClientHello-/TLS-Implementierungen; sie sind keine universellen, eindeutigen App-IDs. Produktive App-Namen benoetigen kuratierte Signaturen und Qualitaetsmessung.
- TLS-Fingerprints stehen nur zur Verfuegung, wenn der ClientHello sichtbar und vollstaendig erfasst wird. ECH, fehlende Pakete, TLS-Fragmentierung ausserhalb des erfassten Records und andere verschluesselte Metadaten koennen die Erkennung verhindern.
- QUIC-Unterstuetzung bleibt auf die bereits implementierten QUIC-v1/v2 Initial-Pakete und UDP-Zielports 443/8443 begrenzt.
- Keine JA4+-/JA4S-/JA4H- oder vollstaendige Protokoll-DPI-Abdeckung in diesem Schritt.
- Vollstaendige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme bleiben gesonderte Gates.
- Netifyd bleibt bis zu einem gemessenen App-Abdeckungs-/Fehlervergleich eine optionale DPI-Zusatzquelle. Go260 entfernt Netifyd nicht.

Go260 ist ein TLS-Fingerprint-Baustein und keine Gesamtabnahme. Vollstaendige funktionale 1:1-Paritaet bleibt Ziel.

## Verifikation in diesem Go260-Arbeitslauf

Nach dem letzten Code-Stand erfolgreich:

- gezielte TLSFP-/JA3-/JA4-/QUIC-/Native-App-Regressionstests;
- derselbe gezielte Testblock mit `-race`;
- `go test ./... -run '^$' -count=1` (Testkompilierung aller Pakete);
- `go vet ./...` und `go build ./...`;
- statische Linux-Builds fuer amd64, arm64, ARMv7 (`GOARM=7`) und MIPSLE/softfloat;
- OpenWrt-Rezeptvalidierung sowie Paket-Build-Mocks fuer Legacy-Go, versionierte Go-Toolchain und R7800-ARMv7;
- R7800-SDK-Helfermock, OpenWrt-Layout, LuCI-JavaScript- und Init-Shell-Syntax.

`go test ./... -count=1` wurde nach 240 Sekunden extern beendet; nur das
`cmd/trafficchartd`-Paket hatte bis dahin ein Ergebnis ausgegeben. Der komplette
Lauf wird deshalb nicht als bestanden gewertet. Ein vollstaendiger projektweiter
Race-Lauf wurde nicht nachgewiesen. Es wurde kein echter OpenWrt-SDK/IPK-Build
und keine Hardwareabnahme durchgefuehrt.
