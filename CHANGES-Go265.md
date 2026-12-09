# Go265 – QUIC Retry und Initial-Handshake-CID-Wechsel

## Umsetzung

- QUIC Retry wird für v1 und v2 als eigener Long-Header-Pakettyp erkannt.
- Retry wird nur einem zuvor authentifizierten Client Initial zugeordnet:
  Reverse-5-Tupel, QUIC-Version und Retry-Destination-CID müssen zum
  gespeicherten Client-SCID passen; mehrdeutige Kandidaten werden verworfen.
- Der Retry Integrity Tag wird mit dem versionsspezifischen RFC-Verfahren und
  dem ursprünglichen Client Initial DCID als ODCID geprüft. Ungültige Tags,
  leere Retry-Tokens, ein Retry-SCID gleich dem ODCID, ein zweiter Retry oder
  ein Retry nach dem ersten Server Initial ändern den Verbindungszustand nicht.
- Das Retry-Token wird nicht im Klartext dauerhaft gespeichert. Go hält Länge
  und SHA-256-Fingerprint und prüft damit die Tokenbytes aller nachfolgenden
  Client Initial-Pakete.
- Nach einem gültigen Retry werden die Initial-Secrets aus der Retry-SCID
  abgeleitet. Die ursprüngliche DCID bleibt für Retry-Integrität und Flow-Key
  erhalten.
- Nach dem ersten Server Initial darf der Client seine Paket-DCID auf die
  Server-SCID umstellen. Die Initial-Secrets bleiben dabei an die zuvor
  abgeleitete Initial-Key-DCID gebunden.
- Für passive Capture-Reihenfolge werden zusätzlich bereits gesendete Client
  Initials auf der unmittelbar vorher gültigen DCID akzeptiert, selbst wenn
  das erste Server Initial schon beobachtet wurde. Nach Retry ist das die
  Retry-SCID, ohne Retry die ursprüngliche Client-DCID. Die Paket-AEAD und die
  unveränderte Client-SCID müssen trotzdem passen; die Vor-Retry-ODCID wird
  nach einem Retry nicht als Alias akzeptiert.
- Client- und Server-SCID werden getrennt und stabil geführt. Ein späteres
  Initial-Paket mit einer unerwartet geänderten Source-CID wird verworfen.
- Die Initial-Paketnummern werden über Retry hinweg weitergeführt. Go setzt den
  Packet-Number-Space nach Retry ausdrücklich nicht zurück.
- Ein Null-Längen-Retry-SCID wird als gültiger CID-Wert unterstützt; der
  `initialKeyDCIDSet`-Marker unterscheidet ihn von einem nicht initialisierten
  Schlüsselfeld.
- Der Retry-/CID-Pfad verwendet weiterhin die bestehenden Zeit-, Speicher-,
  Tuple-, Versions- und CID-Grenzen. Conntrack-Zähler und Aggregator-Byte- und
  Paketzahlen bleiben unverändert.

## Regressionstests

- RFC 9001 Appendix A.4 QUIC-v1 Retry Integrity-Testvektor.
- RFC 9369 Appendix A.4 QUIC-v2 Retry Integrity-Testvektor.
- Fehlerhafter Integrity Tag, leeres Token, falscher Retry-CID, zweiter und
  verspäteter Retry werden verworfen.
- Client Initial nach Retry: geänderte DCID, unveränderte SCID, exakt passendes
  Retry-Token und fortgesetzte Packet Number.
- Server Initial nach Retry wird nur mit den Retry-SCID-abgeleiteten Secrets
  akzeptiert, nicht mit den Vor-Retry-Secrets.
- CID-Änderung des Client Initial nach dem ersten Server Initial wird auf die
  Server-SCID umgestellt, ohne die Initial-Key-DCID zu ändern.
- Bereits vor dem Server Initial gesendete, aber danach beobachtete Client
  Initials auf der unmittelbaren Vorgänger-DCID bleiben dem bestehenden Flow
  zugeordnet; spätere Pakete auf der Server-SCID ebenso.
- Falsche CID, falsche Tokenbytes, falscher Schlüssel und fremdes Reverse-Tuple
  erzeugen keine TLS-/App-Zuordnung.
- V1 und v2, inklusive Null-Längen-Retry-SCID, sind abgedeckt.
- Ein injizierter ungültiger Token-Offset wird vor der Längenrechnung abgewiesen
  und kann weder panicen noch Flow-Metadaten aktualisieren.

## Verifikation in dieser Arbeitsumgebung

- `go test ./internal/traffic -run 'TestQUICRetry|TestQUICInitialDCID|TestQUICServerInitial|TestQUICV1|TestQUICV2' -count=1`: bestanden.
- `go test ./internal/traffic -run 'TestQUIC|TestTLS|TestNativeCapture' -count=1`: bestanden.
- Derselbe QUIC-/TLS-/Capture-Lauf mit `-race`: bestanden.
- `go test ./... -run '^$'`: alle Pakete erfolgreich testkompiliert.
- `go vet ./...`, `go build ./...` und `go mod verify`: bestanden.
- Statische Linux-Builds: AMD64, ARM64, ARMv7 (`GOARM=7`) und MIPSLE/softfloat: werden für diesen Stand separat verifiziert.
- OpenWrt-Rezept/Layout, Legacy-/versionierte Go-Paketmocks und R7800-ARMv7-Mock: werden für diesen Stand separat verifiziert.
- Der vollständige Lauf `go test ./...` ist in diesem Release nicht als bestanden ausgewiesen.
- Echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwaretest sind keine Bestandteile der Host-Prüfung.

## Grenzen

- Go265 verfolgt Retry und CID-Änderungen während des Initial-Handshakes.
- Spätere 1-RTT-`NEW_CONNECTION_ID`-/`RETIRE_CONNECTION_ID`-Frames,
  1-RTT-CID-Rotation und Netzwerkpfad-Migration sind nicht implementiert oder
  durch diesen Release nachgewiesen. Dafür wären 1-RTT-Schlüssel und eine
  weitergehende Frame-/Connection-State-Verarbeitung erforderlich.
- TLS-Handshake-Nachrichten jenseits der sichtbaren ClientHello-/ServerHello-
  Informationen werden nicht entschlüsselt.
- Vollständige DPI-Signaturabdeckung, empirischer Netify-Vergleich, kompletter
  Gesamttest, echter SDK/IPK-Build und Hardwareabnahme bleiben offen.

Vollständige funktionale 1:1-Parität bleibt verbindliches Ziel.
