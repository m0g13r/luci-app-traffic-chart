# Go266 – erste native, nDPI-inspirierte Protokollgruppe

## Umsetzung

- Eine neue `nativeDPIReader`-Komponente wählt Protokollkandidaten über
  Transport und bekannte Ports aus und prüft dann die jeweilige Payload-Struktur.
- Unabhängige Go-Erkennung für WireGuard, OpenVPN, STUN/TURN, SSH, DHCPv4/v6,
  NTP, CoAP, MQTT und RDP.
- OpenVPN berücksichtigt zusätzlich aktuelle Control-/WKC-Opcodefamilien 10–14.
- TCP-Erkennung verwendet begrenzte Stream-Reassembly für SSH, OpenVPN, MQTT
  und RDP; UDP-Erkennung validiert feste Header, Längen und TLV-Optionen.
- AF_PACKET-BPF-Capture nimmt die zusätzlichen Kandidatenports für IPv4 und
  IPv6 auf; Go validiert den eigentlichen Protokollinhalt.
- Capture veröffentlicht kurzlebige Flow/App-Zuordnungen atomar in
  `OUT_DIR/dpi.map` plus `.ver`. Die Tabelle ist auf 4096 Zeilen begrenzt;
  Peer-/Streamzustände haben TTL- und Größenlimits.
- Der Aggregator lädt versionierte DPI-Zuordnungen und nutzt sie nur als
  Fallback nach konkretem Netify, DNS/SNI und Domain-App-Regeln, aber vor den
  TLS-Stack-Fingerprint-Fallbacks. Abgelaufene `native-dpi`-Labels werden neu
  bewertet und bleiben nicht dauerhaft an Conntrack-Flows hängen.
- `apps=0` startet den DPI-Reader nicht; die vorhandene Statistik und
  Conntrack-Byte-/Paketzählung bleiben unverändert.
- Die Runtime bleibt CGO-frei. Es wird keine libndpi-Bibliothek oder deren
  Quellcode, Signaturtabellen bzw. dual-lizenzierte DNS/TLS/QUIC-Dissektoren
  übernommen. Ein separater Design-Reference-Notice dokumentiert dies.

## Regressionstests

- WireGuard message types, exakte Längen, reservierte Bytes und Padding.
- OpenVPN UDP/TCP-Header, bestätigter Peer für Datenpakete, Control-Opcode-
  Familien bis 14 und TCP-Length-Framing.
- STUN/TURN Magic Cookie, Headerlänge, TLV-Padding und Methodenerkennung.
- SSH-2.0/1.99 Identification, begrenzte Server-Pre-Banner und ungültige Bytes.
- DHCPv4 BOOTP-Cookie/Message-Type-Option und DHCPv6 Option-TLVs.
- NTP-Version/Mode, CoAP-Version/Tokenlänge, MQTT Fixed Header/Remaining
  Length/CONNECT, RDP TPKT/X.224.
- IPv4/IPv6 BPF-Kandidaten für Protokollports.
- Native DPI Map Publication/Expiry/Parsing, Flow-Reverse-Tuple-Lookup und
  Aggregator-Ende-zu-Ende-Zuordnung.
- Konkrete Domain-App-Zuordnung hat Vorrang vor nDPI-inspirierter Erkennung.

## Verifikation in dieser Arbeitsumgebung

- Gezielte Parser-, Map-, Aggregator- und BPF-Tests: PASS.
- Paketweite Testkompilierung, `go vet ./...`, `go build ./...`: werden für
  diesen Release separat ausgeführt.
- Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE/softfloat sowie OpenWrt-Mocks
  werden separat geprüft.
- Vollständige Projekt-Laufzeittests, echter SDK/IPK-Build und Hardwaretest
  sind eigenständige Gates und werden nur als bestanden markiert, wenn sie
  tatsächlich abgeschlossen wurden.

## Grenzen

- Dies ist eine erste Protokollgruppe, keine vollständige nDPI-Abdeckung.
- MQTT über TLS, CoAP über DTLS, QUIC-1RTT-verschlüsselte Frames und weitere
  verschlüsselte Protokollvarianten werden nicht aus ihrem Port erraten.
- Die App-Namen sind Protokollfamilien (z. B. WireGuard/OpenVPN/SSH), keine
  Garantie für konkrete Endbenutzer-Anwendungen. Domain- und Netify-Labels
  behalten Vorrang.
- Falsch-Positiv-/Falsch-Negativ-Raten müssen auf realem Traffic gegen
  Netifyd gemessen werden, bevor Netifyd aus dem Standardbetrieb entfernt wird.
- Vollständige funktionale 1:1-Parität bleibt verbindliches Ziel.
