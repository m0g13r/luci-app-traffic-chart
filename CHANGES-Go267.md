# Go267 – nDPI-inspirierte native Protokollerkennung erweitert

## Umsetzung

- Erweiterung der eigenständigen Go-Protokollfamilien um mDNS, LLMNR,
  SSDP/UPnP, SIP, SNMP und TFTP.
- mDNS und LLMNR verwenden die vorhandene strikte DNS-Wire-Dekodierung;
  BPF-Kandidaten sind UDP/5353 bzw. UDP/5355.
- SSDP validiert die HTTP-artige Startzeile und erforderliche HOST/ST/NT/MAN/NTS-
  Header statt nur UDP/1900 als Erkennungsmerkmal zu verwenden.
- SIP validiert Request-/Statuszeile, Via/From/To/Call-ID/CSeq, Max-Forwards,
  kompakte Header-Aliase sowie Content-Length; TCP erhält begrenzte Reassembly.
- SNMP erkennt v1/v2c/v3-Nachrichten über einen begrenzten BER-TLV-Parser.
  BER-Längen werden ohne Integer-Overflow und ohne out-of-bounds-Slices geprüft.
- TFTP validiert RRQ/WRQ, DATA/ACK/ERROR und RFC-2347-OACK/Optionen.
  Nach RRQ/WRQ wird der dynamische Server-TID an Client-IP/-Port und Server-IP
  gebunden; fremde dynamische Ports werden abgewiesen.
- Der IPv4-/IPv6-BPF-Filter berücksichtigt die zusätzlichen Protokollports.
  Für TFTP nimmt er nach RRQ/WRQ den Client-TID und nach der ersten gültigen
  Serverantwort auch den ausgehandelten Server-TID dynamisch auf. Beide Ports
  werden nach Ablauf der begrenzten Sitzung wieder entfernt; Go validiert
  zusätzlich Endpunkte, TIDs und Opcode. Es wird kein allgemeiner UDP-Capture
  geöffnet.
- DHCPv4 akzeptiert gültige BOOTP-Hardware-Adresslängen von 1 bis 16 statt
  ausschließlich Ethernet/6.
- Capture-Writer und Aggregator verwenden denselben `native_dpi_map`-Pfad:
  UCI-/Environment-Override oder `OUT_DIR/dpi.map` als Default.
- OpenWrt-Version, Paket-Build-Mocks, README, Paritätsmatrix und nDPI-Design-
  Reference-Notice auf Go267 aktualisiert.
- Keine libndpi-Bibliothek, kein nDPI-Quellcode, keine Signaturtabellen und
  keine dual-lizenzierten DNS/TLS/QUIC-Dissektoren übernommen. Die neuen
  Parser sind eigenständige Go-Implementierungen anhand öffentlicher
  Protokollspezifikationen; der Build bleibt CGO-frei.

## Regressionstests

- mDNS-/LLMNR-DNS-Wire-Validierung und IPv4-/IPv6-BPF-Portkandidaten.
- SSDP M-SEARCH/NOTIFY/Response-Header sowie fehlende Pflichtfelder.
- SIP Request, kompakte Header-Aliase, CSeq-Nummer/Methode und fehlerhafte
  Header-/Length-Fälle.
- SNMP v1/v2c BER-PDU, trailing bytes, ungültige und überlaufende BER-Längen.
- TFTP RRQ/WRQ mit Optionen, ungerades OACK-Wireformat, Server-TID-Aushandlung,
  DATA/ACK, fremder Server-TID, Ablauf und dynamische IPv4-/IPv6-BPF-Kandidaten.
- Maximal 256 dynamische TFTP-Transferports: BPF-Filteraufbau, IPv4-/IPv6-
  Zulassung beider Richtungen, 128-Sitzungsgrenze und Ablehnung von Updates
  oberhalb des Limits; klassische BPF-JA-Sprungtrampoline.
- DHCPv4 BOOTP-Hardware-Längen-Grenzen.
- Native DPI Map: UCI-/Environment-Override, atomare Veröffentlichung,
  Ablauf, Reverse-Tuple und Aggregator-Fallback.
- Bestehende Netify-/Domain-/DNS-/SNI-Priorität bleibt erhalten.

## Grenzen

- Die Labels kennzeichnen Protokollfamilien, nicht automatisch konkrete Apps
  wie Spotify, Teams oder YouTube.
- SNMP wird als BER-Nachrichten-/PDU-Hülle validiert; vollständige MIB- und
  VarBind-Semantik ist nicht implementiert.
- SIP-TLS, MQTT über TLS und CoAP über DTLS werden nicht als Klartext erkannt.
- TFTP dynamische Transferpakete werden nur nach einem beobachteten RRQ/WRQ
  und gebundenem Server-TID klassifiziert.
- Netifyd bleibt optionale Vergleichsquelle, bis reale False-Positive-/False-
  Negative-Raten und Coverage gegen vorhandene Netify-Ergebnisse gemessen sind.
- Vollständige funktionale 1:1-Parität bleibt verbindliches Ziel.

## Verifikation in dieser Arbeitsumgebung

- Gezielte native-DPI-, Map-Override-, IPv4-/IPv6-BPF- und dynamische TFTP-
  Filtertests: PASS.
- Dieselbe gezielte Testgruppe mit Race Detector: PASS.
- Paketweite Testkompilierung (`go test ./... -run '^$' -count=1`): PASS.
- `go vet ./...`, `go build ./...` und `go mod verify`: PASS.
- Statische Linux-Builds: AMD64, ARM64, ARMv7/GOARM=7 und
  MIPSLE/GOMIPS=softfloat: PASS.
- OpenWrt-Rezeptprüfung; Layout-/Paket-Rezeptintegration: PASS.
- Legacy- und versionierter Go-Paket-Build-Mock sowie R7800-ARMv7-
  Paket-Build-Mock: PASS (Build/Prepare und Build/Compile; kein IPK erzeugt).
- R7800-SDK-Helfermock sowie Shell- und LuCI-JavaScript-Syntax: PASS.

Der vollständige Lauf `go test ./... -count=1` wurde für diesen Release nicht
als abgeschlossen nachgewiesen und wird daher nicht als bestanden gewertet.
Ein echter OpenWrt-SDK/IPK-Build, Installation auf Router-Hardware sowie
NSS/PPE-Hardware- und Traffic-Accounting-Abnahme bleiben separate Gates.
Paket-Build-Mocks sind kein Ersatz für einen echten SDK/IPK-Build.
