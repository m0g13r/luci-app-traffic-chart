# Go337 – Diameter, DNSCrypt, H.323, SOCKS und ZeroMQ aus nDPI 4.14

Go337 ergänzt fünf weitere native Go-DPI-Dissectoren anhand der öffentlichen
nDPI-4.14-Quellen: Diameter, DNSCrypt, H.323, SOCKS und ZeroMQ. Die vorhandene
Netify-Protokoll-ID, nDPI-Detector-ID und Master-ID bleiben getrennte
Namensräume. Es wurden weder CGO noch `libndpi` oder neue Laufzeitabhängigkeiten
eingeführt.

## Portierte Paketprüfungen

| App | Netify-ID / Master | nDPI-Detector-ID | Quellregel |
|---|---:|---:|---|
| Diameter | 237 / 237 | 237 | TCP; mindestens 20 Byte; Version `1`; Flags exakt `0x80`, `0x40`, `0x20` oder `0x10`; acht nDPI-Command-Codes |
| DNSCrypt | 269 / 269 | 208 | TCP oder UDP; v1 Magic `r6fnvWj8` ab 64 Byte oder Resolver-Ping ab Offset 13; höchstens acht Payload-Pakete und Ausschluss nach je einem Payload-Paket beider Richtungen |
| H.323 | 158 / 158 | 158 | TCP: vollständiger längengleicher TPKT größer 20 Byte plus H.245-OID oder Q.931-Header; UDP: Port 1719 plus H.225-RAS-OID und Payload größer 20 Byte |
| SOCKS | 172 / 172 | 172 | generisches TCP; SOCKS4- oder SOCKS5-Anfrage-/Antwortsequenz mit nDPI-Stages; Ausschluss ab Payload-Paket 10 |
| ZeroMQ | 177 / 177 | 177 | generisches TCP; nDPI-Zwei-Paket-Signaturen (`01 02`/`01 01`, `flow`-Hello/Antwort und Signaturpaare); Prüfung bis zum nDPI-Paketfenster `packet_counter > 10` |

## Quellgetreue Details und Grenzen

- Diameter folgt `is_diameter()` aus nDPI 4.14 exakt. Dazu gehört die im
  Original verwendete Command-Code-Berechnung mit `<< 8` sowohl für das erste
  als auch das zweite Command-Code-Byte. Ein zusätzliches Length-/AVP-Parsing
  wurde nicht ergänzt, weil der Dissector es an dieser Stelle ebenfalls nicht
  ausführt. Der Detector ist TCP-only.
- DNSCrypt prüft die beiden direkten Signaturen vor seinem Flow-Fenster. Bei
  sonstigen Payloads wird nach mindestens einem Paket in beiden Richtungen
  oder beim achten Payload-Paket ausgeschlossen. Es wird keine
  DNSCrypt-Entschlüsselung und keine Resolver-Konfiguration ausgewertet.
- H.323 bleibt bei den von nDPI geprüften H.245-/H.225-Q.931-TCP-Markern und
  dem H.225-RAS-UDP-Marker. Dynamische H.323-Medien- und RTP-Kanäle werden
  damit nicht automatisch als H.323 klassifiziert.
- SOCKS4/SOCKS5 wird als gerichteter Handshake portiert. SOCKS4 nimmt die
  Antwortcodes `0x5a` bis `0x5d`; SOCKS5 nimmt die nDPI-Requests und eine leere
  oder `05 00`-Antwort an. Die Flowzustände halten nur zwei Stage-Bytes.
- ZeroMQ folgt dem Zwei-Payload-Prüfpfad des C-Dissektors. Der erste
  TCP-Payload wird auf höchstens zehn Bytes begrenzt gespeichert; weitere
  Paketdaten werden nicht gepuffert. Es wird keine ZeroMQ-Stream-Reassembly
  ergänzt.
- Keine dieser fünf Erkennungen erhält eine allgemeine TCP-Reassembly. Alle
  Signaturen werden anhand des vorhandenen Paket- bzw. begrenzten Flowzustands
  geprüft.

## Netify-/nDPI-Identität

| App | Netify-ID | Netify-Master-ID | nDPI-4.14-Detector-ID |
|---|---:|---:|---:|
| Diameter | 237 | 237 | 237 |
| DNSCrypt | 269 | 269 | 208 |
| H.323 | 158 | 158 | 158 |
| SOCKS | 172 | 172 | 172 |
| ZeroMQ (`ZMQ`) | 177 | 177 | 177 |

Vorwärtszuordnung, `netifyDetectorByProtocolID`-Reverse-Mapping sowie
Text-/numerische Policy-Selektoren sind ergänzt. Die Netify-ID-Referenz ist die
veröffentlichte Agent-4.5.13-Protokolltabelle (`nd-protos.h`); daraus wird
keine vollständige Quellcodeparität des Agent-v5.2.0-Adapters abgeleitet.

## Capturefilter

Der IPv4-/IPv6-BPF-Kandidatenfilter wurde erweitert:

- TCP: 1080 (SOCKS), 1720 (H.323), 3868 (Diameter), 5443 (DNSCrypt-Kandidat)
  und 5555 (häufiger ZeroMQ-Port-Kandidat). TCP/443 war bereits über die
  vorhandene TLS-Portliste enthalten.
- UDP: 1719 (H.323 RAS) und 5443 (DNSCrypt-Kandidat). UDP/443 war bereits
  enthalten.
- DNSCrypt, SOCKS und ZeroMQ haben im nDPI-Dissector keinen entsprechenden
  festen Portgate. Die genannten Ports sind daher Capture-Kandidaten, keine
  zusätzliche Klassifizierungsbedingung. Andere Ports werden nur erfasst,
  wenn sie bereits anderweitig oder benutzerdefiniert freigegeben sind.
- Diameter ist im nDPI-4.14-Dissector TCP-only. UDP/3868 wird nicht als
  Diameter-Kandidat geöffnet oder klassifiziert.

## Tests und Verifikation

Neue Go337-Tests prüfen die fünf Protokolle über `processPacket`,
Netify-Vorwärts-/Rückwärtszuordnung, Master-IDs, Text-/numerische
Policy-Include und Exclude, fehlerhafte Header, DNSCrypt-Flowfenster,
SOCKS4-/SOCKS5-Handshakes, SOCKS-Paketlimit, alle portierten ZeroMQ-
Zwei-Paket-Signaturen und den begrenzten ZeroMQ-Flowzustand. Linux-BPF-Tests
prüfen die neuen IPv4-/IPv6-Portkandidaten einschließlich der bewusst nicht
geöffneten UDP/3868-Variante.

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIIdentifiesGo337|TestNetifyGo337|TestNativeDPIGo337|TestNativeCaptureBPFIncludesGo337' -count=1`
- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts|TestNativeCaptureBPFIncludesGo33' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1`
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Der unselektierte `GOPROXY=off go test ./... -count=1 -timeout=150s`-Lauf
wurde versucht, lief aber in das Tool-Zeitlimit: `cmd/trafficchartd` meldete
Erfolg, für `internal/traffic` kam kein Abschlussresultat. Deshalb gilt die
vollständige Testsuite nicht als bestanden. Das separate
`internal/traffic/libinjection`-Paket wurde vollständig getestet und bestand.
Race-Test und echter OpenWrt-SDK-/IPK-Build bzw. Routertest sind ebenfalls
nicht als bestanden bestätigt; die Paketversion bleibt `317`.

## Referenzen

- nDPI 4.14 Dissectoren:
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/diameter.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/dnscrypt.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/h323.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/socks45.c
  - https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/zeromq.c
  - https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13-Protokolltabelle:
  - https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h
