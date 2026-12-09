# Go331 – nDPI 4.14: NATS, AMQP und Cassandra

Go331 ergänzt drei weitere generische TCP-Dissectoren aus nDPI 4.14 in der
bestehenden nativen Go-DPI-Pipeline. Die Erkennung erfolgt anhand der
Paket-/Flow-Signaturen und nicht anhand eines Ports allein. Es werden weder
CGO noch `libndpi` oder eine neue Runtime-Abhängigkeit ergänzt.

## Portierte Dissectoren und getrennte IDs

| Protokoll | Netify-ID | Netify-Master-ID | nDPI-4.14-Protokoll-/Detector-ID | Transport |
|---|---:|---:|---:|---|
| NATS | 281 | 281 | 68 | TCP |
| AMQP | 192 | 192 | 192 | TCP |
| Cassandra | 266 | 266 | 264 | TCP |

Die Netify-Labels, IDs und Reverse-Zuordnungen sind in der Registry ergänzt.
Text- und numerische Protokollselektoren verwenden die Netify-ID und werden
auf die entsprechende nDPI-Detector-ID zurückgeführt.

## Paket- und Flowregeln

- **NATS:** Die TCP-Payload beginnt mit einem der nDPI-Kommandopräfixe
  `INFO {`, `CONNECT {`, `PUB `, `SUB `, `UNSUB `, `MSG `, `PING` oder
  `PONG`; im selben Payload muss `CRLF` vorkommen. Die begrenzte
  Prefixvergleichssemantik der nDPI-4.14-Implementierung bleibt erhalten.
  Für die Flow-Einordnung werden IRC-PINGs mit Argument und ein nacktes
  PING/PONG auf TCP/6379 ausgespart, weil diese Signaturen mit bereits
  vorhandenen IRC-/Redis-Pfaden kollidieren.
- **AMQP:** Der gepackte 11-Byte-Frame-Header wird validiert. Der Frame-Typ
  muss `0..3`, das Frame-Längenfeld kleiner als 32768 und die nDPI-
  Längenbedingung erfüllt sein. Class-ID muss `10..110`, Method-ID höchstens
  `120` sein. Der Dissector ist generisch für TCP und erzwingt keinen Port.
- **Cassandra:** Erkannt werden der 19-Byte-Internode-Marker mit Magic
  `0xCA552DFA` sowie ein CQL-STARTUP-Payload mit `CQL_VERSION` an der von
  nDPI geprüften Position 20 Byte vor Payload-Ende. Der feste Internode-Marker
  wird – wie im Referenzdissector – vor den CQL-Paketlimits geprüft. Das CQL-
  Flow-Prüffenster ist auf acht Payload-Pakete und höchstens zwei
  Payload-Pakete je Richtung begrenzt. Die beobachtete nDPI-4.14-C-Bedingung für die Request-/Response-
  Opcode-Validatoren negiert deren Rückgabewerte `1/-1`; sie filtert deshalb
  tatsächlich keine Opcode-Werte. Diese Referenzsemantik wird nicht still
  verändert.

## Capture-Kandidaten

Der Linux-BPF-Standardfilter lässt TCP in beiden Richtungen auf folgenden
zusätzlichen Ports passieren:

- NATS: 4222
- AMQP: 5672
- Cassandra CQL: 9042
- Cassandra Internode: 7000 und 7001

Die Benutzerraum-Dissektoren validieren die Paketdaten; ein Porttreffer allein
klassifiziert keinen Flow. Die drei nDPI-Dissektoren selbst verwenden keine
entsprechende Portbeschränkung. Auf beliebigen Ports benötigen Pakete deshalb
eine passende dynamische/konfigurierte Capture-Freigabe.

## Grenzen / verbleibende Paritätslücken

- **NATS:** Nur die in nDPI enthaltenen Kommandopräfixe und ein CRLF im selben
  Payload werden geprüft. Paketübergreifende Zeilen-Reassembly und NATS-
  Server-/Client-Metadaten sind nicht ergänzt.
- **AMQP:** Es wird der nDPI-Method-Frame-Header geprüft. AMQP-Verbindungs-
  Header-Handshake (`AMQP`-Protokollheader), Frame-Reassembly, Heartbeat-
  Semantik und Channel-/Method-State werden nicht vollständig ausgewertet.
- **Cassandra:** CQL wird über den STARTUP-Marker und die nDPI-Paketfenster-
  Regeln erkannt. Vollständige CQL-Frame-/Opcode-/Stream-Semantik und
  Internode-Nachrichten-Decodierung sind nicht implementiert.
- Für alle drei Protokolle wird kein neuer allgemeiner TCP-Stream-Reassembler
  ergänzt. Der vorhandene Payload wird paketweise untersucht.
- Der BPF-Standardfilter bleibt ein Kandidatenfilter. Verkehr auf anderen
  TCP-Ports wird nur untersucht, wenn er anderweitig zur Capture zugelassen ist.
- Diese drei Dissectoren schließen weitere nDPI-/Netify-Lücken nicht.
  Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.

## Referenzen

- nDPI 4.14 `nats.c`, `amqp.c`, `cassandra.c`:
  https://github.com/ntop/nDPI/tree/4.14/src/lib/protocols
- nDPI 4.14 Protokoll-IDs:
  https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13 `include/nd-protos.h` (Netify-IDs und nDPI-Mapping):
  https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h

## Verifikation

Für Go331 erfolgreich ausgeführt:

- Fokussierte Go331-Parser-/Flow-/ID-/Policy-/BPF-Tests einschließlich der
  vorhandenen Redis- und IRC-Regressionen:
  `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIIdentifiesGo331|TestNativeDPIGo331|TestNetifyGo331|TestNativeCaptureBPFRestrictsDirectTransportPorts|TestNetifyProtocol|TestNativeDPIRecognizesDatabaseServicesByValidatedTCPPayload|TestNativeDPIIRCCredentialsReachBothDPIDirections' -count=1`
- Breitere native DPI-/Netify-/BPF-Regression:
  `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts' -count=1`

Zusätzlich erfolgreich ausgeführt:

- `GOPROXY=off go test ./... -run '^$' -count=1` (Testkompilierung aller Pakete)
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Die vollständige `go test ./...`-Suite, ein echter OpenWrt-SDK-/IPK-Build und
ein Routertest sind mit diesem Schritt nicht bestätigt. OpenWrt-Paketversion
`317` bleibt unverändert.
