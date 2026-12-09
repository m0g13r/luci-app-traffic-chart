# Go326 – Native DPI: XMPP/Jabber und DCE/RPC aus nDPI 4.14

Go326 nutzt die vom Nutzer genannten `go-ndpi`- und `go-dpi`-Projekte als
Referenz und portiert zwei bislang fehlende generische TCP-/UDP-Dissektoren in
die vorhandene native Go-DPI-Pipeline. Es werden weder Quelltexte noch
CGO-/C-Bibliotheksabhängigkeiten aus diesen Projekten eingebunden.

## Portiert

- Generischer TCP-Dissector für XMPP/Jabber anhand der Paketmuster aus dem
  öffentlichen nDPI-4.14-`jabber.c`:
  - XML-Stream-Header mit Jabber-Stream-Namespace, Single-/Double-Quote
  - `<presence ...>` mit Jabber-Protokoll-Namespace
  - `<iq type='...'>` mit Commands-Namespace
  - abschließendes `</stream:stream>`
  - Legacy Jabber SSL framing mit der nDPI-Paket-Counter-Schwelle
- Generischer DCE/RPC-Dissector gemäß den öffentlichen nDPI-4.14-Prüfungen:
  - verbindungsorientierter TCP-PDU-Header (Version 5, Pakettyp, Fragmentlänge)
  - verbindungsloser UDP-PDU-Header (Version 4, Typ-/Flag-/Endian-/Float-Felder
    und Fragmentlänge)
- Netify-Protokollregistry und Reverse-Map:
  - Netify `XMPP` ID 67 -> nDPI `JABBER` Detector-ID 67
  - Netify `RPC` ID 127 -> nDPI `DCERPC` Detector-ID 370
- Protokollfilter akzeptieren `XMPP` und `RPC` und wenden die richtige
  nDPI-interne Detector-ID an.
- Beide Labels durchlaufen den normalen Flow-State-/`dpi.map`-Pfad; die Tests
  prüfen die Netify App-, Protocol- und Master-ID-Felder.

## Referenzprojekte und Auswahl

- `github.com/fs714/go-ndpi`: Apache-2.0, CGO-Wrapper um nDPI 4.4.0 mit
  installierten nDPI-/pcap-/MaxMind-C-Bibliotheken. Nicht als Runtime-
  Abhängigkeit übernommen: Der bestehende OpenWrt-Build ist `CGO_ENABLED=0`
  und das Projekt zielt auf nDPI 4.14.
- `github.com/mushorg/go-dpi`: MIT, modularer Flow-/Classifier-Aufbau und
  nützliche Heuristikreferenzen; der dortige nDPI-Wrapper baut auf nDPI 3.2,
  bindet per CGO und ist auf IPv4/unfragmentierte Pakete beschränkt. Keine
  direkte Abhängigkeit übernommen.
- Für das Erkennungsverhalten wurden stattdessen die öffentlichen
  `ntop/nDPI`-Quellen auf `4.14-stable` (`jabber.c`, `dcerpc.c`,
  `ndpi_protocol_ids.h`) und die Netify-ID-Zuordnung aus
  `Open-Core-Initiative/netify-agent` `4.5.13-final` (`include/nd-protos.h`)
  verglichen.

## Grenzen

- XMPP wird auf dem einzelnen TCP-Payload geprüft. TCP-Segment-Reassembly für
  auf mehrere Pakete verteilte XML-Elemente ist nicht Teil dieses Blocks.
- Die spezifische Truphone-Unterprotokoll-Verfeinerung des nDPI-Jabber-
  Dissektors ist nicht portiert.
- DCE/RPC wird nur dann erkannt, wenn die vollständige relevante PDU im
  aktuellen TCP-/UDP-Payload liegt. Es gibt keine DCE/RPC-PDU-Fragment-
  Reassembly über mehrere Transport-Pakete.
- Das ist keine vollständige nDPI-4.14-Portierung und keine vollständige
  Netify-Agent-v5.2-Parität.

## Verifikation

- XMPP-Paketmuster, nicht passende XML-Payloads und Legacy-Paket-Counter.
- DCE/RPC TCP-/UDP-PDU-Längen und ungültige/reservierte Felder.
- End-to-End-Aufruf `processPacket` einschließlich `dpi.map`-IDs.
- Netify->nDPI Reverse-Mapping und Protokollfilter für XMPP/RPC.
Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetifyProtocolRegistryCarriesApplicationAndMasterIDs|TestNetifyDOHAndDOQKeepNetifyAndNDPIIDNamespacesSeparate|TestNetifyProtocol' -count=1`
- `GOPROXY=off go test ./internal/traffic -run '^$' -count=1` (Testkompilierung)
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Eine vollständige Paket-/Projekttestsuite, ein OpenWrt-SDK-/IPK-Build und ein
Routertest sind nicht durch diese Prüfung abgedeckt.
