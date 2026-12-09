# Go333 – Kerberos-AS-REQ-/TGS-REQ-Metadaten aus nDPI 4.14

Go333 erweitert die in Go332 portierte Kerberos-Erkennung um die begrenzte
Identitätsmetadatenextraktion des nDPI-4.14-Kerberos-Dissectors. Die native
Implementierung bleibt reines Go; es werden weder CGO noch `libndpi` oder eine
neue Laufzeitabhängigkeit ergänzt.

## Portierte Metadaten

| Nachricht | Feld | Portierung |
|---|---|---|
| AS-REQ (`0x0A`) | Realm / Domain | ASN.1-Marker- und Offset-Suche entsprechend `kerberos.c` |
| AS-REQ (`0x0A`) | Username | Principal-Komponenten; `host`-/`ldap`-Servicekomponenten werden übersprungen |
| AS-REQ (`0x0A`) | Hostname | Principal-Komponente mit abschließendem `$` |
| TGS-REQ (`0x0C`) | Realm / Domain | Service-Principal-Realm aus dem nDPI-Offsetpfad |

Die Auswertung verwendet denselben TCP-Längenpräfix-/Reassembly-Payload wie die
Go332-Erkennung. UDP-Datagramme werden einzeln ausgewertet. Die Felder werden
auf 63 druckbare ASCII-Zeichen begrenzt; nicht druckbare Quellbytes werden wie
bei `krb_strncpy_lower()` zu `?`, ASCII-Großbuchstaben zu Kleinbuchstaben.
Pro Flow bleibt der erste nichtleere Wert jedes Feldes erhalten.

## Metadaten-Hand-off

- `nativeDPIDetectionFlowState` hält Domain, Hostname und Username getrennt.
- Beide Tuple-Richtungen erhalten die Metadaten in `dpi.map`.
- `dpi.map` bekommt für Kerberos-Metadaten ein eigenes neunspaltiges Format:
  Key, App, Netify-ID, Master-ID, Risk-Bits, Ablaufzeit und drei hex-kodierte
  Metadatenfelder.
- Der Map-Reader akzeptiert das neue Format nur für `Kerberos`, validiert
  Hex-Encoding, Feldlänge und druckbare Zeichen und hält die bisherigen
  3-/5-/6-/10-Spaltenformate unverändert.
- Die Aggregator-Auflösung führt gleichlautende Forward-/Reverse-Metadaten
  zusammen und verwirft widersprüchliche Werte.
- Flow-Ausgaben erhalten optionale JSON-Felder `kerberos_domain`,
  `kerberos_hostname` und `kerberos_username`, auch wenn ein stärkerer
  App-Label-Resolver den sichtbaren App-Namen liefert.

## Bewusst offen

- TGS-REP (`0x0D`) Domain-/Hostname-/Username-Extraktion über `krb_parse()` ist
  nicht portiert.
- Der nDPI-`extra_packets_func`-Callback nach AS-REQ/TGS-REQ, einschließlich
  seiner Antwortverarbeitung und Fünf-Paket-Semantik, ist nicht portiert.
- Vollständige RFC-4120-ASN.1-Decodierung, Ticketvalidierung,
  Preauthentication-Auswertung und Kryptografie sind nicht implementiert.
- Kerberos-Metadaten werden aus dem erkannten Paket-/Stream-Frame extrahiert;
  kein Ticketinhalt wird entschlüsselt.
- Netify-ID / Master-ID / nDPI-Detector-ID bleiben wie in Go332 bei 111 / 111 / 111.
  Policy- und Capture-Verhalten wurden nicht geändert.
- OpenWrt-Paketversion `317` bleibt unverändert; SDK-/IPK-Build und Routertest
  wurden in diesem Schritt nicht durchgeführt.

## Referenzen

- nDPI 4.14 Kerberos-Dissector:
  https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/kerberos.c
- nDPI 4.14 Protokoll-IDs:
  https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13 Protokollzuordnung:
  https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h

## Verifikation

Für Go333 erfolgreich ausgeführt:

- Kerberos-Metadatenparser, AS-REQ-/TGS-REQ-Fälle, Hostname-/Username-/Realm-
  Extraktion, TCP-/UDP-Pfade, `dpi.map`-Roundtrip, Aggregator-Metadaten und
  ungültige Mapfelder: `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIGo333' -count=1`
- Breitere native DPI-/Netify-/BPF-Regression:
  `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts' -count=1`
- Testkompilierung aller Pakete: `GOPROXY=off go test ./... -run '^$' -count=1`
- Build aller Pakete: `GOPROXY=off go build ./...`
- Vet aller Pakete: `GOPROXY=off go vet ./...`

Die vollständige `go test ./...`-Testsuite wurde in diesem Schritt nicht
vollständig ausgeführt. Ein echter OpenWrt-SDK-/IPK-Build und Routertest wurden
ebenfalls nicht durchgeführt.
