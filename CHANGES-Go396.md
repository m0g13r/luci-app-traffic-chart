# Go396 – SCTP RE-CONFIG / Stream Reconfiguration (RFC 6525)

## Änderung

Go396 erweitert den SCTP-Diameter-Dissector um den RE-CONFIG-Chunk (Typ 130)
und die sechs RFC-6525-Parameter:

- Type 13, Outgoing SSN Reset Request: Request-/Response-Sequenznummer,
  Sender's Last Assigned TSN und optionale Stream-IDs werden dekodiert.
- Type 14, Incoming SSN Reset Request: Request-Sequenznummer und optionale
  Stream-IDs werden dekodiert und als ausstehende Peer-Anforderung geführt.
- Type 15, SSN/TSN Reset Request: wird als richtungsübergreifender
  Association-Reset-Request geführt.
- Type 16, Re-configuration Response: Sequenznummer, Result und optionales
  Sender-/Receiver-Next-TSN-Paar werden dekodiert. Result 0/1 schließt die
  passende Operation erfolgreich ab, Result 6 hält sie als „In progress“
  offen, Result 2–5 beendet sie ohne Reassembly-Verwerfung.
- Types 17/18, Add Outgoing/Incoming Streams: Stream-Anzahl und Request-
  Sequenznummer werden strukturell dekodiert; das ausgehandelte Stream-Limit
  wird noch nicht im Association-Modell geführt.

Die RE-CONFIG-Parameterkombinationen werden auf die in RFC 6525 Abschnitt 3.1
zugelassenen Einzel- und Zweierkombinationen begrenzt. Die Parameter-TLV-
Längen, 32-Bit-Padding-Schritte, feste Feldlängen und Response-Result-Codes
werden validiert; Padding-Inhalte außerhalb der deklarierten TLV-Länge werden
ignoriert. Unbekannte Parameter folgen den RFC-4960-Action-Bits (skip/continue
oder stop processing).

Ausstehende Reset-Anforderungen werden je kanonischer SCTP-Endpunkt-Tupel-
Richtung und Request-Sequenznummer gehalten. Eine erfolgreiche Stream-Reset-
Antwort verwirft die betroffenen DATA- und I-DATA-Reassembly-Kontexte in der
richtigen Senderichtung; ein Association-Reset verwirft beide Richtungen. Ein
Outgoing-Reset-Request mit passender Response-Sequenznummer bestätigt eine
vorherige Incoming-Reset-Anforderung implizit. Das Zurücksetzen erfolgt erst,
wenn der ausgehende Request selbst eine erfolgreiche Antwort erhalten hat.

Die Ressourcen sind begrenzt: maximal 128 ausstehende RE-CONFIG-Requests und
60 Sekunden TTL. Die bestehenden DATA-/I-DATA-Reassembly-Grenzen bleiben
unverändert.

## Tests ergänzt (nicht ausgeführt)

`go/internal/traffic/native_dpi_go396_sctp_reconfig_test.go` ergänzt Fälle für
Parameterformate, erlaubte/verbotene Parameterkombinationen, Incoming-/Outgoing-
Reset-Kopplung, „In progress“, erfolgreiche richtungsgebundene Stream-Resets,
Association-Reset mit Next-TSN-Paar, Padding und ungültige TLV-/Result-Werte.

## Grenzen

Dies ist eine DPI-Reassembly-Teilportierung, keine vollständige SCTP-
Association-Engine. INIT/INIT-ACK Supported-Extensions-Aushandlung,
Verification-Tag-Lebenszyklus, monotoner Request-Sequenznummern-/Replay-State,
die Ein-Request-in-flight-Regel, RTO-/Retransmissions-Timer und SACK-/Cumulative-
TSN-/Deferred-Reset-Queue fehlen. Der in Type 13 gelesene Sender's Last Assigned
TSN wird noch nicht gegen eine Association-Acknowledgment-Grenze abgearbeitet;
das Modul verwirft seine lokalen Reassembly-Kontexte nach bestätigtem Abschluss.
Type 17/18 ändern noch keine Stream-Anzahl oder zulässigen Stream-IDs. Pro
klassischer DATA-Richtung gibt es weiterhin nur einen Nachrichtenkontext;
die Association-Zuordnung basiert auf Endpunkten, Ports und Richtung statt auf
einem vollständigen INIT-/Tag-State. ABORT-/Protocol-Violation-Signalisierung,
Socket-API-Events und vollständige nDPI-SCTP-Callback-/Metadatenparität bleiben
offen. Vollständige nDPI-/Netify-Agent-1:1-Parität ist nicht erreicht.

## Abnahme

Geänderte Go-Dateien mit `gofmt` formatiert. Nicht ausgeführt: `go test`,
`go vet`, Go-Build, `-race`, OpenWrt-SDK-/IPK-Build, Live-Capture und
Router-/Hardwaretests.

Referenz: [RFC 6525 – SCTP Stream Reconfiguration](https://www.rfc-editor.org/rfc/rfc6525.html),
insbesondere Abschnitte 3.1, 4 und 5.
