# Go405 – BitTorrent-Erkennung

Erste Erweiterung der Erkennungsbreite seit der Abnahme in Go404. Auslöser:
Ein Abgleich der Schnittstellen des Shell-Originals (UCI-Optionen, RPC-
Methoden) mit dem Go-Port ergab keine Lücken; die Lücke liegt bei der
Anwendungserkennung. `BitTorrent` kam im gesamten Quelltext nicht vor.

## Erkannte Signaturen (`native_dpi_bittorrent.go`)

- BEP 3 Peer-Wire-Handshake: Byte 19 + `BitTorrent protocol` (TCP).
- BEP 3/23 HTTP-Tracker: `GET` auf `/announce` oder `/scrape` mit `info_hash=`
  in der Request-Zeile (TCP). Ein normaler HTTP-GET bleibt `HTTP`.
- BEP 14 Local Service Discovery: `BT-SEARCH * HTTP/1.1` (UDP).
- BEP 5 DHT: bencodierte KRPC-Query/-Response/-Error mit passendem `y`-Typ,
  Abschluss `e`, Mindestlänge 32 (UDP).
- BEP 15 UDP-Tracker-Connect: 16 Byte, Magic `0x41727101980`, Action 0.
- uTP wird bewusst nicht erkannt (keine eindeutige Signatur, Fehlalarmrisiko).

## Keine erfundene Protokoll-ID

Im gelieferten Quellstand gibt es weder eine Netify- noch eine nDPI-ID für
BitTorrent. Statt eine ID zu raten, ist BitTorrent als „Name-only“-Anwendung
geführt (`nativeNameOnlyApplications` in `ndpi_compat.go`):

- `dpi.map` enthält App `BitTorrent` mit Protokoll-/Master-ID 0/0 (wie jede
  App ohne Tabelleneintrag). Der Rundlauf Schreiben → `parseNativeDPIMapLine`
  ist getestet.
- Die Protokollrichtlinie greift nur über den Standard: `ALL=exclude`
  schaltet BitTorrent ab, `ALL=exclude,DNS=include` schaltet es nicht ein;
  ein Selektor nach ID ist mangels ID nicht möglich. Unbekannte, nicht
  gelistete Namen bleiben weiterhin nicht erlaubt.
- Netify-Flow-Events und Kategorien kennen BitTorrent deshalb nicht über
  eine ID. Sobald die verifizierten IDs vorliegen, genügt ein Eintrag in
  `netifyProtocolByApp`; `nativeNameOnlyApplications` wird dann leer.

## Tests (`native_dpi_bittorrent_test.go`)

Signaturen positiv/negativ, End-to-End über `processPacket` (alle fünf
Transportvarianten), Richtlinienverhalten, kein Verdrängen normalen HTTP,
`dpi.map`-Rundlauf, Zufalls-/Präfix-Eingaben ohne Panic.

## Abnahme

`gofmt`, `go vet`, `go test ./...` (CGO aus), BitTorrent-Tests zusätzlich mit
`-race` und `GOARCH=386`, ARMv7-Build. Keine Live-Capture-Prüfung; die
Signaturen stammen aus den öffentlichen BEP-Spezifikationen, nicht aus einem
Byte-für-Byte-Vergleich mit nDPI.

## Weiterhin ohne Erkennung (Auswahl, aus Quelltextsuche)

eDonkey, Gnutella, Stratum/Mining, IPFIX, Syncthing, RakNet, Tuya, Mumble,
HSRP, World of Warcraft, XDMCP u. a. Sie sind nicht belegbar gegen die
Referenz und nicht Teil dieses Schritts.
