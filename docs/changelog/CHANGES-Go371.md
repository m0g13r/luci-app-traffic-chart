# Go371 – nDPI-4.14 LagoFast-/GearUP-Dissektoren und Netify-Protokollmetadaten

Go371 portiert zwei eigenständige UDP-Dissektoren aus nDPI 4.14 in den nativen
Go-DPI-Pfad:

- **LagoFast**: UDP-Payload ab 6 Byte, Magic `00 6e 5d 03`, danach ein
  Big-Endian-16-Bit-Längenfeld. Die angekündigte Länge muss exakt der
  restlichen UDP-Payload entsprechen. nDPI prüft keinen festen Port.
- **GearUP Booster**: UDP mit Quell- oder Zielport 9999. Der erste
  Payload-Paketversuch muss in Client-zu-Server-Richtung an Zielport 9999
  gehen. Unterstützt werden die nDPI-Formate mit 4 Byte (Mobile) und 8 Byte
  (Desktop); der 32-Bit-Kopfwert darf nicht null sein, beim Desktop-Format
  müssen Bytes 5 bis 7 null sein.

Die Erkennung läuft im generischen UDP-Dispatch und wird durch dieselbe
Netify-Protokoll-Policy gefiltert wie die übrigen nativen Dissektionen.

## Netify-Metadaten

Die aktuelle veröffentlichte Netify-Protokolltabelle führt:

| Feld | LagoFast | GearUP |
|---|---:|---:|
| nDPI-4.14-Detector-ID | 444 | 445 |
| Netify-Protokoll-ID | 434 | 435 |
| Netify-Master-ID | 434 | 435 |
| Netify-Protokollname | `LagoFast` | `GearUP` |
| Protokollkategorie | Games, ID 7, `games` | Games, ID 7, `games` |
| Netify-App-ID | 12335 | 12336 |
| Netify-App-Tag | `netify.lagofast` | `netify.gearup` |
| App-Kategorie | Games, ID 12, `games` | Games, ID 12, `games` |

Die Protokoll-IDs 434/435 sind **nicht** Teil der historischen Netify-Agent-
4.5.13-Zuordnung. Der Netify-Release-Log führt LagoFast und GearUP als neu
hinzugefügte Protokolle in Agent v5.1.26. Go371 verwendet für diese zwei
Protokolle deshalb ausdrücklich die aktuelle veröffentlichte Netify-
Protokoll-/App-Metadatenquelle und behauptet keine 4.5.13-Quellparität.

`netifyProtocolInfo` trägt nun zusätzlich die zugehörigen App-IDs/-Tags und
Protokoll-/App-Kategorien. Die Netify-Flow-JSON-Erzeugung nutzt die statischen
Metadaten als Fallback, wenn eine ältere oder nicht vorhandene externe
App-Signaturdatei die neuen Apps noch nicht kennt. Gleiches gilt für die
Kategorie-IDs, falls ein älterer Kategorieindex die neuen Protokoll-IDs noch
nicht enthält.

## Abgrenzung der übrigen nDPI-4.14-IDs

Die nDPI-4.14-Neuzugänge umfassen außerdem Mozilla/Firefox (ID 125), Vivox
(441), DigitalOcean (442) und RUTUBE (443). In nDPI 4.14 sind dies keine
eigenständigen UDP-/TCP-Packet-Dissektoren wie LagoFast und GearUP, sondern
Domain-/IP-Content-Match-Einträge:

- Mozilla: `mozilla.com`, `mozilla.net`, `mozilla.org` und `mozgcp.net`.
- Vivox: `vivox.com` sowie `85.236.96.0/21`, `188.42.95.0/24` und
  `188.42.147.0/24`.
- DigitalOcean: `digitalocean.com` und eine umfangreiche generierte
  IP-Präfixliste.
- RUTUBE: `rutube.ru`.

Die Netify-Agent-4.5.13-Protokollzuordnung enthält keine passenden
Zuordnungen für diese nDPI-Content-Matches; auch im aktuellen Netify-
Protokollkatalog wurde für sie keine entsprechende Netify-Protokoll-ID
gefunden. Mozilla ist ein besonders klarer Namespace-Konflikt: nDPI nennt
ID 125 „Mozilla“, während Netify-Protokoll-ID 125 „Skype for Business“ ist.
Firefox hat auf der getrennten Netify-App-Ebene App-ID 10080 und Tag
`netify.firefox`. DigitalOcean besitzt dort App-ID 10316. Diese App-IDs sind
keine Netify-Protokoll-IDs. Die vier Content-Match-Fälle sind in Go371 **nicht
portiert**; die Domain-/IP-Erkennung bleibt offen und es werden keine IDs
übertragen, die in Netify eine andere Bedeutung haben.

Der nDPI-4.14-Changelog nennt außerdem eine Health-Kategorie. Netifys aktuelle
Protokollkategorienliste führt keine `health`-Kategorie; dafür ist in Go371
keine Kategorien-ID erfunden worden.

## Tests und Grenzen

Die neuen Regressionen prüfen die exakten LagoFast-/GearUP-Signaturen,
Transport-/Port-/Richtungsbedingungen, fehlerhafte Längen und reservierte
Bytes, reale UDP-Flow-Klassifikation, Reverse-Tuple-Verhalten, Netify-
Protokoll-/Master-/Detector-Zuordnung, App-IDs/-Tags, Kategorien sowie
Policy-Include/Exclude.

**OpenWrt 24.10 bleibt Mindestziel.** `go.mod` bleibt `go 1.22`; der
OpenWrt-24.10-Go-1.23-Hostcompiler wird nicht angehoben. Die Modulabhängigkeit
`github.com/corazawaf/libinjection-go` v0.2.2 konnte wegen des nicht erreichbaren
Go-Modulproxys nicht geladen werden. Tests/Compile/Vet verwenden daher – soweit
benötigt – einen temporären API-Compile-Stub außerhalb des Archivs. Dieser
Stub testet keine SQLi-Erkennung und ist nicht im ZIP enthalten. Ein
vollständiger Testlauf mit dem echten LibInjection-Modul, ein realer
OpenWrt-SDK-/IPK-Build und ein Router-/NSS-Hardwaretest sind nicht bestätigt.
