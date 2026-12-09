# Go406 – Zusammenführung, Abnahme und RakNet

Go406 fasst den Stand zusammen, der bisher als „Go405-Kandidat“ geführt wurde
(Single-Path-Architektur, CPU-Hotpath v2, DPI-Protokollergänzung), und fügt
RakNet hinzu. Die Versionsnummer wurde angehoben, weil die Dissektoren intern
schon als „Go406“ bezeichnet sind und das Paketrezept jetzt mit ihnen
übereinstimmt.

## Enthalten (bereits dokumentiert)

- Architektur: `ARCHITECTURE-Go405-INTEGRATED-CANDIDATE.md`,
  `VALIDATION-Go405-SINGLE-PATH.md`, `CPU-HOTPATH-*.md`, `BENCHMARK-*`.
- Protokolle: `CHANGES-Go405-DPI-PROTOCOLS-CANDIDATE.md` (BitTorrent regulär
  mit Netify-ID 37, eDonkey, Gnutella, Syncthing, XDMCP, HSRP, Tuya LAN,
  Mumble). `CHANGES-Go405.md` (BitTorrent „nur nach Namen“) ist damit
  überholt; die Aussage „keine ID verfügbar“ war falsch.

## Neu: RakNet (`native_dpi_raknet.go`)

Port von `ndpi_search_raknet` aus nDPI 4.14 (`src/lib/protocols/raknet.c`).

- Registrierung: Netify-ID **291**, Kategorie Games (ID 7); nDPI-Detector-ID
  **286**. Beides aus dem veröffentlichten Netify-Katalog und
  `ndpi_protocol_ids.h` (4.14) geprüft.
- Umfang: alle Opcodes des C-Codes (Ping/Pong, Open-Connection-Request/Reply
  1 und 2 inkl. IPv4/IPv6, Connection Request/Accepted, New Incoming
  Connection, Disconnect, Incompatible Protocol, Unconnected Pong,
  Frame-Sets 0x80–0x8d mit Reliability-/Sequenz-/Order-/Fragment-Feldern,
  ACK/NACK, Game Packet), die geforderten Paketzähler (3/4/6/8),
  per-Flow-Exklusion nach NDPI_EXCLUDE_PROTO, die zwischengespeicherte
  Custom-/Roblox-Variante (nur von der ersten Payload-Paket-Prüfung gesetzt;
  klassifiziert statt zu exkludieren) und den Vorrang von RTP/RTCP bei
  Frame-Set und ACK/NACK.
- Abweichung vom C-Code, nur bei kaputter Eingabe: jeder Payload-Zugriff ist
  längengeprüft. Die C-Hilfsfunktionen lesen rohen Paketspeicher; ein Zugriff
  hinter dem Payload würde dort zufällige Nachbarbytes liefern. In den
  Schleifen von `raknet.c` halten die Schleifenbedingungen die Zugriffe ohnehin
  im Payload; die Prüfungen greifen also nur bei den festen Offsets.
- Capture-Filter: UDP 19132 und 19133 (Minecraft Bedrock, IPv4/IPv6) ergänzt.
  **Das ändert die BPF-Regeln** und ist nicht auf dem R7800 gemessen.
- Tests: `native_dpi_raknet_test.go` (Registrierung, sofortige und gezählte
  Klassifikation, 32 ungültige Eingaben, Frame-Walk, Custom-Variante,
  RTP-Vorrang, Policy, End-to-End über den Reader, Zufallseingaben ohne
  Panic), `capture_filter_raknet_linux_test.go`.
- Mutationstest: 21 gezielte Fehler im Detektor. Zwei überlebten zunächst:
  eine echte Testlücke (6-Byte-Datagramm, jetzt abgedeckt) und ein
  äquivalenter Mutant (toter Code, entfernt). Danach sind alle erkannt.

## Abnahme (Go 1.22.2, linux/amd64, Referenz-BusyBox 1.36.1)

| Prüfung | Ergebnis |
|---|---|
| `gofmt`, `go build ./...`, `go vet ./...` | sauber |
| `go test ./...` (CGO aus) | grün |
| `go test -race ./...` | grün, keine Data Races |
| `GOARCH=386 go test ./...` (32-Bit-Referenz-BusyBox, SSE) | grün |
| Cross-Build ARMv7/ARMv5, arm64, mips, mipsle, 386, amd64 | alle bauen |
| RakNet-/BitTorrent-/Go406-/BPF-Tests als ARMv7-Binary unter qemu-user | bestanden |
| `scripts/verify-openwrt-package.sh` | OK |
| Prüfung der 14 Protokoll-IDs der Kandidaten-Protokolle | alle stimmen (Netify-Katalog, nDPI-4.14-Header) |

## Grenzen

- Zufällige Ports bleiben unsichtbar (u. a. RakNet/Roblox, BitTorrent auf
  dynamischen Ports): Der Capture-Filter lässt nur Kandidatenports durch.
- World of Warcraft war in Go406 noch nicht portiert; die nDPI-4.14-Blizzard/WoW-Signaturen folgten in Go407 (siehe `CHANGES-Go407.md`).
- Nicht ausgeführt: OpenWrt-SDK-/IPK-Build, Live-AF_PACKET-Capture (auch unter
  Emulation nicht verfügbar), A/B-Messung der CPU-Last auf dem R7800. Die
  CPU-Reduktion ist weiterhin unbelegt.
- Bekannte 32-Bit-Abweichung von `int()` für Beträge ≥ 2^31: `CHANGES-Go390.md`.
