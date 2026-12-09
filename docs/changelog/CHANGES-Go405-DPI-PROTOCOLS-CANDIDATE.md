# Go405 – DPI-Protokollergänzung (Kandidat, ohne Versionssprung)

Setzt auf dem CPU-Hotpath-Follow-up v2 auf. Die Versionsnummer bleibt Go405, damit das
Paketrezept (`verify-openwrt-package.sh`) unverändert gilt.

## Korrektur an Go405

Go405 führte BitTorrent „nur nach Namen“ (Protokoll-/Master-ID 0), weil keine Netify-ID
verfügbar sei. Das war falsch: Netify führt BitTorrent im veröffentlichten Protokollkatalog
unter **ID 37** (Kategorie file-sharing, ID 5), nDPI 4.14 unter Detector-ID 37. BitTorrent
ist jetzt regulär registriert, `nativeNameOnlyApplications` ist leer, `dpi.map` schreibt 37/37.

## Neu portiert (nDPI 4.14, `src/lib/protocols`)

| Protokoll | Netify-ID | nDPI-ID | Kategorie | Transport / Kandidatenports |
|---|---|---|---|---|
| eDonkey | 36 | 36 | file-sharing | TCP 4662 |
| Gnutella (begrenzt) | 35 | 35 | file-sharing | TCP/UDP 6346 |
| Syncthing | 312 | 313 | file-sharing | UDP 21027 |
| XDMCP („X-Windows Display“) | 15 | 15 | remote-desktop | TCP 6000–6005, UDP 177 |
| HSRP | 276 | 282 | networking | UDP 1985 (v4), 2029 (v6) |
| Tuya LAN | 304 | 331 | infrastructure | UDP 6666/6667 |
| Mumble | 356 | 387 | voip | UDP 64738 |

Netify-IDs und -Kategorien stammen aus dem Netify-Protokollkatalog (`/protocols/catalog`,
`/protocols/categories`), nDPI-IDs aus `ndpi_protocol_ids.h` derselben nDPI-Version.
Sie weichen bei HSRP, Syncthing, Tuya und Mumble ab und wurden deshalb nicht aus der nDPI-ID
abgeleitet. Die Labels (`Name`) sind aus den Katalog-URL-Slugs abgeleitet
(z. B. `tuya-lan` → `TUYA_LAN`) und nicht gegen `netifyd --dump-protos` geprüft.

BitTorrent zusätzlich (aus `bittorrent.c`, ohne dessen LRU-Cache): Webseed, `info_hash`-geprüfte
Tracker-Anfragen, bekannte Client-Fingerprints (Azureus, BTWebClient, Shareaza, FlashGet,
„ip2p.com“), das 80-Byte-Warez-Muster, nDPIs DHT-/LSD-Präfixe sowie uTP v1 mit nDPIs strikter
Header-Validierung. uTP läuft als letzter UDP-Detektor, damit er keine spezifischere Erkennung
verdrängt. Die BEP-Signaturen aus Go405 bleiben erhalten; das Ergebnis ist deren Vereinigung
mit den nDPI-Regeln.

Alle neuen UDP-/TCP-Detektoren folgen nDPIs Exklusionssemantik: Das erste auswertbare
Payload-Paket ohne Treffer entfernt den Detektor für den Flow (`go406Excluded`).
eDonkey/XDMCP/Gnutella laufen hinter dem bestehenden Retransmission-Filter, der pro Paket nur
einmal aufgerufen wird.

## Capture-Filter (BPF)

Ohne Kandidatenport erreicht ein Paket den Dissektor nie. Ergänzt wurden die Standardports
(Tabelle oben) sowie BitTorrent TCP/UDP 6881–6889, 6969, 51413 und UDP 6771 (LSD).
Oberhalb der ersten acht „heißen“ Ports nutzt der Filter einen balancierten Baum; die
zusätzlichen Ports kosten im Kernel etwa einen Vergleich pro Paket. In Userspace kommt der
Verkehr dieser Ports zusätzlich an. **Das ist eine Änderung der BPF-Regeln** und wurde nicht auf
dem R7800 gemessen.

## Prüfung

| Prüfung | Ergebnis |
|---|---|
| `gofmt`, `go build ./...`, `go vet ./...` | sauber |
| `go test ./...` vollständig, Referenz-BusyBox 1.36.1 | grün, `internal/traffic` 136 s (Basis ohne Änderung: 139 s) |
| Neue Tests | 20 Funktionen (`native_dpi_go406_test.go`, `capture_filter_go406_linux_test.go`) |
| Mutationstest der Dissektoren | 12 gezielte Mutationen, alle von den Tests erkannt (zwei Lücken in meinen ersten Negativfällen wurden dabei gefunden und geschlossen) |
| Cross-Build ARMv7/ARMv5, arm64, mips, mipsle, 386, amd64 | alle bauen |
| `scripts/verify-openwrt-package.sh` | OK |
| Hot-Path bereits klassifizierter Flows (`BenchmarkNativeDPICompleted*`, abwechselnd, 8 Läufe) | +0,6 %, +0,3 %, −1,0 %, +2,1 % im Median, innerhalb des Rauschens; 0 allocs/op |

## Bekannte Grenzen

- **Zufällige Ports bleiben unsichtbar.** nDPI erkennt BitTorrent/eDonkey/Gnutella portunabhängig;
  dieser Port sieht nur Pakete auf den Kandidatenports. BitTorrent auf einem zufälligen
  Port wird damit nicht erkannt. Das wäre nur mit einem Modus „erste Pakete jedes Flows“ zu lösen, der die
  Filterkosten grundlegend ändert.
- BitTorrents LRU-Peer-Cache (Folgeverbindungen derselben Peers) und die Hash-Extraktion fehlen.
  Der `packet_counter==2`-Zweig für mitten im Strom begonnene Handshakes fehlt ebenfalls.
- nDPI bricht BitTorrent nach fünf Paketen ab; hier gibt es diese Grenze nicht (Obermenge).
- Gnutella: Der Neonet-Zwei-Paket-Zweig fehlt (im nDPI-Quelltext als „in keinem Trace gefunden“
  kommentiert). nDPI hängt Gnutella unter einen bereits erkannten Master (z. B. HTTP); hier wird nur
  die Anwendung gemeldet.
- **Nicht portiert:** RakNet (zustandsbehaftet, Paketzähler, RTP-Interaktion, C-spezifische
  Lesegrenzen) und World of Warcraft (nur über Blizzard-Dissektor/Content-Match).
- Nicht ausgeführt: OpenWrt-SDK-/IPK-Build, Live-AF_PACKET-Capture, A/B-Messung auf dem R7800.
