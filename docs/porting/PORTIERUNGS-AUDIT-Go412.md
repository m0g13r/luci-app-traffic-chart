# Portierungs-Audit Go412 – Capture-/DPI-CPU

## Ergebnis

Go412 optimiert mehrere messbare AF_PACKET-/DPI-Hotpaths, ohne erkannte
Protokolle, Kandidatenports, DPI-Paketbudgets, Flow-TTLs oder die Ausgabeformate
zu reduzieren. Die wichtigsten Änderungen sind:

- TCP-Classic-BPF prüft die acht häufigsten Kandidaten verschränkt für Quell-
  und Zielport.
- VLAN-Flow- und MAC-Zuordnungen verwenden native bzw. gecachte Schlüssel
  statt wiederholter Textformatierung.
- QUIC-Rückpakete sowie SNI-/TLS-Metadaten verwenden Tuple-Indizes.
- Leere TCP-/UDP-Payloads überspringen den SNI-Metadatenpfad.
- DPI-Dispatch nutzt einen unveränderlichen, atomar publizierten
  Engine-Snapshot.
- `SO_TIMESTAMPNS` und `PACKET_AUXDATA` werden ohne die pro Paket
  allokierende `syscall.ParseSocketControlMessage`-Descriptor-Slice gelesen.

## BPF-Messung

Plattform: Intel Xeon Platinum 8573C, Linux, lokaler Classic-BPF-Interpreter.

| Messung | Vorher | Go412 |
|---|---:|---:|
| Filtergröße (Grundfilter) | 1.988 | 1.991 Instruktionen |
| IPv4 HTTPS – ausgeführte Instruktionen | 154 | 28 |
| IPv6 HTTPS – ausgeführte Instruktionen | 149 | 24 |
| IPv4 Interpreter | 508,8 | 87,02 ns/op |
| IPv6 Interpreter | 506,2 | 54,19 ns/op |

Die akzeptierte Portmenge bleibt unverändert. UDP-/TFTP-Kandidaten werden
weiterhin über den bisherigen Pfad geprüft. Ein alternativer vollständiger
TCP-Entscheidungsbaum zusammen mit 256 dynamischen UDP-Ports erzeugte 5.477
Instruktionen und wurde verworfen. Die finale Variante bleibt unter dem
Linux-Limit von 4.096 Classic-BPF-Instruktionen.

## AF_PACKET-Control-Message-Messung

Plattform: Intel Xeon Platinum 8573C, derselbe synthetische Control-Buffer mit
Kernel-Zeitstempel und VLAN-Auxdata vor und nach der Änderung.

| Messung | Vorher | Go412 |
|---|---:|---:|
| `packetSocketMetadata` | 150–171 | 17,25 ns/op |
| Heap-Allokationen | 2 | 0 |
| Heap-Bytes | 128 B | 0 B |

Der Parser prüft die `cmsghdr`-Längen/Alignment und liest die beiden bekannten
Nachrichtentypen direkt. `Timespec` wird in eine ausgerichtete lokale Variable
kopiert, damit auch die 4-Byte-CMSG-Ausrichtung auf 32-Bit-ARM keinen
unaligned typed load voraussetzt. Malformed control data wird verworfen.

## Build- und Teststatus

- Vollständige Go-Suite auf dem Go412-Hotpath-Stand: `go test -json -p=1 ./... -count=1`, Exit-Code 0.
  Drei Pakete bestanden: `cmd/trafficchartd`, `internal/traffic` und
  `internal/traffic/libinjection`; 5.320 Test-Pass-Ereignisse und 6
  umgebungsabhängige Live-Tests wurden übersprungen.
- Nach einer zusätzlichen Alignment-Härtung des `Timespec`-Reads wurde das
  frisch kompilierte Test-Binary direkt ausgeführt: beide
  `TestPacketSocketMetadata*`-Tests bestanden. Ein erneuter kompletter Suite-
  Lauf wurde nach etwa sechs Minuten in zeitintensiven Shell-/LuCI-Mocks
  abgebrochen; hierfür gibt es keinen zweiten vollständigen Exit-Code.
- Die übersprungenen Tests benötigen privilegierte Raw-/Packet-Sockets bzw.
  aktive NSS/QoS-Kernel-Unterstützung, die in dieser Umgebung nicht verfügbar
  war.
- Nach der Alignment-Härtung erneut ausgeführt: `go build ./...`, `go vet ./...`
  und statischer Linux/ARMv7-EABI5-Cross-Build: bestanden.
- `verify-openwrt-package.sh`: bestanden.
- `verify-openwrt-dependencies.sh`: bestanden.
- `test-openwrt-package-build.sh`: im isolierten Mock-Build nach 180 Sekunden
  beim Kompilieren des Daemons abgebrochen; nicht als bestanden gewertet.
- Kein echter OpenWrt-SDK-/IPK-Build durchgeführt.

## Grenzen der Aussage

Alle aufgeführten ns-/Instruktionswerte stammen aus lokalen Mikrobenchmarks auf
einem Intel Xeon und sind nicht auf den Netgear R7800 übertragbar. Es wurde
keine prozentuale CPU-Reduktion unter realer LAN-/WAN-Last gemessen. Kein
privilegierter AF_PACKET-Live-Capture auf dem R7800 wurde durchgeführt. NSS/QoS,
Kernel-Filter-Attach, Paketverlust und Temperatur müssen auf dem Zielgerät
geprüft werden.
