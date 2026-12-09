# Go412 – Capture-/DPI-CPU-Hotpath

Go412 konzentriert sich auf die CPU-Arbeit im Paket-Capture, ohne Protokoll-
oder Portkandidaten zu entfernen.

## Classic-BPF-TCP-Filter

Die bisherige große TCP-Kandidatenliste wurde für Quelle und Ziel nacheinander
linear geprüft. Bei ausgehendem HTTPS musste dadurch zuerst die gesamte
Quellportliste durchlaufen werden, obwohl der Zielport 443 direkt danach ein
Treffer war. Go412 prüft nun die ersten acht häufigen Kandidaten abwechselnd
gegen Quell- und Zielport. Erst wenn keiner dieser Hotports passt, werden die
restlichen Kandidaten linear geprüft.

Die akzeptierte Portmenge bleibt unverändert. Die Quell- und Zielportprüfung
bleibt bidirektional. UDP-Kandidaten und die dynamischen TFTP-Transfer-IDs
verwenden weiterhin den kompakten bisherigen Pfad. Der maximale dynamische
TFTP-Portbestand wird weiterhin getestet; der Filter bleibt unter dem
Linux-Limit von 4.096 Classic-BPF-Instruktionen.

Ein Versuch, auch große TCP-Listen vollständig in einen balancierten Baum
umzuwandeln, wurde verworfen: Zusammen mit 256 dynamischen TFTP-Ports wuchs das
Programm auf 5.477 Instruktionen und hätte das Kernel-Limit überschritten.
Die finale Go412-Lösung verwendet deshalb nur die interleavte Hotport-Prüfung.

## AF_PACKET-Ancillary-Daten ohne Heap-Allokationen

Der Linux-Capture-Loop wertet Kernel-Zeitstempel (`SO_TIMESTAMPNS`) und
VLAN-Metadaten (`PACKET_AUXDATA`) jetzt direkt im empfangenen Control-Buffer
aus. Der vorherige Aufruf `syscall.ParseSocketControlMessage` erzeugte pro
Paket eine Message-Descriptor-Slice mit zwei Heap-Allokationen (128 Byte im
Benchmark). Der neue Parser liest die bekannten `cmsghdr`-Felder in-place,
prüft Nachrichtenlängen und Alignment und kopiert `Timespec` vor dem Zugriff
in eine lokal ausgerichtete Stack-Variable. Das berücksichtigt auch die
4-Byte-`size_t`-Ausrichtung auf 32-Bit-ARM. Zeitstempel- und VLAN-Semantik
bleiben unverändert; fehlerhafte Control-Daten werden fail-closed verworfen.

Lokaler Vergleich auf Intel Xeon Platinum 8573C mit demselben Fixture aus
Zeitstempel- und VLAN-Control-Message:

| Messwert | Vorher | Go412 |
|---|---:|---:|
| `packetSocketMetadata` | 150–171 ns/op | 17,25 ns/op |
| Allokationen pro Paket | 2 | 0 |
| Bytes pro Paket | 128 B | 0 B |

Die Zahlen sind Mikrobenchmarks des Parserpfads und keine Aussage über den
CPU-Prozentsatz des gesamten Daemons oder des R7800.

## Weitere enthaltene Hotpath-Änderungen

- VLAN-Flow-Tracker verwenden einen vergleichbaren nativen Schlüssel aus
  Protokoll, `netip.Addr`-Endpunkten und Ports. Das Textformat wird nur beim
  Erzeugen von Snapshots bzw. beim Schreiben der Kompatibilitäts-Map erzeugt.
- Der Capture-MAC-Tracker cached die IP-/VLAN-Map-Schlüssel und entfernt den
  Cacheeintrag bei Ablauf oder Eviction des zugehörigen Eintrags.
- QUIC-Rückpakete und SNI-/TLS-Metadatenlookups verwenden native Tuple-Indizes,
  statt IPv4-/IPv6-Endpunkte pro Paket wiederholt zu formatieren oder eine
  breite Kandidatenliste linear zu durchsuchen.
- Der SNI-Metadatenpfad überspringt leere TCP-/UDP-Payloads, die keinen
  ClientHello, ServerHello oder QUIC Initial enthalten können.
- Der DPI-Dispatch liest einen atomar publizierten, unveränderlichen
  Engine-Snapshot. Die Registry muss deshalb nicht bei jedem Paket einen
  Mutex nehmen. Mutierender Engine-State bleibt durch den Capture-Owner
  serialisiert; es wurde kein paralleler DPI-Dispatch eingeführt.

## Reproduzierbare lokale BPF-Messung

Intel Xeon Platinum 8573C, lokale Ausführung des Classic-BPF-Filters im
Userspace-Testinterpreter; die Zahlen sind keine Messung der R7800-CPU und
keine Aussage über die gesamte Router-CPU-Last.

| Messwert | Ausgangsstand | Go412 |
|---|---:|---:|
| Grundfiltergröße | 1.988 Instruktionen | 1.991 Instruktionen |
| IPv4 ausgehend HTTPS, ausgeführte BPF-Instruktionen | 154 | 28 |
| IPv6 ausgehend HTTPS, ausgeführte BPF-Instruktionen | 149 | 24 |
| IPv4 Interpreter-Zeit | 508,8 ns/op | 87,02 ns/op |
| IPv6 Interpreter-Zeit | 506,2 ns/op | 54,19 ns/op |

Die Benchmark-Fixtures prüfen auch die Richtung Server→Client. Die Zeitwerte
sind nur auf diesem lokalen Interpreter vergleichbar; die Instruktionszahlen
zeigen den Pfad im erzeugten Classic-BPF-Programm.

## Gezielte Regressionen

- HTTPS TCP source/destination, IPv4/IPv6: BPF akzeptiert beide Richtungen mit
  höchstens 32 ausgeführten Instruktionen.
- Nicht gelistete TCP-Ports werden weiter abgewiesen.
- Statischer und maximal dynamisch erweiterter UDP-/TFTP-Filter bleiben unter
  4.096 Instruktionen; ausgehandelte Transfer-IDs werden in beiden Richtungen
  akzeptiert.
- Vorhandene Capture-, DPI-, QUIC-, VLAN-, MAC- und SNI-Regressionen bleiben
  Bestandteil der Go-Suite.

Go412 ändert weder DPI-Paketbudgets noch Protokoll-Timeouts, Flow-TTLs,
Erkennungsintervalle, Portkandidaten oder die externe `dpi.map`-/LuCI-Struktur.
Ein echter OpenWrt-SDK-/IPK-Build und ein Live-Test mit AF_PACKET auf dem
Netgear R7800 einschließlich NSS/QoS sind separate Abnahmeschritte.
