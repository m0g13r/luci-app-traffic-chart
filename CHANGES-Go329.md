# Go329 – nDPI 4.14: Gearman, Raft, Radmin, Ceph, Roughtime und KCP

Go329 portiert sechs weitere Anwendungsdissectoren aus nDPI 4.14 in den
nativen Go-DPI-Pfad. Die Paketregeln und der für Radmin benötigte begrenzte
Flow-Zustand sind in die vorhandene TCP-/UDP-Dispatch- und Policy-Verarbeitung
eingehängt. Es wird keine `libndpi`-/CGO-Abhängigkeit ergänzt.

## Portierte Dissectoren und getrennte IDs

| Protokoll | Netify-ID | nDPI-4.14-Detector-ID | Transport |
|---|---:|---:|---|
| Gearman | 346 | 394 | TCP |
| Raft | 365 | 392 | TCP |
| Radmin | 364 | 391 | TCP |
| Ceph | 338 | 381 | TCP |
| Roughtime | 366 | 383 | TCP und UDP |
| KCP | 354 | 385 | UDP |

## Paket- und Flowregeln

- **Gearman:** TCP-Payload größer als 12 Byte, Nullbyte am Anfang und
  `REQ`-/`RES`-Kennung an Offset 1.
- **Raft:** TCP-Payload ab 16 Byte, Little-Endian-Nachrichtentyp 1–6 und
  Little-Endian-Längenfeld. Bei nicht passender Längenangabe wird die
  nDPI-Paketfensterregel bis zum dritten Payload-Paket beibehalten.
- **Radmin:** TCP-Handshake mit Clientrichtung aus SYN (oder erster
  beobachteter Payload-Richtung bei Midstream-Capture), Request-/Response-
  Marker und alternativem 14-Byte-Pfad. Die Erkennung setzt das nDPI-
  Desktop-/File-Sharing-Risiko.
- **Ceph:** TCP-Payload mit dem Präfix `ceph v`.
- **Roughtime:** TCP oder UDP, Little-Endian-Taganzahl, Offset-/Längenprüfung
  und ausschließlich bekannte Roughtime-Tags.
- **KCP:** UDP-Payload ab 24 Byte, Command 81–84 und passendes Little-Endian-
  Längenfeld.

Netify-ID, Master-ID und nDPI-Detector-ID sind separat abgebildet. Die
Reverse-Zuordnung und Text-/numerischen Policy-Selektoren sind für alle sechs
Protokolle durch Tests abgedeckt. Der Linux-BPF-Standardportfilter enthält
TCP/2002, 3300, 4730, 4899 und 6789 sowie UDP/2002.

## Grenzen

- Die Erkennung wertet den jeweils vorhandenen TCP-/UDP-Payload aus; eine
  allgemeine neue TCP-Stream-Reassembly ist nicht Bestandteil dieses Blocks.
- Raft und KCP haben keinen einzelnen festen Standardport in diesem
  Dissector-Pfad. Der vorhandene Linux-BPF-Filter lässt weiterhin nur seine
  konfigurierten Kandidatenports durch; beliebige Ports müssen über die
  vorhandene dynamische Capture-Konfiguration zugelassen sein.
- Radmin benötigt für die primäre Request-/Response-Sequenz beide Richtungen.
  Bei Midstream-Capture ohne SYN wird die erste beobachtete Payload-Richtung
  als Clientrichtung verwendet.
- Die sechs Protokolle schließen die verbleibenden nDPI-/Netify-Lücken nicht;
  vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.

## Referenzen

- nDPI 4.14 `gearman.c`, `raft.c`, `radmin.c`, `ceph.c`, `roughtime.c`,
  `kcp.c`: `https://github.com/ntop/nDPI/tree/4.14/src/lib/protocols`
- nDPI 4.14 Detector-IDs:
  `https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h`
- Netify-Protokollkatalog und öffentliche IDs:
  `https://www.netify.ai/documentation/agent/protocols/catalog`

## Verifikation

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1` (Testkompilierung aller Pakete)
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

`GOPROXY=off go test ./... -count=1` wurde nach 300 Sekunden abgebrochen;
die vollständige Go-Testsuite ist daher nicht als bestanden bestätigt. Die
OpenWrt-Paketversion `317` bleibt unverändert; ein echter SDK-/IPK-Build und
Routertest sind mit diesem Portierungsschritt nicht bestätigt.
