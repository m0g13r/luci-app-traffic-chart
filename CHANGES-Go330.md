# Go330 – nDPI 4.14: NFS, Syslog, Memcached, Modbus, MongoDB und RTSP

Go330 ergänzt sechs weitere nDPI-4.14-Dissectoren im nativen Go-DPI-Pfad.
Modbus-Funktion 0x5A wird zusätzlich als UMAS-Kindprotokoll mit Modbus als
Master ausgegeben. Die Protokollerkennung ist eigenständig in Go umgesetzt;
`libndpi`, CGO und Drittanbieter-Runtime-Abhängigkeiten werden nicht ergänzt.

## Portierte IDs

| Anwendung | Netify-ID | Netify-Master-ID | nDPI-Protokoll-ID | nDPI-Detector-Bit | Transport |
|---|---:|---:|---:|---:|---|
| NFS | 11 | 11 | 11 | 11 | TCP / UDP |
| Syslog | 17 | 17 | 17 | 17 | TCP / UDP |
| Memcached | 40 | 40 | 40 | 40 | TCP / UDP |
| Modbus | 44 | 44 | 44 | 44 | TCP |
| MongoDB | 280 | 280 | 60 | 60 | TCP |
| RTSP | 50 | 50 | 50 | 50 | TCP / UDP |
| UMAS | 372 | 44 (Modbus) | 364 | 44 (Modbus-Dissector) | TCP |

Bei UMAS ist die nDPI-Protokoll-ID 364 nicht die Detector-Bit-ID: der Modbus-
Dissector (44) setzt das erkannte Kindprotokoll UMAS (364). Deshalb zeigt die
Netify-Policy-Reverse-Zuordnung für UMAS auf den tatsächlich laufenden Modbus-
Dissector 44. Der UMAS-Selektor steuert damit denselben Detector-Bit wie Modbus;
eine voneinander unabhängige Include-/Exclude-Steuerung beider Erkennungen ist
auf dieser nDPI-Registrierungsebene nicht möglich.

Die separaten Netify- und nDPI-IDs sind in beide Richtungen abgebildet. Für
alle Anwendungen sind App-Namen, Master-Zuordnung und Text-/numerische
Policy-Selektoren registriert.

## Paket- und Flowregeln

- **NFS:** ONC-RPC CALL mit RPC-Version 2, Programm 100003 (NFS), 100005
  (MOUNT) oder 100000 (Portmapper) sowie Programmversion bis 4. TCP verlangt
  einen vollständigen letzten Record-Marker im aktuellen Payload; UDP prüft
  den RPC-Header direkt.
- **Syslog:** RFC-5424/3164-nahe PRI-/Header-Heuristik: `<`, ein bis drei
  Prioritätsziffern, `>` und plausibler nachfolgender Headertext. TCP und UDP
  verwenden denselben bounded Parser.
- **Memcached:** Textprotokoll-Befehle und Antwortmarker werden erkannt.
  Zwei passende Nachrichten im bidirektionalen Flow sind erforderlich;
  TCP- und UDP-Treffer werden getrennt gezählt. UDP verlangt den acht Byte
  langen Memcached-UDP-Header mit passenden Reserved-/Sequence-Feldern.
- **Modbus:** MBAP-Header, Protocol Identifier 0 und passendes MBAP-Längenfeld
  auf TCP/502. Function Code `0x5A` wird als **UMAS** mit Master **Modbus**
  klassifiziert.
- **MongoDB:** 16-Byte-Wire-Header, Little-Endian-Nachrichtenlänge bis 1 MB
  und bekannte Wire-Opcode-Werte. OP_REPLY prüft zusätzlich die reservierten
  Response-Flags. Der nDPI-Prüfzeitraum ist auf die ersten sechs Payload-
  Pakete begrenzt.
- **RTSP:** RTSP/1.0 Request-/Response-Zeilen und die RTSP-Tunnel-Content-
  Type-/Accept-Marker werden direkt erkannt. Zusätzlich ist die begrenzte
  gegenläufige Antwortheuristik des RTSP/RDT-Pfads im Flowzustand abgebildet.

## Capture-Kandidaten

Der Linux-BPF-Standardfilter lässt zusätzlich folgende Ports in beiden
Richtungen durch:

- TCP: 111, 2049, 514, 11211, 502, 27017 und 554
- UDP: 111, 2049, 514, 11211 und 554

Die Benutzerraum-Dissektoren validieren weiterhin die Paketdaten; ein Porttreffer
allein klassifiziert keinen Flow.

## Grenzen / verbleibende Paritätslücken

- NFS unterstützt die in diesem Dissector verwendeten ONC-RPC/NFS-Headerpfade;
  mehrteilige TCP-RPC-Records werden nicht neu zusammengesetzt.
- Memcached deckt die textbasierten Befehls-/Antwortpräfixe ab, nicht das
  vollständige binäre Protokoll und nicht alle Kommandosemantiken.
- Modbus prüft MBAP-Framing und den UMAS-Funktionscode, nicht die Semantik aller
  Modbus-Funktionscodes oder die Folgekommunikation.
- MongoDB prüft die unterstützten Wire-Opcode-Klassen, nicht sämtliche
  Dokument-/BSON-Strukturen oder alle historischen Opcode-Varianten.
- RTSP deckt die genannten Nachricht-/Tunnelmarker und die begrenzte
  Richtungsheuristik ab; RTP-/RTCP-Korrelation, RDT-Details und vollständige
  RTSP-Session-/Interleaved-Data-Semantik bleiben offen.
- Die nativen Standard-Captureports bleiben ein Kandidatenfilter. Anwendungen
  auf beliebigen Ports benötigen weiterhin eine passende Capture-Freigabe.
- Die sechs Dissectoren plus UMAS schließen nicht die verbleibenden
  nDPI-/Netify-Lücken. Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität
  ist nicht erreicht.

## Referenzen

- nDPI 4.14: `nfs.c`, `syslog.c`, `memcached.c`, `modbus.c`, `mongodb.c`,
  `rtsp.c`: https://github.com/ntop/nDPI/tree/4.14/src/lib/protocols
- nDPI 4.14 Detector-IDs:
  https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify-Protokollkatalog:
  https://www.netify.ai/documentation/agent/protocols/catalog
- UMAS (Netify-ID 372):
  https://www.netify.ai/documentation/agent/protocols/catalog/umas
- `fs714/go-ndpi` dient als API-/ID-Referenz; dessen README nennt nDPI 4.4.0
  und eine CGO-basierte Einbindung: https://github.com/fs714/go-ndpi
- `mushorg/go-dpi` dient als Architektur-/Heuristikreferenz für eigene
  Go-Classifier und Flowzustand: https://github.com/mushorg/go-dpi

Die beiden Go-Repositories werden nicht als Runtime-Abhängigkeit eingebunden.
Es werden keine ihrer Wrapper oder C-Bibliotheken übernommen.

## Verifikation

Auf dem Go330-Stand erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1` (Testkompilierung aller Pakete)
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

`GOPROXY=off go test ./... -count=1` wurde nach 300 Sekunden abgebrochen;
die vollständige Go-Testsuite ist daher nicht als bestanden bestätigt.
OpenWrt-Paketversion `317` bleibt unverändert; SDK-/IPK-Build und Routertest
sind mit diesem Schritt nicht durchgeführt.
