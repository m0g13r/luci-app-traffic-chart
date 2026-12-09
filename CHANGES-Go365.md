# Go365 – SCTP-DATA-Reassembly für Diameter

## Implementiert

- SCTP-DATA-Fragmente werden jetzt über mehrere Pakete der gleichen
  Richtung zusammengesetzt. Der Reassembly-Key verwendet das kanonische
  Adress-/Port-Tupel, die Übertragungsrichtung und den im SCTP-Common-Header
  enthaltenen Verification Tag.
- Ein vollständiges SCTP-DATA-Fragment (B=1/E=1) wird wie bisher direkt
  geprüft. Für fragmentierte Nachrichten werden B-, Middle- und E-Fragmente
  nur bei aufeinanderfolgenden 32-Bit-TSNs, passender Stream-ID, konsistentem
  PPID und konsistentem U-Bit zusammengesetzt. Die TSN-Folge berücksichtigt
  den 32-Bit-Überlauf.
- Das PPID-Feld wird auf jedem Fragment geprüft. Geordnete Nachrichten müssen
  dieselbe Stream Sequence Number tragen; bei ungeordneten Nachrichten wird
  dieses Feld entsprechend RFC 9260 ignoriert. Das I-Bit wird akzeptiert.
- Der SCTP-Transportparser übernimmt jetzt zusätzlich den Verification Tag aus
  dem Common Header. DATA-Chunks benötigen mindestens ein User-Data-Byte;
  Chunk-Längen, 32-Bit-Grenzen und Null-Padding werden geprüft, bevor
  Reassembly-Zustand verändert wird.
- Der Zustand ist begrenzt auf 128 offene Nachrichten, 4096 User-Data-Bytes je
  Nachricht und acht Sekunden Inaktivitätszeit. Erfolgreich zusammengesetzte
  Diameter-v1-Nachrichten mit PPID 46 werden unter der bestehenden Netify-ID
  237 bidirektional in `dpi.map` veröffentlicht. PPID 47 wird weiterhin nicht
  als Klartext-Diameter interpretiert.

## Verifikation

- Regressionen decken Reassembly über drei Pakete, mehrere DATA-Chunks in
  einem SCTP-Paket, TSN-Überlauf, TSN-Lücken, Stream-/Verification-Tag-Mixups,
  PPID-Inkonsistenz, U-/I-Flags, fehlerhaftes Padding, Größenlimit,
  globale Zustandsgrenze und TTL-Ablauf ab.
- Die gezielten Go365- und Go364-SCTP-Regressionen bestehen.
- `go test -run '^$' ./...` kompilierte alle Pakete und Test-Binaries mit einem
  temporären, außerhalb des Repositorys liegenden Compile-Stub für
  `libinjection-go`. `go vet ./...` und `go build ./cmd/trafficchartd`
  bestanden mit demselben Stub. Der Stub liefert absichtlich keine SQLi-
  Erkennung und wurde nicht in das Projektarchiv übernommen.
- Der reguläre Modulabruf der gepinnten `libinjection-go`-Version v0.2.2
  scheitert in dieser Umgebung weiterhin am nicht erreichbaren
  `proxy.golang.org`. Die vollständige Testsuite mit echter LibInjection-
  Implementierung wurde daher nicht ausgeführt.

## Grenzen

Die passive Reassembly erwartet, dass die Fragmente in streng aufsteigender
TSN-Reihenfolge beobachtet werden; bei Paketverlust oder Capture-Reordering wird
der Teilzustand verworfen und es erfolgt keine Diameter-Hochstufung. Der Key
modelliert eine Richtung anhand eines 4-Tupels und des Verification Tags, aber
keine vollständige SCTP-Association mit Multihoming-/Pfadwechselbehandlung.
I-DATA/RFC-8260-Interleaving, CRC32c-Prüfung, SACK-/Retransmission-State und
DTLS-Entschlüsselung bleiben offen. Die 128/4096/8s-Grenzen sind bewusst
konservative DPI-Ressourcenlimits und keine SCTP-Stack-Implementierung.

Referenz: RFC 9260, Abschnitte 3.3.1 und 6.9:
https://www.rfc-editor.org/rfc/rfc9260.html
