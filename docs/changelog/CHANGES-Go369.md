# Go369 – eigenständige HTTP/2-Prior-Knowledge-Erkennung

Go369 ergänzt einen eigenen HTTP/2-Dissector-Pfad für unverschlüsseltes
Prior-Knowledge nach nDPI 4.14. Der TCP-Payload muss mit dem vollständigen
24-Byte-Client-Preface

```text
PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n
```

beginnen. Die Prüfung ist nicht an Port 80/8080 oder einen anderen
Dienstport gebunden und verwendet keine HTTP/1-Headerprüfung. Das ist bewusst
ein enger Port der nDPI-4.14-Regel in `src/lib/protocols/http2.c`, die genau
dieses Magic-Preface am Anfang des aktuellen TCP-Pakets vergleicht.

Die Registrierung trennt die beiden ID-Räume: Netify HTTP/2 erhält Protocol-
und Master-ID **326**; der zugrunde liegende nDPI-4.14-Detector ist **349**.
Der Policy-Selector `HTTP/2` schaltet den separaten Detector-Bit.

Der HTTP/1-Parser akzeptiert das HTTP/2-Preface nicht mehr. Ein schon als HTTP
klassifizierter Flow kann beim später sichtbaren vollständigen Prior-Preface
auf HTTP/2 umklassifiziert werden; beide `dpi.map`-Tuple-Richtungen erhalten
die neue Klassifikation.

## Abgrenzung

- Kein HTTP/2-Frameparser, SETTINGS-/WINDOW_UPDATE-/GOAWAY-Auswertung,
  HPACK-Decoding oder HTTP/2-Header-/Stream-Metadaten.
- Kein HTTP/3-/QUIC-Dissector in diesem Inkrement.
- Kein Reassembly eines HTTP/2-Prefaces, das über mehrere TCP-Pakete verteilt
  ist. nDPI 4.14 prüft das vollständige Preface im aktuellen Paket.
- TLS-ALPN `h2` bleibt im bestehenden verschlüsselten HTTPS/TLS-Pfad und wird
  nicht als Klartext-HTTP/2 ausgegeben.

## Verifikation

- HTTP/2-Preface-, Near-Miss-, Partial-Preface- und HTTP/1-Abgrenzungstests.
- Port-unabhängige TCP-Erkennung und Netify-/nDPI-ID-Reverse-Mapping.
- `HTTP/2`-Policy-Selector einschließlich `ALL=exclude`.
- Übergang eines bereits erkannten HTTP-Flows zur HTTP/2-Klassifikation.
- Lokale Paket-Testläufe wurden mit einem temporären API-Stub für die externe
  LibInjection-Abhängigkeit ausgeführt. Der Stub lag außerhalb des Projektbaums
  und wurde nicht in das Release übernommen. Er ersetzt keine SQLi-Erkennung.
- Der echte Moduldownload bleibt in dieser Umgebung wegen des nicht
  erreichbaren Go-Modulproxys blockiert; vollständige Testsuite gegen die
  gepatchte Originalbibliothek und echter OpenWrt-24.10-SDK/IPK-Build sind
  daher nicht als bestanden ausgewiesen.

OpenWrt **24.10 bleibt Mindestziel**. `go.mod` bleibt auf Go 1.22 und die
24.10-Hosttoolchain wird nicht angehoben. `VERSION`, OpenWrt `PKG_VERSION`,
Readmes und Paketprüfskript sind auf **Go369** synchronisiert; das Prüfsript
vergleicht nun explizit `VERSION` und `PKG_VERSION`.
