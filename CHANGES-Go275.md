# Go275 – native HTTP-Risikoerkennung nach nDPI 4.6

Go275 setzt die eigenständige Go-Neuimplementierung der Netifyd-/nDPI-Funktionalität fort. Es wird ausdrücklich keine nDPI-Bibliothek gelinkt oder zur Laufzeit geladen. Das Modul bleibt ohne Drittanbieter-Go-Module und der Linux-Build bleibt CGO-frei.

## Portierte HTTP-Risikoregeln

Der TCP-Dissector übergibt einen vollständig validierten, reassemblierten HTTP/1.x-Request-Header an einen eigenständigen Go-Risikoprüfer. Dieser bildet die deterministischen Checks des nDPI-4.6-HTTP-Dissektors nach:

- Numerischer IPv4-Host inklusive optionalem `:port` wird als `NDPI_HTTP_NUMERIC_IP_HOST` erkannt. Wie die Referenzregel wird IPv6 in diesem HTTP-Check nicht als numerischer Host markiert.
- Verdächtige User-Agent-Muster: ausschließlich alphabetische User-Agents mit mindestens 20 % Großbuchstaben (bei mehr als 12 Zeichen), `<?`, `$`, unerwartetes `://`, kurze/lange Werte, `test`-Präfix und geschweifte Klammern.
- `jndi:ldap://` am Anfang des User-Agent setzt zusätzlich `NDPI_POSSIBLE_EXPLOIT`.
- Crawler-/Bot-Merkmale `+http`, ` http`, `Crawler` und `Bot` setzen `NDPI_HTTP_CRAWLER_BOT`.
- Verdächtige Headernamen `Arch`, `Cores`, `Mem`, `Os`, `Osname`, `Osversion`, `Root`, `S`, `TLS_version`, `Uuid` und `X-Hire-Me`.
- URL-Muster `<php>`, `/shell?` und `/.` setzen die passenden RCE-/Exploit-Risiken.

Die Risiko-Bits fließen in den bestehenden nDPI-4.6-Bitmap-/Netify-ID-Pfad, die `dpi.map`-Persistenz und die Flow-Metadaten ein. Die Prüfung läuft erst nach erfolgreicher HTTP-Strukturvalidierung und vollständiger TCP-Reassemblierung; reine Porttreffer, Antwort-Header und HTTP/2-Preface erzeugen diese HTTP/1.x-Request-Risiken nicht.

Referenzstand: [nDPI 4.6 `src/lib/protocols/http.c`](https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c). Es werden die Regeln unabhängig in Go rekonstruiert, nicht der C-Code oder dessen Dissector eingebunden.

## Abhängigkeitsmodell

- `go.mod` enthält keine Drittanbieter-Module; es gibt keine `go.sum` und keinen Vendor-Baum.
- Laufzeit und Parser verwenden ausschließlich die Go-Standardbibliothek.
- `CGO_ENABLED=0` bleibt Standard; es gibt keine libndpi-, libpcap- oder andere Shared-Library-Abhängigkeit.
- Linux/OpenWrt-Integration verwendet Kernel-Schnittstellen sowie die bereits vorhandenen Systemwerkzeuge/Daemons des Zielsystems. Das ist von zusätzlichen Go-/Shared-Library-Abhängigkeiten getrennt.
- Die Umsetzung übernimmt kein nDPI-C-Dissector-Objekt und keinen C-Code; sie rekonstruiert die beobachtbaren Regeln in Go.

## Verifikation

- `TestNDPI46HTTPRequestRiskChecks`: **PASS** für normale Requests, numerischen IPv4-Host, Crawler/Bot, PHP-/WebShell-URL, Dot-Path-Exploit, verdächtige Header, verdächtige User-Agents und Log4J-Indikator.
- `TestNativeDPIHTTPRiskBitsReachDPIMapAndFlowMetadata`: **PASS** bis `dpi.map`, Roundtrip und Netify-Flow-Risiko-IDs; TCP-Fragmentierung und `ALL=exclude` werden geprüft.
- `go test ./internal/traffic -run 'Test(NDPI|NativeDPI|DPIEngineRegistry|QUIC|NetifyDOHAndDOQ|NetifyTLSALPN)' -count=1`: **PASS**.
- `go test -race ./internal/traffic -run 'TestNDPI46HTTPRequestRiskChecks|TestNativeDPIHTTPRiskBitsReachDPIMapAndFlowMetadata' -count=1`: **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und `go mod verify`: **PASS**.
- `go list -deps`: nur lokale Projektpakete außerhalb der Standardbibliothek; kein `go.sum`, kein Vendor-Baum, keine cgo-Imports.
- CGO-freie Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE-softfloat: **PASS**; AMD64-Ausgabe ist statisch gelinkt (`ldd`: kein dynamisches Executable).
- OpenWrt-Rezept-/Abhängigkeitsprüfung: **PASS**; R7800-SDK-Orchestrierungs-Mock: **PASS**.
- OpenWrt Build/Prepare/Compile-Mock: **TIMEOUT nach 300 Sekunden** während der ersten Go-Kompilierung, daher nicht als bestanden gewertet.
- Vollständiges `go test ./... -count=1` wurde für Go275 in diesem Lauf nicht ausgeführt; vollständige Testsuite und Hardwareabnahme bleiben offene Gates.

## Grenzen dieses Schritts

- Es ist kein vollständiger HTTP-Dissector-Port. HTTP/2-Frame-Decoding, HTTP/3, Request-/Response-Body-Auswertung, Klartext-Credentials, vollständige URL-XSS-/SQLi-Heuristiken, Content-Entropy, Server-Version-Risiken und alle weiteren HTTP-Protokollfamilien bleiben offen.
- HTTP-Numeric-Host folgt in Go dem nDPI-4.6-IPv4-Check und behauptet keine IPv6-Parität.
- Vollständige nDPI Detection API, alle Protokolldetektoren/Risiken, Kategorien/Breeds, Datenbanken und Netifyd-Plugin-/Capture-Lifecycle sind weiterhin nicht vollständig ersetzt.
