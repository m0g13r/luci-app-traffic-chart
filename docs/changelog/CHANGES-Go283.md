# Go283 – DNS-INVALID_CHARACTERS-Regel aus nDPI 4.6 eigenständig nachgebaut

Go283 setzt den eigenständigen Ersatz von Netifyd/nDPI in Go fort. Zusätzlich
zu den bereits portierten DNS-Fehler-, EDNS0-, Großpaket- und Fragmentierungs-
Risiken bildet der native DNS-Dissector nun auch die nDPI-4.6-Regel
`INVALID_CHARACTERS` für den extrahierten Hostnamen nach.

Es wird weiterhin nichts von nDPI oder Netifyd gelinkt oder gewrappt. Der
Nachbau bleibt eigenständiger Go-Code, CGO-frei und ohne Drittanbieter-Go-
Module, `libndpi` oder `libpcap`.

## Referenzverhalten

Verhaltensreferenz ist `ndpi_grab_dns_name()` im öffentlichen nDPI-4.6-DNS-
Dissector:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/dns.c

Der Referenzparser untersucht den ersten QNAME ab DNS-Headerende. Er erlaubt
als reguläre Hostname-Zeichen ASCII-Buchstaben, Ziffern, `_` und `-` und
wandelt Buchstaben in Kleinbuchstaben um. Andere druckbare ASCII-Zeichen
werden zu `_` normalisiert, ohne `INVALID_CHARACTERS` zu setzen. Nicht
druckbare Bytes werden zu `?` und setzen `NDPI_INVALID_CHARACTERS`. Das gilt
für Control-Bytes und für Bytes außerhalb des druckbaren ASCII-Bereichs.
Die nDPI-Hilfsfunktion expandiert komprimierte QNAMEs nicht; bei einem
komprimierten ersten QNAME wird daher kein solches Risiko aus dieser Prüfung
abgeleitet. Es wird nur der erste QNAME geprüft, nicht jedes zusätzliche
Question-Element.

## Go-Implementierung

`dnsWireResult` trägt nun `queryNameInvalidCharacters`. Die DNS-Question-
Dekodierung normalisiert den QNAME nach der nDPI-Regel, statt die ganze
DNS-Nachricht allein wegen eines nicht druckbaren Labelbytes abzulehnen.
Damit bleibt die DNS-Protokollklassifikation erhalten und das Risiko kann
wie im Referenzdissector gesetzt werden. Die bisherige strikte Struktur-
prüfung bleibt aktiv: Label-Längen, Root-Terminator, QTYPE/QCLASS-Grenzen,
Kompressionszeiger und die 255-Byte-Wire-Grenze werden weiter kontrolliert.

Die Normalisierung ist absichtlich byte-orientiert und entspricht der
nDPI-C-Implementierung:

- `A`–`Z` werden zu `a`–`z`.
- `a`–`z`, `0`–`9`, `_` und `-` bleiben erhalten.
- Andere druckbare ASCII-Bytes werden zu `_`.
- Nicht druckbare Bytes werden zu `?` und setzen das Risiko.
- Bei komprimiertem QNAME wird der bestehende Kompressionsdecoder verwendet;
  die spezielle nDPI-Hostnameprüfung setzt dann kein `INVALID_CHARACTERS`.
- Bei mehreren Questions wird die Risikoentscheidung ausschließlich aus dem
  ersten QNAME abgeleitet.

`ndpiDNSMessageRiskBits` ergänzt das neue Bit `ndpiRiskInvalidCharacters`
(Bit 39). Über das bestehende Mapping wird Netify-Risk-ID
`InvalidCharacters` ausgegeben. Die nDPI-Risikodefinition hat hohe Severity
und 90-%-Clientattribution; der Flow-Score beträgt 100 Gesamt-, 90 Client-
und 10 Serverpunkte. `recordNativeFlowBothDirections` überträgt Bit, ID und
Score in beide Tuple-Richtungen.

## Tests

`native_dpi_dns_test.go` prüft:

- QNAME mit nicht druckbarem Control-Byte: wird zu `?` normalisiert und setzt
  `INVALID_CHARACTERS`.
- QNAME mit High-Bit-Byte: wird zu `?` normalisiert und setzt das Risiko.
- QNAME mit druckbarer, aber hostname-fremder Interpunktion: wird zu `_`
  normalisiert und setzt kein Risiko.
- Gewöhnlicher Hostname: wird unverändert (abgesehen von Lowercase) erkannt.
- Ein nicht druckbares Byte nur im zweiten QNAME: setzt kein Risiko, weil
  nDPI 4.6 ausschließlich den ersten QNAME über `ndpi_grab_dns_name()` prüft.
- DNS-Klassifikation mit nicht druckbarem QNAME sowie Risiko-Bitmap,
  bidirektionale Flow-Einträge, Netify-Risk-ID und Score 100/90/10.

Die vorherigen DNS-/IP-Fragment-, EDNS0-, UDP-/TCP-, SMBV1-/SMBV23-, HTTP-,
SSH-, TLS- und QUIC-Regressionen bleiben Teil der gezielten DPI-Prüfung.

## Dateien

- `go/internal/traffic/dns_wire.go`: tolerante QNAME-Normalisierung,
  `queryNameInvalidCharacters` und Erhaltung des strikten Wire-Framings.
- `go/internal/traffic/native_dpi_dns.go`: Risiko-Bit `INVALID_CHARACTERS`.
- `go/internal/traffic/native_dpi_dns_test.go`: Positiv-, Negativ-, First-QNAME-,
  Flow-, Risk-ID- und Score-Tests.
- `VERSION`, OpenWrt-Rezept, Paketvalidator, Build-Mocks und aktuelle
  Dokumentation: Go283 / Package-Version 283.

## Verifikation in diesem Lauf

- Gezielte DNS-Risikotests (RCODE, obsolete RR, EDNS0, Large-Packet,
  Fragmentierung und `INVALID_CHARACTERS`): **PASS**.
- Gezielte DNS-/Native-DPI-Regressionen einschließlich UDP, TCP, IP-Fragments,
  nachträglicher DNS-Response-Risiken und mDNS/LLMNR: **PASS**.
- Race-Tests der beiden neuen Parser-/Flow-Testgruppen: **PASS**.
- `go test ./... -run '^$'`: **PASS** (alle Pakete kompilieren; keine Tests
  ausgeführt).
- `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- `go/scripts/verify-openwrt-package.sh`: **PASS**.
- `go/scripts/test-openwrt-package-build.sh`: **PASS** (Legacy-Go,
  versionierter-Go-Compiler und R7800-ARMv7 Build/Prepare/Compile; keine IPK).
- `go/scripts/test-r7800-sdk-script.sh`: **PASS** (SDK-Orchestrierungsmock,
  kein echter SDK-Build).
- Statische CGO-freie Cross-Builds `linux/amd64`, `linux/arm64`, `linux/arm`/
  ARMv7 und `linux/mipsle`/softfloat: **PASS**.
- Vollständige `go test ./... -count=1`-Suite: **für Go283 nicht vollständig
  ausgeführt**. Der vollständige Go282-Lauf überschritt in dieser Umgebung das
  300-s-Zeitlimit; deshalb sind in Go283 gezielte Testgruppen und die
  vollständige Testkompilierung separat dokumentiert. Die Gesamtsuite bleibt
  ein offenes Abnahme-Gate.
- Echter OpenWrt-SDK-/IPK-Build, Installation und NSS/PPE-Hardwareabnahme
  bleiben separate Abnahme-Gates.

## Keine vollständige 1:1-Parität behauptet

Go283 ist eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie das originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und vollständige Multi-Engine-Flowmodell
fehlen noch teilweise oder vollständig. Sie werden weiter in Go nachgebaut,
nicht über Linking oder Wrapper eingebunden.
