# Go282 – nDPI-DNS_FRAGMENTED-Risiko mit IP-Reassembly-Provenienz

Go282 setzt den eigenständigen Nachbau von Netifyd/nDPI in Go fort. Dieser
Schritt schließt eine Lücke im DNS-Risikopfad: Der nDPI-4.6-DNS-Dissector setzt
`DNS_FRAGMENTED`, wenn eine erkannte DNS-Nachricht über ein fragmentiertes
IPv4-/IPv6-Datagramm transportiert wurde. Der Go-Capture-Pfad reassembliert
IP-Fragmente vor der DPI-Verarbeitung; bisher ging dadurch das ursprüngliche
Fragmentmerkmal verloren. Go282 bewahrt diese Information explizit und gibt
sie an den DNS-Dissector weiter.

Es wird weiterhin nichts von nDPI oder Netifyd gelinkt oder gewrappt. Der
Nachbau bleibt eigenständiger Go-Code, CGO-frei und ohne Drittanbieter-Go-
Module, `libndpi` oder `libpcap`.

## Referenzverhalten

Verhaltensreferenz ist der öffentliche nDPI-4.6-DNS-Dissector:

- `https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/dns.c`
- `https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_main.c`

Im DNS-Dissector wird nach erfolgreicher DNS-Erkennung die ursprüngliche
IP-Headerinformation geprüft. Für IPv4 wird das MF-Bit bzw. ein nicht als
unfragmentiert validierbarer Header geprüft. Für IPv6 prüft der Referenzstand
konkret das `Next Header`-Feld des festen IPv6-Headers auf Fragment (`44`);
ein Fragment-Header erst hinter einem anderen Extension Header löst diese
spezifische nDPI-Regel nicht aus. Der nDPI-Risk-Bitplatz ist
`DNS_FRAGMENTED` (Bit 37); die Netify Agent 4.5.13-Abbildung ist
`DNSFragmented` (Netify-Risk-ID 5). Die Risikodefinition hat mittlere Severity
und 50-%-Clientattribution, daraus folgen 50 Gesamt-, 25 Client- und 25
Serverpunkte.

## Go-Implementierung

### IP-Provenienz erhalten

`networkPacket` enthält nun `ndpiDNSFragmented`, das die konkrete
nDPI-4.6-DNS-Fragmentbedingung trägt. Der Marker wird gesetzt:

- bei erfolgreich reassemblierten nicht-atomaren IPv4-Datagrammen;
- bei erfolgreich reassemblierten nicht-atomaren IPv6-Datagrammen, wenn der
  feste IPv6-Header direkt `Next Header = 44` enthält;
- bei IPv6 Atomic Fragments mit Offset 0 und M=0, deren Fragment-Header direkt
  durch das `Next Header`-Feld des festen IPv6-Headers angekündigt wird.

Der IP-Reassembler markiert das zurückgegebene Transportpaket nach erfolgreicher
Reassembly. Der normale IPv6-Paketdecoder übernimmt das nDPI-Merkmal nur, wenn
der feste IPv6-Header direkt den Fragment-Header ankündigt. Das Merkmal wird
nicht aus den bereits reassemblierten Nutzdaten abgeleitet, sondern als
Metadatum transportiert.

### DNS-Risiko

`ndpiDNSMessageRiskBitsWithIPFragmentation` erweitert den bisherigen
DNS-Risikoprüfer um die ursprüngliche IP-Provenienz. Bei einer validierten
DNS-Wire-Nachricht und gesetztem Fragmentmarker wird `ndpiRiskDNSFragmented`
(Bit 37) ergänzt. Die bisherigen DNS-Regeln bleiben unverändert:

- RCODE ungleich null: `ERROR_CODE_DETECTED`;
- ausgewählte obsolete Antwort-RR-Typen: `DNS_SUSPICIOUS_TRAFFIC`;
- UDP-Nachrichten größer als 512 Byte und oberhalb der gespeicherten EDNS0-
  Payloadgröße: `DNS_LARGE_PACKET`.

Der Marker wird sowohl auf dem initialen DNS/UDP-Klassifikationspfad als auch
bei bereits erkannten DNS-Flows, DNS-over-TCP und nachfolgenden DNS-Antworten
berücksichtigt. Die DNS-Protokollzuordnung wird bereits bei erster Erkennung
in beide Tuple-Richtungen geschrieben; somit ist auch ein auf dem ersten
fragmentierten DNS-Paket festgestelltes Risiko sofort in beiden Netify-Flow-
Einträgen vorhanden.

### Begrenzung

Die IP-Fragment-Reassembly verwendet weiterhin die bestehenden Grenzen:
30 Sekunden TTL, maximal 128 Datagramme, maximal 128 Fragmente pro Datagramm
und 4 MiB global gepufferte Fragmente. Überlappende, inkonsistente oder
unvollständige Datagramme werden verworfen. `DNS_FRAGMENTED` wird nur gesetzt,
wenn ein vollständiges, erfolgreich validiertes DNS-Wire-Paket vorliegt und
die Fragmentprovenienz erhalten wurde. Das ist bei fehlerhaften oder nie
vollständig reassemblierten Fragmenten bewusst sicherer als eine spekulative
Risikoerzeugung.

## Tests

`native_dpi_dns_test.go` prüft:

- den DNS-Fragment-Risk-Bitpfad mit und ohne Fragmentmarker sowie für UDP und
  TCP;
- IPv4- und IPv6-DNS/UDP-Datagramme, die aus mehreren IP-Fragmenten
  reassembliert werden;
- DNS-over-TCP, dessen IP-Datagramm fragmentiert und vor der TCP-/DNS-Prüfung
  reassembliert wird;
- IPv6 Atomic Fragments mit direktem Fragment-Header sowie Negativtest für einen
  Fragment-Header hinter Destination Options, der die nDPI-4.6-Bedingung nicht
  erfüllt;
- Erkennung der DNS-Anwendung und Ausgabe in beiden Tuple-Richtungen;
- nachträgliche Risikoergänzung bei einer fragmentierten DNS-Antwort nach
  bereits abgeschlossener Query-Klassifikation;
- Netify-Risk-ID 5 und Score 50/25/25 für `DNS_FRAGMENTED`; kombinierter
  `DNS_FRAGMENTED`-/`ERROR_CODE_DETECTED`-Score 60/26/34.

Die vorherigen SMBV1-/SMBV23-, HTTP-, SSH-, TLS-/QUIC- und DNS-Regressionspfade
bleiben Teil der fokussierten DPI-Prüfung.

## Dateien

- `go/internal/traffic/packet.go`: Fragmentprovenienz im `networkPacket` und
  Übernahme über IPv6-Transportdekodierung.
- `go/internal/traffic/packet_reassembly.go`: Fragmentmarker nach erfolgreicher
  IPv4-/IPv6-Reassembly.
- `go/internal/traffic/native_dpi_dns.go`: DNS-Risk-Prüfung mit IP-Provenienz.
- `go/internal/traffic/native_dpi.go`: Integration in initiale und fortgesetzte
  DNS-Flow-Verarbeitung sowie sofortige bidirektionale DNS-Flow-Ausgabe.
- `go/internal/traffic/native_dpi_dns_test.go`: IPv4/IPv6-/UDP/TCP-/Atomic-
  Fragment- und Netify-Score-Regressionen.

## Version und OpenWrt

`VERSION`, `PKG_VERSION`, die OpenWrt-Test-Artefaktnamen, das SDK-Mock-Skript
und der Paketvalidator sind auf Go282 synchronisiert. Die OpenWrt-Build-Mocks
kompilieren sowohl die Legacy- als auch die versionierte Go-Toolchain sowie den
R7800-ARMv7-Buildpfad.

## Verifikation in diesem Lauf

- Fokussierte DNS-/IP-Fragment-/DPI-/QUIC-/TLS-ALPN-Regressionen:
  **PASS**.
- Fokussierte Race-Tests für IPv4-/IPv6-DNS-Fragmente, TCP-DNS und IPv6 Atomic
  Fragments: **PASS**.
- `go test ./... -run '^$'`: **PASS** (alle Pakete kompilieren; keine Tests
  ausgeführt).
- `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- `verify-openwrt-package.sh`: **PASS**.
- `test-openwrt-package-build.sh`: **PASS** (Legacy-Go, versionierter Go-
  Compiler und R7800-ARMv7 Build/Prepare/Compile; kein IPK erzeugt).
- `test-r7800-sdk-script.sh`: **PASS** (SDK-Orchestrierungsmock, kein echter
  SDK-Build).
- Statische CGO-freie Cross-Builds `linux/amd64`, `linux/arm64`, `linux/arm`/
  ARMv7 und `linux/mipsle`/softfloat: **PASS**.
- Vollständige `go test ./... -count=1`-Suite: **TIMEOUT nach 300 Sekunden**;
  `cmd/trafficchartd` wurde erfolgreich abgeschlossen, die komplette
  `internal/traffic`-Suite jedoch nicht. Der vollständige Lauf gilt daher
  ausdrücklich nicht als bestanden.
- Echter OpenWrt-SDK-/IPK-Build, Installation und NSS/PPE-Hardwareabnahme
  bleiben separate Abnahme-Gates.

## Keine vollständige 1:1-Parität behauptet

Go282 ist eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie das originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und vollständige Multi-Engine-Flowmodell
fehlen noch teilweise oder vollständig. Sie werden weiter in Go nachgebaut,
nicht über Linking oder Wrapper eingebunden.
