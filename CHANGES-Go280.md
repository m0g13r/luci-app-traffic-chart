# Go280 – eigenständige SMBv1-Risikoregel nach nDPI 4.6

Go280 baut die Netifyd-/nDPI-Ersatzimplementierung in Go weiter aus. Der
vorhandene SMB-Dissector konnte SMB1/SMB2-Header und NetBIOS-Session-Framing
bereits validieren; neu portiert ist jetzt die ausgewählte SMBv1-Risikoregel
aus nDPI 4.6. Es wird weiterhin keine DPI-Bibliothek gelinkt, kein cgo
verwendet und kein Drittanbieter-Go-Modul benötigt.

## Neu portiert

Referenz ist der öffentliche nDPI-4.6-SMB-Dissector:
`src/lib/protocols/smb.c`
(https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/smb.c).

Die Regel setzt `SMB_INSECURE_VERSION`, wenn ein gültiger SMB1-Frame erkannt
wird. Die Go-Rekonstruktion verlangt:

- TCP/445 als Quell- oder Zielport;
- einen vollständigen RFC 1002 NetBIOS Session Message Frame
  (Nachrichtentyp `0x00`) mit validierter Längenangabe;
- die SMB1-Protokollsignatur `FF SMB`;
- ein SMB1-Kommando ungleich `SMB_COM_NEGOTIATE` (`0x72`).

Das Negotiate-Kommando bleibt wie im nDPI-4.6-Dissector explizit ausgenommen.
SMB2/3 löst dieses SMB1-Risiko nicht aus. Die bestehende Erkennung für TCP/139
bleibt als Protokollklassifikation erhalten, erzeugt aber nicht das hier
portierte Risiko; ebenso erzeugen direkt gehostete SMB-Payloads ohne
NetBIOS-Session-Wrapper kein SMB-Risiko.

## Flow-Lifecycle und Ausgabe

Ein wichtiger Unterschied zwischen einfacher Initialerkennung und nDPI-
Dissektion ist, dass SMB nach dem ersten Negotiate-Paket weiter untersucht
werden muss. Go280 lässt deshalb den bereits als SMB klassifizierten Flow
begrenzt weiter auf plausible SMB1-/SMB2-Präfixe beziehungsweise aktive
TCP-Reassembly-Streams prüfen. So kann ein späteres SMB1-Kommando nach dem
Negotiate das Risiko setzen.

Das Risiko wird in der vorhandenen nDPI-Risk-Bitmap gespeichert, über die
bestehende Netify-Risk-ID-Tabelle als `SMB_INSECURE_VERSION` ausgegeben und in
beiden Richtungen des Flow-Tupels in `dpi.map` persistiert. Der bestehende
Flow-Score-/Client-/Server-Attributionspfad wird wiederverwendet.

Das App-Label bleibt derzeit `SMB`. Die unterschiedlichen nDPI-internen
Protokoll-IDs `SMBV1` und `SMBV23` sowie der Master `NETBIOS` werden noch nicht
als getrennte Netify-App-/Master-ID-Paare ausgegeben. Ebenfalls nicht
implementiert sind SMB-Dialect-Aushandlung, Signing-Status, NTLMSSP-Metadaten,
Share-/Pipe-Namen, Dateitransfer-Metadaten und die SMB2/3-Extra-Packet-
Auswertung. Diese Grenzen sind in der Paritätsmatrix aufgeführt.

## Tests

Neu in `go/internal/traffic/ndpi_smb_test.go`:

- positives SMB1 Session-Setup (`0x73`) und Tree-Connect (`0x75`) auf TCP/445;
- Negotiate (`0x72`) ausdrücklich ohne Risiko;
- SMB2, TCP/139, direkt gehostetes SMB1, falscher Port und abgeschnittener
  Frame ausdrücklich ohne SMBv1-Risiko;
- E2E-Fall: erst SMB1-Negotiate (Klassifikation ohne Risiko), danach SMB1-
  Session-Setup (Risiko wird nach der Klassifikation erkannt);
- bidirektionale `dpi.map`-Floweinträge mit Netify-Risk-ID.

## Versions- und Paketmetadaten

Der hochgeladene Go279-Quellstand enthielt einen Versionsdrift: `VERSION` war
bereits Go279, während OpenWrt-Rezept und Mock-Prüfungen noch Version 278
erwarteten. Go280 synchronisiert `VERSION`, OpenWrt `PKG_VERSION`, den
Paketvalidator und die Build-Mock-Artefaktnamen auf 280.

## Verifikation in diesem Lauf

- `gofmt`: **PASS**.
- SMB-Risikoregel-, SMB-Lifecycle- und Negativtests: **PASS**.
- Fokussierte SMB-/Native-DPI-/DNS-/HTTP-/SSH-/TLS-/QUIC-Regressionsgruppe:
  **PASS**.
- `go test -race ./internal/traffic -run 'SMB' -count=1`: **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und
  `go mod verify`: **PASS**.
- `verify-openwrt-package.sh`: **PASS**.
- `test-openwrt-package-build.sh`: **PASS** für Legacy-Go, versioniertes Go und
  R7800-ARMv7 Build/Prepare/Compile-Mocks; es wurde kein IPK erzeugt.
- `test-r7800-sdk-script.sh`: **PASS** (SDK-Orchestrierungsmock, kein echter
  SDK-Build).
- Statische CGO-freie Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE-softfloat:
  **PASS**.
- Ein breiterer kombinierter Race-Lauf überschritt das 300-Sekunden-Zeitlimit;
  nur der fokussierte SMB-Race-Lauf wird als bestanden gewertet.
- Vollständige `go test ./...`, echter OpenWrt-SDK-/IPK-Build und
  Router-/NSS/PPE-Hardwareabnahme bleiben separate Abnahme-Gates.

## Keine vollständige Parität behauptet

Go280 bleibt eine eigenständige, dependency-arme Rekonstruktion ausgewählter
Netifyd-/nDPI-Funktionen. Es ist kein Wrapper und keine dynamische Bindung an
`libndpi` oder `libpcap`. Die originale nDPI-Detection-API, sämtliche
Dissektoren und Risikoheuristiken, die vollständige Protokoll-/Kategorie-
Datenbank sowie das originale Netifyd-Plugin-/Capture-/Eventmodell fehlen
weiterhin teilweise oder vollständig.
