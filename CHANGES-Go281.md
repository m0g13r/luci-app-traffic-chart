# Go281 – SMBV1/SMBV23-IDs und nDPI-konforme SMB-Klassifikation

Go281 setzt die eigenständige Netifyd-/nDPI-Ersatzimplementierung in Go fort.
Der Fokus dieses Schritts ist die Korrektur der SMB-Protokollzuordnung aus
Go280: SMB war dort funktional erkannt und risikobewertet, wurde jedoch noch
als generisches `SMB` ausgegeben. Go281 bildet die getrennten nDPI-/Netify-
Protokollpaare ab. Es wird weiterhin weder `libndpi` noch `libpcap` gelinkt;
CGO bleibt deaktiviert und das Go-Modul hat keine Drittanbieter-Module.

## Referenz und neue Protokollzuordnung

Verhaltensreferenz ist der öffentliche nDPI-4.6-SMB-Dissector:

- `https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/smb.c`
- `https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_protocol_ids.h`
- Historische Netify Agent 4.5.13 Zuordnung: `include/nd-protos.h`

Die getrennten Paare sind:

| Anwendung | Netify-ID | nDPI-Detektor-ID | Master | Master-ID |
|---|---:|---:|---|---:|
| `SMBV1` | 16 | 16 | `NETBIOS` | 10 |
| `SMBV23` | 41 | 41 | `NETBIOS` | 10 |

Der gemeinsame Master `NETBIOS` wird zusätzlich als eigenständige Protocol-
Registry-Zuordnung geführt. Die SMB-ALPN-Zuordnung `smb` wird auf `SMBV23`
verfeinert.

## Detektorverhalten

Go281 rekonstruiert den Entscheidungsablauf aus nDPI 4.6 im nativen Go-DPI-Pfad:

- Kandidaten sind ausschließlich TCP-Flows mit Quell- oder Zielport 445.
- Erforderlich ist ein vollständiger RFC-1002 NetBIOS Session Message Frame
  (`0x00`) mit konsistenter 17-Bit-Längenangabe.
- `FF SMB` wird als `SMBV1` klassifiziert, sofern das Kommando nicht
  `SMB_COM_NEGOTIATE` (`0x72`) ist.
- Ein SMB1-NEGOTIATE-Frame wird konsumiert, aber allein nicht klassifiziert.
  Der Stream bleibt erhalten, damit spätere Session-Setup-/Tree-Connect- oder
  andere SMB1-Kommandos erkannt werden können.
- `FE SMB` mit SMB2-Headerlänge 64 wird als `SMBV23` klassifiziert.
- Wenn ein TCP-Segment mehrere NetBIOS-Session-Frames enthält, kann ein
  SMB1-NEGOTIATE übersprungen und ein nachfolgender vollständiger Frame im
  selben Segment verarbeitet werden.

Die Go-Variante verlangt vollständige Session-Frames und validiert die SMB2-
Headerlänge. Das ist bei abgeschnittenen bzw. zusammengefassten Segmenten
bewusst strenger als die im Referenz-C-Code verwendete paketbasierte
Prefix-Heuristik. Nicht klassifiziert werden TCP/139 und direkt gehostete SMB-
Payloads ohne RFC-1002-Session-Wrapper.

## Risiko, Flow-State und Policy

Die Go280-Risikoregel `SMB_INSECURE_VERSION` bleibt erhalten. Nach SMBV1-
Klassifikation werden spätere vollständige SMB1-Kommandos weiter ausgewertet;
SMB1-NEGOTIATE selbst und SMB2/3 setzen dieses Risiko nicht. Risk-Bitmap,
Netify-Risk-ID und der bestehende Score-/Client-/Server-Attributionspfad werden
in beide Flow-Richtungen persistiert.

Die `[protocols]`-Kompatibilität versteht `SMB=include` bzw. `SMB=exclude` als
Familienregel für beide Detektoren. `SMBV1` und `SMBV23` bleiben einzeln
steuerbar. Die Policy wird auf nDPI-Detektor-Bits angewandt, während die
separaten Netify-App-/Master-IDs in `dpi.map` und der Live-Flow-Ausgabe
beibehalten werden.

## Tests

Erweitert wurden `ndpi_smb_test.go`, `ndpi_compat_test.go`,
`native_dpi_text_test.go` und `native_dpi_tls_alpn_test.go`:

- SMBV1/SMBV23 erhalten getrennte App- und nDPI-Detektor-IDs sowie den Master
  NETBIOS/10.
- SMB1-NEGOTIATE wird nicht als SMBV1 klassifiziert und verbraucht nur den
  validierten Session-Frame.
- Ein späteres SMB1-Kommando nach initialer SMB-Erkennung verfeinert die
  Klassifikation und setzt `SMB_INSECURE_VERSION`.
- SMB1-NEGOTIATE plus Folgekommando im selben TCP-Segment wird korrekt
  verarbeitet.
- SMB2/3 wird SMBV23; negative Fälle umfassen TCP/139, direkt gehostete
  Payload, ungültigen Port und abgeschnittene Session-Frames.
- `SMB=include/exclude` steuert beide Detektoren; `SMBV1=exclude` lässt
  SMBV23 separat aktiv.
- Bidirektionale Flow-Einträge enthalten korrekte App-ID, Master-ID,
  Risiko-Bitmap und Netify-Risk-ID.

## Noch offene SMB-Funktionen

Go281 portiert nicht den vollständigen SMB-Protokollzustandsautomaten. Noch
offen sind insbesondere Dialect-Aushandlung, Signing-/Encryption-Status,
NTLMSSP-Metadaten, Session-/Tree-/Share-/Pipe-Metadaten, SMB1-/SMB2-Kommandos
und Statussemantik, SMB3-Verschlüsselung/Kompression sowie die vollständige
Extra-Packet-/Response-Auswertung.

## Version und OpenWrt

`VERSION`, `openwrt/package/traffic-chart/Makefile` (`PKG_VERSION`),
Paketvalidator und Build-Mock-Artefaktnamen sind auf Go281 synchronisiert.
Die Änderung ist ein Quellprojektstand; ein echtes OpenWrt-SDK-/IPK-Artefakt
wurde in diesem Lauf nicht erzeugt.

## Verifikation in diesem Lauf

- `gofmt`: **PASS**.
- Fokussierte SMB-/Policy-/Registry-/TLS-ALPN-/Native-DPI-/DNS-/HTTP-/SSH-/
  QUIC-Regressionen: **PASS**.
- Fokussierte SMB-Race-Tests: **PASS**.
- `go test ./... -run '^$'`: **PASS** (alle Pakete kompilieren; keine Tests
  ausgeführt).
- `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- `verify-openwrt-package.sh`: **PASS**.
- `test-r7800-sdk-script.sh`: **PASS** (Orchestrierungsmock, kein echter SDK-
  Build).
- `test-openwrt-package-build.sh`: Legacy-Go- und versionierter-Go-
  Build/Prepare/Compile-Mock **PASS**; der ARMv7-Mock wurde beim Kompilieren
  durch das Zeitlimit beendet und gilt **nicht** als bestanden.
- Statische CGO-freie Cross-Builds `linux/amd64`, `linux/arm64`,
  `linux/arm`/ARMv7 und `linux/mipsle`/softfloat: **PASS**.
- Vollständige `go test ./... -count=1`-Suite: **TIMEOUT nach 300 Sekunden**;
  `cmd/trafficchartd` wurde erfolgreich abgeschlossen, die Tests in
  `internal/traffic` jedoch nicht beendet. Der vollständige Lauf gilt daher
  nicht als bestanden.
- Echter OpenWrt-SDK-/IPK-Build, Installation und NSS/PPE-Hardwareabnahme
  bleiben eigenständige Abnahme-Gates.

## Keine vollständige 1:1-Parität behauptet

Go281 ist eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie der originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und Multi-Engine-Lifecycle fehlen noch
teilweise oder vollständig. Sie werden weiter in Go nachgebaut, nicht über
Linking oder Wrapper eingebunden.
