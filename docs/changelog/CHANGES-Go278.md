# Go278 – eigenständige SSH-Version- und Cipher-Risikoprüfung

Go278 setzt die eigenständige Go-Neuimplementierung von Netifyd/nDPI fort. Es
wird keine `libndpi`-Bibliothek eingebunden, keine DPI-Bibliothek gelinkt und
kein cgo verwendet. Das Go-Modul hat weiterhin keine Drittanbieter-Module.

## Neu portiert: nDPI-4.6-SSH-Risikoregeln

Der SSH-Kandidat auf TCP/22 und TCP/830 wird nach erfolgreicher Validierung der
RFC-4253-Identifikationszeile weiter untersucht. Der richtungsgebundene
TCP-Reassembler behält die Identifikationszeile während des begrenzten
Extra-Packet-Fensters, damit nachfolgende binäre SSH-Pakete verarbeitet werden
können.

Die eigenständige Go-Versionserkennung setzt die getrennten Client-/Server-
Risiken für die fünf Implementierungsfamilien aus nDPI 4.6:

| SSH-Implementierung | Mindestversion laut Referenz | Risikotreffer |
|---|---:|---|
| OpenSSH | 7.0.0 | niedriger als 7.0.0 |
| Apache MINA SSHD | 2.5.1 | niedriger als 2.5.1 |
| FileZilla | 3.40.0 | niedriger als 3.40.0 |
| Paramiko | 2.4.0 | niedriger als 2.4.0 |
| Dropbear | 2020.0 | niedriger als 2020.0 |

Die KEXINIT-Auswertung validiert die SSH-Paketlänge, Paddinglänge sowie die
Grenzen der zehn SSH-String-Felder. Danach werden nur die richtigen
Verschlüsselungslisten ausgewertet: Client→Server-Cipher aus der Client-KEXINIT
und Server→Client-Cipher aus der Server-KEXINIT. Folgende exakte Namen setzen
das Risiko `SSH_OBSOLETE_CLIENT_VERSION_OR_CIPHER` beziehungsweise
`SSH_OBSOLETE_SERVER_VERSION_OR_CIPHER`:

- `arcfour256`
- `arcfour128`
- `3des-cbc`
- `blowfish-cbc`
- `cast128-cbc`
- `arcfour`

Die nDPI-Risk-Bits werden mit den passenden Netify-Risk-IDs und den bestehenden
Severity-/Client-/Server-Scores in `dpi.map` geschrieben. Sobald beide
KEXINIT-Nachrichten vorliegen, werden die aggregierten Risiken in beide
Tuple-Richtungen geschrieben. Wenn die Nachrichten fehlen, endet die
Zusatzverarbeitung spätestens nach zwölf weiteren Flow-Paketen, am konfigurierten
`max_detection_pkts`-Limit oder nach Ablauf des achtsekündigen Extra-Packet-TTLs.
Die Stream- und Flow-Speichergrenzen bleiben aktiv.

Die Client-/Server-Zuordnung wird für die unterstützten SSH-Serviceports 22 und
830 vorgenommen. Bei einer mehrdeutigen Serviceport-Kombination oder einem
nicht unterstützten Softwarebanner werden keine gerichteten Versionsrisiken
erfunden. Es werden keine Payloads persistiert.

Referenzen: [nDPI 4.6 SSH-Dissector](https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/ssh.c)
und [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253). Die Go-Parser wurden
unabhängig aus den beschriebenen Wire-Feldern und Regeln rekonstruiert; es wird
kein C-Dissector eingebunden oder übernommen.

## Geänderte Dateien

- `go/internal/traffic/native_dpi.go`: SSH-Stream bleibt für den begrenzten
  Extra-Packet-Zeitraum aktiv; Client-/Server-Risk-Bits, KEXINIT-Erkennung,
  bidirektionale Map-Aktualisierung und Abschlussbedingungen.
- `go/internal/traffic/ndpi_ssh_test.go`: Versionsgrenzen, ungültige und
  unbekannte Banner, alle sechs obsolete Cipher, KEXINIT-Längenvalidierung,
  Client-/Server-Richtungszuordnung, Netify-Risk-ID-Mapping und Flow-Lifecycle.
- `go/scripts/verify-openwrt-package.sh`,
  `go/scripts/test-openwrt-package-build.sh`,
  `go/scripts/test-r7800-sdk-script.sh` und
  `openwrt/package/traffic-chart/Makefile`: Versionsstand 278.

## Verifikation Go278

- SSH-Versionstabellen für OpenSSH, Apache MINA SSHD, FileZilla, Paramiko und
  Dropbear, jeweils an und unter der Grenzversion: **PASS**.
- Alle sechs obsolete Cipher sowie Nichttreffer-/Substring-Tests: **PASS**.
- KEXINIT-Paketframing, zehn Stringfelder, abgeschnittene Pakete und
  Identifikationszeile mit anschließendem Binärpaket: **PASS**.
- Bidirektionale Client-/Server-Risikobits, Netify-Risk-IDs und `dpi.map`-Einträge:
  **PASS**.
- Zwölf-Paket-Extra-Window und `max_detection_pkts`-Grenze: **PASS**.
- Fokussierte SSH-/DNS-/HTTP-/QUIC-/TLS-/DPI-Regressionen: **PASS**.
- Isolierte Race-Tests der neuen SSH-Regeln: **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und
  `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator: **PASS** (keine Drittanbieter-Module, kein cgo,
  kein Vendor-Baum; Legacy-/versionierte Toolchain; R7800-GOARM=7).
- R7800-SDK-Orchestrierungsmock: **PASS**.
- OpenWrt-Paket-Build-Mocks für Legacy-Go, versioniertes Go 1.27 und
  R7800-ARMv7: **PASS** (Build/Prepare und Build/Compile; kein IPK erzeugt).
- CGO-freie, statisch gelinkte und gestrippte Linux-Builds: AMD64, ARM64,
  ARMv7/EABI5 und MIPSLE-softfloat: **PASS**.
- ZIP-Integritätsprüfung (`unzip -t`): nach Erstellung **PASS**.

## Abgrenzung

Nicht portiert sind unter anderem HASSH-Fingerprints, vollständige SSH-
Handshake-/KEX-State-Machine, Host-Key-Fingerprints und die vollständige
nDPI-SSH-Extra-Packet-Logik. Die neue Regelmenge bildet nur die ausgewählten
Version-/Cipher-Risiken ab. Der SSH-Parser deckt nur die in der bestehenden
Go-Erkennung ausgewählten Kandidatenports ab.

Go278 ist weiterhin keine vollständige 1:1-Ersetzung von Netifyd/nDPI. Die
restlichen Protokolldissektoren, Risiko-Regeln, Kategorien und Signaturdaten
sowie die vollständige Netifyd-Plugin-/Capture-/Conntrack-Lifecycle-Parität
werden schrittweise unabhängig in Go nachgebaut.
