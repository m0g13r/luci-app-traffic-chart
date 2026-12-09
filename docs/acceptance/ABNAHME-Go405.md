# Abnahme Go405 (Vollprüfung, keine Codeänderung)

Umgebung: Go 1.22.2 linux/amd64, Referenz-BusyBox 1.36.1 aus
`scripts/build-test-busybox.sh` (Ubuntus `busybox-static` ist ungeeignet: es
bevorzugt Applets vor PATH-Stubs, 15 Stub-Tests scheitern damit).

| Prüfung | Ergebnis |
|---|---|
| `go build ./...`, `go vet ./...`, `gofmt -l` | fehlerfrei |
| `go test ./...` (CGO aus, Referenz-BusyBox) | grün (`internal/traffic` 146 s) |
| Cross-Build arm (GOARM=5/7), arm64, mips/mipsle (softfloat), 386 (softfloat), amd64 | alle bauen |
| `scripts/verify-openwrt-package.sh` | OK (Rezept, Abhängigkeiten, Checksummen, Patches) |
| RPC-Methoden Original vs. Go-`rpcd` | deckungsgleich (6/6) |
| Original-Helfer vs. Go-Subkommandos | alle abgedeckt |

Mit System-`mawk` statt BusyBox scheitern 25 awk-/printf-Paritätstests. Das ist
ein Umgebungsfehler, kein Portierungsfehler.

## Nicht ausgeführt (hier nicht möglich)

OpenWrt-SDK-/IPK-Build, privilegierter AF_PACKET-Live-Capture, Messung auf dem
R7800/NSS-Hardware. Die Go403-Optimierung ist weiterhin unvermessen.

## Weiterhin ohne Erkennung

Siehe `CHANGES-Go405-DPI-PROTOCOLS-CANDIDATE.md`: BitTorrent hat die Netify-ID 37 (die frühere
Aussage „keine ID verfügbar“ war falsch); eDonkey, Gnutella, Syncthing, XDMCP, HSRP, Tuya LAN und
Mumble sind ergänzt. RakNet und World of Warcraft bleiben offen.
