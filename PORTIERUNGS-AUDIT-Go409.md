# Portierungs-Audit Go409

Prüfstand: lokaler Quellbaum `traffic-chart-go409`, OpenWrt-Paketversion 409.
Das ursprüngliche Go407-ZIP und der zuvor erzeugte Go408-Bestand wurden nicht
verändert; Go409 liegt als Arbeitskopie davon vor.

## Befund und Korrektur

In `go/internal/traffic/native_dpi_blizzard.go` enthält die Hearthstone-
TCP-Erkennung eine breite Längenfeldbedingung: Der 32-Bit-Wert bei Payload-
Offset 4 muss `payload length - 8` entsprechen. Der gültige 8-Byte-OpenFlow-
Header `06 01 00 08 00 00 00 00` erfüllt diese Bedingung ebenfalls.
Weil `detectTCPWithRisk` den Blizzard-Erkenner zuvor vor spezifischeren
Erkennern aufrief, wurde der Flow fälschlich als Blizzard statt OpenFlow
klassifiziert.

Go409 verschiebt ausschließlich den Aufruf von `isBlizzardTCPMessage` hinter
die vorangehenden spezifischen generischen TCP-Erkenner in
`go/internal/traffic/native_dpi.go`. Policy-Prüfung, Flow-Zustand und der
Blizzard-Erkenner selbst bleiben erhalten. Die Regression
`TestGo409BlizzardTCPHeuristicDoesNotOverrideOpenFlow` deckt die konkrete
Kollision ab.

## Ausgeführte Prüfungen

| Prüfung | Ergebnis |
|---|---|
| `go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| Fokussierte Gruppe `TestNative`, `TestCapture`, `TestBuild`, `TestParse`, `TestLoad`, `TestNDPI`, `TestGo`, `TestNetify`, `TestAggregate`, `TestAggregator`, `TestPoll` | Bestanden: 676 Top-Level-Funktionen, 2.203 Pass-Ereignisse, 17,8 s |
| OpenFlow-/Blizzard-/Go407-Capture-Regressionen | Bestanden |
| HTTP XSS-/SQLi-/URL-Decoding-Risikotests | Bestanden |
| Domain-Updater-Abbruchtest SIGTERM (`SIGTERM_runs_shell_cleanup_trap`) isoliert | Bestanden (3,7 s) |
| Domain-Updater-Abbruchtest SIGKILL (`SIGKILL_leaves_partial_publish_and_workspace`) isoliert | Bestanden (6,9 s) |
| Statischer ARMv7-Daemonbuild (`GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`) | Bestanden; ELF 32-bit ARM EABI5, statisch gelinkt |
| `scripts/verify-openwrt-package.sh` | Bestanden; Version und Paketabhängigkeiten Go409 konsistent |
| `scripts/test-openwrt-package-build.sh` | Durch Ausführungszeitlimit während `go build` im Mock-Build beendet; nicht bestanden/nicht fehlgeschlagen, sondern unvollständig |
| `go test ./... -run '^$'` (Kompilierung aller Testpakete) | Zeitlimit während Kompilierung von `internal/traffic`; nicht vollständig verifiziert |
| Vollständige `go test ./...`-Suite | Nicht abgeschlossen; längere Chroot-/BusyBox-Domain-Updater-Tests benötigen weitere Laufzeit |
| Echter OpenWrt-SDK-/IPK-Build | Nicht durchgeführt |
| Privilegierter AF_PACKET-Live-Capture / R7800-Hardwaretest | Nicht durchgeführt |

Die 676 Top-Level-Funktionen beziehen sich ausschließlich auf die fokussierte
Testauswahl, nicht auf sämtliche Tests im Repository. Die Testlaufzeit war
17,8 Sekunden. Die beiden SIGTERM-/SIGKILL-Unterfälle des
Domain-Updater-Abbruchtests wurden danach separat ausgeführt und bestanden
(3,7 bzw. 6,9 Sekunden). Die gesamte Domain-Updater-Untergruppe und die
vollständige Repository-Testsuite wurden innerhalb des verfügbaren Zeitfensters
nicht vollständig ausgeführt; daraus wird kein Testfehler abgeleitet. Durch
externe Abbrüche gestartete Testhilfsprozesse wurden geprüft und bereinigt;
zum Auditende blieben keine passenden Prozessreste zurück.

## Weitere Go408-Fixes bleiben enthalten

Go409 basiert auf Go408. Damit bleiben die Netify-IDs World of Warcraft 76,
Blizzard 433 und Xbox 47, die Entfernung der falschen Blizzard-Alias-ID 221
sowie UDP-BPF-Kandidaten 1119/3724/8085 für IPv4 und IPv6 enthalten. Die
vorhandenen Regressionen verfolgen WoW-TCP und Rumble-UDP vom BPF-Filter über
Paketparser/DPI bis zur Flow-Map.

## Freigabeempfehlung

Go409 kann als nächster Testkandidat für einen kontrollierten OpenWrt-
Build-/Installationsversuch verwendet werden, aber nicht als vollständig
hardwareabgenommene Release-Version. Vor einer produktiven Freigabe sind die
vollständige Testsuite, ein echter OpenWrt-SDK-/IPK-Build und ein kontrollierter
Routertest einschließlich AF_PACKET-Capture und relevanter NSS-/Kernelpfade
nachzuholen.
