# Go190 – `load`/`persist` im Seed-Differential, Ursache der TC-Testfehler geklaert

Go190 aendert **keinen Produktivcode**. Es erweitert den Aggregator-Seed-
Vergleich und klaert die in Go189 als „nicht untersucht“ gefuehrten
Testfehler.

## Ursache der zwei „nicht abgenommenen“ Tests (Go189)

`TestTCSampleMatchesShippedTrafficchartTC` und
`TestPPEWANFilterMatchingIsCaseSensitiveLikeBusyBoxGrep` scheiterten mit
leeren Shell-Werten (`- - - ...`, `""`). Ursache ist die Pruefumgebung, nicht
die Portierung: Das Ubuntu-`busybox-static` 1.36.1 ist mit
`FEATURE_PREFER_APPLETS`/`FEATURE_SH_STANDALONE` gebaut und enthaelt ein
eigenes `tc`-Applet. Seine `ash` fuehrt `tc`, `ip`, `grep` ... als Applet aus,
bevor sie im `PATH` sucht (`type tc` -> `tc is tc`; ein Stub-`ls` im `PATH`
wird ignoriert). Die Tests ersetzen `tc`/`ip`/`devlink`/`grep` aber durch
PATH-Stubs. Auf OpenWrt ist `tc` ein eigenes Programm aus `iproute2`, dort
greift der PATH-Stub-Weg.

Beleg: Mit einem aus den Quellen gebauten BusyBox 1.36.1 (OpenWrt-23.05-
Version) ohne Applet-Bevorzugung und ohne `tc`-Applet bestehen beide Tests;
auch die vollstaendige Paketsuite laeuft damit durch.

- Neu: `scripts/build-test-busybox.sh` baut dieses BusyBox
  (`PATH="$HOME/bb136:$PATH" go test ./...`).
- Neu: `requireBusyBoxHonoringPathStubs` (`busybox_path_stub_probe_test.go`).
  Die zwei Tests pruefen vorab, ob PATH-Stubs greifen, und **ueberspringen**
  sonst mit klarer Begruendung statt mit `- - -` zu scheitern. Ein Skip ist
  keine Abnahme; mit passendem BusyBox laufen beide.

## `load` und `persist` im Seed-Vergleich

`compareSeedLiveFlowsAndRate` vergleicht zusaetzlich:

- `load.entries`, `load.interval`, `load.interval_max`, `load.saturated`
  (`work_ms` bleibt als Wanduhrmessung ausgenommen),
- das gesamte `persist`-Objekt (ohne konfigurierte Persistenz: `off`).

Die Harness bildet dafuer die Daemon-Sequenz nach (`scheduler.Finish` +
`SetLoadStatus` nach jedem Poll); ohne sie lieferte Go `interval=0` statt 1.
Das war eine Luecke der Harness, kein Produktfehler. Alle
`TestAggregatorSeed*` (55 Laeufe) stimmen mit dem Original ueberein.

## Verifikation

- `gofmt`, `go vet ./...` (amd64, arm, mipsle, arm64), `make verify-layout`.
- Vollstaendige Paketsuite `internal/traffic` mit dem gebauten BusyBox:
  938 Tests bestanden, Exit 0. Vier Skips (`TestSendIPv6EchoProbeToLoopback...`,
  `TestNSSQoSNativeKernelLive`, `...DNSFibKernelLive`, `...PacketPathLive`)
  setzen Raw-Sockets bzw. echte NSS-Kernelpfade voraus und laufen in der
  Pruefumgebung nicht. `cmd/trafficchartd` bestand im selben Lauf wie unter
  Go176/Go189.

## Nicht erledigt

- **`persist` mit konfiguriertem Ziel ist nicht verglichen.** Das Original
  verwirft Pfade ausserhalb `/mnt`, `/media`, `/tmp/mnt` und ruft den Helper
  ueber den festen Pfad `/usr/libexec/trafficchart-persist-exec` auf, den die
  Harness nicht umschreibt (ohne ihn endet der Zustand in `err`). Dazu kommen
  wanduhrabhaengige Felder (`saved`), Mount-Pruefungen und ein eigener Go-
  Vergleichsweg. Ein Versuch mit `/tmp/mnt/...` zeigte nur diesen `err`-Zustand
  und ist **kein** Paritaetsnachweis.
- Weiterhin offen: Hardwareparitaet (OpenWrt/NSS/PPE), wanduhrabhaengiges
  Verhalten (APP_HOLD, GONE_GRACE). Keine vollstaendige 1:1-Paritaet belegt.
