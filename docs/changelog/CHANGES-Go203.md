# Go203 – `update_domains` und `restart` End-to-End gegen das Original

Go203 portiert die beiden verbliebenen mutierenden RPC-Bloecke aus dem
unveraenderten `traffic-chart_original/luci.trafficchart` in das Go-RPC-Backend.
Die Referenz und das Go-Binary werden in getrennten, gleich aufgebauten
BusyBox-chroot-Rootfs unter denselben fest verdrahteten Pfaden gestartet.

## `restart`

Das Original startet `/etc/init.d/trafficchart restart` asynchron, leitet
stdout/stderr nach `/dev/null` um und antwortet sofort mit
`{"result": "restarting"}`. Go startet jetzt denselben festen Init-Pfad ohne
auf das Ende des Init-Prozesses zu warten. Auch ein fehlendes Init-Skript oder
ein spaeter Fehler des Hintergrundprozesses veraendert weder Antwort noch
Exitstatus. Scheitert bereits die Shell-Umleitung nach `/dev/null`, wird die
BusyBox-Diagnose auf stderr ausgegeben, waehrend die RPC-Erfolgsantwort erhalten
bleibt.

Ein zusaetzlicher Prozessgruppenvergleich liest PGID und SID des gestarteten
Init-Kindprozesses aus `/proc/self/stat`. Go verwendet absichtlich **kein**
`setsid`: Das Shell-Original erzeugt mit `&` einen asynchronen Kindprozess,
aber keine neue Session. Go behaelt daher wie das Original die Prozessgruppe
und Session des RPC-Aufrufers bei.

## `update_domains`

Go bildet jetzt die vollstaendige Shell-Reihenfolge nach:

1. `umask 077`;
2. sichere Erstellung von `/var/run/trafficchart` ohne einen finalen Symlink
   zu verfolgen;
3. separates `chmod 700`;
4. Trunkierung/Erstellung von
   `/var/run/trafficchart/domains-update.log` mit effektivem Modus `0600`;
5. asynchroner Start des fest verdrahteten
   `/usr/libexec/trafficchart-domains-update`-Pfads mit stdout/stderr in dieser
   Logdatei;
6. unmittelbare Antwort `{"result": "domain update started"}`.

Scheitert die Vorbereitung des Runtime-Verzeichnisses, liefert Go wie das
Original `{"error":"cannot prepare updater runtime directory"}` und Exitstatus
1. Scheitert dagegen erst die Shell-Umleitung, bleibt die RPC-Antwort
(erwartungsgemaess) erfolgreich und die BusyBox-Diagnose erscheint auf stderr.
Schlaegt der asynchrone `exec` fehl, schreibt Go die entsprechende Shell-
Diagnose in die Logdatei. Die Tests vergleichen sowohl einen fehlenden als auch
einen nicht ausfuehrbaren Updater; beide Logtexte stimmen bytegenau ueberein.

## Installierter Updater-Einstieg

`/usr/libexec/trafficchart-domains-update` wird beim `make install` als Symlink
auf `/usr/bin/trafficchartd` installiert. `main.go` erkennt den `argv[0]`-Alias
und fuegt intern den Helper-Befehl `domains-update` ein. Der Symlink wurde in
einem installierten Staging-Root per `chroot` aufgerufen und die Helper-
Argumentverarbeitung verifiziert.

## OpenWrt-/procd-Lebenszyklus

Der bisherige Go-Init-Adapter startete unnoetig immer einen dauerhaften
`--serve`-Worker, der manuelle RPC-Aktualisierungen per `SIGUSR1` erwartete.
Das Original verwendet diesen Worker nicht: `update_domains` startet den
Updater direkt. `openwrt/trafficchart` ist jetzt an die Originalbedingungen
angeglichen:

- Bei deaktivierter DNS-Erkennung wird kein Domain-Updater gestartet.
- Bei aktivierter automatischer Aktualisierung wird genau ein supervisierter
  `--watch`-Prozess mit `nice 10`, Respawn und der Original-Logdatei gestartet.
- Im manuellen Modus wird nur dann ein einmaliger Bootstrap gestartet, wenn
  `domains` oder `groups` im RAM-Cache fehlen.
- Bei vollstaendigem Cache startet im manuellen Modus kein dauerhafter Worker.
- Vor dem Start werden Runtime-Verzeichnis und Modus wie im Original mit
  `umask 077`, `mkdir -p` und `chmod 700` vorbereitet.

Der alte `--serve`-CLI-Modus bleibt aus Kompatibilitaetsgruenden vorhanden,
wird vom aktuellen Init-Adapter aber nicht mehr ausgewaehlt.

## Differential- und Integrationstests

`TestRPCMutationMethodsEndToEndMatchesUnmodifiedShell` fuehrt das originale
Shell-Plugin und das Go-RPC-Binary in getrennten BusyBox-chroot-Rootfs aus.
Geprueft werden:

- `update_domains`: Erstellung und Rechte des Runtime-Verzeichnisses,
  vorhandener Verzeichnis-Modus, Symlink und regulaere Datei als unsicherer
  Runtime-Pfad, fehlgeschlagene Log-Umleitung, fehlender Updater und nicht
  ausfuehrbarer Updater;
- `restart`: asynchroner Aufruf, sofortige identische JSON-Antwort, stille
  Hintergrundfehler, fehlendes Init-Skript, fehlgeschlagene `/dev/null`-
  Umleitung samt identischer Shell-Diagnose sowie identische Prozessgruppe und
  Session;
- stdout, stderr, Exitstatus, Logbytes und die nachgelagerten Side-Effects.

`TestOpenWrtDomainUpdaterStartupMatchesOriginalLifecycle` testet das echte
`openwrt/trafficchart` im BusyBox-chroot mit protokollierenden procd-Stubs:
DNS deaktiviert, automatischer Watch-Modus, manueller Modus mit vollstaendigem
Cache und manueller Bootstrap bei fehlendem Cache.

## Verifikation Go203

Bestanden:

- `TestRPCMutationMethodsEndToEndMatchesUnmodifiedShell` (alle Unterfaelle,
  inklusive fehlgeschlagener `/dev/null`-Umleitung);
- derselbe Mutations-RPC-E2E-Test mit Race Detector;
- `TestOpenWrtDomainUpdaterStartupMatchesOriginalLifecycle`;
- `get_domain_groups`, `get_domain_status` und `reset_history` inklusive der
  bisherigen End-to-End-Differentialtests und des 24-Sekunden-ACK-Timeouts;
- `get_stats` History- und Live-End-to-End-Tests;
- RPC-Helper-/History-/Live-/Output-Dir-Regressionstests;
- Daemon-Pakettests und Testkompilierung aller Pakete;
- `go build ./...` und `go vet ./...`;
- statische Cross-Builds fuer Linux amd64, arm64, armv7 und MIPSLE-softfloat;
- `make verify-layout`, POSIX-`sh -n`, BusyBox-`ash -n` und gofmt;
- `make install DESTDIR=...`, Symlinkziele sowie `argv[0]`-Dispatch des
  installierten Updater-Einstiegs.

Die RPC-Regressionen wurden in kleineren Gruppen ausgefuehrt. Ein kombinierter
E2E-Sammellauf ueberschritt das aeussere Fuenf-Minuten-Limit; der vollstaendige
`go test ./...`-Lauf wurde nicht abgeschlossen und wird nicht als bestanden
ausgewiesen. Reale OpenWrt-Router-/NSS-Hardwaretests und die vollstaendige
Systemabnahme stehen weiterhin aus.

## RPC-Abdeckung im bisherigen Stand

Alle sechs im rpcd-Plugin deklarierten Methoden haben jetzt direkte
Originalvergleichs-Tests: `get_stats` (Go200), `get_domain_status` und
`reset_history` (Go201), `get_domain_groups` (Go202) sowie `update_domains`
und `restart` (Go203). Das ist eine breite RPC-Abdeckung, aber keine
vollstaendige Abnahme aller Betriebs-, Kernel-, Hardware- und Fehlerzustaende
des Gesamtsystems.
