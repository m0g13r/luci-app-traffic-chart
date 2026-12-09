# Go243 – Live-Netzwerk- und Kerneltests wirklich ausführen

## Problem

Der normale Lauf in einem eingeschränkten Host-Container meldete fünf
explizite Skips. Drei Live-NFT-/Paketpfadtests waren nur per Environment-Flag
aktiviert; zwei weitere Tests benötigten `CAP_NET_RAW`. Ein einfaches
`unshare -Urn` war hier keine vollständige Lösung: Die automatisch enge
UID/GID-Abbildung und `setgroups=deny` verhinderten den echten
`chroot --userspec=65534:65534`-Berechtigungstest. Außerdem blieb `lo` im
neuen Network-Namespace zunächst DOWN. Dadurch ließ sich auch
`nf_conntrack_acct` nicht zuverlässig für den Paketpfad-Test aktivieren.

## Korrektur

- `go/scripts/test-isolated-netns.sh` startet eine private User- und
  Network-Namespace mit vollständiger Abbildung `0:0:65536` für UID und GID.
  Die Gruppenverwaltung bleibt dadurch verfügbar und der RPC-E2E-Test kann
  tatsächlich auf UID/GID `65534:65534` wechseln.
- Das Skript setzt `lo` im neuen Network-Namespace auf UP und aktiviert
  `TRAFFICCHART_LIVE_NFT_TEST=1` sowie
  `TRAFFICCHART_LIVE_NFT_PACKET_TEST=1`.
- `make test-isolated` führt damit die **gesamte** Testsuite aus, nicht nur
  eine ausgewählte Teilmenge. `TEST_ARGS` kann zusätzliche Go-Test-Flags
  aufnehmen, zum Beispiel `TEST_ARGS=-json`.
- `make live-nft-test` setzt Loopback ebenfalls explizit auf UP und dokumentiert
  die notwendige UID/GID-Abbildung.

Es wurden keine Produktionspfade geändert und keine `t.Skip`-Bedingungen
entfernt. Die Tests laufen mit den benötigten Capabilities und echten
Kernel-/Socket-Pfaden. Nur eine vom Kernel nicht bereitgestellte Funktion
bleibt als Skip sichtbar.

## Verifikation Go243

Befehl:

```sh
make -s 'TEST_ARGS=-json -timeout=6m' test-isolated
```

Ergebnis:

- Exitcode 0.
- `internal/traffic`: 113,310 s.
- Insgesamt 2.636 PASS-Ereignisse, 1 expliziter Skip, 0 FAIL-Ereignisse.
- `TestNSSQoSNativeKernelLive`: PASS; echte NFT-Transaktion, In-place-
  Ersetzung und Rollback nach ungültiger Operation.
- `TestNSSQoSNativePacketPathLive`: PASS; echte IPv4-/IPv6-Pakete,
  DSCP-/ECN-Klassifizierung, Bulk-Byte-Demotion und lokaler Egress.
- `TestNativeCaptureGenerationStopsOnShutdown`: PASS mit echten Raw-Packet-
  Sockets.
- `TestSendIPv6EchoProbeToLoopbackWhenRawSocketAvailable`: PASS.
- RPC-Domain-Groups-E2E einschließlich des Nicht-root-Aufrufs mit
  UID/GID `65534:65534`: PASS.

Der einzige verbleibende Skip ist
`TestNSSQoSNativeDNSFibKernelLive`: Der verwendete Host-Kernel stellt die
nftables-Expression `nft_fib` nicht bereit (`ENOENT`). Dafür wäre auf dem
Zielsystem das Kernelmodul `kmod-nft-fib` erforderlich. Der Test wird weder
gemockt noch als bestanden ausgegeben.

Zusätzliche Prüfungen:

- Gezielter `-race`-Lauf der Kernel-NFT-, Paketpfad- und Raw-Socket-Tests: PASS.
- `go vet ./...` und `go build ./...`: PASS.
- Statische CGO-freie Cross-Builds: amd64, arm64, armv7 und
  mipsle/softfloat: PASS.
- `make verify-layout`: PASS.
- `sh -n` für Init-/SQM-Adapter und `node --check` für beide LuCI-Dateien:
  PASS.
- OpenWrt-Install-Staging: PASS; Binärdatei, Init-/SQM-Dateien, ACL,
  Menümetadaten und rpcd-Symlinks vorhanden.

Ein vollständiger Race-Lauf der gesamten Suite sowie reale OpenWrt-/NSS-/PPE-
Hardwareabnahmen bleiben offen. `make test` bleibt der portable, nicht
privilegierte Standardlauf; für die Capability-abhängige Gesamtabdeckung ist
`make test-isolated` vorgesehen.
