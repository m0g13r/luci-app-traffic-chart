# Go316 – DNS/TCP: Tombstone-Eviction vor aktiven Streams

Go316 verbessert die Speicherknappheits-Policy des nativen DNS-over-TCP-
Assemblers. Seit Go315 bleiben nach FIN kleine geschlossene Richtungs-
Tombstones bestehen, damit identische FIN+Payload-Retransmits nicht als neue
Mid-Capture-Streams interpretiert werden. Bisher teilten diese Tombstones die
256-Eintraege-Grenze und wurden nach derselben LRU-Regel wie aktive Streams
behandelt. Ein relativ neuer Tombstone konnte deshalb einen aelteren, aber
noch aktiven DNS-Reassembly-Stream verdraengen.

## Runtime-Aenderung

- `evictOldest` sucht jetzt getrennt nach dem aeltesten geschlossenen Tombstone
  und dem aeltesten aktiven Stream.
- Solange ein Tombstone existiert, wird zuerst der aelteste Tombstone entfernt.
- Nur wenn keine Tombstones existieren, wird wie bisher der aelteste aktive
  Stream entfernt.
- Das globale Limit bleibt bei 256 Richtungsstreams; es wird kein zusaetzlicher
  Speicherpool und keine neue Paketabhaengigkeit eingefuehrt.
- Idle-Cleanup, 30-Sekunden-Tombstone-Lebensdauer, FIN/RST/SYN-Regeln und die
  Reassembly-Grenzen bleiben unveraendert.

## Regressionen

`TestDNSTCPCapacityEvictsTombstonesBeforeActiveStreams` prueft beide Faelle:

1. Bei 255 aktiven Streams und einem Tombstone wird ein neuer Flow angelegt.
   Der Tombstone wird entfernt; auch der aelteste aktive Stream bleibt erhalten.
2. Bei 256 ausschliesslich aktiven Streams wird weiterhin der aelteste aktive
   Stream entfernt.

In beiden Faellen bleibt die Tabelle nach dem Einsetzen des neuen Flows exakt
bei 256 Eintraegen.

## OpenWrt-Versionierung

Der installierte DNS/TCP-Produktivcode hat sich geaendert. `PKG_VERSION` steigt
von 309 auf **310**. Die geraete- und boardunabhaengige Zielauswahl fuer OpenWrt
ab 24.10 (`GO_ARCH_DEPENDS`) und die direkten Runtime-Abhaengigkeiten
(`luci-base`, `sqm-scripts`, `kmod-nft-core`) bleiben unveraendert.

## Durchgefuehrte Verifikation

- `go test ./internal/traffic -run 'TestDNSTCPCapacityEvictsTombstonesBeforeActiveStreams|TestNativeDNSOverTCP|TestDNSOverTCP|TestDNSOverTCPSimultaneousFINRetransmissionsMatchBusyBoxReader|TestDNSOverTCPReassemblySeedMapMatchesShippedBusyBoxReader' -count=1`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go test ./... -run '^$'`: **PASS** (Kompilierung aller Pakete/Testdateien, fuehrt keine Tests aus).
- `make verify-layout verify-openwrt-dependencies`: **PASS**.
- `go/scripts/verify-openwrt-package.sh`: **PASS**.
- `go/scripts/test-openwrt-package-build.sh`: **PASS** (legacy amd64 und versionierter ARM/GOARM=5 Host-Go-Build-Mock; kein IPK erzeugt).
- `go/scripts/test-openwrt-sdk-script.sh`: **PASS** (OpenWrt 24.10.6/SNAPSHOT-Orchestrierungs-Mock, Version-310-Fixture-IPKs; keine echten IPK-Inhalte).
- Shell-Syntax (`sh -n`) fuer `go/scripts/*.sh` und `openwrt/*.sh`: **PASS**.
- OpenWrt 24.10 Cross-Build-Matrix: **9/11 bestaetigt** (`aarch64`, `arm`, `i386`, `i686`, `loongarch64`, `mips`, `mips64`, `riscv64`, `x86_64`). `mips64el` wurde begonnen, lief aber ins 300-Sekunden-Limit; `mipsel` wurde in diesem Lauf nicht ausgefuehrt.
- Vollstaendige `go test ./...`, echter SDK/IPK-Build und Hardware-/Live-Capture-Tests: **nicht ausgefuehrt**.

Die SDK-Orchestrierungspruefung verwendet leere Fixture-IPKs zur Pruefung der
Paketnamen-/Ablauflogik. Sie ist kein echter OpenWrt-Compile-/IPK-Nachweis.
