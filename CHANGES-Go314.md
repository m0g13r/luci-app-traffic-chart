# Go314 – DNS/TCP: verspaetetes FIN nach 5-Tupel-Wiederverwendung ignorieren

Go314 korrigiert die Behandlung von TCP-FIN im nativen DNS/TCP-Reassembler.
Ein FIN einer alten Verbindung konnte bisher einen neuen Stream mit demselben
gerichteten 5-Tupel loeschen, auch wenn seine Sequenznummer nicht zur aktiven
TCP-Inkarnation passte.

## Runtime-Fix

- Bei Streams mit beobachtetem SYN wird FIN nur akzeptiert, wenn die FIN-Sequenz
  (`packet.seq + SYN-Offset + Payload-Laenge`) exakt `stream.next` entspricht.
- Ein FIN mit einer anderen Sequenznummer entfernt den Stream nicht und
  veraendert weder partielle DNS-Daten noch den Out-of-Order-Puffer.
- Ein FIN, das hinter einer noch offenen Reassembly-Luecke eintrifft, wird
  bewusst ignoriert. Der DNS-Datenstrom wird weiter zusammengesetzt; ein
  spaeteres FIN direkt an der dann erwarteten Sequenz kann den Stream beenden.
- Streams ohne beobachtetes SYN behalten die Legacy-Behandlung, weil bei
  Mid-Capture-Aufzeichnungen keine zuverlaessige ISN-/Inkarnationsbasis vorliegt.
- FIN+Payload wird zuerst reassembliert und ausgewertet. Bei zusammenhaengenden
  Bytes schliesst ein FIN unmittelbar hinter dem letzten Byte den Stream wie
  zuvor.

Diese Regel ist eine konservative passive-Analyzer-Policy und kein voller
TCP-Stack. Ein zukuenftiges FIN innerhalb des Empfangsfensters kann sowohl ein
legitimes Out-of-Order-FIN der aktiven Verbindung als auch ein verspaetetes FIN
einer alten Verbindung sein. Ohne zusaetzliche TCP-Verbindungsmetadaten sind
diese Faelle am passiv beobachteten Paket nicht sicher unterscheidbar. Go314
priorisiert deshalb den Schutz unvollstaendiger DNS-Nachrichten vor frueher
Stream-Loeschung; ein ignoriertes Out-of-Order-FIN kann den Stream bis zum
Idle-Timeout (30 Sekunden) offen halten.

## Neue Regressionen

`TestNativeDNSOverTCPRejectsStaleFINAfterTupleReuseAndDefersOutOfOrderFIN`
prueft den Reassembler isoliert. Eine alte Inkarnation sendet ein FIN, dessen
Sequenz im neuen Stream vorwaerts liegt und waehrend eines unvollstaendigen
DNS-Frames erreicht wuerde. Der neue Frame muss trotzdem vollstaendig
rekonstruiert werden. Ein separates Szenario prueft, dass Out-of-Order-FIN die
gepufferten Nutzdaten nicht verwirft und ein spaeteres FIN an `stream.next` den
Stream beendet.

`TestDNSOverTCPStaleFINAfterTupleReuseMatchesBusyBoxReader` vergleicht den
produktiven nativen Paketpfad mit dem unveraenderten BusyBox-Parser fuer IPv4
und IPv6. Der neue Query-/Response-Eintrag in `dns.map` muss trotz des
verspaeteten alten FINs identisch bleiben.

## OpenWrt-Versionierung

Der installierte Produktivcode wurde geaendert. Deshalb steigt `PKG_VERSION`
von 307 auf **308**. Die geräte- und boardunabhaengige OpenWrt-Zielauswahl ab
24.10 ueber `GO_ARCH_DEPENDS` und die direkten Runtime-Abhaengigkeiten
(`luci-base`, `sqm-scripts`, `kmod-nft-core`) bleiben unveraendert.

## Durchgefuehrte Verifikation

- `go test ./internal/traffic -run 'DNSOverTCP|DNSTCP|NativeDNS' -count=1`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go test ./... -run '^$'`: **PASS** (Kompilierung aller Testpakete; Tests
  wurden mit diesem Aufruf nicht ausgefuehrt).
- `make verify-layout verify-openwrt-dependencies`: **PASS**.
- `go/scripts/test-openwrt-package-build.sh`: **PASS** (legacy amd64 und
  versionierter ARM/GOARM=5 Host-Go-Build-Mock; kein IPK erzeugt).
- `go/scripts/test-openwrt-sdk-script.sh`: **PASS** (SDK-Orchestrierungs-Mock;
  IPK-Namen mit Version 308, aber keine echten IPK-Inhalte).
- Shell-Syntax aller `go/scripts/*.sh` und `openwrt/*.sh`: **PASS**.
- 11-Architektur-Matrix: **nicht abgeschlossen**. aarch64, arm, i386 und
  i686 wurden erfolgreich cross-kompiliert; der Lauf ueberschritt das
  300-Sekunden-Limit beim Selector `loongarch64`. Die uebrigen Selector-
  Builds sind offen und werden nicht als bestanden gewertet.
- Vollstaendige `go test ./...`, echter OpenWrt-SDK/IPK-Build und
  Hardware-/Live-Capture-Tests: in Go314 nicht ausgefuehrt.
