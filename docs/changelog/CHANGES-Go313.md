# Go313 – DNS/TCP: veraltetes RST nach 5-Tupel-Wiederverwendung

Go313 korrigiert die Behandlung von TCP-Resetpaketen im nativen DNS/TCP-
Reassembler. Bisher entfernte jedes RST den aktuellen Richtungsstream anhand
seines 5-Tupels, ohne seine Sequenznummer gegen die aktive TCP-Inkarnation zu
pruefen. Ein verzoegertes RST aus einer vorherigen Verbindung konnte deshalb
einen bereits neu aufgebauten DNS/TCP-Stream zerstoeren.

## Runtime-Fix

- Wenn fuer die Richtung ein SYN beobachtet wurde, wird ein RST nur akzeptiert,
  wenn `packet.seq == stream.next` gilt.
- Ein RST mit einer anderen Sequenznummer wird ignoriert und veraendert weder
  den Receive-Cursor noch die partiellen DNS-Bytes oder den Reorder-Puffer.
- Streams, bei denen der Mitschnitt erst nach dem Handshake beginnt
  (`synSeen == false`), behalten die bisherige RST-Behandlung, weil fuer sie
  keine zuverlaessige initiale Empfangssequenz bekannt ist.
- Ein RST an der exakt erwarteten Sequenz beendet den Stream weiterhin.

Diese konservative exakte Sequenzpruefung ist eine passive-Analyser-Policy; sie
implementiert keinen TCP-Stack und sendet insbesondere kein Challenge-ACK.
Ein altes RST, dessen Sequenznummer zufaellig exakt mit `stream.next` einer
neuen Inkarnation uebereinstimmt, ist allein anhand des beobachteten Pakets
nicht unterscheidbar. RSTs mit einer abweichenden, aber moeglicherweise noch
im TCP-Empfangsfenster liegenden Sequenz werden bewusst nicht als Reset
interpretiert.

## Neue Regressionen

`TestNativeDNSOverTCPRejectsStaleRSTAfterTupleReuse` prueft den Reassembler
isoliert: Eine alte Inkarnation hinterlaesst partielle DNS-Daten; ein SYN mit
neuer ISN ersetzt den Stream; ein verspätetes RST mit der alten erwarteten
Sequenz darf den neuen Stream nicht loeschen. Anschliessend muss die neue DNS-
Nachricht vollstaendig rekonstruiert werden. Ein Reset an der aktuellen
`stream.next`-Sequenz muss ihn weiterhin beenden.

`TestDNSOverTCPStaleRSTAfterTupleReuseMatchesBusyBoxReader` vergleicht den
produktiven nativen Paketpfad mit dem unveraenderten BusyBox-Parser fuer IPv4
und IPv6. Beide muessen nach Tuple-Reuse trotz altem RST dieselbe `dns.map`-
Zeile fuer die neue Query/Response-Transaktion erzeugen.

## OpenWrt-Versionierung

Der installierte Produktivcode wurde geaendert. Deshalb steigt
`PKG_VERSION` von 306 auf **307**. Die geräte- und boardunabhaengige
OpenWrt-Zielauswahl ab 24.10 ueber `GO_ARCH_DEPENDS` und die direkten
Runtime-Abhaengigkeiten (`luci-base`, `sqm-scripts`, `kmod-nft-core`) bleiben
unveraendert.

## Durchgefuehrte Verifikation

- `go test ./internal/traffic -run 'DNSOverTCP|DNSTCP|NativeDNS' -count=1`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go/scripts/test-openwrt-package-build.sh`: **PASS** (legacy `go-cross`
  amd64 und versionierter Go-1.27-ARM/GOARM=5 Build-Mock; kein IPK erzeugt).
- `go/scripts/test-openwrt-sdk-script.sh`: **PASS** (SDK-Orchestrierungs-Mock;
  erzeugte IPK-Dateinamen tragen Version 307, aber keine echten IPK-Inhalte).
- `go/scripts/verify-openwrt-package.sh`: **PASS**.
- `go/scripts/verify-openwrt-dependencies.sh`: **PASS**.
- Shell-Syntax aller `go/scripts/*.sh`, `openwrt/build-sdk.sh` und
  `openwrt/trafficchart`: **PASS**.
- `go test ./... -run '^$'`: **nicht abgeschlossen**; der Lauf ueberschritt
  das 300-Sekunden-Zeitlimit. Er wird nicht als PASS gewertet.
- Vollstaendige `go test ./...`, 11-Architektur-Cross-Build-Matrix, echter
  OpenWrt-SDK/IPK-Build und Hardware-/Live-Capture-Tests: in Go313 nicht
  ausgefuehrt.
