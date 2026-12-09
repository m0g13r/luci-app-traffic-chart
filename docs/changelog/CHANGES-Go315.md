# Go315 – DNS/TCP: FIN-Retransmits und gleichzeitiges Schliessen

Go315 verbessert den Lebenszyklus des nativen DNS-over-TCP-Reassemblers nach
akzeptiertem FIN. Bisher wurde die Richtungsstream-Map sofort geloescht. Ein
identisches FIN+Payload-Retransmit konnte dadurch als neue Mid-Capture-
Verbindung beginnen und dieselbe DNS-Nachricht nochmals an den Observer liefern.

## Runtime-Aenderung

- Ein akzeptiertes FIN markiert den gerichteten Stream jetzt als geschlossen,
  statt den Map-Eintrag sofort zu loeschen.
- Der geschlossene Eintrag ist ein kleiner Tombstone: DNS-Nutzdaten,
  Reassembly-Puffer und deren Bytezaehler werden sofort freigegeben.
- FIN-/Payload-Retransmits aus derselben geschlossenen Richtung werden bis zum
  bestehenden Idle-Cleanup ignoriert. So kann FIN+Payload nicht als neuer
  Mid-Capture-Stream interpretiert und doppelt ausgewertet werden.
- Ein spaetes RST loescht einen FIN-geschlossenen Tombstone nicht mehr.
- Ein wiederholtes SYN mit derselben ISN oeffnet eine FIN-geschlossene
  Inkarnation nicht erneut. Ein SYN mit anderer ISN ersetzt den Tombstone und
  startet wie zuvor eine neue Tuple-Inkarnation.
- Die beiden Transportrichtungen bleiben unabhaengig. Ein FIN in Richtung A->B
  entfernt oder schliesst den Stream B->A nicht; beide Richtungen koennen
  gleichzeitig FIN senden und ihre FIN-Retransmits unabhaengig verarbeiten.
- Das bereits vorhandene Idle-Cleanup entfernt Tombstones nach 30 Sekunden.
  Die bestehende Obergrenze von 256 Richtungsstreams und die Eviction-Policy
  gelten weiter.
- Bei Streams ohne beobachtetes SYN bleibt die Legacy-Entscheidung erhalten:
  FIN schliesst den Stream. Auch dieser geschlossene Mid-Capture-Stream haelt
  nun den Tombstone gegen FIN+Payload-Retransmits.

## Bewusste Grenze der passiven Analyse

Wird ein 5-Tupel innerhalb des 30-Sekunden-Tombstone-Fensters wiederverwendet,
aber der neue SYN nicht mitgeschnitten, kann der neue Mid-Capture-Payload nicht
sicher von einem alten Retransmit unterschieden werden. Er wird deshalb bis
zum Ablauf des Tombstones ignoriert. Ein beobachteter SYN mit anderer ISN hebt
diese Sperre sofort auf. Tombstones teilen sich ausserdem die bestehende
256-Eintraege-Grenze und koennen bei hoher Streamlast wie andere Eintraege
vorzeitig durch die vorhandene Eviction-Policy entfernt werden. Go315 ist
weiterhin ein passiver DNS/TCP-Analyzer und implementiert keinen vollstaendigen
TCP-Zustandsautomaten.

## Neue Regressionen

`TestNativeDNSOverTCPFINRetransmissionsAndBidirectionalClose` prueft:

- FIN+Payload wird einmal ausgewertet; byte-identischer FIN+Payload-Retransmit
  erzeugt keine zweite Nachricht.
- Dasselbe SYN/ISN oeffnet die geschlossene Verbindung nicht erneut.
- Ein spaetes RST entfernt den Tombstone nicht.
- Ein SYN mit anderer ISN ersetzt den Tombstone und erlaubt eine neue DNS-
  Transaktion auf demselben 5-Tupel.
- Gleichzeitiges FIN in beiden Richtungen schliesst zwei unabhaengige Streams;
  Retransmits auf beiden Richtungen bleiben wirkungslos.
- Der Tombstone wird durch das bestehende 30-Sekunden-Idle-Cleanup entfernt.

`TestDNSOverTCPSimultaneousFINRetransmissionsMatchBusyBoxReader` vergleicht den
produktiven nativen Paketpfad fuer IPv4 und IPv6 mit dem unveraenderten
BusyBox-`trafficchart-dns`-Leser. Beide Richtungen senden ihre DNS-Nachricht
mit FIN und wiederholen danach FIN+Payload; ein nachfolgendes RST und ein
weiteres FIN-Retransmit duerfen keine zweite `dns.map`-Auswertung erzeugen.
Die resultierenden `dns.map`-Zeilen und Reihenfolge stimmen mit BusyBox ueberein.

## OpenWrt-Versionierung

Da sich der installierte DNS/TCP-Produktivcode geaendert hat, steigt
`PKG_VERSION` von 308 auf **309**. Die geräte- und boardunabhaengige OpenWrt-
Zielauswahl ab 24.10 ueber `GO_ARCH_DEPENDS` und die direkten Runtime-
Abhaengigkeiten (`luci-base`, `sqm-scripts`, `kmod-nft-core`) bleiben
unveraendert.

## Durchgefuehrte Verifikation

- DNS/TCP-Regressionen inklusive BusyBox-Differential fuer IPv4 und IPv6:
  **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go test ./... -run '^$'`: **PASS** (Kompilierung aller Pakete und Tests;
  der Aufruf fuehrt die Tests nicht aus).
- `make verify-layout verify-openwrt-dependencies`: **PASS**.
- `go/scripts/test-openwrt-package-build.sh`: **PASS** (legacy amd64 und
  versionierter ARM/GOARM=5 Host-Go-Build-Mock; kein IPK erzeugt).
- `go/scripts/test-openwrt-sdk-script.sh`: **PASS** (SDK-Orchestrierungs-Mock
  und IPK-Fixtures mit Version 309; keine echten IPK-Inhalte).
- `go/scripts/verify-openwrt-package.sh`: **PASS**.
- Shell-Syntax aller `go/scripts/*.sh` und `openwrt/*.sh`: **PASS**.
- 11-Architektur-Cross-Build-Matrix: in Go315 **nicht ausgefuehrt**.
- Vollstaendige `go test ./...`, echter SDK/IPK-Build und Hardware-/Live-Capture-
  Tests: in Go315 **nicht ausgefuehrt**.
