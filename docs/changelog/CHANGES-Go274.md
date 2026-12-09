# Go274 – QUIC/DoQ-Unterprotokollerkennung aus dem nDPI-ClientHello

Go274 setzt die Netifyd-/nDPI-Portierung im QUIC-Dissector fort. Der native DPI-Pfad klassifizierte authentifizierte QUIC Initials bisher pauschal als `QUIC`, obwohl nDPI innerhalb des entschlüsselten TLS ClientHello zusätzlich DNS-over-QUIC anhand des angebotenen ALPN erkennt.

## Portierte nDPI-Erkennung

- Die TLS/SNI-Metadaten-Engine speichert das ALPN des ClientHello nur dann, wenn das QUIC Initial-Paket authentifiziert, der QUIC CRYPTO-Stream vollständig reassembliert und der TLS ClientHello vollständig geparst wurde.
- Der native Protokoll-Dissector nutzt dieses tuple-gebundene Resultat bei der Klassifikation desselben UDP-Flows.
- ALPN-Werte mit dem Präfix `doq` einschließlich `doq-i00`/`doq-i02` werden als Netify `DOQ` klassifiziert. Dies folgt der nDPI-Dissector-Regel, die die ersten drei Bytes mit `doq` vergleicht.
- Der Netify-DOQ-Protokolleintrag (ID 261) bleibt von der zugrunde liegenden nDPI-Detektor-ID `DOH_DOT` (ID 196) getrennt.
- Andere gültige QUIC ClientHello-ALPNs bleiben `QUIC`; ein bloßer UDP/443-Port oder ein QUIC-Looking-Paket ohne authentifizierte ClientHello-Reassemblierung genügt weiterhin nicht.
- Das erkannte Anwendungslabel wird auch für das reverse UDP-Tuple veröffentlicht, wenn ein passendes Server-Initial-Paket den Flow erreicht.
- ALPN-Zustand wird gemeinsam mit dem validierten QUIC-Flow begrenzt, bei TTL-Ablauf, Eviction und SNI-Invalidierung entfernt und kann nicht auf einen anderen Tuple übertragen werden.

## Konfigurations-/Policy-Verhalten

- `ALL=exclude,DOQ=include` erlaubt den DoQ-Detektor gezielt über die Netify-ID→nDPI-Detektor-Rückabbildung.
- `ALL=include` lässt QUIC mit anderen ALPN-Werten weiterhin als `QUIC` klassifizieren.
- Nicht authentifizierte, unvollständige oder strukturell ungültige ClientHello-Pakete erzeugen weder QUIC- noch DOQ-Labels.
- Die bestehende TLS-/QUIC-Metadaten-Engine und die native Protokoll-Engine bleiben getrennte Registry-Engines; die Metadaten-Engine läuft prioritätsbedingt zuerst, damit sie den validierten QUIC-ClientHello-Status für den nativen Dissector bereitstellen kann.

## Verifikation

- `TestDPIEngineRegistryClassifiesQUICDoQFromAuthenticatedClientHelloALPN`: **PASS** für `doq`, `doq-i00` und `doq-i02`.
- `TestDPIEngineRegistryDoesNotPromoteNonDoQQUICALPNToDoQ`: **PASS** (`h3` bleibt `QUIC`).
- Gezielter kombinierter Lauf `TestDPIEngineRegistry|TestQUIC|TestNetifyDOHAndDOQ|TestNetifyTLSALPN|TestNativeDPI`: **PASS**.
- `go test -race ./internal/traffic -run 'TestDPIEngineRegistryClassifiesQUICDoQ|TestDPIEngineRegistryDoesNotPromoteNonDoQ' -count=1`: **PASS**.
- `go test ./... -run '^$'`: **PASS**.
- `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- CGO-freie Linux-Cross-Builds: AMD64, ARM64, ARMv7 und MIPSLE-softfloat: **PASS**.
- Fokussierter Race-Lauf der beiden neuen DoQ-Regressionsgruppen: **PASS**.
- Race-Lauf der größeren kombinierten DPI-/QUIC-Testgruppe: **TIMEOUT nach 300 Sekunden**, nicht als bestanden gewertet.
- Vollständiges `go test ./... -count=1`: **TIMEOUT nach 300 Sekunden**; `cmd/trafficchartd` meldete PASS, die große `internal/traffic`-Suite wurde nicht abgeschlossen.
- Vollständige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build und Router-/NSS-/PPE-Hardwareabnahme bleiben offene Gates.

## Bewusste Grenzen

- Go274 bindet weiterhin keine libndpi-Laufzeit ein und portiert nicht den vollständigen nDPI-Zustandsautomaten, alle QUIC/TLS-Protokollfamilien oder sämtliche nDPI-Flow-Metadaten.
- Die QUIC-Erkennung verarbeitet Initial/Server-Initial/Retry und authentifizierte CRYPTO-Frames. Spätere 1-RTT-Frames, verschlüsselte EncryptedExtensions/Handshake-Daten und vollständige QUIC-Verbindungs-/Migrationszustände bleiben außerhalb dieses Schrittes.
- Der DoQ-Check ist die explizite nDPI-ALPN-Präfixregel; er ersetzt keine DNS-over-QUIC-Nutzdatenanalyse und behauptet keine vollständige DoQ-Sessionvalidierung.
- Vollständige funktionale 1:1-Parität mit Netifyd und nDPI ist weiterhin nicht erreicht.
