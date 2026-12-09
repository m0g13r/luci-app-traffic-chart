# Go264 – QUIC Server Initial JA3S/JA4S

## Umsetzung

- Der QUIC-Initial-State speichert die Client-SCID des authentifizierten
  Client Initial getrennt vom urspruenglichen Client Initial DCID.
- QUIC Server Initial Pakete werden nur nach Reverse-5-Tupel-, Version- und
  Destination-CID-Pruefung einem bereits vollstaendig beobachteten ClientHello
  zugeordnet. Mehrdeutige Zuordnungen werden fail-closed verworfen.
- Server-Initial-Schluessel werden mit dem QUIC-`server in`-Traffic-Secret aus
  dem urspruenglichen DCID abgeleitet; v1- und v2-Labels sind getrennt.
- Server-Paketnummernraum und CRYPTO-Reassembly sind getrennt vom Clientpfad.
- Der ServerHello wird aus authentifizierten Server-Initial-CRYPTO-Frames
  rekonstruiert und ueber denselben TLS-Parser als JA3S/JA4S mit Transport `q`
  in den zuvor beobachteten Flow geschrieben.
- Nach erfolgreicher ServerHello-Verarbeitung wird der Initial-State freigegeben.
- Der native AF_PACKET/BPF-Pfad laesst Serverport-UDP-Kandidaten zu; im Userspace
  werden sie ausschliesslich fuer beobachtete QUIC-Client-Flows verarbeitet.
- TCP-JA3/JA4/JA3S/JA4S, Conntrack-Zaehler und Aggregator-Byte-/Paketzahlen
  bleiben unveraendert.

## Regressionstests

- QUIC v1 und v2 Client-/Server-Initial mit JA3S/JA4S und App-Regel-Treffer.
- RFC 9001 Appendix A.3 Server Initial (v1) und RFC 9369 Appendix A.3
  Server Initial (v2), einschliesslich Header Protection und AEAD.
- Falsche Client-SCID/Destination-CID, falscher Original-DCID-Schluessel und
  falsches Reverse-Tuple werden verworfen.
- Native Capture laesst QUIC Server Initial nur fuer beobachtete ClientHello-Flows
  durch.
- TCP-ServerHello-Capture bleibt durch syntaktisch gueltige Testvektoren
  abgedeckt; 12-Spalten-Map-Tests bewahren abschliessende leere JA3S/JA4S-Felder.

## Verifikation in dieser Arbeitsumgebung

- `go test ./internal/traffic -run 'TestQUIC|TestTLS|TestNativeCapture' -count=1`:
  bestanden.
- Derselbe gezielte Lauf mit `-race`: bestanden.
- `go test ./... -run '^$'`: alle Pakete erfolgreich testkompiliert.
- `go vet ./...`, `go build ./...` und `go mod verify`: bestanden.
- Statische Linux-Builds: AMD64, ARM64, ARMv7 (`GOARM=7`) und MIPSLE/softfloat:
  bestanden.
- `verify-openwrt-package.sh`: bestanden.
- `test-openwrt-package-build.sh`: Legacy-Go, versionierte Go-Toolchain und
  R7800-ARMv7 `Build/Prepare` + `Build/Compile`: bestanden; dieses Mock erzeugt
  bewusst kein IPK.
- `test-r7800-sdk-script.sh`: bestanden.
- Shell- und LuCI-JavaScript-Syntaxpruefungen: bestanden.
- Der vollstaendige Lauf `go test ./...` ist in diesem Release nicht bis zum
  Abschluss verifiziert und wird deshalb nicht als bestanden ausgewiesen.
- Ein echter OpenWrt-SDK/IPK-Build und Hardwaretest sind nicht Bestandteil
  dieser Host-Pruefung.

## Grenzen

- Erfasst werden Initial-Handshake-ServerHello-Nachrichten, soweit sie in
  authentifizierbaren QUIC Server Initial Paketen sichtbar sind. Spaetere
  TLS-Nachrichten/Handshake- und 1-RTT-Schluessel werden nicht abgeleitet.
- QUIC Retry-/Migration-Sonderfaelle, vollstaendige DPI-Signaturabdeckung und
  empirischer Netify-Vergleich bleiben gesonderte Paritaetsarbeiten.
- JA4S-Lizenzhinweis und Paketdatei bleiben Bestandteil des Releases.

Vollstaendige funktionale 1:1-Paritaet bleibt verbindliches Ziel.
