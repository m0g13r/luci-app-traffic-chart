# Go262 – JA3S TLS-ServerHello-Fingerprints und kombinierte Signaturregeln

## Umsetzung

- JA3S wird fuer sichtbare TLS-ServerHello-Nachrichten ueber TCP aus `legacy_version`, ausgewaehltem Cipher und Extension-IDs in der Reihenfolge des ServerHello gebildet.
- GREASE-Extension-IDs werden aus der JA3S-Zeichenfolge entfernt; die resultierende Zeichenfolge wird per MD5 als 32-stelliger Hash abgelegt.
- Eine Antwort wird nur dem zuvor beobachteten ClientHello desselben Rueck-Tuples zugeordnet. TCP-Stream-Reassembly ist begrenzt auf `sniMaxStreams`, `sniMaxPayload` und eine Ablaufzeit.
- AF_PACKET-BPF erfasst zusaetzlich TLS-Serverport-Antwortkandidaten. Der Go-Userspace-Pfad verwirft alle Pakete ohne passenden, nicht abgelaufenen ClientHello-Tuple.
- `tlsfp.map` erhaelt eine 11. Spalte fuer JA3S; der Reader akzeptiert weiterhin alte 10-Spalten-Zeilen.
- Die lokale Regeldatei unterstuetzt `ja3s` und `ja3s-pair` (`<JA3>:<JA3S>`). Der kombinierte Treffer ist spezifischer und wird vor Einzel-Fingerprints ausgewertet.
- Das gemeinsame Signaturlimit beruecksichtigt JA3, JA4, JA3S und JA3S-Paare.
- NAT-Sichten mit identischem ClientHello-Fingerprint fuehren eine vorhandene JA3S-Antwort zusammen; widerspruechliche JA3S-Hashes bleiben mehrdeutig und werden verworfen.
- TCP ServerHello-Streams werden bei Ablauf, Flow-Invalidierung und fail-closed Invalidierungsfehlern verworfen.
- Versionsmetadaten und OpenWrt-Paketpruefungen werden auf Go262 aktualisiert.

## Regeldateiformat

```text
ja3s	<32-stelliger-ja3s-hash>	<App-Name>
ja3s-pair	<32-stelliger-ja3-hash>:<32-stelliger-ja3s-hash>	<App-Name>
```

Die vorhandenen `ja4`- und `ja3`-Regeln bleiben kompatibel. Prioritaet innerhalb der Fingerprint-Regeln: JA3+JA3S-Paar, JA4, JA3, JA3S. Domain-/Hostregeln und konkrete Netify-DPI-Labels liegen weiterhin davor.

## Referenzen und Lizenzgrenzen

JA3S folgt der von Salesforce veroeffentlichten Feldfolge `TLSVersion,Cipher,Extensions`; die Methode hasht die zusammengesetzte Zeichenfolge per MD5. Die Implementierung wurde unabhaengig geschrieben und uebernimmt keinen Salesforce-Quellcode. Die Salesforce-JA3-Referenzimplementierung steht unter BSD-3-Clause; falls spaeter Quellcode daraus uebernommen wird, muessen die Lizenzbedingungen und Notices beachtet werden.

JA4S/JA4H/JA4X wurden nicht uebernommen. Die aktuelle FoxIO License 1.1 listet diese als JA4+-Software und beschraenkt die Nutzung und Verteilung auf nicht-kommerzielle Zwecke. Go262 erweitert daher ausschliesslich um JA3S.

JA3S aus QUIC Server Initial ist in Go262 noch nicht implementiert. Die bestehende QUIC-v1/v2-ClientInitial-JA3/JA4-Erkennung bleibt unveraendert.

Technische Referenz: [Salesforce Engineering – TLS Fingerprinting with JA3 and JA3S](https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/). Die dort beschriebene JA3S-Feldfolge und MD5-Kodierung werden unabhaengig implementiert. Die [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE) fuehrt JA4S/JA4H/JA4X als JA4+-Software auf und beschraenkt ihre Nutzung und Verteilung auf nicht-kommerzielle Zwecke; diese Varianten sind deshalb nicht Teil von Go262.

## Verifikation

- JA3S-Parser, GREASE-Filterung, fehlerhafte/trunkierte ServerHello-Nachrichten: bestanden.
- TCP-ServerHello-Reassembly, Zuordnung nur nach beobachtetem ClientHello, Retransmit-Erhalt und QUIC/TCP-Tuple-Trennung: bestanden.
- JA3S-Regel, JA3+JA3S-Paarprioritaet, Legacy-10-Spalten-Reader und atomare Persistenz: bestanden.
- Aggregator-E2E ohne Netify, NAT-Merge und Conntrack-Invalidierung: bestanden.
- Gezielte JA3S-Tests normal und mit Race Detector: bestanden.
- Testkompilierung aller Pakete, `go vet ./...` und `go build ./...`: bestanden.
- Statische Linux-Builds: AMD64, ARM64, ARMv7 und MIPSLE/softfloat bestanden.
- OpenWrt-Rezept, Paket-Build-Mocks (Legacy-Go, versioniertes Go und R7800-ARMv7) sowie R7800-SDK-Helfermock: bestanden.
- `go test ./... -count=1`: vom externen 240-Sekunden-Ausfuehrungslimit beendet; Gesamtlauf nicht bestaetigt.
- Echter OpenWrt-SDK/IPK-Build und NSS/PPE-Hardwareabnahme bleiben offen.
