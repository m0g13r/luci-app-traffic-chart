# Paritaetsmatrix Go317 – SSH HASSH/HASSHServer

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| SSH KEXINIT-Parsing | Implementiert | Zehn String-Listen, Packet-Length/Padding-Grenzen, Follow-Flag und Reserved-Feld werden validiert. |
| HASSH Client | Implementiert | MD5 ueber `KEX;encryption_client_to_server;mac_client_to_server;compression_client_to_server`; Listenreihenfolge bleibt exakt erhalten. |
| HASSH Server | Implementiert | MD5 ueber `KEX;encryption_server_to_client;mac_server_to_client;compression_server_to_client`. |
| Algorithmuslisten | Implementiert | Beide HASSH-Inputstrings werden mit den Hashes persistiert und in Flow-JSON ausgegeben; `ssh_hassh_version` ist `1.0`. |
| Bidirektionale DPI-Map | Implementiert | Forward-/Reverse-Tuple; Extended 10-Spalten-SSH-Schema; alte 3/5/6-Spalteneintraege bleiben parsebar. |
| Aggregator/NAT | Implementiert | Tuple-/NAT-aware Lookup ueber `flowSNITuples`; widerspruechliche Fingerprints werden nicht zusammengefuehrt. |
| Tuple-Reuse | Implementiert | Ein SYN mit gleicher ISN ist Retransmission; andere ISN setzt bidirektionalen Flow-State, TCP-Streams, TLS-Extra-State und Tuple-Map-Eintraege zurueck. SYN-Payload-Sequenz wird um ein Byte korrigiert. |
| IPv4 | Getestet | Ende-zu-Ende: Banner, beide KEXINIT-Richtungen, `dpi.map`, Aggregator und FlowRow-JSON. |
| IPv6 | Getestet | Ende-zu-Ende in `dpi.map`; Client- und Server-HASSH stimmen mit den aus KEXINIT berechneten Werten ueberein. |
| Hash-/Selektionsregeln | Getestet | Client-/Server-Feldauswahl, Reihenfolge, ausgeschlossene Host-Key-/Language-/Gegenrichtungsfelder, MD5-Digests und negative Parserfaelle. |
| Bestehende SSH-Risiken | Regression getestet | Alte Versions-/Cipher-Risikoregeln bleiben aktiv; keine neue Risikobewertung aus HASSH. |
| Host-Key-Fingerprints | Nicht implementiert | Kein Hash des ausgehandelten/angebotenen Host-Key-Materials. |
| SSH Transport-/Rekey-State | Nicht implementiert | Keine vollstaendige SSH-Sessionmaschine; nur begrenzte Beobachtung der Klartext-KEXINIT-Fenster. |
| nDPI/Netify 1:1-Paritaet | Nicht erreicht | Weitere Protokolle, Risiken, Metadaten, Engine-/Plugin- und Event-Lifecycle-Luecken bleiben. |
| OpenWrt Runtime-Abhaengigkeiten | Unveraendert | `luci-base`, `sqm-scripts`, `kmod-nft-core`; keine neuen Pakete. |

## Go317-Verifikation

- `go test ./internal/traffic -run 'TestSSH|TestNDPISSH' -count=1`: PASS.
- `go build ./...`: PASS.
- `go vet ./...`: PASS.
- `go test ./... -run '^$'`: PASS (alle Pakete und Tests kompilieren).
- Vollstaendige `go test ./...`: in dieser Matrix noch nicht als bestanden behauptet.
- Echte OpenWrt-SDK-/IPK-Builds und Hardwaretests: nicht ausgefuehrt.
