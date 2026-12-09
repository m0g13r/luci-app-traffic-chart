# Paritaetsmatrix Go315 – DNS/TCP FIN-Retransmits und Bidirectional Close

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| FIN+Payload wird einmal verarbeitet | Verifiziert | DNS-Nachricht wird vor dem Schliessen genau einmal ausgegeben. |
| Identischer FIN+Payload-Retransmit | Verifiziert | Geschlossener Richtungs-Tombstone verhindert eine erneute Mid-Capture-Reassembly. |
| Wiederholtes SYN mit derselben ISN nach FIN | Verifiziert | Geschlossene Inkarnation wird nicht wieder geoeffnet. |
| Neues SYN mit anderer ISN | Verifiziert | Neuer Verbindungsversuch ersetzt den Tombstone und kann DNS verarbeiten. |
| Verspaetetes RST nach FIN | Verifiziert | RST loescht den geschlossenen Tombstone nicht; spaetere FIN-Retransmits bleiben gesperrt. |
| FIN in beiden Richtungen | Verifiziert | Zwei unabhaengige 5-Tupel-Richtungsstreams koennen gleichzeitig schliessen. |
| FIN-Retransmits beider Richtungen | Verifiziert | Wiederholte Query-/Response-FIN+Payloads emittieren keine weiteren DNS-Nachrichten. |
| Tombstone-Idle-Cleanup | Verifiziert | Bestehendes 30-Sekunden-Cleanup entfernt geschlossene Eintraege. |
| IPv4 Ende-zu-Ende | Verifiziert | `dns.map` des nativen Paketpfads entspricht dem unveraenderten BusyBox-Parser. |
| IPv6 Ende-zu-Ende | Verifiziert | Derselbe Differentialfall fuer IPv6. |
| Tuple-Reuse mit beobachtetem neuem SYN | Verifiziert | Neue ISN ersetzt den alten Tombstone unmittelbar. |
| Tuple-Reuse ohne beobachtetes neues SYN | Bewusste Grenze | Neue Mid-Capture-Payload wird bis maximal 30 Sekunden ignoriert, weil alter Retransmit und neuer Stream passiv nicht sicher unterscheidbar sind. |
| Tombstone-Speichergrenze | Bestehendes Limit | 256 Richtungsstreams; Tombstones nutzen dieselbe Eviction-Policy. |
| Vollstaendiger TCP-Zustandsautomat / ACK-Verhalten | Nicht implementiert | Der passive Analyzer sendet keine TCP-Steuerpakete. |
| `go build ./...`, `go vet ./...`, Testpaket-Kompilierung | Verifiziert | Alle drei Befehle bestanden; Testpaket-Kompilierung fuehrt keine Tests aus. |
| DNS/TCP-Regression und BusyBox-Differential | Verifiziert | IPv4/IPv6, FIN+Payload-Retransmits, bidirektionales Schliessen, spaetes RST. |
| OpenWrt-Layout-/Dependency-Verifier | Verifiziert | `make verify-layout verify-openwrt-dependencies` bestanden. |
| OpenWrt Build-/SDK-Mocks | Verifiziert | Legacy-/versionierter Host-Go-Pfad und SDK-Orchestrierung; keine echten IPKs. |
| 11-Architektur-Matrix | Offen | In Go315 nicht ausgefuehrt. |
| Vollstaendige Testsuite / echte SDK-IPKs / Hardware | Offen | `go test ./...`, realer SDK/IPK-Build und Hardware-/Live-Capture-Tests nicht ausgefuehrt. |

## Verifikation Go315

Die konkreten Kommandos und Ergebnisse stehen in `CHANGES-Go315.md`.
