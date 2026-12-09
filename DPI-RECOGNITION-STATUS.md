# DPI-Erkennungsstatus Go421

Go421 priorisiert App-Namenerkennung statt vollständiger Sicherheitsanalyse. Im produktiven Capture-Reader ist `dpi_risks` standardmäßig aus; DNS, SNI, QUIC, HTTP/2 und die vorhandenen App-Dissectoren bleiben aktiv. BPF wird vor SO_RCVBUF angehängt; Fallback-Reihenfolge ist bekannter Portfilter, kompakter All-TCP/UDP-Filter, zuletzt IP-only. Router-Live-Abnahme und CPU-A/B-Test sind offen. Go420 und frühere Risiko-Portierungen bleiben historisch enthalten, sind im Standardpfad jedoch nicht aktiv.


Go420 ergänzt die bisher nicht gesetzte nDPI-Risikokennung `NDPI_TLS_ALPN_SNI_MISMATCH`: bei fehlendem sichtbarem SNI wird die erste ALPN-Extension gemäß nDPIs comma-getrennter 255-Byte-Sammelzeichenfolge geprüft; ein Token mit kleinem `h` als erstem Byte setzt zusätzlich zum `TLS_MISSING_SNI`-Bit das ALPN/SNI-Mismatch-Bit. Die Prüfung entspricht der aktuellen nDPI-Dev-Heuristik und ist case-sensitive. `TLS_NOT_CARRYING_HTTPS` unterscheidet eine fehlende ALPN-Extension von einer vorhandenen, leeren Extension. Go419 ergänzt außerdem `NDPI_NON_PQC_FLOW` für TLS 1.3 anhand einer sichtbaren finalen ServerHello-Key-Share-Gruppe; ein ClientHello desselben Flows ist Voraussetzung, die drei RFC-10024-ML-KEM-Hybride werden ausgenommen, und HelloRetryRequest allein beendet die Prüfung nicht. Go418 korrigierte zuvor die Capture-Betriebseinstellung: Die Vollerfassung aller TCP-/UDP-Ports ist nicht mehr standardmäßig aktiv. DNS, TLS/SNI und die vorhandenen BPF-Dienst-Port-Kandidaten bleiben im Standardmodus erhalten. Full-Port-DPI kann über `dpi_capture_all_ports=1` gezielt eingeschaltet werden. Bei bestehenden Installationen bleibt eine bereits gespeicherte UCI-Einstellung bestehen.

Go417 härtete die Erkennungs- und Testpipeline: leer exportiertes `NATIVE_DPI_ALL_PORTS` wird als fehlender Override behandelt, DNS/TCP-Differentialtests verwenden 40 deterministische Seeds bei gebündeltem BusyBox-Orakel, Domain-Updater-E2E nutzt einen lokalen Fixture-Server, und die Risikobitmap-Prüfung berücksichtigt `NDPI_MAX_RISK` aus nDPI 6.0.

Die enthaltenen Erkennungsfunktionen aus den vorherigen Releases bleiben erhalten: Slow-DoS, Discord Call, Free Fire, JSON, MessagePack, Meshtastic, SBE, Iris, NetMotion, Nebula, Yggdrasil sowie TLS-SNI-/ALPN-Regeln für GitHub, YouTube Kids, Proton, AnyDesk und libp2p. Netify-App-IDs, Netify-Protokoll-IDs und nDPI-Detektor-IDs bleiben getrennte Namensräume; nicht verifizierte IDs werden nicht ergänzt.

## Verifizierte Prüfungen Go420

- gezielte TLS-Parser-/Risikoregressionen einschließlich ALPN/SNI und bidirektionaler Veröffentlichung: **bestanden**
- vollständige `go test ./...`: **nicht abgenommen** (Lauf vom Ausführungszeitlimit beendet)
- `go build ./...`, `go vet ./...`, Compile-only aller Testpakete, statischer ARMv7-Cross-Build, beide OpenWrt-Verifierskripte und SDK-Wrapper-Mocktest: **bestanden**
- vollständiger OpenWrt-SDK-/IPK-Build: **nicht ausgeführt**

## Noch offen

- kein echter OpenWrt-SDK-/IPK-Build
- kein privilegierter Live-Capture-/Routertest oder CPU-Vorher-/Nachher-Messlauf
- kein Test mit einer real installierten Netify-v5-Community-Signaturdatei
