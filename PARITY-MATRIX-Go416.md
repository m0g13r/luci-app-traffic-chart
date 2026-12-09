# DPI-Paritätsmatrix Go416

Stand: 4. Dezember 2026. „Implementiert“ bezeichnet eine lokale Go-Erkennung oder Metadatenregel, keine vollständige Gleichheit mit nDPI/Netify.

| Upstream-Bereich | Go416-Status | Grenzen |
|---|---|---|
| nDPI 6.0 SlowDoS 3WH | Implementiert | TCP-Handshakes; absolute Abweichung >1,5 s; keine vollständige Paket-/Timerparität |
| nDPI 6.0 Slowloris | Implementiert | erkannte HTTP-Anfrage ohne Antwort >3 s nach vollständig beobachtetem Handshake |
| nDPI 6.0 Discord Call | Implementiert | Discovery-Magic oder 74-Byte Request/Response; kein vollständiger RTP/DTLS/SRTP-Call-State |
| Discord Netify Protocol | Verifiziertes Mapping | Netify 448; nDPI Detector 489 |
| Discord Netify App | Verifiziertes Mapping | App 10287 / `netify.discord` |
| nDPI 6.0 Free Fire UDP | Implementiert | Portbereich 10011–10015 und Payloadbyte-Signatur |
| nDPI 6.0 Free Fire TCP | Implementiert | Setup-Marker und bekannte Payloadmarker; begrenzter TCP-Prüfzeitraum |
| Free Fire Netify App | Verifiziertes Mapping | App 12213 / `netify.free-fire`; kein verifiziertes Protokollmapping vorhanden |
| GitHub/Discord SNI | Teilmenge implementiert | Host-Suffixauszug; kein vollständiger upstream-generierter Domainbestand |
| SlowDoS Netify-Risk-ID | Offen | keine verifizierte Agent-v5-Risk-ID; natives nDPI-Bit wird nicht umgedeutet |
| nDPI 6.0 JA4-/TLS-Fingerprint-Engine | Offen | keine vollständige Portierung |
| nDPI dynamisch ladbare externe Dissectoren | Offen | nicht portiert |
| nDPI zusätzliche Protokolle wie Free Fire über alle Modi | Teilweise | nur hier aufgeführte TCP-/UDP-Signaturen |
| Netify Agent v5 vollständige `app`/`dom`/`net`/`xfm`/`nsd`-Parität | Offen | lokale unterstützte Ausdrucksmenge, kein vollständiger v5-Datensatztest |

## Historisch bereits enthalten

Go416 baut auf den vorherigen Releases auf: all-port capture, native SNI/QUIC flows, JSON, MessagePack, Meshtastic, SBE, Iris, NetMotion, Nebula, Yggdrasil, Proton-Dienst-SNI, GitHub Copilot/Packages/Actions, YouTube Kids, AnyDesk/libp2p-ALPN und den bestehenden TCP/UDP-Dissektoren.

Siehe `UPSTREAM-PARITY-Go416.md` und `PORTIERUNGS-AUDIT-Go416.md`.
