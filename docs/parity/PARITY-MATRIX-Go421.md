# Paritäts- und Abnahmematrix Go421

| Bereich | Go421-Verhalten | Status |
|---|---|---|
| App-/Protokollidentität | Bestehende native Dissectoren unverändert | Beibehalten |
| DNS / DNS-TCP | Erkennung aktiv; Risikoanalyse standardmäßig aus | Beibehalten / Risiko aus |
| TLS ClientHello / SNI | Aktiv | Beibehalten |
| QUIC Initial / SNI | Validierte Erkennung aktiv; Cipher-Risiko aus | Beibehalten / Risiko aus |
| TLS ServerHello ALPN | Weiter aktiv, da App-Label verfeinert werden kann | Beibehalten |
| HTTP / HTTP2 / WebSocket | App-Erkennung aktiv; Angriffsscans aus | Beibehalten / Risiko aus |
| Slow-DoS / Slowloris | Nicht im Standardpfad | Deaktiviert |
| TLS-Zertifikat / Cipher / Non-PQC | Nicht im Standardpfad | Deaktiviert |
| SSH-HASSH / Cipher-Risiken | Nicht im Standardpfad | Deaktiviert |
| Mail-/SMB-/DNS-Risiken | Nicht im Standardpfad | Deaktiviert |
| BPF Attach | Vor SO_RCVBUF; gestufter Fallback; Buildmarker in Logs | Lokal implementiert, Router-Test offen |
| Router-CPU A/B | Kein Gerätebenchmark vorhanden | Offen |
| Vollständige nDPI-/Netifyd-Parität | Nicht Ziel dieses Schritts | Nicht behauptet |
