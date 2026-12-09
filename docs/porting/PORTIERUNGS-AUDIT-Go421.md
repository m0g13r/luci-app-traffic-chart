# Portierungs-Audit Go421

## Zielprofil

Traffic Chart benötigt für sein primäres UI Flow-Identität (App-/Protokollname und Hostname) und bezieht Traffic-Zähler aus Conntrack. Ein vollständiger nDPI-Sicherheits-Risiko-Stack ist dafür nicht erforderlich.

## Laufzeitänderung

Der produktive Capture-Reader übernimmt `dpi_risks` standardmäßig als `false`. Nur die optionale Einstellung aktiviert Risikoberechnungen. Standalone Parsertests behalten ihren bisherigen Risiko-Default, damit historische Parserregressionen weiterhin gezielt geprüft werden können.

## Beibehaltene Identitätsfunktionen

DNS- und DNS-TCP-Erkennung, TLS ClientHello/SNI, QUIC Initial Validierung, HTTP-/HTTP2-/WebSocket-Erkennung, Protokoll-Dissektoren sowie ServerHello-ALPN-Verfeinerung bleiben im Paketpfad. Weitere Protokoll- und Soft-Dissector-Regeln wurden in Go421 nicht ergänzt.

## Nicht standardmäßig ausgeführte Zusatzarbeit

Slow-DoS/Slowloris, HTTP-Angriffs-/Credential-Scans, DNS-/SMB-/Mail-Risiko-Berechnungen, TLS-Zertifikats-/Cipher-/PQC-Bewertung und SSH-HASSH-/Cipher-Metadaten. Für die opt-in Diagnose bleibt der vorhandene Code erhalten.

## Capture

Der klassische BPF-Portfilter wird vor `SO_RCVBUF=1 MiB` angehängt. Wenn der bekannte Portfilter nicht installiert werden kann, wird ein kompakter Filter mit allen TCP-/UDP-Ports versucht; nur wenn auch dieser scheitert, greift der IP-only-Notfallback. Dieser All-Port-Fallback kann weiterhin mehr Pakete in Userspace liefern als der bekannte Portfilter; er ist ein Verfügbarkeits- und Kompatibilitätsfallback, kein CPU-Optimierungsmodus.
