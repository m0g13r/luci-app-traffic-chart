# Go259 – Native QUIC-v1/v2 Initial-SNI-Erkennung

## Ziel

Die Go-native App-Erkennung aus Go258 wird fuer QUIC/HTTP3-Verbindungen auf
UDP/443 und UDP/8443 erweitert. Die vorhandene Conntrack-Byte-/Paketzahlung,
Label-Prioritaet und Aggregator-Logik bleiben unveraendert.

## Implementierung

- QUIC v1 und v2 Client Initial Long Headers werden erkannt.
- Initial-Secrets werden mit versionsspezifischem Salt und HKDF-Expand-Label
aus der Destination Connection ID abgeleitet.
- AES-128-GCM-Payloadschutz und AES-basierte Header Protection werden
entschluesselt; der Packet Number wird gemaess QUIC rekonstruert.
- CRYPTO-Frames werden mit Offsets reassembliert. Doppelte identische Bytes
sind erlaubt; widerspruechliche Bytes verwerfen den betroffenen Zustand.
- ACK, ACK_ECN, PADDING, PING und CONNECTION_CLOSE werden so weit geparst,
dass nachfolgende CRYPTO-Frames korrekt gefunden werden.
- QUIC-Zustaende sind auf 64 Flows, 32 KiB CRYPTO pro Flow, 2 MiB exakt
getrackten Buffer und 30 Sekunden TTL begrenzt. Abgeschlossene, ungueltige
oder abgelaufene Handshakes geben ihren Speicher frei.
- UDP-Capturefilter akzeptieren fuer IPv4 und IPv6 Zielports 443 und 8443.
- Der ClientHello wird an den bestehenden strikten TLS-SNI-Parser uebergeben;
der Host wird wie TCP-SNI in `sni.map` geschrieben.
- Der bestehende Aggregator verwendet das QUIC-SNI anschliessend fuer dieselben
App-, Host- und Top-Flow-Totals wie DNS-/TCP-SNI. Conntrack-Zaehler wurden
nicht veraendert.

## Tests

- RFC 9001 Appendix A.2: vollstaendiges geschuetztes Client-Initial-Paket mit
SNI `example.com` wird ohne Test-Encoder entschluesselt.
- RFC 9001 QUIC-v1 Initial-Key-/IV-/HP-Testvektoren.
- RFC 9369 QUIC-v2 Initial-Key-/IV-/HP-Testvektoren.
- QUIC-v2 CRYPTO-Reassembly bei Out-of-Order-Paketen.
- ACK mit 257 ACK-Ranges, ACK_ECN und nachfolgender CRYPTO-Frame.
- Speicherlimit, exakte Buffer-Kapazitaet und TTL-Freigabe.
- AF_PACKET-BPF fuer IPv4/IPv6 UDP/443 und UDP/8443.
- QUIC-SNI -> `sni.map` -> Aggregator -> YouTube-App-, Host- und Top-Flow-Totals.

## Verifikation

Nach dem letzten Code-Stand bestaetigt:

- `go test ./internal/traffic -run 'TestQUIC|TestNativeCapture' -count=1`;
- gezielter Race-Lauf fuer QUIC, BPF und UDP-Capture;
- `go test ./... -run '^$' -count=1` (Testkompilierung aller Pakete);
- `go vet ./...` und `go build ./...`;
- statische Linux-Builds fuer amd64, arm64, ARMv7 und MIPSLE/softfloat.

Der Befehl `go test ./... -short -count=1` ueberschritt das aeussere
240-Sekunden-Limit. Der Lauf ist deshalb nicht als bestanden gewertet.
Ein echter OpenWrt-SDK-/IPK-Build und Hardwaretests sind nicht Bestandteil
dieser Verifikation.

## Grenzen / verbleibende Arbeit

- Der Parser entschluesselt nur QUIC-Initial-Pakete fuer v1 und v2. Handshake-
und 1-RTT-Payloads bleiben verschluesselt.
- Unbekannte QUIC-Versionen werden nicht klassifiziert.
- Erfasst werden UDP-Zielports 443 und 8443.
- Wenn die Paketaufnahme erst nach dem relevanten Client-Initial-/CRYPTO-
Fragment beginnt, kann der SNI unentdeckt bleiben.
- ECH, DoH/DoT, IP-only-Verbindungen und mehrdeutige CDN-Endpunkte bleiben
Grenzen sichtbarer Hostnamenerkennung.
- JA3/JA4 und weitere Protokoll-/App-Signaturen folgen in weiteren Schritten.
- Netifyd bleibt bis zum Qualitaetsvergleich optionaler Zusatzlieferant; die
vollstaendige DPI-Paritaet ist nicht nachgewiesen.
- Vollstaendige Laufzeittestsuite, echter SDK/IPK-Build und NSS/PPE-
Hardwareabnahme bleiben offen.
