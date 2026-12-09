# Portierungs-Audit Go420

## Ergänzte Paritätslücke

Das Bit `NDPI_TLS_ALPN_SNI_MISMATCH` war im Go-Risikokatalog samt Score vorhanden, wurde jedoch im nativen TLS-ClientHello-Pfad nicht erzeugt. Dadurch verlor der Port eine konkrete nDPI-Risikobewertung.

Go420 richtet zunächst die Missing-SNI-Bedingung am aktuellen nDPI-Dev aus: entscheidend ist das Fehlen eines sichtbaren Hostnamens; eine legacy-ESNI-Extension allein unterdrückt `TLS_MISSING_SNI` nicht. Wenn diese Prüfung greift, wird das ALPN-Angebot der ersten ALPN-Extension in die gleiche comma-getrennte Zeichenfolge mit 255-Byte-Sammelgrenze übertragen. Die spätere Tokenisierung an Kommas wird nachgebildet; ein so entstandener Token mit kleinem `h` am Anfang setzt die zusätzliche Mismatch-Kennung. Der Vergleich ist bewusst case-sensitive wie im Upstream und sucht nicht nach einer vollständigen Liste bekannter HTTP-ALPN-Namen.

Der Parser unterscheidet außerdem eine vollständig fehlende ALPN-Extension von einer vorhandenen, aber leeren Extension: nDPIs `TLS_NOT_CARRYING_HTTPS`-Bedingung prüft den fehlenden `advertised_alpns`-Pointer, nicht die Länge der ALPN-Zeichenfolge. Eine leere ALPN-Liste löst deshalb nicht dieses Risiko aus, kann aber `TLS_UNCOMMON_ALPN` setzen. Der Risikobit wird zusammen mit der bestehenden `TLS_MISSING_SNI`-Bewertung in die Flow-Risikobitmap aufgenommen und vom nativen Flow-State in beide Tuple-Richtungen veröffentlicht. Für `NDPI_TLS_ALPN_SNI_MISMATCH` ist keine verifizierte Netify-Risk-ID bekannt; der neutrale Mappingwert bleibt bestehen.

## Abgrenzung

- Go420 schließt die Setzlogik einer einzelnen nDPI-TLS-Risikokennung.
- Die ALPN-Prüfung folgt der ersten-Extension-Semantik des vorhandenen Parsers.
- Der native Aufrufpfad ist TCP/TLS; dies ist keine Portierung des gesamten DTLS-/WebRTC-/QUIC-Risiko-Stacks.
- Die TLS-1.3-`NON_PQC_FLOW`-Ergänzung aus Go419 bleibt enthalten.
- Andere Protokolldissektoren, weitere nDPI-Risiken, PCRE-Regeln und die versionsspezifische Netify-v5-Risk-Zuordnung bleiben außerhalb dieses Schrittes.

## Tests

Gezielte TLS-Parser- und Risikoregressionen einschließlich Flow-Integration in beiden Richtungen bestehen. Die vollständige `go test ./...`-Suite wurde vom Ausführungszeitlimit beendet und wird nicht als bestanden gewertet. `go build ./...`, `go vet ./...`, Compile-only aller Testpakete, der statische Linux/ARMv7-EABI5-Build sowie die OpenWrt-Paket- und Abhängigkeits-Verifierskripte wurden separat bestanden. Eine vollständige OpenWrt-Cross-Build-Matrix und ein echter SDK-/IPK-Build sind nicht abgenommen.
