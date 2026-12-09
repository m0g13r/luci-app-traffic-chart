# Abnahme Go421

## Enthaltene Änderungen

- Risikobewertung im produktiven Capture-Reader standardmäßig deaktiviert; explizite UCI-/Environment-Opt-in-Einstellung vorhanden.
- App-Erkennung, Protokollnamen, DNS/SNI, QUIC und TLS-ServerHello-ALPN-Verfeinerung bleiben aktiv.
- Sicherheits-/Diagnostik-Scans für HTTP, DNS, Mail, SMB, TLS und SSH sind im App-only-Profil deaktiviert.
- BPF-Filter wird vor der großen Empfangspuffer-Allokation installiert.
- Bei BPF-Attach-Fehler: bekannter Portfilter → kompakter All-TCP/UDP-Filter → IP-only-Notfallback.
- Fallback-Modus wird für weitere Capture-Sockets beibehalten; der fehlgeschlagene Known-Port-Filter wird dort nicht erneut versucht.
- Log enthält Go421-Marker, Known-Port- und Fallback-Filtergröße, Kernel-Fehler und `optmem_max`.
- Regressionen bestätigen, dass App-Labels von CAN/Munin/RSH/IRC/Radmin auch ohne ausgegebene Risiko-Bits erhalten bleiben.

## Lokal überprüfbare Tests

Bestanden: `go build ./...`, `go vet ./...`, `go test ./... -run '^$'` (Compile-only aller Testpakete), gezielte Capture-/DPI-/App-only-/Fallback-Regressionen sowie beide OpenWrt-Verifierskripte. Statischer Linux/ARMv7-EABI5-Build bestanden. Der vollständige Go-Testlauf wurde in dieser Umgebung nicht als bestanden gewertet, solange er nicht vollständig abgeschlossen ist.

## Nicht abgenommen

- BPF-Attach auf dem Router `br-lan` mit dem tatsächlich installierten Go421-Binary.
- CPU-A/B-Vergleich zwischen Original und Go421 bei identischem Traffic.
- Echter OpenWrt-SDK-/IPK-Build und Live-Router-Test.
- Vollständige nDPI-/Netify-Protokollparität.
