# CPU-Hotpath Follow-up v2 – Go405

Diese Änderung setzt auf dem vorherigen Single-Path-/Flow-Key-Kandidaten auf. Sie spart Arbeit im tatsächlich häufig durchlaufenen Dauerbetrieb bereits klassifizierter Flows.

## Änderungen

- Im abgeschlossenen DPI-Flow wird der SNI-Stream-Schlüssel nicht mehr pauschal für jedes Payload-Paket aufgebaut. Die Prüfung erfolgt nur in SMB-, HTTP/IPP- und DNS/TCP-Zweigen, wenn sie einen vorhandenen Stream benötigen.
- Bereits benötigte `dpi.map`-Tuple-Strings werden je Richtung im Flow-State gecacht.
- DPI-Map-Refresh wird pro Richtung auf höchstens einmal in fünf Sekunden begrenzt; TTL- und bestehende Persistenzlogik bleiben erhalten.
- Die interne Flow-Key-Kanonisierung formatiert keine IPv6-Adresse mehr zu Text. `netip.Addr.Compare` und numerische Portvergleiche ersetzen `Addr.AppendTo` plus Stringvergleich.
- Ein getesteter, kompakter `[16]byte`-Flow-Key wurde wegen schlechterer gemessener Laufzeit verworfen und ist **nicht** Bestandteil dieses Kandidaten.

## Ergebnisse

Auf AMD EPYC 9V74 / Go 1.23.2 mit 256 vorab angelegten, bereits klassifizierten HTTPS-Flows: 72,02 ns IPv4/TCP, 71,06 ns IPv4/UDP, 77,68 ns IPv6/TCP und 75,95 ns IPv6/UDP (jeweils Median aus drei Durchläufen). In allen vier Fällen 0 B/op und 0 allocs/op.

Gegenüber dem unmittelbar vorherigen CPU-Hotpath-Kandidaten entspricht dies in diesen `processPacket`-Mikrobenchmarks rund 89 % weniger Laufzeit bei IPv4 und rund 98 % bei IPv6. Die Zahlen sind keine Messung der gesamten CPU-Last des Netgear R7800.

## Nicht verändert

Keine BPF-Regeln, keine DPI-Erkennungsregeln, keine Protokollbudgets, keine Capture-Statistiken und kein zusätzliches Laufzeit-Logging. Bestehende externe `dpi.map`- und `gtp.map`-Tupel bleiben im bisherigen Format.

## Validierungsgrenzen

`go build ./...`, `go vet ./...`, Testkompilierung aller Pakete, gezielte Native-DPI-, DNS-, SNI-, TLS-, GTP-, Capture-Metadaten- und DPI-Engine-Testgruppen sowie der statische ARMv7-Build bestanden. Der vollständige interne Paket-Testlauf, der OpenWrt-SDK/IPK-Build und der Live-A/B-Test auf dem R7800 bleiben offen.
