# Abnahme Go418

## Ziel

Reduzierung der zusätzlichen CPU-Arbeit durch native Paket-Capture ohne Verlust der bekannten Dienst-Port-Kandidaten.

## Konfigurationsänderung

- `dpi_capture_all_ports` Default: `0` (vorher `1`).
- `NATIVE_DPI_ALL_PORTS=1` beziehungsweise UCI `1` aktiviert weiterhin Full-Port-DPI explizit.
- `NATIVE_DPI_ALL_PORTS=0` beziehungsweise UCI `0` verwendet weiterhin den begrenzten Classic-BPF-Filter.
- Fehlender / leer exportierter Wert fällt auf den neuen Default `0` zurück.
- Bestehende explizite UCI-Werte werden nicht überschrieben.

## Funktionsgrenze

Bekannte Ports bleiben über den vorhandenen Filter zugelassen: DNS, SNI/TLS, QUIC/VPN und die eingebauten TCP-/UDP-Protokollkandidaten. Beliebige dynamische bzw. nicht standardisierte Ports werden im Standardmodus nicht mehr vollständig inspiziert. Das kann gegenüber Full-Port-Modus einzelne App-Erkennungen auf solchen Ports reduzieren.

## Validierung

Bestanden: `go test ./... -count=1 -timeout=180s` (internal/traffic 134,126 s), `go build ./...`, `go vet ./...`, statischer ARMv7-EABI5-Build, `verify-openwrt-package.sh` einschließlich Dependency-Verifier sowie die Default-/Override- und BPF-Filterregressionen.

Ein CPU-Vorher-/Nachher-Messlauf auf dem realen Router wurde nicht durchgeführt. Die Änderung reduziert nachweisbar die Paketmenge, die der Kernel-Filter an den Go-Prozess weitergibt, aber eine konkrete Prozentangabe zur Systemlast wäre ohne Messung nicht belastbar. ARMv7-Binary: `bin/trafficchartd-go418-armv7`; SHA-256 `0d21791897e71dfbb50deb836de767c88416abcac33f3537ccf0c3d544b02fe2`.
