# Portierungs-Audit Go418

## Befund

Der bisherige Default `dpi_capture_all_ports=1` erlaubte dem AF_PACKET-BPF-Filter jedes TCP-/UDP-Paket. Der Capture-Reader und die DPI-Engine verarbeiteten damit einen wesentlich größeren Teil des Netzwerkverkehrs als der ursprüngliche DNS-/SNI-Filterpfad. Die bisherige LuCI-Beschreibung wies bereits darauf hin, dass dieser Modus auf ausgelasteten Routern CPU kosten kann, er war jedoch als Standard aktiviert.

## Korrektur

All-Port-Inspection ist nun Opt-in. Der Standardfilter behält die bekannte Dienst-Port-Allowlist, DNS/TLS/SNI und die implementierten Protokollkandidaten. Die explizite Vollabdeckung auf zufälligen Ports bleibt als Option verfügbar.

## Kompatibilität

Keine Änderungen an einzelnen DPI-Signaturen, IDs, Risiko-Bits, Parserbudgets oder Flow-Key-Semantik. Bestehende UCI-Werte werden respektiert. Insbesondere muss bei bereits explizitem `dpi_capture_all_ports=1` die Option manuell auf `0` gesetzt werden, um das neue Verhalten zu aktivieren.

## Grenzen

Die erwartete Reduktion der Userspace-Paketmenge ist eine direkte Folge des engeren BPF-Filters. Eine konkrete Router-CPU-Verbesserung wurde nicht gemessen und wird nicht beziffert.

## Release-Prüfungen

- `go test ./... -count=1 -timeout=180s`: PASS; `internal/traffic` 134,126 s
- `go build ./...`: PASS
- `go vet ./...`: PASS
- Statischer ARMv7-EABI5-Build: PASS
- OpenWrt package recipe und dependency verifier: PASS
- Echtes OpenWrt SDK/IPK und Router-CPU-A/B: nicht ausgeführt

ARMv7 SHA-256: `0d21791897e71dfbb50deb836de767c88416abcac33f3537ccf0c3d544b02fe2`
