# Go434 – Abnahmeprotokoll

## Ergebnis

Go434 wurde aus dem vollständigen Go433-Projektstand erstellt. Die Runde
reduziert doppelte Native-DPI-Lookups und temporäre Tuple-/Key-Slices zwischen
DPI-Metadaten und Flow-Aggregator. Erkennungsregeln und persistierte Formate
bleiben unverändert.

## Inhalt der Bereinigung

- `resolveLabels` ruft `lookupFlowNativeDPIEntry` einmal pro Flow/Poll auf und
  verwendet den Eintrag sowohl für den App-Fallback als auch für die
  Protokoll-/Master-ID-Weitergabe an den Netify-Soft-Dissector.
- Native-DPI- und GTP-Lookups iterieren über einen festen `[2]sniFlowTuple`
  Stackpuffer. Temporäre Tuple- und Key-Slices wurden entfernt.
- TLS-Fingerprint-Lookup verwendet ebenfalls den Stackpuffer.
- `flowForwardTuplesInto` erhält die unterschiedlichen Regeln ausdrücklich:
  GTP akzeptiert weiterhin ein gültiges Tuple mit Zielport 0; SNI/TLS/DPI
  benötigen weiterhin einen Zielport.

## Validierung

| Prüfung | Ergebnis |
|---|---|
| `go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| Fokussierte bestehende Native-DPI-/Netify-/TLS-/SNI-/GTP-Regressionen | Bestanden |
| Regression konkrete DNS-/Netify-App hat Vorrang, DPI-Protokoll-ID bleibt erhalten | Bestanden |
| Testpaket-Kompilierung nach letzter Änderung der neuen GTP-Port-0-Testdatei | Nicht bestätigt; erneuter `go test -c`-Lauf überschritt das äußere Zeitlimit |
| Neue Einzelregression `TestNativeGTPMapLookupPreservesZeroPortForwardTuple` | Im Quellstand enthalten, nach Korrektur der Testdaten nicht erfolgreich ausgeführt; deshalb nicht als bestanden gewertet |
| OpenWrt-Paket-Rezept-Verifier | Bestanden |
| OpenWrt-Dependency-Verifier | Bestanden |
| SDK-Wrapper-Mocktest | Bestanden; Mock erzeugte Main- und DNS-Redirect-IPKs für das konfigurierte MIPSel-SDK-Ziel |
| OpenWrt-Paket-Build-Mocktest | Bestanden; Legacy-Host-Go/AMD64- und versionierter Host-Go/ARM-Zweig durchlaufen, kein echtes IPK gebaut |
| ARMv7-Cross-Build | Bestanden; statisch gelinkt, Linux ARM EABI5 / GOARM=7 |
| Vollständige Go-Testsuite | Nicht ausgeführt |
| Echter OpenWrt-SDK-/IPK-Build | Nicht durchgeführt |
| Router-Live-Test | Nicht durchgeführt |

Die fokussierten bestehenden Regressionen wurden mit einem zuvor erfolgreich
kompilierten Testbinary aus dem Go434-Quellstand ausgeführt. Dieses Binary
enthielt die Produktionsänderungen und die übrigen Regressionen, aber noch
nicht die später ergänzte neue GTP-Port-0-Testfunktion. Nach der Korrektur
(Quellport 2152, Zielport 0) konnte die erneute Testpaket-Kompilierung wegen
des äußeren Zeitlimits nicht abgeschlossen werden. Die neue Testfunktion ist
somit nicht Teil des nachgewiesen ausgeführten Testlaufs.

## Benchmark-Hinweis

Ein Diagnosebenchmark `BenchmarkLookupFlowNativeDPIEntry` wurde ergänzt. Ein
Messwert aus einer AMD64-Testumgebung ist kein Vorher-/Nachher-Vergleich und
kein Router-Benchmark. Er wird nicht als Beleg für einen CPU-Gewinn verwendet.

## ARMv7-Artefakt

- Datei: `bin/trafficchartd-go434-armv7`
- Format: ELF 32-bit LSB, ARM EABI5, statisch gelinkt, stripped (GOARM=7)
- Größe: 6,488,216 Byte
- SHA-256: `eba3c766be6152ddd49f745a5016504fe82babc97b3616306d3795ec73cbcc56`

Das Binary hat dieselbe Größe wie Go433. Aus dieser Quellcodebereinigung wird
weder ein Binary-Größenvorteil noch ein CPU-Gewinn abgeleitet.

## Upgrade

OpenWrt-Paketversion: `434`. Die `dpi.map`- und GTP-Map-Formate, UCI- und
Environment-Schlüssel sowie Netify-Schnittstellen bleiben unverändert. Eine
Datenmigration ist nicht erforderlich.
