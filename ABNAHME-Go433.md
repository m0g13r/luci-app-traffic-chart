# Go433 – Abnahmeprotokoll

## Ergebnis

Go433 wurde aus dem vollständigen Go432-Projektstand erstellt. Die Runde
reduziert doppelte Lookup-Strukturen in der Netify-/nDPI-Kompatibilitätsschicht.
Die Änderung betrifft die Konfigurationsauswertung und statische Metadaten,
nicht die Paketerkennung im Laufzeitpfad.

## Inhalt der Bereinigung

- Die beim Start erzeugte Reverse-Map `netifyProtocolSelectorIDs` wurde durch
  `netifyProtocolSelectorID` ersetzt. Selektoren werden nur beim Einlesen der
  Protokoll-Policy direkt im kanonischen `netifyProtocolByApp`-Register gesucht.
- Die doppelte Reverse-Map `nativeNameOnlyApplicationSelectors` wurde durch
  `nativeNameOnlyApplicationSelector` ersetzt. Die Suche verwendet das bereits
  vorhandene `nativeNameOnlyApplications`-Register.
- `netifyProtocolInfoByID` delegiert jetzt an `netifyProtocolByID`, sodass die
  zweite lineare ID-Suchschleife entfällt.
- Die ungenutzten Stringfelder `ApplicationCategoryTag` und
  `ProtocolCategoryTag` wurden aus `netifyProtocolInfo` und den Registry-
  Literalen entfernt. Numerische Kategorie-IDs und App-Tags bleiben erhalten.

Nicht entfernt wurden insbesondere `netifyDetectorByProtocolID`, die
Netify-ID-/nDPI-Detector-Zuordnungen, Protokollnamen und -IDs, Name-only-App-
Regeln, Soft-Dissector-Regeln, Flow-State, Netify-Events oder persistierte
Datenformate.

## Validierung

| Prüfung | Ergebnis |
|---|---|
| `go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| Testpaket-Kompilierung (`go test -c`) | Bestanden |
| Gezielte Tests `TestNetify`, `TestNDPI`, `TestNativeDPI`, `TestRakNet` | Bestanden |
| Selector-Regression: XDMCP-Aliase, STUN/TURN, HTTP/2, WebSocket, unbekannter Selektor | Bestanden |
| OpenWrt-Paket-Rezept-Verifier | Bestanden |
| OpenWrt-Dependency-Verifier | Bestanden |
| SDK-Wrapper-Mocktest | Bestanden; Mock erzeugte beide IPKs für das konfigurierte SDK-Ziel |
| OpenWrt-Paket-Build-Mocktest | Nicht vollständig; der ARM-Zweig wurde vom äußeren Zeitlimit beendet |
| ARMv7-Cross-Build | Bestanden; statisch gelinkt, Linux ARM EABI5 |
| Vollständige Go-Testsuite | Nicht als bestanden ausgewiesen; kein vollständiger Lauf abgenommen |
| Echter OpenWrt-SDK-/IPK-Build | Nicht durchgeführt |
| Router-Live-Test | Nicht durchgeführt |

Die fokussierten Tests wurden mit `-test.count=1` ausgeführt. Die Testdateien
wurden vor der fokussierten Ausführung erfolgreich kompiliert. Der
Multi-Architektur-Paket-Build-Mocktest wurde nicht als vollständig bestanden
gewertet, da sein ARM-Zweig durch das Zeitlimit beendet wurde.

## ARMv7-Artefakt

- Datei: `bin/trafficchartd-go433-armv7`
- Format: ELF 32-bit LSB, ARM EABI5, statisch gelinkt, stripped
- Größe: 6.488.216 Byte
- SHA-256: `df746b991205023efc80ef3ec998bf5d0a0b5c0ac3e482408f061b6786d1f978`

Das Binary hat dieselbe Größe wie Go432. Aus dieser Quellcodebereinigung wird
weder ein Binary-Größenvorteil noch ein CPU-Gewinn abgeleitet. Die entfernten
Reverse-Maps wurden beim Start aufgebaut und nur beim Einlesen der Konfiguration
verwendet.

## Upgrade

OpenWrt-Paketversion: `433`. Es ist keine Migration notwendig. UCI-/Environment-
Schlüssel, `dpi.map`, `netify-apps.dat`, `netify-apps.conf`, Kategorie- und
Adressgruppen-Dateien sowie die optionale Netify-Event-Schnittstelle bleiben
unverändert.
