# Go433 – redundante Protokoll-Selector-Register und DPI-Metadaten entfernen

Go433 reduziert die statische Netify/nDPI-Kompatibilitätsschicht, ohne
Protokollerkennung oder Policy-Semantik zu verändern.

## Entfernt

- `netifyProtocolSelectorIDs`: Die beim Start erzeugte Reverse-Map mit
  Großschreibungsvarianten der App-Schlüssel und Protokollnamen ist entfallen.
  `netifyProtocolSelectorID` löst Selektoren jetzt direkt aus
  `netifyProtocolByApp` auf. Dieser Lookup wird nur beim Einlesen der
  Protokoll-Policy gebraucht, nicht beim Paketempfang.
- `nativeNameOnlyApplicationSelectors`: Die zweite, großgeschriebene Kopie des
  Name-only-App-Sets ist entfallen. `nativeNameOnlyApplicationSelector` sucht
  diese wenigen Namen bei der Konfigurationsauswertung direkt im kanonischen
  `nativeNameOnlyApplications`-Set.
- Die doppelte ID-Suchschleife in `netifyProtocolInfoByID` wurde beseitigt; die
  Funktion delegiert jetzt an `netifyProtocolByID`.
- `ApplicationCategoryTag` und `ProtocolCategoryTag` wurden aus
  `netifyProtocolInfo` und seinen Registry-Einträgen entfernt. Die
  Produktionspfade verwenden die numerischen Kategorie-IDs; Text-Tags stammen
  aus dem geladenen Netify-Kategorieindex. Die ID-Fallbacks bleiben bestehen.

## Unverändert

- Protokollnamen, Netify-Protokoll-IDs, Master-IDs und nDPI-Detector-IDs.
- `netifyDetectorByProtocolID` und die tatsächlichen Netify-ID→nDPI-Detector-
  Zuordnungen.
- Groß-/Kleinschreibungsunabhängige Konfigurationsselektoren.
- Die Aliase `X-WINDOWS DISPLAY` und `X-WINDOWS-DISPLAY` für XDMCP sowie die
  gemeinsame STUN/TURN-Zuordnung.
- Das `ALL`-/include-/exclude-Verhalten und Name-only-Anwendungsregeln.
- DPI-Erkenner, Soft-Dissector-Regeln, Flow-State, Netify-Events und persistierte
  Formate. Es ist keine Daten- oder Konfigurationsmigration erforderlich.

Die entfernten Selector-Maps wurden ausschließlich beim Prozessstart aufgebaut
und beim Einlesen der Konfiguration verwendet. Aus dieser Quellcodebereinigung
wird kein CPU-Gewinn im Paket-Hot-Path abgeleitet.
