# Go385 – Detection-Statusfelder und begrenzte Give-up-Portvermutung

Go385 ergänzt den Netify-Flow-Event-Pfad um `detection_guessed` und
`detection_updated` und portiert einen klar abgegrenzten Teil des nDPI-/Netify-
Give-up-Verhaltens.

## `detection_guessed`

Wenn die konfigurierte Payload-Paketgrenze erreicht ist und kein DPI-Dissektor
bereits ein Protokoll erkannt hat, prüft Go385 die vorhandene explizite
Dienstporttabelle (`portNames`). Eine Vermutung wird nur übernommen, wenn
exakt eine der beiden Flow-Endpunkt-Ports auf ein bekanntes Netify-Protokoll
abbildet und die entsprechende nDPI-Detektorregel in der aktiven
Protokollrichtlinie erlaubt ist. Ports mit mehrdeutigen oder nicht im
Netify-Protokollregister vorhandenen Labels werden nicht geraten. Das
Ergebnis wird als `detection_guessed: true` gekennzeichnet und in `dpi.map`
mit einem rückwärtskompatiblen, versionierten Flagsuffix gespeichert. Die
Map-Leser akzeptieren unverändert alle bisherigen Zeilenformate.

Das ist ausdrücklich nur die im Projekt vorhandene Dienstport-Teilmenge, kein
vollständiger Ersatz für `ndpi_detection_giveup()` oder dessen interne
nDPI-Heuristiken. Go385 behauptet daher keine vollständige nDPI-Give-up-Parität.

## `detection_updated`

Für jeden Flow mit einer bekannten Klassifikation speichert der Aggregator
einen stabilen Fingerprint aus Anwendung/Protokoll/Master-Protokoll,
Host-/DNS-/SNI-Informationen, Risiken sowie TLS-, SSH- und GTP-Metadaten.
Ändert sich dieser Fingerprint in einem späteren Flow-Event, wird genau dieses
Event mit `detection_updated: true` markiert. Unveränderte Folgeevents setzen
das Flag zurück auf `false`; beim Flow-Purge wird der Fingerprint entfernt.

Flow-Zähler, VLAN-/Routingmerkmale und Zeitstempel gehen nicht in den
Fingerprint ein. Die Statusänderung eines Flow-Merkmals wird daher nicht
fälschlich als DPI-Update gemeldet.

## Grenzen und Abnahme

- Kein voller nDPI-4.14-/4.6-Give-up-Port: unbekannte bzw. mehrdeutige
  Dienstports bleiben unklassifiziert.
- Das Update-Signal vergleicht die im Go-Flow-Event sichtbaren Klassifikations-
  und Protokollmetadaten. Es bildet nicht alle internen Netify-Plugin-
  Callbacks und nDPI-Extra-Packet-Callbacks ab.
- Die vollständige Protokoll-/Risiko-/Master-Protokoll-Parität, zusätzliche
  Capture-Layer-2-Encapsulationspfade, Plugin-/Capture-Lifecycle,
  Interface-Rollen-/MAC-Zuordnung und GTPv2 bleiben offen.
- Keine Routerinstallation oder Routertests. Keine Code-Regressionstests,
  keine Fehlerkorrekturrunde und kein Go-Build wurden ausgeführt.
  `gofmt` wurde auf den geänderten Go-Dateien angewandt; die ZIP-Prüfung
  kontrolliert ausschließlich die Archivlesbarkeit.

Referenz: Netify Agent 4.5.13 `src/nd-detection.cpp` – Give-up/FlowUpdate und
`detection_guessed`/`detection_updated`; `src/nd-flow.cpp` – Flow-JSON-Felder.
