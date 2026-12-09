# Portierungs-Audit Go385

## In diesem Quellstand zusätzlich umgesetzt

- `detection_guessed` wird als Netify-Flow-JSON-Feld ausgegeben.
- Nach Erreichen des nativen DPI-Payloadlimits kann eine eindeutige
  Dienstportzuordnung aus der vorhandenen `portNames`-Tabelle als geratenes
  Protokoll übernommen werden; nur registrierte Netify-Protokolle mit
  aktivierter Detector-Policy sind zugelassen.
- Die Guess-Kennzeichnung wird in `dpi.map` gespeichert und beim Laden wieder
  hergestellt. Bisherige `dpi.map`-Zeilenformate bleiben gültig.
- `detection_updated` wird über einen stabilen Fingerprint der sichtbaren
  Flow-Erkennung, Host-/DNS-/SNI-, Risiko-, TLS-, SSH- und GTP-Metadaten als
  einmaliges Änderungsereignis ausgegeben.
- Der Detection-Fingerprint wird beim Flow-Purge entfernt.

## Weiterhin offen

- Vollständige nDPI-4.14-/4.6-Detektor- und `ndpi_detection_giveup()`-Parität,
  einschließlich unbekannter Ports, nDPI-spezifischer Heuristiken sowie
  Master-/Subprotocol-Entscheidungen.
- Vollständige Netify-Extra-Packet- und Plugin-Callback-Lifecycle-Semantik;
  der Fingerprint kann nur Metadaten erkennen, die Go bereits im Flow-Event
  veröffentlicht.
- Vollständiger nDPI-Protokoll-, Risiko- und Master-Protokoll-Katalog.
- Weitere Capture-Layer-2-Encapsulationspfade, Interface-Rollen-/MAC-Logik,
  Conntrack-Rekey-/NAT-/Expiry-Semantik und GTPv2.
- GTPv2 ist in Netify Agent 4.5.13 `src/nd-capture.cpp` selbst als TODO
  markiert und daher ein neues Feature, keine Portierung eines fertigen Pfads.

## Nicht ausgeführt

Keine Routerinstallation oder Routertests. Keine Go-Regressionstests, kein
Go-Build und keine Fehlerkorrekturrunde. Die geänderten Go-Dateien wurden mit
`gofmt` formatiert; geprüft wurden anschließend Dateiinventar und ZIP-Lesbarkeit.
