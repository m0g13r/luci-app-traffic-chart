# Portierungs-Audit Go399

## In diesem Stand ergänzt

- SACK (Typ 3) wird aus dem SCTP-Chunkstream extrahiert und auf feste Felder,
  Gap-Ack- und Duplicate-TSN-Anzahl, deklarierte Längen und gültige Gap-Offsets
  geprüft.
- Kumulative TSN-Acknowledgements werden dem gegenüberliegenden
  Datenrichtungseintrag derselben Association zugeordnet und nur monoton
  aktualisiert. Der Vergleich ist 32-Bit-serialnummernkorrekt.
- Pending Outgoing-SSN-Reset-Requests merken, wenn ihr `Sender's Last Assigned
  TSN` durch den beobachteten SACK-Wasserstand bestätigt wurde. Die tatsächliche
  Reassembly-Bereinigung erfolgt weiterhin erst nach dem finalen erfolgreichen
  RE-CONFIG-Response.
- Ergänzte Regressionstestfälle sind enthalten, aber nicht ausgeführt.
- `VERSION`, OpenWrt-`PKG_VERSION`, Paket-Verifikationsscript und aktuelle
  Dokumentationsverweise auf Go399 synchronisiert.

## Weiterhin offen

- Vollständige SACK-/TCB-Semantik mit Receiver Window, Gap-Ack-Reneging,
  Retransmission, Fast Retransmit, RTO, Flight Size und Congestion Control.
- Vollständige Deferred-Reset-DATA-Queue, In-Progress- und Timer-Automaten.
- Vollständige Association-/Multihoming-/ASCONF-/Path- und Socket-Event-
  Verwaltung sowie nDPI-/Netify-Agent-1:1-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Geprüft werden ausschließlich Formatierung,
Versions-/Dokumentationsabgleich sowie Archivintegrität.
