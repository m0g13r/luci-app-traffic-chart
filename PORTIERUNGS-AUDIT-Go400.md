# Portierungs-Audit Go400

## In diesem Stand ergänzt

- Type-13-Outgoing-Reset-Anforderungen verwenden den zuvor portierten
  kumulativen SACK-ACK-Wasserstand als Deferred-Reset-Barriere.
- Eine finale positive Response wird bei noch nicht bestätigter
  `Sender's Last Assigned TSN` zurückgehalten; der Reset wird erst nach
  Erreichen der Barriere angewandt.
- `In progress` bleibt eine nicht-finale Antwort und löscht keine Reassembly.
- DATA/I-DATA jenseits der offenen Barriere werden für betroffene Streams aus
  der DPI-Klassifikation herausgehalten. Unbetroffene Streams bleiben aktiv.
- Gezielte Regressionstestfälle sind enthalten, aber nicht ausgeführt.
- `VERSION`, OpenWrt-`PKG_VERSION`, Paket-Verifikationsscript und aktuelle
  Dokumentationsverweise sind auf Go400 synchronisiert.

## Weiterhin offen

- Keine echte Deferred-DATA-Queue mit Wiederfreigabe nach dem Reset; der passive
  DPI-Pfad verwirft die Klassifikation dieser während der Barriere beobachteten
  Chunks vorsichtig, statt ein SCTP-Endpunktverhalten vorzutäuschen.
- Keine Erzeugung von RE-CONFIG-Antworten, Timersteuerung oder Retransmission.
- Keine vollständige SCTP-TCB-/SACK-/Congestion-/Multihoming-/ASCONF-/Path-
  Verwaltung und keine vollständige nDPI-/Netify-Agent-1:1-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Geprüft werden ausschließlich Formatierung,
Versions-/Dokumentationsabgleich sowie Archivintegrität.
