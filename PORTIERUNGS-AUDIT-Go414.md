# Portierungs- und DPI-Audit Go414

## Ergebnis

Go414 behebt einen Capture-to-labeling-Bruch im All-Port-Modus: validiertes SNI
auf Nicht-Standard-TCP-Ports wird nun beim erneuten Laden nicht weg-gefiltert;
QUIC/SNI-Flow-Zuordnung akzeptiert alternative UDP-Zielports, sofern der
All-Port-Modus aktiv ist. Die Netify-Signaturpfadauflösung berücksichtigt die
dokumentierte Community-Datei des Netify Agent v5.

## Ausgeführte Prüfungen

| Prüfung | Ergebnis |
|---|---|
| `go test ./... -run '^$'` | Bestanden – Testcode aller Pakete kompiliert |
| Fokussierte Capture-/DPI-/SNI-/QUIC-/Signatur-Regressionen | Bestanden |
| `CGO_ENABLED=0 go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| Statischer ARMv7 EABI5 Build | Bestanden – `bin/trafficchartd-go414-armv7` |
| Vollständige `go test ./...` Suite | Nicht als bestanden ausgewiesen |
| OpenWrt SDK/IPK und Router-Live-Capture | Nicht ausgeführt / offen |

ARMv7 Binary SHA-256: `6f9cd186414efa4ae8a02b191b58cfa1d0f2930a3e9fbe6463ba043c3fe68055`

## Quellen-/Paritätsgrenzen

Die DPI-Implementierung bleibt CGO-frei und nutzt ausgewählte ältere nDPI-
Erkennungslogik, nicht den vollständigen nDPI 6.0 Code. Netify Agent v5
dokumentiert eine Community-Signaturdatei unter `/etc/netifyd/netify-apps.dat`;
der Parser in diesem Projekt stammt aus dem Netify Agent 4.5.13 Loader-Kern.
Da im vom Nutzer gelieferten Projekt kein tatsächliches `.dat` installiert war,
ist die native v5-Datei hier nicht durch einen realen Datensatz bestätigt.

## Hardware-Abnahme

Offen bleiben OpenWrt SDK/IPK, AF_PACKET mit Root-Rechten, Live-SNI/QUIC auf
Routerinterfaces, CPU-/Speicherlast, Paketverluste, NSS/QoS-Interaktion und
Langzeitbetrieb auf der Zielhardware.


## Externe Referenzpunkte

- nDPI 6.0 (August 2026): https://github.com/ntop/nDPI/releases
- nDPI 6.0 changelog: https://github.com/ntop/nDPI/blob/dev/CHANGELOG.md
- Netify Agent v5 Community signature location/licensing: https://www.netify.ai/documentation/agent/v5/configuration/signature-updates
- Netify Agent v5 application/protocol architecture: https://www.netify.ai/documentation/agent/v5/interaction/cli
