# Portierungs-Audit Go384

## In diesem Quellstand umgesetzt

- Linux `PACKET_AUXDATA` erfasst VLAN-TCI und erkennt explizit ungetaggte Pakete.
- VLAN-Information überlebt IPv4-/IPv6-Reassembly und GTPv1-U-Entkapselung.
- Ein begrenztes `vlan.map`/`.ver` verbindet beobachtete Paket-Tupel mit Conntrack-Flows.
- Mehrdeutige Tupel werden nicht mit einer geratenen VLAN-ID exportiert.
- `Flow.Key()` und Flow-JSON enthalten bekannte `vlan_id`-Werte.
- Paketversion, Change-Notizen und Paritätsmatrix sind auf Go384 synchronisiert.

## Weiterhin offen

- `detection_guessed` und `detection_updated` einschließlich des nDPI-Give-up-/Extra-Packet-Lifecycles.
- Vollständige nDPI-4.14-/4.6-Protokoll-, Risiko-, Master-Protokoll- und Registry-Parität.
- Weitere Netify-Capture-Layer-2-Encapsulationspfade (z. B. volle PPPoE/MPLS-/QinQ-Behandlung), Plugin-/Event-Lifecycle und vollständige Interface-Rollen-/MAC-Zuordnung.
- Vollständige Conntrack-/NAT-/Flow-Rekey-/Expiration-Semantik über die bereits portierten Teilbereiche hinaus.
- GTPv2 ist in Netify Agent 4.5.13 `src/nd-capture.cpp` selbst als TODO markiert und daher keine 1:1-Portierung eines fertigen Referenzpfads.
- VLAN-Erfassung auf Nicht-Linux sowie plattformübergreifende Layer-2-Metadaten.

## Nicht ausgeführt

Keine Routerinstallation oder Routertests. Keine Code-Regressionstests, keine Fehlerkorrekturrunde und kein Go-Build. Die Quellformatierung erfolgt mit `gofmt`; die ZIP-Prüfung prüft ausschließlich die Archivlesbarkeit.
