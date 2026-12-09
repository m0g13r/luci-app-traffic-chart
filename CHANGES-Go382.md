# Go382 – Netify-Agent-Flowmerkmale für Soft-Dissector-Regeln

Go382 portiert einen zusammenhängenden Teil der Netify-Agent-Flowsemantik aus
Netify Agent 4.5.13 in den Go-Datenpfad. Die Quellreferenzen sind
`src/nd-addr.cpp`, `src/nd-flow.cpp`, `src/nd-conntrack.cpp`,
`src/nd-flow-parser.ypp` und `src/nd-flow-criteria.l`.

## Portierte Funktionen

- **IP-Endpunktklassifizierung:** Die für IP-Flows relevanten Typen `none`,
  `local`, `localnet`, `reserved`, `multicast`, `broadcast`, `other` und
  `error` werden nach der Agent-Reihenfolge klassifiziert. Konfigurierte
  Routeradressen und LAN-Präfixe haben Vorrang vor den eingebauten Netzen.
  Die eingebauten Reserved-, Multicast- und Broadcast-Bereiche folgen
  `ndAddrType`.
- **`other_type`:** Die Entscheidungszweige von `ndFlow::GetLowerMap()` für
  lokale, entfernte, Multicast-, Broadcast-, Fehler- und unbekannte Endpunkte
  sind auf IP-Conntrack-Tupel übertragen. Insbesondere bleiben
  `reserved/reserved` bei IPv4 und IPv6 unterschiedlich.
- **`ip_nat`:** Die Original- und Reply-Tupel werden wie in
  `ndConntrackThread::UpdateFlow()` gegeneinander geprüft. Sowohl Adress- als
  auch Portänderungen in der umgekehrten Reply-Richtung markieren NAT.
- **`origin` im Soft-Dissector:** Die Ursprungsrichtung des Originaltupels wird
  als `origin_local`, `origin_other` oder `origin_unknown` für die
  Agent-Ausdrucksregeln verfügbar gemacht.
- **Ausdrucksgrammatik:** Präsenz-, `==`- und `!=`-Vergleiche für `ip_nat`,
  `other_type` und `origin` sind in der Go-Soft-Dissector-Auswertung verfügbar.
- **Flow-Event:** Die Agent-Felder `ip_nat` und `other_type` werden zusätzlich
  in den JSON-Flow-Events ausgegeben.

## Grenzen des aktuellen Ports

- Die Adressklassifizierung bezieht die Go-Konfiguration (`LANPrefixes`,
  `RouterIPs` und dynamische Routeradressen) ein. Die Agent-Unterstützung für
  beliebige interfacegebundene Adresslisten und MAC-spezifische
  `ndAddrType`-Einträge ist nicht vollständig in diesem IP-Conntrack-Pfad
  abgebildet.
- `ip_nat` kann nur bestimmt werden, wenn ein vollständiges Reply-Tupel
  vorhanden ist. Die Netify-Agent-Bedingung `iface.role != LAN` kann der
  aktuelle Flow-Datensatz nicht eigenständig rekonstruieren; die lokale/
  entfernte Endpoint-Klassifizierung ist hier die verfügbare Schranke.
- `origin` folgt der Initiatorrichtung des Conntrack-Originaltupels. Das ist
  die verfügbare Go-Flow-Quelle, nicht eine unabhängige Garantie über den
  allerersten tatsächlich erfassten Paketzeitpunkt.
- `vlan_id`, `tunnel_type`/GTP-Innentupel sowie `detection_guessed` und
  `detection_updated` sind weiterhin nicht als vollständige Flow-Merkmale
  portiert. Sie werden nicht künstlich aus nicht vorhandenen Feldern erzeugt.

Es wurden keine Routertests und keine Routerinstallation durchgeführt.
