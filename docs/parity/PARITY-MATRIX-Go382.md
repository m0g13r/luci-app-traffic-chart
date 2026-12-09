# Paritätsmatrix Go382 – Netify-Agent-Flowmerkmale

| Netify-Agent-4.5.13-Funktion | Go382-Port | Grenze |
|---|---|---|
| `ndAddrType::Classify()` für IP-Adressen | Router-/LAN-Präfixe, Reserved-, Multicast-, Broadcast-, None- und Error-Klassifizierung | Keine vollständige MAC- und interfacegebundene Klassifizierung |
| `ndFlow::GetLowerMap()` / `other_type` | Local, Remote, Multicast, Broadcast, Error und Unknown; IPv4- und IPv6-Reserved-Paare getrennt | GTP-Innentupel und einige `lower_map`-Details sind nicht Teil des Conntrack-IP-Pfads |
| `ndConntrackThread::UpdateFlow()` / `ip_nat` | Originaltupel gegen umgekehrtes Reply-Tupel einschließlich Ports | Benötigt vollständiges Reply-Tupel; Netify-Interface-Rollenbedingung nicht separat vorhanden |
| `ndFlowParser::expr_origin` | `origin`, `origin_local`, `origin_other`, `origin_unknown` | Aus Conntrack-Originalrichtung abgeleitet |
| Soft-Dissector `ip_nat` | Präsenz, `== true/false`, `!= true/false` | Nur so genau wie Conntrack-/Endpoint-Metadaten |
| Soft-Dissector `other_type` | `other_unknown`, `other_unsupported`, `other_local`, `other_multicast`, `other_broadcast`, `other_remote`, `other_error` | `unsupported` entsteht nicht durch die aktuelle IP-Klassifizierung |
| Soft-Dissector `origin` | `origin_local`, `origin_other`, `origin_unknown` mit `==`/`!=` | Unbekannte Orientierung bleibt unbekannt |
| Flow-Event | JSON-Felder `ip_nat` und `other_type` | Keine zusätzlichen Interface-/GTP-Metadaten |
| Noch offene Agent-Flowfelder | `vlan_id`, `tunnel_type`/GTP-Innentupel, `detection_guessed`, `detection_updated` | Nicht durch synthetische Standardwerte ersetzt |

Referenzen: Netify Agent 4.5.13 `src/nd-addr.cpp`, `src/nd-flow.cpp`,
`src/nd-conntrack.cpp`, `src/nd-flow-parser.ypp` und
`src/nd-flow-criteria.l`.
