# Paritätsmatrix Go384 – VLAN-ID und Flow-Identität

| Netify-Agent-4.5.13-Funktion | Go384-Port | Grenze |
|---|---|---|
| `vlan_id` aus Capture | Linux `PACKET_AUXDATA`, VLAN-TCI und VLAN-0-Erkennung | Kernel-/Treiberabhängigkeit; kein vollständiger QinQ-Stack |
| Fragmentpfad | VLAN-Metadaten bleiben bei IPv4-/IPv6-Reassembly und atomaren IPv6-Fragmenten erhalten | VLAN-ID bleibt nur so genau wie die Capture-Auxdata-Angabe |
| GTPv1-U | VLAN-ID des äußeren Pakets wird auf das entkapselte innere Paket übertragen | Kein GTPv2; keine tief verschachtelte VLAN-/Tunnelrekursion |
| Conntrack-Zuordnung | Begrenztes `vlan.map` + `.ver`; TCP-/UDP-/UDPLite-/SCTP-Original-/Reply-Tupel werden berücksichtigt | Bei mehreren VLAN-IDs für denselben Tupel keine Zuordnung |
| Flow-Identität | Bekannte VLAN-ID ergänzt `Flow.Key()` | Unbekannte VLAN-Metadaten werden nicht als VLAN 0 fehlinterpretiert |
| Flow-JSON | `vlan_id`, auch wenn der beobachtete Wert 0 ist | Feld fehlt auch für Protokolle ohne Port-Tupel (z. B. ICMP), da ihre Conntrack-Identität Zusatzschlüssel enthält |
| Nicht-Linux | Struktur bleibt portabel; VLAN-ID wird nicht behauptet | Keine plattformunabhängige VLAN-Erfassung |
| Abnahme | Quellformatierung und Archivstruktur vorbereitet | Regressionstests, Builds und Routertests absichtlich zurückgestellt |

Referenz: Netify Agent 4.5.13 `src/nd-capture.cpp` und `src/nd-flow.cpp`.
