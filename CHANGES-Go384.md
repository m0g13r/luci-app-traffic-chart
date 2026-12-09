# Go384 – VLAN-ID-Erfassung und Flow-Identität

Go384 portiert `vlan_id` aus dem Capture-/Flow-Pfad des Netify-Agenten 4.5.13.
Die Referenz extrahiert die 802.1Q-ID aus dem Layer-2-VLAN-Tag und schreibt sie
in `ndFlow::vlan_id`; `ndFlow::Hash()` nimmt das Feld ausdrücklich in den
Flow-Digest auf.

Die Go-Capture-Sockets verwenden `AF_PACKET/SOCK_DGRAM`. Deshalb werden
VLAN-Informationen unter Linux über `PACKET_AUXDATA`/`tpacket_auxdata`
übernommen, statt einen Ethernet-Header vorzutäuschen. Eine VLAN-ID gilt nur
als bekannt, wenn das zugehörige Ancillary-Control-Message tatsächlich
vorliegt. `TP_STATUS_VLAN_VALID` liefert die VLAN-TCI; ohne dieses Bit bedeutet
die vorhandene Auxdata-Nachricht ein beobachtetes ungetaggtes Paket (VLAN 0).
Fehlt die Nachricht oder ist `PACKET_AUXDATA` nicht verfügbar, bleibt die
Zuordnung unbekannt und es wird keine VLAN-ID geraten.

Die VLAN-Metadaten bleiben bei direkter Paketdekodierung, atomaren IPv6-
Fragmenten und vollständiger IPv4-/IPv6-Fragment-Reassembly erhalten. Bei
GTPv1-U-G-PDUs werden sie vom äußeren Tunnelpaket auf das innere Paket
übernommen. Der Capture-Prozess veröffentlicht die Beobachtungen in einer
eigenständigen, begrenzten und kurzlebigen `vlan.map`-Sidecar-Datei samt
`vlan.map.ver`. Der Aggregator ordnet die VLAN-ID dem Conntrack-Flow anhand
seines gerichteten Original-/Reply-Tupels für TCP, UDP, UDPLite und SCTP zu.
Protokolle ohne solche Port-Tupel werden nicht über eine unsichere
IP-Paar-Zuordnung versehen. Erkennt die Map denselben Tupel
innerhalb des Gültigkeitsfensters auf mehreren VLANs, unterdrückt sie diese
mehrdeutige Zuordnung vorsichtshalber.

`Flow.Key()` nimmt eine bekannte VLAN-ID in die Flow-Identität auf; Flow-JSON-
Events erhalten `vlan_id` (einschließlich des Werts 0). Der Aggregator arbeitet
auf einer privaten Flow-Kopie und entfernt alte Capture-Zuordnungen vor jeder
neuen Map-Auflösung, damit wiederverwendete Eingabe-Slices keine veralteten
VLAN-Werte behalten.

## Grenzen und Abnahme

- Die Erfassung nutzt die vom Linux-Kernel bereitgestellte `PACKET_AUXDATA`-
  Sicht. Sie bildet nicht beliebig tief verschachtelte QinQ-/802.1ad-Tags oder
  jede plattformspezifische Layer-2-Darstellung ab.
- Auf Nicht-Linux-Plattformen bleibt `vlan_id` mangels entsprechender
  AF_PACKET-Auxdata-Erfassung unbekannt.
- Die Tupel-Sidecar-Zuordnung ist absichtlich konservativ; bei mehrfachen
  VLAN-Treffern desselben Tupels wird keine ID exportiert. ICMP und andere
  Protokolle ohne Conntrack-Port-Tupel erhalten über diesen Pfad keine
  `vlan_id`, damit verschiedene ICMP-IDs/Protokollschlüssel nicht kollidieren.
- `detection_guessed`, `detection_updated` und die weiteren noch offenen
  Netify-Agent-/nDPI-Bereiche sind nicht Bestandteil dieses Schritts.
- GTPv2 bleibt ein neues Feature; Netify Agent 4.5.13 markiert dessen
  Implementierung in `nd-capture.cpp` selbst als TODO.
- Keine Routerinstallation, keine Routertests, kein Go-Regressionstest und
  keine Fehlerkorrektur-/Abnahmerunde wurden ausgeführt.

Referenz: Netify Agent 4.5.13 `src/nd-capture.cpp` (VLAN-Tag-Auswertung und
GTP-TODO) sowie `src/nd-flow.cpp` (`vlan_id` im Flow-Hash).
