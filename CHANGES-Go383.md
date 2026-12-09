# Go383 – GTPv1-U-Entkapselung und Tunnel-Flow-Metadaten

Go383 portiert den GTPv1-U-Datenpfad aus `src/nd-capture.cpp` des
Netify-Agenten 4.5.13 in den eigenständigen Go-Capture-Prozess. Die
Entkapselung sitzt vor den DPI-/DNS-/TLS-Metadatenengines, sodass nachfolgende
Erkennung auf dem inneren IP-Paket arbeitet und die äußere Tunnelidentität
weiterhin mit dem inneren Flow verknüpft bleibt.

## Portierte Funktionen

- **GTP-U-Erkennung:** UDP-Port 2152, GTP-Version 1 und G-PDU-Nachrichten
  (`0xff`) werden erkannt. GTPv1-Kontrollnachrichten behalten den äußeren
  UDP-Flow und erhalten dessen Tunnel-Metadaten.
- **G-PDU-Entkapselung:** Das innere IPv4-/IPv6-Datagramm wird als Paket an
  die nachgelagerten Engines übergeben. Die optionalen E/S/PN-Felder und eine
  Kette von Extension-Headern werden beim Ermitteln des inneren Paketstarts
  berücksichtigt.
- **Flow-Zuordnung:** Die äußeren IP-Endpunkte, äußere IP-Version, GTP-Version
  und TEID-Werte werden dem kanonischen inneren Flow zugeordnet. Die TEIDs der
  Gegenrichtung werden anhand der IP-Richtung ergänzt. Die ursprüngliche
  Netify-Agent-Regel für Flow-Origin (SYN/SYN-ACK, anschließend numerische
  Service-Port-Reihenfolge) wird für die TEID-Seitenzuordnung nachgebildet.
- **GTP-Sidecar:** `gtp.map` und `gtp.map.ver` halten Tunnelmetadaten getrennt
  von Anwendungslabels. Vorwärts- und Rückrichtung werden veröffentlicht;
  die Aggregation ordnet den Eintrag dem Conntrack-Flow zu und gibt `gtp` als
  eigenes Flow-Event-Feld aus.
- **Soft-Dissector:** `tunnel_type == tunnel_gtp` und
  `tunnel_type == tunnel_none` stehen im Ausdruckskontext zur Verfügung.
- **Unabhängigkeit von Apps:** Der GTP-Capture-/Metadatenpfad bleibt aktiv,
  wenn die Anwendungslabel-Erkennung abgeschaltet ist. So gehen
  Tunnelinformationen nicht allein wegen `Apps=false` verloren.
- **Innere Protokolle ohne Ports:** ICMP, IGMP, IP-in-IP, EGP, GRE, ESP, AH,
  ICMPv6, OSPF, PIM, VRRP, PGM, SCTP und UDP-Lite können ebenfalls eine
  GTP-Tunnelzuordnung erhalten; die Tunnelverknüpfung hängt nicht von einem
  TCP-/UDP-Portpaar ab.

## Grenzen

- **GTPv2 ist nicht portiert.** Die Netify-Agent-4.5.13-Referenz markiert
  diesen Zweig selbst als TODO.
- Es wird nur GTP-U auf UDP/2152 verarbeitet. Andere GTP-Transportprofile
  und abweichende Ports sind nicht Bestandteil dieses Ports.
- `gtp.map` bildet die äußeren IP-Adressen und TEIDs ab. Wie im Referenz-Flow-
  Encoder bleiben die exportierten äußeren GTP-Ports null; die äußeren UDP-
  Ports werden nicht als `gtp.local_port`/`gtp.other_port` ausgegeben.
- GTP-Control-Plane-Protokolle wie GTP-C, die nicht als G-PDU erkannt werden,
  werden nicht in innere IP-Flows entkapselt.
- Der aktuelle Sidecar verwendet die vorhandene Flow-TTL-/Capture-Generation-
  Verwaltung. Vollständige Paketverlust-, Tunnel-Rekey- und Roaming-Semantik
  des Agenten ist damit nicht beansprucht.

Es wurden in diesem Schritt keine Routertests und keine Routerinstallation
durchgeführt. Die gesamte nDPI-/Netify-Agent-Portierung ist weiterhin offen.
