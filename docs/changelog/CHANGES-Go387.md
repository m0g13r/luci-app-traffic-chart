# Go387 – VLAN-konsistente Capture-MAC-Zuordnung

Go387 erweitert die Capture-abgeleitete IP-zu-MAC-Zuordnung um die VLAN-ID.
Damit können gleiche IPv4-/IPv6-Endpunkte, die in getrennten VLANs vorkommen,
mit unterschiedlichen beobachteten Layer-2-Adressen geführt werden.

## Änderung

- `capture_mac.map` akzeptiert neben dem bisherigen Format
  `IP<TAB>MAC` nun `IP<TAB>MAC<TAB>VLAN-ID`.
- Der Capture-Tracker übernimmt `vlanID` und `vlanKnown` aus dem bereits
  vorhandenen AF_PACKET-/PACKET_AUXDATA-Pfad und hält pro IP/VLAN einen
  separaten zeitlich begrenzten Eintrag.
- Die Ethernet-Quell-MAC wird dem äußeren beobachteten IP-Paket zugeordnet,
  nicht einer nach GTP-U-Entkapselung sichtbaren inneren Teilnehmer-IP.
- Der Aggregator lädt beide Zeilenformate. VLAN-IDs außerhalb 0–4095 und
  ungültige Zeilen werden verworfen.
- Netify-Flow-JSON und Soft-Dissector-MAC-Lookups suchen zuerst die exakte
  IP-/VLAN-Kombination. Falls keine VLAN-spezifische Zuordnung vorliegt,
  bleibt der unscoped Legacy-Eintrag als Kompatibilitätsfallback verfügbar.
- Neue Quelltests decken gleichlautende IP-Adressen in mehreren VLANs,
  Legacy-Zeilen, VLAN 0 und die Roundtrip-Persistenz des Capture-Trackers ab.

## Unveränderte Grenzen

Die AF_PACKET-Sockets arbeiten weiterhin mit `SOCK_DGRAM`; sie liefern keine
vollständigen Ethernet-Header. Der vorhandene `sockaddr_ll`-Pfad liefert nur
die Quell-MAC. Ziel-MAC-Ermittlung, vollständige Ethernet-/Layer-2-Erfassung,
interfacegebundene MAC-Klassifizierung und LAN-/WAN-Rollen bleiben offen.
Es wird kein neues Flow-JSON-Feld eingeführt.

## Abnahme

Die bearbeiteten Go-Dateien wurden formatiert. Es wurden kein Go-Build, keine
Regressionstests, keine Fehlerkorrekturrunde und keine Routerinstallation oder
Routertests ausgeführt.
