# Paritätsmatrix Go387 – VLAN-konsistente Capture-MAC-Zuordnung

| Netify-/Traffic-Chart-Funktion | Go387-Port | Grenze |
|---|---|---|
| Capture-IP/MAC-Map | Zwei- oder dreispaltiges Format; dritter Wert ist VLAN-ID | Kein Interfaceindex/-name im Key |
| VLAN-Identität | `vlanKnown` und VLAN-ID werden aus dem vorhandenen Capture-Paket übernommen | Fehlende PACKET_AUXDATA bleibt unbekannt und wird nicht als VLAN 0 geraten |
| Mehrere VLANs | Gleiche IP kann in unterschiedlichen VLANs unterschiedliche MACs halten | Pro IP/VLAN existiert ein einzelner zuletzt beobachteter MAC-Eintrag |
| Legacy-Kompatibilität | Zweispaltige IP/MAC-Zeilen werden unscoped geladen und bleiben Fallback | Alte Einträge können naturgemäß nicht VLAN-spezifisch zugeordnet werden |
| Flow-Auflösung | Flow-JSON und Soft-Dissector verwenden zuerst IP+VLAN | MACs werden weiterhin nur aus expliziten Flow-Daten, bestehendem Hostinventar oder beobachteter Quell-MAC aufgelöst |
| L2-Quellinformation | AF_PACKET `sockaddr_ll` Quell-MAC wird dem äußeren Capture-IP-Paket zugeordnet | Kein vollständiger Ethernet-Header, keine allgemeine Ziel-MAC-Ermittlung; keine MAC-Ableitung für innere GTP-Endpunkte |
| Interface-/Rollenparität | Unverändert offen | Keine vollständige `ndInterface`-/LAN-/WAN-Rollenklassifizierung |
| Abnahme | `gofmt` und statische Versions-/Archivprüfung | Kein Build, keine Regressionstests und kein Routertest |

Der Stand behauptet keine vollständige Netify-Agent- oder nDPI-Parität.
Details: `CHANGES-Go387.md` und `PORTIERUNGS-AUDIT-Go387.md`.
