# Installation / Upgrade auf Go434

Go434 folgt auf Go433; die OpenWrt-Paketversion ist `434`.

Go434 reduziert wiederholte Native-DPI-Lookups und temporäre Tuple-/Key-Slices.
Die App-/Protokollerkennung, NAT-Tuple-Ansichten, GTP-Metadaten und die
persistierten `dpi.map`-/GTP-Map-Formate bleiben erhalten. Die GTP-Tuple-
Auflösung akzeptiert weiterhin einen Zielport von 0; SNI/TLS/DPI behalten ihre
bisherige strengere Portprüfung.

Eine Daten- oder UCI-Migration ist nicht notwendig. Ein reguläres Upgrade
verwendet das bestehende OpenWrt-Paket. Vor einem produktiven Rollout bitte
beachten, dass die Abnahme für den vollständigen Testpaket-Compile, die
OpenWrt-Prüfungen, einen echten SDK/IPK-Build und den Router-Live-Test noch
offen ist; siehe `ABNAHME-Go434.md`.
