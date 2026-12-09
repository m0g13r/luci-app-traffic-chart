# Paritätsmatrix Go413 – Conntrack-CPU-Poller

| Bereich | Go413 | Parität / Grenze |
|---|---|---|
| Conntrack-Fingerprint | Streaming `maphash`, `CTA_TIMEOUT` ignoriert | Exakter Attributvergleich nach Digest-Treffer |
| Digest-Kollision | Ein Kandidat pro Digest | Kollision erzwingt korrekten Decode/Miss, keine falsche Flow-Wiederverwendung |
| Cache-Generationen | Zwei wiederverwendete Maps plus kompakte Index-Slice | Commit erst nach vollständigem Dump; Maximalgröße bleibt begrenzt |
| Canonical Bytes | Unveränderte Bytes werden zwischen Generationen geteilt | Quelle bleibt bis zum Commit unverändert |
| Flow-Puffer | `ReadInto` nutzt caller-owned `[]Flow` | Tail wird bei Snapshot-Schrumpfung gelöscht |
| Aggregation | Neuer expliziter Owned-Slice-Pfad | Snapshot-Paritätstest gegen bisherigen Copy-Pfad |
| Geänderte Conntrack-Attribute | Counter, State, Zone, ID invalidieren | Regressionstests vorhanden |
| Fehlerhafter/abgebrochener Dump | Neue Generation wird nicht committet | Vorherige Cache-Generation bleibt nutzbar |
| Performance | 1.000 stabile Einträge: 2,30 ms / 550.775 B / 1.004 Allocs → 0,61 ms / 508 B / 7 Allocs | Xeon-Mikrobenchmark, keine R7800-CPU-Messung |
| Hardware | Offen | OpenWrt SDK/IPK, ctnetlink, AF_PACKET, NSS/QoS, Paketverlust und Temperatur auf R7800 testen |
