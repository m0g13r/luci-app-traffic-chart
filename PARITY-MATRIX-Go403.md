# Go403 – verhaltensneutrale Capture-Optimierung

| Bereich | Go403 | Erhaltene Semantik / Grenze |
|---|---|---|
| AF_PACKET-Receive | Wiederverwendbare 64-KiB-Puffer; die zusätzliche vollständige Paketkopie entfällt | Paketinhalt, Reihenfolge und Admission unverändert; Flow-Reassembly kopiert weiterhin retained state |
| Pufferbesitz | Consumer gibt den Puffer nach synchroner DPI-/Metadatenverarbeitung zurück | Pool hält maximal 64 freie Puffer dauerhaft; queue/in-flight Speicher ist separat |
| Capture-MAC | `[6]byte` im Paketpfad; Textformatierung nur bei Map-Änderung | `capture_mac.map` und JSON bleiben unverändert |
| Socket-Control-Messages | Timestamp und VLAN-Auxdata in einem Parserdurchlauf | Gleiche Kernel-Zeitstempel-/Fallback-Semantik |
| BPF-Portsuche | Erste acht Kandidaten in Deklarationsreihenfolge; balancierter Baum für den Rest bis 80 | Exakt dieselbe Kandidatenmenge; große dynamische Listen bleiben linear |
| DPI/Protokolle | Keine Regeln oder Protokollpfade verändert | Go401-Verhalten bleibt maßgeblich |
| Zeitparameter | Unverändert | Keine Intervall-, TTL-, Timeout- oder Budgetänderung |
| CPU-Wirkung | Implementierungsoptimierungen vorhanden | Router-Vergleichsmessung steht noch aus |

## Nicht Bestandteil von Go403

Der Go402-Zwischenversuch mit TLS-/QUIC-Payload-Filtern und Refresh-Drosselung
wurde verworfen. Keine dieser Änderungen ist in Go403 enthalten.

## Noch offen

- `PACKET_MMAP`/`TPACKET_V3` und Batch-Receive.
- Vollständige Profilierung und wiederholbare Vorher-/Nachher-Messung am R7800.
- Vollständige nDPI-/Netify-Agent-Parität und die übrigen offenen Punkte aus
  `PARITY-MATRIX.md`.
