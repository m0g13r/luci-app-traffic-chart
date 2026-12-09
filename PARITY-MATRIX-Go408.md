# Go408 – Paritäts- und Abnahmematrix

| Bereich | Go408 | Verbleibende Grenze |
|---|---|---|
| Netify-Protokoll-IDs | WorldOfWarcraft 76, Blizzard 433; Xbox 47; alte falsche ID 221-Zuordnung entfernt | Nur die beiden Blizzard/WoW-Namen sind in dieser Portierung nativ klassifiziert; Xbox besitzt hier keinen eigenen DPI-Detektor |
| Numeric policy selectors | Namen und aktuelle IDs 76/433 führen zum gemeinsamen nDPI-Detektor 213; 47/221 schalten ihn nicht ein | Nicht implementierte Netify-Protokolle bleiben für numerische Policy-Regeln unbekannt und werden nicht als native DPI-Detektoren simuliert |
| Blizzard UDP capture | 1119/3724/8085 als IPv4-/IPv6-BPF-Kandidaten | BPF ist nur Kandidatenfilter; Signaturprüfung bleibt zwingend. Andere UDP-Ports werden nicht automatisch geöffnet |
| Capture-to-map regression | BPF→Packetparser→Native-DPI→Flow-Map für WoW-TCP und Rumble-UDP unter IPv4/IPv6 getestet | Kein AF_PACKET-Socket-/Kernel-Live-Capture im Test |
| Blizzard signatures | nDPI-4.14-inspirierte WoW-/Hearthstone-/Overwatch2-TCP- und Rumble-UDP-Prädikate | Keine Entschlüsselung, kein vollständiger Spiel-Decoder und keine IP-basierte Blizzard-Vermutung |

Details: `CHANGES-Go408.md`, `CHANGES-Go407.md` und `PARITY-MATRIX.md`.

## Abnahmegrenzen

Die Go408-spezifischen Linux-BPF-/DPI-Integrationstests und die Go-Build-Prüfung
sind lokal ausführbar. Vollständige Go-Suite, `go vet`, echter OpenWrt-SDK-/
IPK-Build, privilegierter Live-Capture und Router-/NSS-/Kernel-Hardwaretest
müssen separat abgenommen werden, sofern diese Prüfungen nicht im
Abnahmeprotokoll ausdrücklich als bestanden ausgewiesen sind.
