## Go392 – SCTP-Fragment-Umordnung und Retransmissions

| Bereich | Go392-Portierung | Grenze |
|---|---|---|
| TSN-Lücken | Bis zu 16 Fragmente / 4096 Byte werden gehalten und bei Lückenschluss zusammengesetzt | B-Fragment muss zuerst gesehen werden; kein SACK-/Association-Zustand |
| Retransmissionen | Doppelte Fragmente (TSN < erwartet, ≥ Begin) werden ignoriert | Kein Vergleich des Inhalts doppelter Fragmente |
| TSN-Arithmetik | Serial-Number-Vergleich inkl. Wrap | I-DATA (RFC 8260) offen |

Details: `CHANGES-Go392.md`.

