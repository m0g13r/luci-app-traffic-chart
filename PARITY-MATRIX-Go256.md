# PARITY-MATRIX-Go256

| Shell-Verhalten | Go256-Portierung | Nachweis |
|---|---|---|
| `dns_redirect_exclude` wird mit Shell-Word-Splitting aufgeteilt und anschließend ausschließlich gegen `[A-Za-z0-9._-]` geprüft | Dieselbe Shell-IFS-Aufteilung und Zeichenklassenprüfung; keine zusätzliche 15-Byte-Grenze | `TestNSSQoSDNSRedirectExcludeSplittingMatchesShippedShellLoop`; `TestNSSQoSDNSRedirectExcludeDoesNotAddAnInterfaceLengthLimit` |
| Zeichenkonforme Tokens werden ungeachtet ihrer Länge in `DNS_SET` ergänzt | Überlange, zeichenkonforme Tokens bleiben in der generierten nftables-`iifname`-Menge erhalten | `TestNSSQoSDNSRedirectExcludeDoesNotAddAnInterfaceLengthLimit` |

Die Änderung schließt die zusätzliche, nicht im Shell-Original vorhandene
Längenfilterung. Sie belegt keine vollständige Gesamtsystemparität; SDK-,
Hardware-, Lizenz- und weitere Differential-Gates bleiben offen. Siehe
`CHANGES-Go256.md`.
