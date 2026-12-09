# Paritaetsmatrix Go225 – `trafficchart-v6prefixes`

| Originalverhalten | Go225-Portierung | Nachweis / Grenze |
|---|---|---|
| ein Muster je passender Route, keine Deduplizierung | `ipv6LANPrefixPattern` haengt jedes Muster an | `TestIPv6LANPrefixSeedPatternMatchesShippedHelperUnderBusyBox` |
| `!/^default/` auf der Zeile, `$1 ~ /^[23]/` auf dem Text | gleiche Tests auf Zeilen- bzw. Feldtext | Seed-Test |
| toleranter Parser: lange Gruppen, Kurzformen, Nicht-Hex, `::`-Regeln | `awkRoutePrefixPattern` | Seed-Test (120 Seeds) |
| Maske `+ 0`, `<= 0` verworfen, `> 128` -> 128, Bruchzahlen | `awkNumeric` plus float-Arithmetik | Seed-Test |
| Teil-Nibble-Klassen, `dv = -1` bei Nicht-Hex | `awkNibbleClass` | Seed-Test |

Offen: `uci`/`ubus`/`jsonfilter`-Zweige im Seed-Test, echte OpenWrt-`ip`-Ausgaben.
