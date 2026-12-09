# Go371 – Audit ausgewählter nDPI-4.14-Neuzugänge (IDs 125 und 441–445)

| nDPI-4.14-ID | Protokoll | nDPI-Erkennungsart | Go371-Status | Netify-Protokollmetadaten |
|---:|---|---|---|---|
| 125 | Mozilla | Domain-Content-Match (`mozilla.com`, `mozilla.net`, `mozilla.org`, `mozgcp.net`) | Nicht portiert | Kein passender Netify-Protokoll-Eintrag: Netify-ID 125 bezeichnet Skype for Business; Firefox-App 10080 `netify.firefox` ist separat |
| 441 | Vivox | Domain-/IP-Content-Match (`vivox.com`; drei IPv4-Präfixe) | Nicht portiert; nur Referenz-ID dokumentiert | Keine passende Netify-Protokoll-ID in Agent 4.5.13 oder aktuellem Protokollkatalog nachgewiesen |
| 442 | DigitalOcean | Domain- plus umfangreicher generierter IP-Content-Match (`digitalocean.com`) | Nicht portiert; nur Referenz-ID dokumentiert | Keine passende Netify-Protokoll-ID nachgewiesen; separate Netify-App-ID 10316, nicht mit Protokoll-ID verwechseln |
| 443 | RUTUBE | Domain-Content-Match (`rutube.ru`) | Nicht portiert; nur Referenz-ID dokumentiert | Keine passende Netify-Protokoll-ID in Agent 4.5.13 oder aktuellem Protokollkatalog nachgewiesen |
| 444 | LagoFast | Eigenständiger UDP-Dissector; Magic und exakte Längenprüfung | **Portiert**; generischer UDP-Dispatch, Policy, Flow-Eintrag | Protocol 434, Master 434, Category 7 `games`; App 12335 `netify.lagofast`, App category 12 `games` |
| 445 | GearUP Booster | Eigenständiger UDP-/9999-Dissector; first-payload-direction und 4-/8-Byte-Formate | **Portiert**; generischer UDP-Dispatch, Policy, Flow-Eintrag | Protocol 435, Master 435, Category 7 `games`; App 12336 `netify.gearup`, App category 12 `games` |

## Weitere nDPI-4.14-Changelog-Einträge außerhalb dieses Portierungsblocks

Der nDPI-4.14-Changelog nennt zusätzlich generischen Mozilla-/Firefox-Verkehr
sowie eine Health-Kategorie. Die vier Mozilla-Domains stehen im nDPI-
Content-Match-Code, sind in Go371 aber nicht implementiert. Eine Übernahme der
nDPI-Zahl 125 als Netify-Protokoll-ID wäre falsch: Der aktuelle Netify-
Protokollkatalog verwendet 125 für Skype for Business. Firefox existiert auf
der getrennten Netify-App-Ebene als App 10080 (`netify.firefox`, Kategorie
Business), wurde aber nicht in den Go371-DPI-Pfad integriert. Die nDPI-Health-
Kategorie hat keinen entsprechenden Eintrag in der aktuellen Netify-
Protokollkategorienliste; sie erhält daher ebenfalls keine erfundene ID.

## Prüfungen Go371

| Prüfung | Ergebnis |
|---|---|
| LagoFast Magic, Mindestlänge, exakte Längenangabe, UDP-only und Negativfälle | Gezielt getestet |
| GearUP UDP/9999, erster Paketversuch Client→Server, Mobile-/Desktop-Header, reservierte Bytes und Negativfälle | Gezielt getestet |
| Netify Protocol-/Master-/nDPI-Detector-Zuordnung und Reverse-Mapping | Gezielt getestet |
| Netify Policy-Selektoren Include/Exclude | Gezielt getestet |
| Netify Application IDs/Tags und App-/Protocol-Kategorie-Fallback | Gezielt getestet |
| Vollständige Paket-/SDK-/Hardwareabnahme | Nicht bestätigt |

**Quellgrenzen:** nDPI-IDs 441–445 stammen aus `src/include/ndpi_protocol_ids.h`
für nDPI 4.14. Die Signaturen für LagoFast und GearUP stammen aus
`src/lib/protocols/lagofast.c` und `src/lib/protocols/gearup_booster.c`. Vivox,
DigitalOcean und RUTUBE stehen in `src/lib/ndpi_content_match.c.inc`;
DigitalOcean-IP-Präfixe stammen aus der generierten
`src/lib/inc_generated/ndpi_digitalocean_match.c.inc`.

Netify 5.1.26 fügt LagoFast und GearUP dem Protokollkatalog hinzu. Netify
Protocol Catalog führt die IDs 434 und 435 sowie die Kategorie Games/`games`;
die Netify-Kategorienliste weist der Protokollkategorie `games` ID 7 zu. Die
separate App-Katalogebene führt LagoFast 12335 und GearUP 12336; die Kategorie
`games` hat dort ID 12. Netify Agent 4.5.13 `include/nd-protos.h` enthält
keine Zuordnung für nDPI-IDs 441–445. Der Mozilla-Fall ist separat, weil die
numerische ID 125 in den beiden Projekten unterschiedliche Bedeutungen hat.

Referenzen:

- nDPI 4.14 [`ndpi_protocol_ids.h`](https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h)
- nDPI 4.14 [`lagofast.c`](https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/lagofast.c)
- nDPI 4.14 [`gearup_booster.c`](https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/gearup_booster.c)
- nDPI 4.14 [`ndpi_content_match.c.inc`](https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_content_match.c.inc)
- Netify Agent 4.5.13 [`nd-protos.h`](https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h)
- Netify [Protocol Catalog](https://www.netify.ai/documentation/agent/protocols/catalog)
- Netify [Protocol Categories](https://www.netify.ai/documentation/agent/protocols/categories)
- Netify [Protocol Release Log](https://www.netify.ai/documentation/agent/protocols/release-log)
- Netify [Firefox Application](https://www.netify.ai/documentation/agent/applications/catalog)
- Netify [LagoFast Application](https://www.netify.ai/documentation/agent/applications/catalog/lagofast)
- Netify [GearUP Application](https://www.netify.ai/documentation/agent/applications/catalog/gearup)
