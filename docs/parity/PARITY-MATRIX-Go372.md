# Go372 – nDPI-4.14-Content-Match-Portierung (IDs 125 und 441–443)

| nDPI-ID | Name | Match-Regeln | Go372-Ergebnis | Netify-Metadaten |
|---:|---|---|---|---|
| 125 | Mozilla | `mozilla.com`, `mozilla.net`, `mozilla.org`, `mozgcp.net` | Host-Suffix-Match im Flow-Auflösungspfad | App 12023 `netify.mozilla`, Business 5; **keine Protokoll-ID 125** (Netify 125 ist Skype for Business) |
| 441 | Vivox | `vivox.com`; `85.236.96.0/21`, `188.42.95.0/24`, `188.42.147.0/24` | Host- und IPv4-Match; App-Name `Vivox` | Keine passende Netify-App-/Protokoll-ID im geprüften Katalog; IDs bleiben 0 |
| 442 | DigitalOcean | `digitalocean.com`; vollständige nDPI-generierte IPv4-Liste | Host-Match und 1.025 Quell-CIDRs, verlustfrei zu 94 Bereichen zusammengefasst | App 10316 `netify.digitalocean`, Hosting 36; **keine Netify-Protokoll-ID 442** |
| 443 | RUTUBE | `rutube.ru` | Host-Suffix-Match; App-Name `RUTUBE` | Keine passende Netify-App-/Protokoll-ID im geprüften Katalog; IDs bleiben 0 |

## Verhalten und Priorität

- Domain-Suffixe sind case-insensitive, akzeptieren Apex-Domain und Subdomains,
  verlangen aber eine Punktgrenze und entfernen einen abschließenden Punkt.
- Genutzt werden vorhandene DNS-/SNI-/Netify-Hostinformationen; Reverse-DNS-
  Namen werden nicht als Content-Match-Quelle verwendet. Ein separater HTTP-
- IPv4-Matches prüfen die entfernte Serveradresse. Für DigitalOcean stammt die
  gesamte Tabelle aus nDPI 4.14; es wird kein externer Laufzeit-Feed benutzt.
- Bestehende spezifische Netify-/DNS-/Native-App-Labels haben Vorrang. Ein
  gespeichertes `ndpi-content`-Label wird auf jedem Poll neu ausgewertet.
- App-IDs und App-Kategorien werden in der Netify-Flow-JSON-Erzeugung separat
  von Protokoll-ID/Master-ID aufgelöst. Nicht belegte Protokoll-IDs werden
  ausdrücklich nicht synthetisiert.

## Verifikation Go372

| Prüfung | Ergebnis |
|---|---|
| Mozilla-/Vivox-/DigitalOcean-/RUTUBE-Host-Suffixe und Domain-Grenz-Negativfälle | Gezielt getestet |
| Vivox-IPv4-Netze sowie DigitalOcean-IPv4-Bereiche mit positiven/negativen Grenzfällen | Gezielt getestet |
| 94 DigitalOcean-Bereiche, Sortierung und Überlappungsfreiheit | Gezielt getestet |
| Flow-Auflösung, Hostwechsel/Neubewertung und Vorrang bestehender spezifischer Apps | Gezielt getestet |
| DigitalOcean-/Mozilla App-ID, Tag und Kategorie sowie Vivox-/RUTUBE-Events ohne erfundene IDs | Gezielt getestet |
| Race-Test, `go vet`, Daemon-Build | Fokussierte Race-Gruppen, Vet und Daemon-Build bestanden | LibInjection-API-Compile-Stub; kein SQLi-Nachweis |
| OpenWrt-Paket-/Dependency-Verify | Bestanden | Echte Target-Matrix durch nicht erreichbaren Go-Modulproxy blockiert |
| Paket-Build- und SDK-Fixtures | Legacy-/versioned-Host-Go-Fixture und SDK-24.10.6-Orchestrierungs-Fixture bestanden | Fixture-IPKs, kein echter SDK-/IPK-Build |

**OpenWrt 24.10 bleibt Mindestziel; Go-Modulvorgabe bleibt 1.22.** Ein echter
OpenWrt-SDK-/IPK-Build und Hardware-Abnahme werden nicht behauptet.

Referenzen: nDPI 4.14 [`ndpi_content_match.c.inc`](https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_content_match.c.inc), [generierte DigitalOcean-IP-Liste](https://github.com/ntop/nDPI/blob/4.14/src/lib/inc_generated/ndpi_digitalocean_match.c.inc), [`ndpi_main.c`](https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_main.c); Netify [Application Catalog](https://www.netify.ai/documentation/agent/applications/catalog), [Application Categories](https://www.netify.ai/documentation/agent/applications/categories) und Agent 4.5.13 [`nd-protos.h`](https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h).
