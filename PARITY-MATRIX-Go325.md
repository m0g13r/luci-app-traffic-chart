# Paritätsmatrix Go325 – Netify Agent v5.2.0 Address Groups und Category Lists

| Netify-v5.2-Funktion | Go325-Stand | Grenze / Nachweis |
|---|---|---|
| `address-groups.d` mit `NN-tag.conf` | Portiert | Dateimuster, numerische Priorität, eine Adresse je Zeile |
| Address-Group-Mitglieder | Portiert | IPv4, IPv6, CIDR und 48-Bit-MAC |
| Stateless/runtime Address Groups | Teilweise | Bestehende In-Memory-API; kein vollständiger lokaler Socket-API-Port |
| Address-Group-Reload | Portiert | Stateful Generation neu geladen, stateless Generation bleibt erhalten; Fehler lässt vorherige Generation aktiv |
| `categories.d`-Dateiformat | Portiert | Numerische Dateipriorität, `dom:`, `rxp:`, `net:` |
| Domain- und Regex-Abgleich | Portiert mit Laufzeitgrenze | Suffix-/Subdomain-Matching; POSIX-ERE über `regexp.CompilePOSIX` |
| IPv4-/IPv6-Netzwerkkategorien | Portiert | Netzpräfixvergleich für Source/Destination und daraus Local/Other bei eindeutiger LAN/WAN-Seite |
| Built-in Application Category IDs | Portiert | Statischer Satz anhand der öffentlichen Netify-Kategorienreferenz |
| `custom-categories.json` | Portiert | IDs >= 10001, eindeutige ID/Tags, `label` und `description` erforderlich |
| JSON-Kommentare | Portiert | `//` und `/* */` außerhalb zitierter Strings |
| Category Flow-Expressions | Teilweise | App-/Protocol-/Domain-Category und Network-Category für src/dst/local/other samt `_id`-Aliasen |
| `category` als App-/Flow-Kategorie | Teilweise | App-Kategorie, sonst Domain-Fallback; Overlay-/Intel-Kategorien nicht vereinigt |
| Category-Daten im Serializer/Flowexport | Teilweise | `top_flows.category.application`, `.protocol` und `.domain` als IDs; vollständiger Netify-Flow-Event-Export offen |
| Automatischer Live-Reload/SIGHUP | Teilweise | Poll-Reload beim Aggregator-Poll plus explizites `ReloadNetifyConfiguration()`; kein SIGHUP-Watcher |
| vollständige v5.2.0-Quellparität | Offen | Formatabgleich aus öffentlichen Dokumentationen, kein vollständiger C++-Quellport |
| Signaturversion, Intel, Overlay, PLM, lokale Socket-Steuerung, nDPI v4.14 | Offen | Weitere große v5.2-Portierungsblöcke |
| Verifikation | Fokussiert | gezielte Regressionen, Testkompilierung, Build und Vet; Vollsuite nicht bestätigt |
| OpenWrt | Unverändert | Paketversion `317`; kein echter SDK-/IPK- oder Routertest |

Vollständige v5.2.0-Flow-Parser-Parität und vollständige Netify-Agent-Parität
sind nicht erreicht.
