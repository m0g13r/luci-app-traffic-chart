# Go325 – Netify Agent v5.2.0: Address Groups und Category Lists

Go325 erweitert die bisherige v5.2-Flow-Expression-Portierung um die
Dateikonfiguration für zustandsbehaftete Address Groups und Category Lists.
Der Abgleich basiert auf den öffentlichen Netify-v5-Dokumentationen und den
Release-Notizen zu v5.2.0; ein vollständiger Abgleich der C++-Implementierung
war nicht möglich.

## Portiert

- Zustandsbehaftete Address Groups aus `address-groups.d` mit dem
  dokumentierten Dateinamenmuster `NN-tag.conf`.
- IPv4-, IPv6-, CIDR- und 48-Bit-MAC-Mitglieder, eine Adresse pro Zeile.
- Numerische Priorität der Address-Group-Dateien; Laufzeitgruppen aus der
  vorhandenen In-Memory-API bleiben beim Reload erhalten.
- Category Lists aus `categories.d` mit numerischer Dateipriorität und den
  dokumentierten Datensatztypen `dom:`, `rxp:` und `net:`.
- Domain-Suffix-Abgleich einschließlich Subdomains, POSIX-ERE-Kompilierung
  für `rxp:` sowie IPv4-/IPv6-Netzwerkabgleich.
- Built-in Application-Category-IDs und -Tags aus der offiziellen
  Netify-Kategorienreferenz.
- `custom-categories.json`: IDs ab 10001, eindeutige IDs/Tags, lowercase
  Tags sowie erforderliche `label`- und `description`-Felder; unbekannte
  Metadatenfelder werden ignoriert.
- `//`- und `/* ... */`-Kommentare im Custom-Category-JSON, ohne Kommentar-
  Marker innerhalb zitierter Strings zu verändern.
- Flow-Expression-Abfragen für App-, Protokoll- und Domain-Kategorien,
  einschließlich `category`, `app_category`, `protocol_category`,
  `domain_category`,
  `network_category`, `src_network_category`, `dst_network_category`,
  `local_network_category`, `other_network_category` und die zugehörigen
  `_id`-Aliase.
- Fehlende Flow-MACs werden für Soft-Dissector-Expressions über die bestehende
  `mac_of()`-Identitätsauflösung (Neighbor-Tabelle, IPv6-Adressgedächtnis und
  Interface-ID) ergänzt; explizite Capture-MACs haben Vorrang.
- Startup-Load über `NETIFY_ADDRESS_GROUPS_DIR`, `NETIFY_CATEGORIES_DIR` und
  `NETIFY_CUSTOM_CATEGORIES_FILE`; App-/Protokoll-Zuordnungen aus
  `NETIFY_CATEGORY_INDEX_FILE`; expliziter Reload über
  `ReloadNetifyConfiguration()`.
- Fehlerhafte neue Konfigurationen werden nicht veröffentlicht; die letzte
  gültige Generation bleibt aktiv und der letzte Konfigurationsfehler ist
  über `NetifyConfigurationError()` abrufbar.

## Verifikation

- Dateinamens-, Prioritäts-, Filter- und Reload-Regressionen für Address Groups.
- Gemischte IPv4-/IPv6-/CIDR-/MAC-Mitglieder und Erhalt stateless/runtime-
  Gruppen bei Reload.
- JSON-Kommentarverarbeitung mit URLs und Kommentarzeichen in Strings.
- Custom-Category-IDs, Tag-/ID-Eindeutigkeit, `dom`-/`rxp`-/`net`-Treffer und
  fehlerhafte Konfigurationen.
- Domain-, Quell-/Ziel- und Local-/Other-Network-Category-Expressions samt
  numerischen ID-Aliasen und Verhalten bei unklarer LAN/WAN-Orientierung.
- Fehlerhafter Reload erhält die zuvor veröffentlichte Gruppen- und
  Kategoriengeneration.

Erfolgreich ausgeführt:

- `go test ./internal/traffic -run 'Test(LoadNetifyAddressGroupsDir|ReloadNetifyAddressGroupsDir|StripNetifyJSONComments|LoadNetifyCategoryLists|NetifyCategoryLoad|NetifyCategoryExpression|LoadConfigReadsNetifyV52|Netify52)' -count=1`
- `go test ./internal/traffic -run '^$' -count=1` (Testkompilierung)
- `go build ./...`
- `go vet ./...`

Die vollständige Paket-/Projekttestsuite wurde in diesem Schritt nicht
vollständig ausgeführt und ist nicht als bestanden ausgewiesen. Es wurde kein
echter OpenWrt-SDK-/IPK-Build und kein Routertest ausgeführt.
OpenWrt-Paketversion bleibt `317`.

## Noch offen / Grenzen

- Kein vollständiger Abgleich des v5.2.0-C++-Quellcodes; die Loader-Formate
  wurden aus den öffentlichen v5-Dokumentationen rekonstruiert.
- `category` bevorzugt die App-Kategorie aus `netify-categories.json` und
  fällt andernfalls auf die Domain-Kategorie zurück. Die Protokollkategorie
  ist separat abfragbar. Overlay-/Intel-/PLM-Daten werden nicht zusammengesetzt.
- Die geladenen Kategorien stehen in Soft-Dissector-Expressions und als
  `top_flows.category.application` / `.protocol` / `.domain` mit IDs zur
  Verfügung; der vollständige Netify-Flow-Event-Export bleibt offen.
- Zum Stand Go325 kein Dateiwatcher bzw. vollständiger SIGHUP-/Live-
  Konfigurationszyklus; Go345 ergänzt den automatischen Datei-Poll-Reload.
- Die Runtime-API bildet keine vollständige Netify Local-Socket-API ab.
- POSIX-ERE wird über Go `regexp.CompilePOSIX` umgesetzt; Randfälle und
  Regex-Verhalten sind nicht auf jeder Implementierungsplattform bewiesen.
- Direkte Runtime-MAC-Befüllung aus dem Live-Capture ist weiterhin offen;
  Conntrack-Flows nutzen als Fallback `mac_of()`.
- v5.2-Signaturversionsfeld, Overlay-/Intel-/PLM-/Socket-Pfade und nDPI v4.14
  bleiben offen.
- Vollständige v5.2.0- oder Netify-Agent-Parität ist nicht erreicht.
