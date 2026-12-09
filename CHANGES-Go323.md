# Go323 – Netify-Anwendungssignaturen und Soft-Dissector-Ausführung

Go323 portiert den dynamischen Anwendungssignaturkern aus Netify Agent 4.5.13
(`ndApplications`) und führt jetzt auch die in `nsd` gespeicherten
Soft-Dissector-Regeln aus.

## Portierter Signaturdatenbankkern

Unterstützte Datensatztypen der Agent-v4-Datei:

- `app:<id>:<tag>` – App-ID-/Tag-Registrierung und Lookup in beide Richtungen
- `dom:<id>:<domain>` – exakte Domain- und Suffix-Auflösung einschließlich registrierter TLDs
- `net:<id>:<CIDR>` – IPv4-/IPv6-Zuordnung per Longest-Prefix-Match
- `xfm:<regex>:<replacement>` – case-insensitive Domain-Transformationen
- `nsd:<app-id>:<protocol-id>:<base64-expression>` – Dekodierung und Ausführung der Soft-Dissector-Regeln

Signaturdateien werden generationenbasiert geladen. Ein fehlerhafter oder
unvollständiger Ersatz verdrängt nicht die letzte gültige Generation. Ein
Wechsel des konfigurierten Dateipfads invalidiert die alte Datenbank.

Konfiguration: UCI `netify_apps_file`, alternativ `NETIFY_APPS_FILE`; der
Standardpfad ist `/etc/netifyd/netify-apps.conf`.

## Soft-Dissector-Ausführung

Der Go-Auswerter portiert den für den historischen öffentlichen Basisbestand
relevanten Ausdrucksteil aus `nd-flow-parser.ypp` und `nd-flow-criteria.l`:

- App-Tag/-Name und App-ID (`app`, `application`, `app_id`, `application_id`)
- Protokoll-ID und Protokollname (`protocol_id`, `protocol`, `proto`)
- lokale und entfernte Ports (`local_port`, `other_port`)
- IP-Protokoll und IP-Version
- erkannter Hostname mit exaktem Vergleich oder `rx:`-Regex
- `==`, `!=`, `>=`, `<=`, `>`, `<`, `!`, `&&`/`and`, `||`/`or` und Klammern

Die Regeln werden in Dateireihenfolge ausgewertet; die erste passende Regel
gilt. App- und Protokoll-Overrides folgen der Netify-Semantik: `-1` bedeutet
keinen Override, App-ID `0` löscht das App-Label, Protokoll-ID `0` setzt
Unknown. Die lokalen/entfernten Endpunkte werden aus dem konfigurierten
LAN-Präfix und der Flow-Richtung abgeleitet. Flows mit unklarer Orientierung
(LAN-LAN oder WAN-WAN) werden nicht mit Soft-Dissector-Regeln ausgewertet.

Die sichtbare App-Quelle `netify-soft-dissector` wird getrennt von nativen
nDPI-Protokoll-/Risiko-Metadaten geführt. Ein expliziter Protokoll-Override der
Soft-Dissector-Regel wird ausgegeben; ohne Override bleiben native DPI-Felder
an ihre bisherige Herkunftslogik gebunden.

## Verifikation

Erfolgreich:

- fokussierte Regressionen für Ausdrucksparser, Operatorpriorität, Negation,
  App-/Protokollvergleiche, Ports, Hostname und Regex
- Regressionen für erste passende Regel sowie App-/Protokoll-Overrides
- Flow-Integration und lokale/entfernte Portorientierung
- `go build ./...`
- `go vet ./...`
- `go test ./internal/traffic -run '^$' -count=1` (Testpaket kompiliert)

Die vollständige `go test ./internal/traffic -count=1`-Suite war im vorherigen
Prüflauf mit 300 Sekunden begrenzt und ist nicht als bestanden bestätigt.
Ein OpenWrt-SDK-/IPK-Build und ein Routertest wurden nicht durchgeführt.
OpenWrt-Paketversion: `317`.

## Grenzen

Dies portiert den dynamischen App-Signaturkern und den für den historischen
Basisbestand verwendeten Soft-Dissector-Ausdrucksteil, nicht den gesamten
Netify-Agent und nicht sämtliche denkbaren Ausdrücke des vollständigen
Flow-Parsers. `xfm` verwendet Go-RE2; POSIX-ERE-/`std::regex`-Randfälle sind
nicht garantiert 1:1 identisch. `LoadLegacy`, Kategorien, Capture, Conntrack,
Serializer, Plugins und der Signatur-Update-Service sind nicht vollständig
portiert.

Die Signaturdaten selbst sind nicht enthalten. Die Referenzdatei
`deploy/netify-apps.conf` im Tag `4.5.13-final` weist eine proprietäre Lizenz
und separate OEM-/Vendor-Weiterverteilungsbedingungen aus. Ihre historischen
Zähler: 199 `app`-, 3.374 `dom`-, 783 `net`- und 26 `nsd`-Datensätze sowie
keine `xfm`-Datensätze. Das sind Zähler genau dieser Referenzdatei, nicht des
heutigen Netify-Katalogs. Ohne eine rechtmäßig bereitgestellte kompatible
Signaturdatei entstehen keine zusätzlichen App-Treffer.
