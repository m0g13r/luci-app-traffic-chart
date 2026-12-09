# Go324 – Netify Agent v5.2.0: Flow-Adressfelder und Address Groups

Die offizielle Release-Seite des Netify-Agent-Projekts führt v5.2.0 als
jüngsten Release und kennzeichnet das Projekt als archiviert/read-only:
https://gitlab.com/netify.ai/public/netify-agent/-/releases

Die Release-Notizen zu v5.2.0 nennen unter anderem `src_*`-/`dst_*`-Aliase,
`mac`/`ip`/`port`-Kurzfelder und Address Groups, deren Mitglieder MAC-, IPv4-
und IPv6-Adressen sein können. Go324 portiert einen zusammenhängenden Teil
dieser Flow-Expression-Funktionalität in den bestehenden Soft-Dissector-
Auswerter.

## Portiert

- `src_ip` / `dst_ip` sowie `source_ip` / `dest_ip`
- `src_port` / `dst_port` sowie `source_port` / `dest_port`
- `local_ip` / `other_ip` mit exakten IPv4-/IPv6-Vergleichen und CIDR-
  Membership
- `local_port` / `other_port` und die neuen Quell-/Zielport-Aliase
- `src_mac` / `dst_mac`, `local_mac` / `other_mac` im Ausdruckskontext
- Kurzfelder `ip`, `mac`, `port` für Vorhandenseins- und Vergleichsprüfungen
- Adressgruppenreferenzen `@tag` in IP-/MAC-Vergleichen
- gemischte In-Memory-Gruppen mit IPv4, IPv6, CIDR und 48-Bit-MAC-Adressen
- atomarer Austausch der gesamten Address-Group-Tabelle über
  `Aggregator.SetNetifyAddressGroups`; bei ungültigen Einträgen bleibt die
  vorherige gültige Generation aktiv
- Ermittlung von `src`/`dst` unabhängig von der LAN-basierten `local`/`other`-
  Orientierung im Conntrack-Flowkontext

Der Ausdrucksauswerter verwendet `net/netip` für IPv4-/IPv6- und CIDR-
Vergleiche. IPv4-mapped IPv6-Adressen werden für passende Präfixvergleiche
normalisiert.

## Verifikation

- Regressionen für Quell-/Ziel- und Local-/Other-IP sowie -Port
- exakte IP- und CIDR-Vergleiche für IPv4 und IPv6
- Address-Group-Mitgliedschaft mit IPv4, IPv6, CIDR und MAC
- fehlende Gruppen, ungültige Gruppenmitglieder und fehlgeschlagener
  Generationstausch
- Flow-Kontext-Integration: `src`/`dst` bleibt stabil, `local`/`other` wird
  anhand der LAN-Präfixe orientiert
- `go test ./internal/traffic -run '^$' -count=1`
- `go build ./...`
- `go vet ./...`

Die fokussierten Go324-Regressionen sind bestanden. Die vollständige
Paket-Testreihe wurde in diesem Schritt nicht erneut als bestanden bestätigt.
Ein OpenWrt-SDK-/IPK-Build und ein Routertest wurden nicht durchgeführt.
OpenWrt-Paketversion: `317`.

## Noch offen gegenüber v5.2.0

- Laden der Address Groups aus dem originalen Netify-JSON-Konfigurationsformat;
  der v5.2.0-Quellcode/Schemaabgleich dafür ist noch nicht erfolgt
- MAC-Adressen aus dem produktiven Flow-Capture-Pfad: der aktuelle Conntrack-
  `Flow` liefert IP-Tupel und Ports, aber keine Ethernet-MAC-Tupel. Die
  MAC-Expression- und Gruppenlogik ist daher bisher im In-Memory-Kontext und
  in Tests abgebildet, nicht für jeden Runtime-Flow befüllt
- vollständige `src_*`-/`dst_*`-Abdeckung sämtlicher v5.2-Felder
- vollständige Flow-Parser-Parität einschließlich Intel-Event-/Overlay-
  Keywords und aller Operator-/Werttypen
- v5.2.0-Signaturversionsfeld und vollständige Signaturformat-Parität
- v5.2.0-Kommentarsyntax für JSON-Konfigurationen
- `local_net`-/`other_net`-Kategorie-Lookups
- Netify PLM Bridge und binäre Signaturen
- lokale Socket-API
- nDPI v4.14: der vorhandene native DPI-Port wird dadurch nicht automatisch
  auf v4.14 aktualisiert
- proprietärer App-Signaturbestand und Signatur-Update-Service

Das ist ein zusätzlicher Portierungsblock, keine vollständige v5.2.0- oder
Netify-Agent-Parität. Die historischen `app`-/`dom`-/`net`-/`xfm`-Signatur-
Datensätze aus Go323 bleiben weiterhin am dokumentierten älteren Formatstand.
