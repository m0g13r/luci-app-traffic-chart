# Paritätsmatrix Go323 – Netify-Anwendungssignaturen

| Netify-Agent-Funktion | Go323-Stand | Grenze / Nachweis |
|---|---|---|
| `app`-Datensätze | Portiert | 32-bit App-ID, eindeutige Tags und IDs, ID↔Tag-Lookups |
| `dom`-Datensätze | Portiert | Exakte Domain- und Suffix-Auflösung; TLD-Schlüssel nur nach expliziter Registrierung |
| `net`-Datensätze | Portiert | IPv4/IPv6, Host-IP und CIDR; Longest-Prefix-Lookup |
| `xfm`-Datensätze | Teilweise portiert | Case-insensitive Go-RE2; nicht alle POSIX-ERE-/`std::regex`-Randfälle identisch garantiert |
| `nsd`-Datensätze | Portiert für Basis-Ausdrucksteil | Base64-Dekodierung, erste passende Regel, App-/Protokoll-Overrides, boolesche Operatoren, Klammern, IDs, Tags, Ports, IP-Version/-Protokoll und Hostname/Regex |
| `ndApplications::Find(domain)` | Teilweise portiert | Transformationen, FQDN-/Suffix-Suche und registrierte TLD; lowercase-Normalisierung |
| `ndApplications::Find(addr)` | Portiert | IPv4-/IPv6-Longest-Prefix; IPv4-mapped IPv6 wird vor Lookup entmappt |
| `Lookup(id/tag)` | Portiert | ID↔Tag-Lookups für geladene `app`-Datensätze |
| Laden/Reload | Portiert | Fehlerhafter Ersatz verwirft nicht die letzte gültige Generation; Reload-Prüfung alle 3 Sekunden |
| Soft-Dissector-Flowintegration | Teilweise portiert | Ausführung in `resolveLabels`; LAN/WAN-Richtung aus konfigurierten LAN-Präfixen; LAN-LAN/WAN-WAN werden übersprungen |
| `LoadLegacy` | Offen | Alte kombinierte Legacy-Dateizeilen sind nicht portiert |
| Kategorien | Offen | Application-/Protocol-Kategorie-Mappings aus separater Kategorie-Signaturdatei fehlen |
| App-Datenbestand | Nicht enthalten | Historische Referenzdatei `4.5.13-final`: 199 `app`, 3.374 `dom`, 783 `net`, 26 `nsd`, 0 `xfm`; explizit proprietär lizenziert |
| vollständige Expression-Parität | Nicht erreicht | Go-Auswerter deckt den hier erfassten Basis-Ausdrucksteil ab, nicht jede Regel des vollständigen Netify-Flow-Parsers |
| Netify-Agent-Gesamtparität | Nicht erreicht | Capture, Conntrack, Serializer, Plugins, Update-Service und weitere Agent-Funktionen sind nicht Teil dieses Schritts |
| Tests | Fokussiert | Soft-Dissector-Regressionen, `go build`, `go vet` und Testkompilierung erfolgreich; volle Paket-Testreihe nicht bestätigt |

Vollständige funktionale 1:1-Parität ist nicht erreicht.
