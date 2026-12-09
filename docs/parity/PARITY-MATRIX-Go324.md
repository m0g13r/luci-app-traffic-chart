# Paritätsmatrix Go324 – Netify Agent v5.2.0 Flow-Ausdruckserweiterungen

| Netify-v5.2.0-Funktion | Go324-Stand | Grenze / Nachweis |
|---|---|---|
| `src_ip` / `dst_ip` | Portiert | Quell-/Zieladressen unabhängig von Local-/Other-LAN-Orientierung |
| `src_port` / `dst_port` | Portiert | Quell-/Zielports zusätzlich zu Local-/Other-Ports |
| `local_ip` / `other_ip` CIDR | Portiert | IPv4, IPv6 und IPv4-mapped IPv6 Präfixnormalisierung |
| `local_mac` / `other_mac`, `src_mac` / `dst_mac` | Parser-/Matcher-Unterstützung | Runtime-Conntrack-Flow liefert derzeit keine MAC-Adressen |
| Kurzfelder `mac`, `ip`, `port` | Teilweise portiert | Vorhandenseins- und Any-Endpoint-Vergleiche für verfügbare Kontextfelder |
| `@tag` Address Groups | Teilweise portiert | In-Memory- und `address-groups.d`-Matcher mit gemischten IPv4-/IPv6-/CIDR-/MAC-Mitgliedern |
| Address-Group-Reload | Portiert | `SetNetifyAddressGroups` plus stateful Dateilader; neue Generation wird vollständig validiert und atomar veröffentlicht |
| Soft-Dissector-Integration | Teilweise portiert | Conntrack-Flow speist src/dst-IP und Ports; Gruppe wird in Expression-Kontext übergeben |
| v5.2 JSON-Konfigurationskommentare | Teilweise | `custom-categories.json` unterstützt Kommentare; vollständiger v5.2-Parser/Schemaabgleich offen |
| Signaturversionsfeld | Offen | Signaturformat v5.2 noch nicht verifiziert |
| App-/Protocol-/Domain-Category-Expressions | Teilweise | IDs und Tags plus Network-Category-Expressions; `top_flows.category` exportiert Kategorie-IDs |
| `local_net` / `other_net` | Offen | v5.2-Lookup-Semantik fehlt |
| Intel-Event-/Flow-Expression-Keywords | Offen | Vollständiger v5.2-Parser nicht portiert |
| Custom Overlay Tags | Offen | Nicht portiert |
| PLM Bridge / Binärsignaturen | Offen | Nicht portiert |
| lokale Socket-API | Offen | Nicht portiert |
| nDPI v4.14 | Offen | Bestehender nativer DPI-Code ist kein v4.14-Port |
| Tests | Fokussiert | Go324-Regressionen, Testkompilierung, Build und Vet bestanden; Vollsuite nicht bestätigt |
| OpenWrt | Unverändert | Paketversion `317`; kein echter SDK-/IPK- oder Routertest in diesem Schritt |

Vollständige v5.2.0-Flow-Parser-Parität und vollständige Netify-Agent-Parität
sind nicht erreicht.
