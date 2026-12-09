# PARITY-MATRIX-Go253

| Shell-Verhalten | Go253-Portierung | Nachweis |
|---|---|---|
| `jsonfilter -e '@["ipv4-address"][0].address'` | Nur das erste IPv4-Arrayelement wird geprüft | `TestNSSNetworkStatusReadinessMatchesShellFirstAddressQueries` |
| `jsonfilter -e '@["ipv6-address"][0].address'` | Nur das erste IPv6-Arrayelement wird geprüft | derselbe Shell-Differentialtest |
| `[ -n "$wan_ip" ]` nach Command-Substitution | Keine Whitespace-Normalisierung; nur nachgestellte LF-Zeichen werden wie von Shell-Command-Substitution entfernt | BusyBox-ash-Differentialtest |
| IPv4 **oder** IPv6 genügt; `up` ist kein zusätzlicher Gatekeeper | Gleiche ODER-Entscheidung, ohne spätere Arrayelemente heranzuziehen | `TestNSSNetworkStatusReadinessMatchesShellFirstAddressChecks` |
| Vollständige funktionale 1:1-Parität des Gesamtsystems | Nicht belegt | SDK-/Hardware-/Lizenz- und weitere Differential-Gates bleiben offen |
